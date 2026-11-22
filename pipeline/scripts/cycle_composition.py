#!/usr/bin/env python3
"""Composition of the cycle (#179): the plan of the resolver, the orchestrator core and the Actions adapter.

Usage (reads three files, writes one JSON report, runs nothing)::

    python pipeline/scripts/cycle_composition.py --candidates CANDIDATES.json --plan PLAN.json \
        --current-plan CURRENT.json --results RESULTS.json [--out REPORT.json]

Each part of the cycle was written alone and consumes its own format. This module is the
translation between them, and only that: every link is explicit and can be refused, and what
has no translation is a refusal with a code, never a guess. It is pure: no network, no AWS, no
subprocess, no clock, and no file but the ones named above. It dispatches nothing and reads no
service; the adapter document it writes is input for the dry-run preparation of the adapter.
Nothing it writes is an authorization, and nothing it writes says that a gate passed.

The links, and where each one stops:

* candidates. The three components are named by the commit this composition was written
  against (CANDIDATES). The caller declares the commits it is running; one that differs is
  refused. Another commit of a component is another composition: a new integration and a new
  constant, not a silent reuse. This module cannot read the commit of the code it imports; the
  declaration is the caller's.
* plan of the resolver -> plan of the core (to_core_plan). Every difference between the two
  formats is in DIFFERENCES with the decision taken for it. A version of the plan that is not
  the one read here, or a field this module does not declare, is refused. The core is never
  relaxed.
* core -> steps of the adapter (next_steps). The core is run here, on the translated plan and
  the results given, so the report is the core's and not a document handed in. Each action of
  the report becomes one of three things: a step of the adapter document (a dispatch of build,
  sign, register, the consumer smoke, the approval by policy or the independent read, with the
  literals of the plan and the bound values of proven results); an action pending for the
  operator (the promotion, which is never prepared as if it were authorized); or a result to
  observe (scan and publish, which come from the run of the build and are not dispatches).
  The approval is a step like the others (owner decisions D20 and D51): the policy workflow,
  with the release of the record and the consumer smoke run of each unit it covers. Its input
  smoke_runs is formed here and only from proven results: one pair UNIT=r<run>-a<attempt> for
  each unit, the unit and the run of each pair taken together from one result of the core
  (unit_run), in the order the units input of the same step names them. A units input that
  does not name exactly the units the operation covers has no form here and is refused. A
  plan that writes smoke_runs as a literal, or binds it to anything but the consumer smoke of
  the unit, is refused (BOUND_ONLY): a run that has not happened is never a value of the plan.
  A prepared approval is a request the adapter may be asked to send; it is not an approval:
  what approves is the gates of the workflow, when it runs. Not covered: which of two consumer
  smoke runs of a unit is the right one (the core stops the unit until one is handed in), and
  that the run passed on every platform, which the result declares and the approval verifies.
* observer -> results of the core. NOT COMPOSED here: the observer of the cycle has no approved
  successor yet. The results this module takes are in the interface of the core, whoever wrote
  them. What an observation says of release and block enters the inputs of the resolver through
  execution_plan_inputs.py, not here.

The seven stop conditions of the resolver, and who enforces each (STOP_DECISIONS):

* the five the core knows are enforced by the core, on the results it is given;
* SOURCE_OR_POLICY_DRIFT_REPLAN is enforced here (current_basis). The caller hands in a second
  plan, resolved by the same resolver on the reads of now: the commit to build now, its facts,
  the policy, the monitor and the support of now. For each unit the plan selected, the basis
  of the two plans is compared, name by name. A unit whose basis is the same goes on; one whose
  basis differs, whose members differ, that the current plan cannot give a basis to, or that
  the current plan blocks, is stopped: nothing is prepared, pending or observed for it, and it
  is listed with what changed. The commit of the two plans may differ: a new commit that leaves
  the materials of a unit as they were is not a drift of that unit. What holds this: a
  comparison of two documents of the caller. Not covered: that the second plan is of now (no
  clock is read; the report names the run of the source fact of each side, and says when the
  two are the same read), and a change after this comparison: it is repeated, by running this
  again with a newer plan, before any effect;
* CURRENT_TRUST_AND_SCAN_EVIDENCE_REQUIRED is enforced by the gates of the workflows, when they
  run. Here it is written as a requirement of every unit carried, always REQUIRED and never
  verified: a scan the resolver read as PASSED does not change it.

What still stops a plan of the resolver, by decision and not by accident:

* a stop condition with no decision, or a plan that does not name one of the seven;
* a stage with a binding that selects one member of the digests, which has no form in the core;
* a stage the resolver marks with an interface gap. The independent read has one when the
  caller did not give the resolver the commit of the reader workflow; that commit is a role of
  its own (the sha input and the workflow_sha of that stage) and is never taken from the source;
* a stage whose way of running is not the one the core assumes (one run for build, scan and
  publish; every dispatch pending for someone, with the one execution label of the chain: a
  stage marked as exclusive to a person, as the approval once was, is refused).

Exit 0: composition produced. Exit 3: a link refused; the report says which link, the code and
where. Exit 2: wrong usage, or the --out file cannot be created (it is never overwritten).
"""
import sys
sys.dont_write_bytecode = True

import argparse
import hashlib
from importlib import util
import json
from pathlib import Path


def _sibling(name):
    """A component of the cycle, loaded from the folder of this file without touching sys.path."""
    path = Path(__file__).resolve().with_name(f'{name}.py')
    loaded = sys.modules.get(name)
    if loaded is not None and getattr(loaded, '__file__', None) == str(path):
        return loaded
    spec = util.spec_from_file_location(name, path)
    module = util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


core = _sibling('cycle_orchestrator')
adapter = _sibling('cycle_actions_adapter')

# ---- what this composition is written against, and what it decided ----------------------------
SCHEMA_VERSION = 1
# The three components changed together in one commit (#219, slice 1b-1: the consumer smoke stage and the approval
# by policy), and this composition was written against that commit.
CANDIDATES = {
    'plan_resolver': '08cf7e6b2dc35a2ff107d945595627f27f638e48',
    'orchestrator': '08cf7e6b2dc35a2ff107d945595627f27f638e48',
    'actions_adapter': '08cf7e6b2dc35a2ff107d945595627f27f638e48',
}
NOT_COMPOSED = {'observer': 'no approved successor yet; the results are taken in the interface of the core'}

# The stop conditions the resolver names, each with who enforces it. Only decided ones are here.
DRIFT, EVIDENCE = 'SOURCE_OR_POLICY_DRIFT_REPLAN', 'CURRENT_TRUST_AND_SCAN_EVIDENCE_REQUIRED'
STOP_DECISIONS = {**{name: 'ORCHESTRATOR' for name in core.STOPS}, DRIFT: 'COMPOSITION', EVIDENCE: 'WORKFLOW_GATES'}
ENFORCERS = ('ORCHESTRATOR', 'COMPOSITION', 'WORKFLOW_GATES')
# What the resolver calls the basis of a unit: what it was selected on. A drift is a difference in one of these.
BASIS = ('source', 'components', 'reevaluation', 'policy', 'monitor', 'support')
READER_STAGE = 'independent_read'

# The format of the resolver this module consumes, declared once. Another version or field is refused.
PLAN_SCHEMA_VERSION = 1
PLAN_KEYS = ('schema_version', 'mode', 'environment', 'source_sha', 'window', 'config_sha256', 'catalog_sha256',
             'policy_sha256', 'support_sha256', 'catalog_origin', 'policy_origin', 'previous_state_sha256',
             'correlation_key', 'execution_model', 'authorization', 'units')
UNIT_KEYS = ('unit', 'members', 'selected', 'reason', 'blockers', 'changes', 'missing', 'basis', 'cycle_key',
             'origin', 'stages', 'stop_on')
STAGE_KEYS = ('stage', 'workflow', 'workflow_sha', 'dispatch_group', 'starts_dispatch', 'depends_on', 'inputs',
              'bindings', 'inputs_resolved', 'execution', 'stop_on', 'interface_gap')
BINDING_KEYS = ('from_step', 'output', 'resolve_when')
BINDING_OPTIONAL = ('format', 'members', 'member')
EXECUTION = 'MANUAL_AUTHORIZATION_REQUIRED'     # the one way of running of every stage: none is exclusive to a person
BUILD_DISPATCH = 'build_scan_publish'
# The stages whose dispatch is never prepared here: they stay an action pending for the operator.
PENDING_FOR_THE_OPERATOR = ('promote',)
# An input only a run that has not happened yet can give: (stage, input) -> the stage and the output it is bound to.
# The plan never writes it as a literal, and never binds it to another result.
BOUND_ONLY = {('approve', 'smoke_runs'): ('consumer_smoke', 'unit_run')}

# Each difference between the plan of the resolver and the plan of the core, and what is done.
DIFFERENCES = (
    ('cycle key', 'the core takes one 64-hex key of the plan: it is correlation_key of the resolver'),
    ('origin of a unit', 'the core takes four fields: they are the origin of the source fact of the unit, the '
                         'observation of what is built at the requested commit; a unit the resolver did not select '
                         'and that has no source fact is not carried to the core, and is listed'),
    ('stop conditions', 'each one is carried only with a decision of who enforces it; one with no decision refuses '
                        'the plan; the core is not relaxed'),
    ('binding source', 'from_step of the resolver is from_stage of the core, with the same stage and output names'),
    ('binding detail', 'resolve_when and format are not carried: the core releases an input only from a proven '
                       'result, and the text of an input is formed for the adapter here; members must be the '
                       'members of the unit; member, which selects one digest, has no form in the core and refuses'),
    ('way of running', 'dispatch_group, starts_dispatch, depends_on and execution must say what the core assumes: '
                       'build, scan and publish are one run, each stage follows the one before, and every dispatch '
                       'is pending for someone under the one execution label of the chain: the approval is the policy '
                       'workflow and has no label of its own; anything else refuses'),
    ('commit of a stage', 'workflow_sha of a stage is not carried: the core records the commit each workflow ran '
                          'at from the results and does not require it to be the source; for the independent read '
                          'it has to be a commit and the sha input of that stage, the commit of the reader workflow, '
                          'which is a role of its own and is never taken from the source'),
    ('interface gap', 'a stage the resolver marks with a gap refuses the plan; the independent read has one when '
                      'the commit of the reader workflow was not given to the resolver'),
    ('empty input', 'an input the resolver writes as the empty text is an input that is not given: it is not '
                    'carried, as the adapter does not send it; the core takes no empty text'),
    ('not consumed', 'mode, window, config_sha256, the hashes and origins of catalog, policy, support and previous '
                     'state, execution_model, authorization, blockers, changes, missing, basis, cycle_key of a unit '
                     'and inputs_resolved are checked for presence, kept in the hash of the plan and not carried'),
    ('batch', 'the resolver plans one chain per unit and no batch: every unit is carried with no batch'),
    ('unit runs', 'an input bound to unit_run, as smoke_runs of the approval is, is written UNIT=r<run>-a<attempt>, one '
                  'pair for each unit the operation covers, in the order of the units input of the same step; the '
                  'format the resolver names for it is not read'),
)
# ------------------------------------------------------------------------------------------------


class Refused(ValueError):
    """A link of the composition cannot be made."""

    def __init__(self, link, code, where):
        super().__init__(f'{link}: {code} at {where}')
        self.link, self.code, self.where = link, code, where


def _require(condition, link, code, where):
    if not condition:
        raise Refused(link, code, where)


def _keys(link, value, required, where, optional=()):
    _require(type(value) is dict and all(type(key) is str for key in value), link, 'NOT_AN_OBJECT', where)
    for key in required:
        _require(key in value, link, 'FIELD_MISSING', f'{where}.{key}')
    for key in sorted(value):
        _require(key in required or key in optional, link, 'FIELD_UNKNOWN', f'{where}.{core._label(key)}')


def check_candidates(declared):
    """The commits the caller says it runs must be the ones this composition was written against."""
    _keys('candidates', declared, tuple(CANDIDATES), 'candidates')
    for name in sorted(CANDIDATES):
        _require(declared[name] == CANDIDATES[name], 'candidates', 'CANDIDATE_SHA_DIVERGES', name)
    return dict(CANDIDATES)


def _stops(listed, decisions, where):
    _require(type(listed) is list and all(type(name) is str for name in listed), 'plan', 'STOP_ON', where)
    for name in sorted(listed):
        _require(decisions.get(name) in ENFORCERS, 'plan', 'STOP_CONDITION_NOT_DECIDED', f'{where} {core._label(name)}')
    carried = sorted(name for name in set(listed) if decisions[name] == 'ORCHESTRATOR')
    _require(carried == sorted(core.STOPS), 'plan', 'STOP_CONDITION_OF_THE_CORE_MISSING', where)
    for name in sorted(decisions):
        _require(name in listed, 'plan', 'STOP_CONDITION_OF_THE_PLAN_MISSING', f'{where} {core._label(name)}')


def _stage(value, index, unit, decisions):
    where = f"unit {unit['unit']} stage {core.STAGES[index]}"
    _keys('plan', value, STAGE_KEYS, where)
    stage = core.STAGES[index]
    _require(value['stage'] == stage, 'plan', 'STAGE_ORDER', where)
    _stops(value['stop_on'], decisions, where)
    _require(value['interface_gap'] is None, 'plan', 'INTERFACE_GAP', where)
    _require(value['execution'] == EXECUTION, 'plan', 'EXECUTION', where)
    _require(value['dispatch_group'] == (BUILD_DISPATCH if stage in core.BUILD_GROUP else stage)
             and value['starts_dispatch'] is (stage not in core.BUILD_GROUP[1:])
             and value['depends_on'] == ([core.STAGES[index - 1]] if index else []), 'plan', 'WAY_OF_RUNNING', where)
    _require(type(value['bindings']) is dict and all(type(name) is str for name in value['bindings']),
             'plan', 'BINDINGS', where)
    _require(type(value['inputs']) is dict, 'plan', 'INPUTS', where)
    if stage == READER_STAGE:
        _require(type(value['workflow_sha']) is str and core.SHA.fullmatch(value['workflow_sha']) is not None
                 and value['inputs'].get('sha') == value['workflow_sha'], 'plan', 'READER_WORKFLOW_SHA', where)
    bindings = {}
    for name in sorted(value['bindings']):
        place = f'{where} binding {core._label(name)}'
        binding = value['bindings'][name]
        _keys('plan', binding, BINDING_KEYS, place, BINDING_OPTIONAL)
        _require('member' not in binding, 'plan', 'BINDING_SELECTS_ONE_MEMBER', place)
        _require(binding.get('members', unit['members']) == unit['members'], 'plan', 'BINDING_MEMBERS', place)
        bindings[name] = {'from_stage': binding['from_step'], 'output': binding['output']}
    for (owner, name), (source, output) in sorted(BOUND_ONLY.items()):
        if owner == stage:
            _require(name not in value['inputs'], 'plan', 'RUN_WRITTEN_AS_A_LITERAL', f'{where} input {name}')
            _require(bindings.get(name) == {'from_stage': source, 'output': output}, 'plan',
                     'RUN_NOT_BOUND_TO_ITS_STAGE', f'{where} binding {name}')
    given = {name: text for name, text in value['inputs'].items() if text != ''}
    return {'stage': stage, 'workflow': value['workflow'], 'inputs': given, 'bindings': bindings}


def to_core_plan(plan, decisions=None):
    """The plan of the resolver as the plan of the core, and the units that are not carried; or Refused."""
    decisions = STOP_DECISIONS if decisions is None else decisions
    _keys('plan', plan, PLAN_KEYS, 'plan')
    # The translation writes the version of the core: the version it reads has to be the one it knows.
    _require(type(plan['schema_version']) is int and plan['schema_version'] == PLAN_SCHEMA_VERSION,
             'plan', 'SCHEMA_VERSION', 'plan.schema_version')
    _require(plan['mode'] == 'plan-only', 'plan', 'MODE', 'plan.mode')
    _require(type(plan['units']) is list, 'plan', 'UNITS', 'plan.units')
    units, left = [], []
    for unit in plan['units']:
        _keys('plan', unit, UNIT_KEYS, 'unit ?')
        _require(type(unit['unit']) is str and type(unit['stages']) is list, 'plan', 'UNIT', 'unit ?')
        where = f"unit {core._label(unit['unit'])}"
        _stops(unit['stop_on'], decisions, where)
        facts = unit['origin'].get('facts') if type(unit['origin']) is dict else None
        source = facts.get('source') if type(facts) is dict else None
        origin = source.get('origin') if type(source) is dict else None
        if origin is None and unit['selected'] is not True:
            left.append({'unit': unit['unit'], 'reason': unit['reason'], 'why': 'NO_SOURCE_FACT_TO_NAME_ITS_ORIGIN'})
            continue
        _require(origin is not None, 'plan', 'ORIGIN_OF_A_SELECTED_UNIT_MISSING', where)
        _require(len(unit['stages']) in (0, len(core.STAGES)), 'plan', 'STAGE_ORDER', where)
        units.append({'unit': unit['unit'], 'members': unit['members'], 'selected': unit['selected'],
                      'reason': unit['reason'], 'origin': origin, 'batch': None,
                      'chain': [_stage(stage, index, unit, decisions) for index, stage in enumerate(unit['stages'])]})
    translated = {'schema_version': core.SCHEMA_VERSION, 'environment': plan['environment'],
                  'source_sha': plan['source_sha'], 'cycle': plan['correlation_key'], 'stages': list(core.STAGES),
                  'stop_on': list(core.STOPS), 'units': units}
    try:
        core.read_plan(translated)
    except core.Refused as refusal:
        raise Refused('plan', f'CORE_REFUSES_{refusal.code}', refusal.where) from None
    return translated, sorted(left, key=lambda item: item['unit'])


def _basis(link, unit):
    """The basis the resolver gave a unit: the six hashes, or None when it could not form one."""
    basis, where = unit['basis'], f"unit {core._label(unit['unit'])}"
    if basis is None:
        return None
    _keys(link, basis, BASIS, f'{where} basis')
    _require(all(type(basis[name]) is str and core.HASH.fullmatch(basis[name]) is not None for name in BASIS),
             link, 'BASIS', where)
    return basis


def _material_reads(unit):
    """The run that read each material fact of a unit, as its plan names it; None for one it does not name."""
    facts = unit['origin'].get('facts') if type(unit['origin']) is dict else None
    reads = {}
    for name in BASIS[:3]:
        fact = facts.get(name) if type(facts) is dict else None
        origin = fact.get('origin') if type(fact) is dict else None
        reads[name] = origin if type(origin) is dict else None
    return reads


def _units_of_now(current, plan):
    """The second plan as far as it is read here: its format, and its units by name."""
    _keys('current', current, PLAN_KEYS, 'current')
    _require(type(current['schema_version']) is int and current['schema_version'] == PLAN_SCHEMA_VERSION,
             'current', 'SCHEMA_VERSION', 'current.schema_version')
    _require(current['mode'] == 'plan-only', 'current', 'MODE', 'current.mode')
    _require(current['environment'] == plan['environment'], 'current', 'ENVIRONMENT', 'current.environment')
    _require(type(current['source_sha']) is str and core.SHA.fullmatch(current['source_sha']) is not None,
             'current', 'SOURCE_SHA', 'current.source_sha')
    _require(type(current['units']) is list, 'current', 'UNITS', 'current.units')
    found = {}
    for unit in current['units']:
        _keys('current', unit, UNIT_KEYS, 'unit ?')
        _require(type(unit['unit']) is str and unit['unit'] not in found, 'current', 'UNIT', 'unit ?')
        _require(type(unit['blockers']) is list and all(type(code) is str for code in unit['blockers'])
                 and type(unit['missing']) is list and all(type(text) is str for text in unit['missing']),
                 'current', 'UNIT', f"unit {core._label(unit['unit'])}")
        found[unit['unit']] = unit
    return found


def current_basis(plan, current):
    """For each unit the plan selected: whether the plan resolved on the reads of now still has its basis.

    A verdict with a stop holds the unit; SAME_BASIS, with no stop, is the only one that lets it go on.
    The current block must be known even when the material basis is unchanged.
    """
    now = _units_of_now(current, plan)
    verdicts = []
    for unit in plan['units']:
        if unit['selected'] is not True:
            continue
        planned = _basis('plan', unit)
        _require(planned is not None, 'plan', 'BASIS', f"unit {core._label(unit['unit'])}")
        verdict = {'unit': unit['unit'], 'verdict': 'UNIT_NOT_IN_THE_CURRENT_PLAN', 'stop': DRIFT, 'changed': [],
                   'planned_at': plan['source_sha'], 'current_at': current['source_sha'],
                   'planned_reads': _material_reads(unit), 'current_reads': None, 'same_read': False,
                   'current_missing': []}
        other = now.get(unit['unit'])
        if other is not None:
            basis, reads = _basis('current', other), _material_reads(other)
            verdict.update(current_reads=reads, current_missing=sorted(other['missing']),
                           same_read=None not in reads.values() and reads == verdict['planned_reads'])
            if other['members'] != unit['members']:
                verdict.update(verdict='MEMBERS_CHANGED', changed=['members'])
            elif basis is None:
                verdict.update(verdict='CURRENT_BASIS_ABSENT')
            elif any(read is None or read.get('sha') != current['source_sha'] for read in reads.values()):
                verdict.update(verdict='CURRENT_FACTS_NOT_OF_THE_CURRENT_COMMIT')
            elif basis != planned:
                verdict.update(verdict='BASIS_CHANGED', changed=[name for name in BASIS if basis[name] != planned[name]])
            elif other['blockers']:
                verdict.update(verdict='BLOCKED_IN_THE_CURRENT_PLAN', stop='BLOCKED_UNIT_NO_CHAIN',
                               changed=sorted(other['blockers']))
            elif 'block' in other['missing']:
                verdict.update(verdict='CURRENT_BLOCK_NOT_KNOWN', stop='UNKNOWN_RESULT_RECONCILE_BEFORE_RETRY',
                               changed=['block'])
            else:
                verdict.update(verdict='SAME_BASIS', stop=None)
        verdicts.append(verdict)
    return verdicts


def _input(name, bound, units, literals):
    """The value of one bound input for an operation: one text for all the units it covers.

    units are the units the operation covers; literals are the inputs the plan already resolved for it.
    """
    values = [binding['value'] for binding in bound]
    if bound[0]['output'] == 'member_digests':
        return ' '.join(f"{pair['member']}={pair['digest']}" for value in values for pair in value)
    if bound[0]['output'] == 'unit_run':
        # One run for each unit, and each pair is the unit and the run of one result of the core. The order is
        # the one of the units input of this step, which has to name exactly the units the operation covers.
        runs = {value['unit']: value['run'] for value in values}
        order = literals.get('units').split(' ') if type(literals.get('units')) is str else []
        _require(len(runs) == len(values) and sorted(runs) == sorted(units), 'steps', 'UNIT_RUNS_NOT_OF_THE_UNITS',
                 f'input {name}')
        _require(sorted(order) == sorted(units), 'steps', 'UNITS_INPUT_IS_NOT_THE_UNITS_OF_THE_OPERATION',
                 f'input {name}')
        return ' '.join(f'{unit}={runs[unit]}' for unit in order)
    _require(all(value == values[0] for value in values), 'steps', 'BINDING_DIFFERS_ACROSS_UNITS', f'input {name}')
    return values[0]


def next_steps(plan, results, stopped=()):
    """The core run on its plan and the results, and its actions as what each one is for the adapter.

    stopped names the units this composition holds: an operation that covers one of them is not offered.
    """
    report = core.orchestrate(plan, results)
    _require(report['accepted'], 'core', f"CORE_REFUSES_{(report['refusal'] or {}).get('code')}",
             (report['refusal'] or {}).get('where'))
    actions = {}
    for unit in report['units']:
        if unit['next_action'] is not None:
            actions.setdefault(unit['next_action']['operation_key'], []).append(unit['next_action'])
    steps, pending, observe, held = [], [], [], []
    order = sorted(actions, key=lambda key: (core.STAGES.index(actions[key][0]['stage']), actions[key][0]['units']))
    for key in order:
        first = actions[key][0]
        entry = {'operation_key': key, 'stage': first['stage'], 'workflow': first['workflow'], 'units': first['units']}
        if any(unit in stopped for unit in first['units']):
            held.append(entry)
        elif first['action'] == 'COLLECT_RESULT':
            observe.append({**entry, 'run_id': first['previous']['run_id'], 'attempt': first['previous']['attempt']})
        elif first['stage'] in PENDING_FOR_THE_OPERATOR:
            pending.append({**entry, 'requires': first['requires']})
        else:
            _require(all(action['inputs'] == first['inputs'] for action in actions[key]), 'steps',
                     'INPUTS_DIFFER_ACROSS_UNITS', f"stage {first['stage']}")
            inputs = dict(first['inputs'])
            for name in sorted(first['bindings']):
                inputs[name] = _input(name, [action['bindings'][name] for action in actions[key]], first['units'],
                                      first['inputs'])
            steps.append({'operation_key': key, 'stage': first['stage'],
                          'step': {'units': first['units'], 'workflow': first['workflow'], 'ref': adapter.ADMITTED_REF,
                                   'source_sha': plan['source_sha'], 'destination': adapter.ADMITTED_DESTINATION,
                                   'inputs': inputs}})
    document = {'schema': adapter.SCHEMA, 'repository': adapter.REPOSITORY, 'source_sha': plan['source_sha'],
                'steps': [item['step'] for item in steps]}
    return {'report': report, 'adapter_document': document,
            'prepared': [{'operation_key': item['operation_key'], 'stage': item['stage'],
                          'units': item['step']['units'], 'workflow': item['step']['workflow']} for item in steps],
            'pending_for_the_operator': pending, 'to_observe': observe, 'not_offered': held}


def _digest(value):
    return hashlib.sha256(core.canonical(value).encode('utf-8')).hexdigest()


def _digest_of_results(results):
    """The results are a set: the order they are handed in does not change what they are."""
    if type(results) is dict and type(results.get('results')) is list:
        results = {**results, 'results': sorted(results['results'], key=core.canonical)}
    return _digest(results)


def compose(declared, plan, current, results, decisions=None):
    """The whole composition as plain data; a link that cannot be made is a refusal, never an exception."""
    document = {'record': 'cycle-composition', 'schema_version': SCHEMA_VERSION, 'accepted': False, 'refusal': None,
                'candidates': dict(CANDIDATES), 'not_composed': dict(NOT_COMPOSED),
                'differences': [{'difference': name, 'decision': decision} for name, decision in DIFFERENCES],
                'stop_conditions': {name: STOP_DECISIONS[name] for name in sorted(STOP_DECISIONS)},
                'inputs': None, 'units_not_carried': [], 'current_basis': [], 'stopped_by_the_composition': [],
                'requirements': [], 'core_plan': None, 'core_report': None, 'adapter_document': None, 'prepared': [],
                'pending_for_the_operator': [], 'to_observe': [], 'not_offered': []}
    try:
        check_candidates(declared)
        translated, left = to_core_plan(plan, decisions)
        verdicts = current_basis(plan, current)
        document['inputs'] = {'plan_sha256': _digest(plan), 'current_plan_sha256': _digest(current),
                              'results_sha256': _digest_of_results(results), 'core_plan_sha256': _digest(translated)}
        document['units_not_carried'], document['core_plan'] = left, translated
        document['current_basis'] = verdicts
        document['stopped_by_the_composition'] = [
            {'unit': verdict['unit'], 'stop': verdict['stop'], 'verdict': verdict['verdict'], 'changed': verdict['changed']}
            for verdict in verdicts if verdict['stop'] is not None]
        # A requirement of the gates, written for every unit carried with a chain; nothing here verifies it.
        document['requirements'] = [{'unit': verdict['unit'], 'requirement': EVIDENCE, 'enforced_by': STOP_DECISIONS[EVIDENCE],
                                     'state': 'REQUIRED', 'verified_here': False} for verdict in verdicts]
        found = next_steps(translated, results, [item['unit'] for item in document['stopped_by_the_composition']])
    except Refused as refusal:
        document['refusal'] = {'link': refusal.link, 'code': refusal.code, 'where': refusal.where}
        return document
    document.update(accepted=True, core_report=found['report'], adapter_document=found['adapter_document'],
                    prepared=found['prepared'], pending_for_the_operator=found['pending_for_the_operator'],
                    to_observe=found['to_observe'], not_offered=found['not_offered'])
    return document


def _load(path, link):
    try:
        return core.load(path, link)
    except core.Refused as refusal:
        raise Refused(link, refusal.code, link) from None


def main(argv=None, *, stdout=None, stderr=None):
    stdout, stderr = stdout or sys.stdout, stderr or sys.stderr
    parser = argparse.ArgumentParser(
        prog='cycle_composition.py',
        description='Composes the plan of the resolver, the orchestrator core and the Actions adapter. Runs nothing.',
        allow_abbrev=False)
    parser.add_argument('--candidates', required=True, help='the commit of each component the caller runs, JSON')
    parser.add_argument('--plan', required=True, help='plan of the resolver, JSON')
    parser.add_argument('--current-plan', required=True,
                        help='plan of the resolver on the reads of now, JSON: what the basis of each unit is compared with')
    parser.add_argument('--results', required=True, help='results in the interface of the core, JSON')
    parser.add_argument('--out', help='file to create with the report; default is the standard output')
    try:
        args = parser.parse_args(argv)
    except SystemExit as stop:
        return stop.code if type(stop.code) is int else 2
    try:
        report = compose(_load(args.candidates, 'candidates'), _load(args.plan, 'plan'),
                         _load(args.current_plan, 'current'), _load(args.results, 'results'))
    except Refused as refusal:
        report = compose({}, {}, {}, {})
        report['refusal'] = {'link': refusal.link, 'code': refusal.code, 'where': refusal.where}
    text = core.canonical(report)
    if args.out is None:
        stdout.write(text)
    else:
        try:
            with open(args.out, 'x', encoding='utf-8') as stream:
                stream.write(text)
        except (OSError, ValueError) as error:
            stderr.write(f'cycle_composition: the report was not written: {type(error).__name__}\n')
            return 2
    return 0 if report['accepted'] else 3


if __name__ == '__main__':
    sys.exit(main())
