#!/usr/bin/env python3
"""Composition of the cycle (#179): the plan of the resolver, the orchestrator core and the Actions adapter.

Usage (reads three files, writes one JSON report, runs nothing)::

    python pipeline/scripts/cycle_composition.py --candidates CANDIDATES.json --plan PLAN.json \
        --results RESULTS.json [--out REPORT.json]

Each part of the cycle was written alone and consumes its own format. This module is the
translation between them, and only that: every link is explicit and can be refused, and what
has no translation is a refusal with a code, never a guess. It is pure: no network, no AWS, no
subprocess, no clock, and no file but the ones named above. It dispatches nothing and reads no
service; the adapter document it writes is input for the dry-run preparation of the adapter.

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
  sign, register or the independent read, with the literals of the plan and the bound values of
  proven results); an action pending for the operator (the approval and the promotion, which
  are never prepared as if they were authorized); or a result to observe (scan and publish,
  which come from the run of the build and are not dispatches).
* observer -> results of the core. NOT COMPOSED here: the observer has no implementation
  report and no review request yet. The results this module takes are in the interface of the
  core, whoever wrote them.

What stops a plan of the resolver today, by decision and not by accident:

* a stop condition with no decided translation. The core enforces five; the resolver names
  seven. The other two are refused until the Owner decides who enforces each (STOP_DECISIONS);
* a stage with a binding that selects one member of the digests. The core binds the digests of
  all the members of a unit; the independent read the resolver plans runs on inspect-dev.yml
  with one digest per input, which the core cannot express and the adapter does not admit;
* a stage the resolver marks with an interface gap, or one whose way of running is not the one
  the core assumes (one run for build, scan and publish; every dispatch pending for someone).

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
CANDIDATES = {
    'plan_resolver': '2fec1bba1aba357f79d5a510e5d6306b0ce56c82',
    'orchestrator': '45573a4b1aa6d4fec320345422bec4f82fbc5361',
    'actions_adapter': '3857b83721309d53f5f7f5a98ac4b276b0f44f72',
}
NOT_COMPOSED = {'observer': 'no implementation report and no review request yet; the results are taken in the '
                            'interface of the core'}

# The stop conditions the resolver names, each with who enforces it. Only decided ones are here.
STOP_DECISIONS = {name: 'ORCHESTRATOR' for name in core.STOPS}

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
EXECUTION = {'approve': 'MANUAL_OWNER_ONLY'}
BUILD_DISPATCH = 'build_scan_publish'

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
                       'build, scan and publish are one run, each stage follows the one before, every dispatch is '
                       'pending for someone and the approval is of the Owner; anything else refuses'),
    ('commit of a stage', 'workflow_sha of a stage is not carried: the core records the commit each workflow ran '
                          'at from the results and does not require it to be the source'),
    ('interface gap', 'a stage the resolver marks with a gap refuses the plan'),
    ('empty input', 'an input the resolver writes as the empty text is an input that is not given: it is not '
                    'carried, as the adapter does not send it; the core takes no empty text'),
    ('not consumed', 'mode, window, config_sha256, the hashes and origins of catalog, policy, support and previous '
                     'state, execution_model, authorization, blockers, changes, missing, basis, cycle_key of a unit '
                     'and inputs_resolved are checked for presence, kept in the hash of the plan and not carried'),
    ('batch', 'the resolver plans one chain per unit and no batch: every unit is carried with no batch'),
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
        _require(name in decisions, 'plan', 'STOP_CONDITION_NOT_DECIDED', f'{where} {core._label(name)}')
    carried = sorted(name for name in set(listed) if decisions[name] == 'ORCHESTRATOR')
    _require(carried == sorted(core.STOPS), 'plan', 'STOP_CONDITION_OF_THE_CORE_MISSING', where)


def _stage(value, index, unit, decisions):
    where = f"unit {unit['unit']} stage {core.STAGES[index]}"
    _keys('plan', value, STAGE_KEYS, where)
    stage = core.STAGES[index]
    _require(value['stage'] == stage, 'plan', 'STAGE_ORDER', where)
    _stops(value['stop_on'], decisions, where)
    _require(value['interface_gap'] is None, 'plan', 'INTERFACE_GAP', where)
    _require(value['execution'] == EXECUTION.get(stage, 'MANUAL_AUTHORIZATION_REQUIRED'), 'plan', 'EXECUTION', where)
    _require(value['dispatch_group'] == (BUILD_DISPATCH if stage in core.BUILD_GROUP else stage)
             and value['starts_dispatch'] is (stage not in core.BUILD_GROUP[1:])
             and value['depends_on'] == ([core.STAGES[index - 1]] if index else []), 'plan', 'WAY_OF_RUNNING', where)
    _require(type(value['bindings']) is dict and all(type(name) is str for name in value['bindings']),
             'plan', 'BINDINGS', where)
    _require(type(value['inputs']) is dict, 'plan', 'INPUTS', where)
    bindings = {}
    for name in sorted(value['bindings']):
        place = f'{where} binding {core._label(name)}'
        binding = value['bindings'][name]
        _keys('plan', binding, BINDING_KEYS, place, BINDING_OPTIONAL)
        _require('member' not in binding, 'plan', 'BINDING_SELECTS_ONE_MEMBER', place)
        _require(binding.get('members', unit['members']) == unit['members'], 'plan', 'BINDING_MEMBERS', place)
        bindings[name] = {'from_stage': binding['from_step'], 'output': binding['output']}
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


def _input(name, bound):
    """The value of one bound input for an operation: one text for all the units it covers."""
    values = [binding['value'] for binding in bound]
    if bound[0]['output'] == 'member_digests':
        return ' '.join(f"{pair['member']}={pair['digest']}" for value in values for pair in value)
    _require(all(value == values[0] for value in values), 'steps', 'BINDING_DIFFERS_ACROSS_UNITS', f'input {name}')
    return values[0]


def next_steps(plan, results):
    """The core run on its plan and the results, and its actions as what each one is for the adapter."""
    report = core.orchestrate(plan, results)
    _require(report['accepted'], 'core', f"CORE_REFUSES_{(report['refusal'] or {}).get('code')}",
             (report['refusal'] or {}).get('where'))
    actions = {}
    for unit in report['units']:
        if unit['next_action'] is not None:
            actions.setdefault(unit['next_action']['operation_key'], []).append(unit['next_action'])
    steps, pending, observe = [], [], []
    order = sorted(actions, key=lambda key: (core.STAGES.index(actions[key][0]['stage']), actions[key][0]['units']))
    for key in order:
        first = actions[key][0]
        entry = {'operation_key': key, 'stage': first['stage'], 'workflow': first['workflow'], 'units': first['units']}
        if first['action'] == 'COLLECT_RESULT':
            observe.append({**entry, 'run_id': first['previous']['run_id'], 'attempt': first['previous']['attempt']})
        elif first['stage'] in ('approve', 'promote'):
            pending.append({**entry, 'requires': first['requires']})
        else:
            _require(all(action['inputs'] == first['inputs'] for action in actions[key]), 'steps',
                     'INPUTS_DIFFER_ACROSS_UNITS', f"stage {first['stage']}")
            inputs = dict(first['inputs'])
            for name in sorted(first['bindings']):
                inputs[name] = _input(name, [action['bindings'][name] for action in actions[key]])
            steps.append({'operation_key': key, 'stage': first['stage'],
                          'step': {'units': first['units'], 'workflow': first['workflow'], 'ref': adapter.ADMITTED_REF,
                                   'source_sha': plan['source_sha'], 'destination': adapter.ADMITTED_DESTINATION,
                                   'inputs': inputs}})
    document = {'schema': adapter.SCHEMA, 'repository': adapter.REPOSITORY, 'source_sha': plan['source_sha'],
                'steps': [item['step'] for item in steps]}
    return {'report': report, 'adapter_document': document,
            'prepared': [{'operation_key': item['operation_key'], 'stage': item['stage'],
                          'units': item['step']['units'], 'workflow': item['step']['workflow']} for item in steps],
            'pending_for_the_operator': pending, 'to_observe': observe}


def _digest(value):
    return hashlib.sha256(core.canonical(value).encode('utf-8')).hexdigest()


def _digest_of_results(results):
    """The results are a set: the order they are handed in does not change what they are."""
    if type(results) is dict and type(results.get('results')) is list:
        results = {**results, 'results': sorted(results['results'], key=core.canonical)}
    return _digest(results)


def compose(declared, plan, results, decisions=None):
    """The whole composition as plain data; a link that cannot be made is a refusal, never an exception."""
    document = {'record': 'cycle-composition', 'schema_version': SCHEMA_VERSION, 'accepted': False, 'refusal': None,
                'candidates': dict(CANDIDATES), 'not_composed': dict(NOT_COMPOSED),
                'differences': [{'difference': name, 'decision': decision} for name, decision in DIFFERENCES],
                'stop_conditions': {name: STOP_DECISIONS[name] for name in sorted(STOP_DECISIONS)},
                'inputs': None, 'units_not_carried': [], 'core_plan': None, 'core_report': None,
                'adapter_document': None, 'prepared': [], 'pending_for_the_operator': [], 'to_observe': []}
    try:
        check_candidates(declared)
        translated, left = to_core_plan(plan, decisions)
        document['inputs'] = {'plan_sha256': _digest(plan), 'results_sha256': _digest_of_results(results),
                              'core_plan_sha256': _digest(translated)}
        document['units_not_carried'], document['core_plan'] = left, translated
        found = next_steps(translated, results)
    except Refused as refusal:
        document['refusal'] = {'link': refusal.link, 'code': refusal.code, 'where': refusal.where}
        return document
    document.update(accepted=True, core_report=found['report'], adapter_document=found['adapter_document'],
                    prepared=found['prepared'], pending_for_the_operator=found['pending_for_the_operator'],
                    to_observe=found['to_observe'])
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
        description='Composes the plan of the resolver, the orchestrator core and the Actions adapter. Runs nothing.')
    parser.add_argument('--candidates', required=True, help='the commit of each component the caller runs, JSON')
    parser.add_argument('--plan', required=True, help='plan of the resolver, JSON')
    parser.add_argument('--results', required=True, help='results in the interface of the core, JSON')
    parser.add_argument('--out', help='file to create with the report; default is the standard output')
    try:
        args = parser.parse_args(argv)
    except SystemExit as stop:
        return stop.code if type(stop.code) is int else 2
    try:
        report = compose(_load(args.candidates, 'candidates'), _load(args.plan, 'plan'), _load(args.results, 'results'))
    except Refused as refusal:
        report = compose({}, {}, {})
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
