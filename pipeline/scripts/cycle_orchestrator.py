#!/usr/bin/env python3
"""Dry-run core of the cycle orchestrator (#179, slice 1): what comes next for each unit.

Usage (reads two files, writes one JSON report, runs nothing)::

    python pipeline/scripts/cycle_orchestrator.py --plan PLAN.json --results RESULTS.json [--out REPORT.json]

Given a plan and the results of the stages that already happened, the core says, unit by unit,
the state of each stage, the next action, why the unit stopped and what is pending. It is pure:
no network, no AWS, no subprocess, no clock, no randomness, no file but the three above. The
core runs nothing: every stage, the approval and the promotion included, only ever appears as an
action someone else carries out, and nothing here grants an authorization. No stage is exclusive
to a person (owner decisions D20 and D51): the approval is the policy workflow of the plan, offered
as every other dispatched stage is, and what approves is the gates of that workflow when it runs.

Exit 0: report produced (a stopped unit is a report, not an error). Exit 3: the plan or the
results are refused; the report says which document, the code and where. Exit 2: wrong usage,
or the --out file cannot be created (it is never overwritten).

The plan interface, version 1 (every field is required; an unknown field is refused):

* plan: {schema_version: 1, environment: "DEV", source_sha, cycle, stages, stop_on, units}.
  source_sha is the commit the images are built from; cycle is the 64-hex key of the plan;
  stages is exactly STAGES, in order; stop_on is exactly the set STOPS.
* unit: {unit, members, selected, reason, origin, batch, chain}. members keep the order the plan
  gives them, which is the one of the catalog. reason is one of REASONS and selected is true
  exactly for ELIGIBLE. origin is {sha, run, attempt, evidence_sha256}: where
  the decision about the unit came from. batch is null, or a name two or more selected units
  share. chain is [] for a unit that is not selected and the nine stages otherwise.
* stage of a chain: {stage, workflow, inputs, bindings}. inputs are the literal values the plan
  already resolved; bindings name, for each other input, the stage and the output it comes
  from: {from_stage, output}. scan and publish come from the run of the build and take none.
  An output is one of OUTPUTS of that stage, or one of FROM_THE_RESULT, which every result has:
  unit_run is the unit of the result with the run that produced it, {unit, run}, run being
  r<run_id>-a<attempt> of the identity of that same result, never a value declared apart.

The results interface, version 1: {schema_version: 1, cycle, results}, where cycle is the one of
the plan and each result is {unit, stage, status, failure, identity, previous, digests,
evidence, outputs}:

* status: SUCCEEDED, FAILED or UNKNOWN, as read back for that unit (never the mere dispatch).
  failure is GATE_REFUSED or ERROR for FAILED, and null otherwise.
* identity: {workflow, run_id, attempt, workflow_sha, source_sha}. workflow_sha is the commit
  the workflow of the stage ran at; source_sha is the commit of the build the stage is about.
* previous: null for build; otherwise {stage, run_id, attempt, evidence_sha256} of the result
  of the stage before, which this one consumed.
* digests: the index digest of every member the stage handled, {member: "sha256:..."}.
* evidence: {sha256, origin} of what proves the result, or null.
* outputs: the values named in OUTPUTS for the stage.

Rules, each with what holds it and what it does not cover:

* A stage is released only when the one before is PROVEN: status SUCCEEDED, evidence, the
  digest of every member, the outputs of the stage, and an identity that agrees with the plan
  and with the chain. Nothing is presumed from absence. The core compares what the results
  declare; it does not open the evidence nor read any service.
* One source commit per chain: identity.source_sha is the one of the plan in every stage, and
  the run of the build has it as its own commit. The commit of the other workflows is recorded
  and is not required to equal the source: sign, register and the independent read admit a
  dispatch commit that is not the head_sha of the build. No rule here restricts which commit a
  consuming workflow may run at; that is left to the workflows.
* One attempt per chain: build, scan and publish are one run and one attempt; each later
  result names, in previous, the run, the attempt and the evidence it consumed. Two attempts
  of one stage are not chosen between; the stage is UNKNOWN until the operator reconciles.
  Two runs of one stage for one unit are the same: two consumer smoke runs of a unit leave its
  consumer smoke UNKNOWN, and the approval is not offered on either.
* The consumer smoke comes between the record and the approval, one run for one unit. It is
  proven as every stage is: SUCCEEDED, with evidence, the digest of every member, equal to the
  ones of the build, and the release it consumed, equal to the one of the build. The approval
  is offered only when it is proven for every unit the approval covers, and takes the run of
  each one as a bound input (unit_run). A consumer smoke that failed, is not known, is of
  another release, another unit or other digests, or that is missing, never releases it.
* A run is one dispatch: the same run id in two stages, or in two units that do not share the
  operation, is refused in every place it appears. Every result given claims its run, taken or
  not, and so does a result of a unit the plan did not select.
* The same result twice counts once. Two different results under one run and attempt are a
  contradiction. A stage that has any result is never offered again.
* A result that cannot be trusted leaves its stage UNKNOWN, never NOT_STARTED: something may
  have run. UNKNOWN stops the unit and is never read as success or as failure.
* A failure or an unknown state stops that unit only. Units of a batch are the exception the
  product makes: one run builds, scans and publishes them, with no build isolation, and one
  release holds them, so every stage but sign and consumer_smoke, which run unit by unit, is
  one operation for the whole batch. A unit ahead in a per-unit stage waits for the others. A batch
  stops as one: a stage of any of its units that failed or is not known, wherever it is in the
  chain, holds every unit of the batch, the ones that finished included. One operation has a
  result for every unit it covers or for none, and is offered for all of them or for none.
* PARTIAL is never PROMOTED: a promotion that the attestation calls PARTIAL stops the unit
  for the operator, promoted or not, and whatever is read after it; such a unit is never
  COMPLETE. A failed or unknown independent read leaves the promotion
  as it is: the core has no action that undoes or repeats one.

Limits: plan and results are declarations of the caller, with no freshness proof and no lock;
runs in flight are not discovered. Only DEV. The plan resolver of this issue is not imported
and its output is not accepted as it is: binding it to this interface is a later increment.
The core does not open the report of a consumer smoke nor of an approval: that a smoke passed
on every platform, and that the policy approved, is what the result declares and what the
approval workflow verifies again by itself when it runs. A unit_run names the run and the
attempt of the result it is bound to; whether that attempt is the latest of its run is not
known here.
"""
import sys
sys.dont_write_bytecode = True

import argparse
import hashlib
import json
import re

# ---- the one declaration of what the core requires --------------------------------------------
SCHEMA_VERSION = 1
ENVIRONMENT = 'DEV'
STAGES = ('build', 'scan', 'publish', 'sign', 'register', 'consumer_smoke', 'approve', 'promote',
          'independent_read')
BUILD_GROUP = STAGES[:3]          # one run of one workflow: the build dispatches, the others follow
PER_UNIT_IN_A_BATCH = ('sign', 'consumer_smoke')   # every other stage of a batch is one operation for all its units
REASONS = ('ELIGIBLE', 'NOTHING_TO_DO', 'BLOCKED', 'INSUFFICIENT_INFORMATION', 'DUPLICATE_CYCLE',
           'INCOMPLETE_STAGE', 'PREVIOUS_FAILURE')
STOPS = ('FIRST_FAILURE_STOP_UNIT', 'UNKNOWN_RESULT_RECONCILE_BEFORE_RETRY', 'BLOCKED_UNIT_NO_CHAIN',
         'UNRESOLVED_INPUT_NO_DISPATCH', 'MANUAL_AUTHORIZATION_REQUIRED')
STATUSES = ('SUCCEEDED', 'FAILED', 'UNKNOWN')
FAILURES = ('GATE_REFUSED', 'ERROR')
ATTESTATIONS = ('PROMOTED', 'PARTIAL', 'BLOCKED')
OUTCOMES = ('PROMOTED', 'REFUSED', 'FAILED', 'UNRESOLVED', 'NOT_STARTED')
# Outputs of each stage: (required of a proven result, optional).
OUTPUTS = {
    'build': (('release_id', 'evidence_reference'), ()),
    'scan': (('evidence_reference',), ()),
    'publish': ((), ()),
    'sign': (('evidence_reference',), ()),
    'register': (('release_id',), ()),
    'consumer_smoke': (('release_id',), ()),
    'approve': (('release_id',), ()),
    'promote': (('release_id', 'op_id', 'attestation', 'unit_outcome'), ('receipt_sha256',)),
    'independent_read': (('release_id',), ()),
}
# Bindable from any stage: what a result is, apart from what it declares in outputs.
FROM_THE_RESULT = ('run_id', 'attempt', 'workflow_sha', 'evidence_sha256', 'member_digests', 'unit_run')
LIMITS = ('BATCH_BUILD_ISOLATION_NOT_GUARANTEED', 'EVIDENCE_IS_DECLARED_NOT_OPENED',
          'NO_AUTHORIZATION_GRANTED', 'NO_REMOTE_READ', 'RUNS_IN_FLIGHT_NOT_DISCOVERED')

SHA = re.compile(r'[0-9a-f]{40}')
HASH = re.compile(r'[0-9a-f]{64}')
NUMBER = re.compile(r'[1-9][0-9]{0,18}')
NAME = re.compile(r'[a-z0-9][a-z0-9-]{0,62}')
WORKFLOW = re.compile(r'[a-z0-9][a-z0-9-]{0,62}\.yml')
INPUT = re.compile(r'[a-z][a-z0-9_]{0,62}')
TEXT = re.compile(r'[\x20-\x7e]{1,512}')
DIGEST = re.compile(r'sha256:[0-9a-f]{64}')
RELEASE = re.compile(r'r[1-9][0-9]{0,18}-a[1-9][0-9]{0,18}')
OPERATION = re.compile(r'op-promote-r[1-9][0-9]{0,18}-a[1-9][0-9]{0,18}')
LABEL = re.compile(r'[A-Za-z0-9_.-]{1,64}')
FORMS = {'release_id': RELEASE, 'evidence_reference': TEXT, 'op_id': OPERATION, 'receipt_sha256': HASH,
         'attestation': re.compile('|'.join(ATTESTATIONS)), 'unit_outcome': re.compile('|'.join(OUTCOMES))}

PLAN_FIELDS = ('schema_version', 'environment', 'source_sha', 'cycle', 'stages', 'stop_on', 'units')
UNIT_FIELDS = ('unit', 'members', 'selected', 'reason', 'origin', 'batch', 'chain')
ORIGIN_FIELDS = ('sha', 'run', 'attempt', 'evidence_sha256')
STAGE_FIELDS = ('stage', 'workflow', 'inputs', 'bindings')
BINDING_FIELDS = ('from_stage', 'output')
RESULTS_FIELDS = ('schema_version', 'cycle', 'results')
RESULT_FIELDS = ('unit', 'stage', 'status', 'failure', 'identity', 'previous', 'digests', 'evidence', 'outputs')
IDENTITY_FIELDS = ('workflow', 'run_id', 'attempt', 'workflow_sha', 'source_sha')
PREVIOUS_FIELDS = ('stage', 'run_id', 'attempt', 'evidence_sha256')
EVIDENCE_FIELDS = ('sha256', 'origin')
# ------------------------------------------------------------------------------------------------


class Refused(ValueError):
    """The plan or the results are outside the declared interface."""

    def __init__(self, document, code, where):
        super().__init__(f'{document}: {code} at {where}')
        self.document, self.code, self.where = document, code, where


def canonical(value):
    """The one JSON text of a value; lists must already be in their semantic order."""
    return json.dumps(value, sort_keys=True, ensure_ascii=True, indent=2, allow_nan=False) + '\n'


def fingerprint(value):
    return hashlib.sha256(canonical(value).encode('utf-8')).hexdigest()


def _label(key):
    return key if type(key) is str and LABEL.fullmatch(key) else '?'


def _is(pattern, value):
    return type(value) is str and pattern.fullmatch(value) is not None


def _require(condition, document, code, where):
    if not condition:
        raise Refused(document, code, where)


def _names(document, value, code, where):
    """The keys of an object, sorted; a key that is not text is no key of the interface."""
    _require(type(value) is dict, document, code, where)
    _require(all(type(name) is str for name in value), document, code, where)
    return sorted(value)


def _fields(document, value, required, where):
    names = _names(document, value, 'NOT_AN_OBJECT', where)
    for name in required:
        _require(name in value, document, 'FIELD_MISSING', f'{where}.{name}')
    for name in names:
        _require(name in required, document, 'FIELD_UNKNOWN', f'{where}.{_label(name)}')


def _each(document, items, check, where):
    """Every entry is read on its own, so the problem reported does not depend on their order."""
    _require(type(items) is list, document, 'NOT_A_LIST', where)
    problems, read = [], []
    for item in items:
        try:
            read.append(check(item))
        except Refused as refusal:
            problems.append((refusal.code, refusal.where))
    if problems:
        raise Refused(document, *min(problems))
    return read


def _origin(document, value, where):
    _fields(document, value, ORIGIN_FIELDS, where)
    _require(_is(SHA, value['sha']) and _is(NUMBER, value['run']) and _is(NUMBER, value['attempt'])
             and _is(HASH, value['evidence_sha256']), document, 'ORIGIN', where)
    return dict(value)


def _plan_stage(value, where):
    _fields('plan', value, STAGE_FIELDS, where)
    _require(value['stage'] in STAGES, 'plan', 'CHAIN_STAGES', where)
    stage = value['stage']
    where = f'{where} stage {stage}'
    _require(_is(WORKFLOW, value['workflow']), 'plan', 'WORKFLOW', where)
    inputs, bindings = value['inputs'], value['bindings']
    for name in _names('plan', inputs, 'INPUTS', where):
        _require(_is(INPUT, name) and (type(inputs[name]) is bool or _is(TEXT, inputs[name])),
                 'plan', 'INPUTS', f'{where} input {_label(name)}')
    for name in _names('plan', bindings, 'INPUTS', where):
        place = f'{where} binding {_label(name)}'
        _require(_is(INPUT, name), 'plan', 'INPUTS', place)
        _require(name not in inputs, 'plan', 'INPUT_DEFINED_TWICE', place)
        _fields('plan', bindings[name], BINDING_FIELDS, place)
        source, output = bindings[name]['from_stage'], bindings[name]['output']
        _require(type(source) is str and source in STAGES and STAGES.index(source) < STAGES.index(stage),
                 'plan', 'BINDING_NOT_FROM_AN_EARLIER_STAGE', place)
        _require(type(output) is str and output in FROM_THE_RESULT + OUTPUTS[source][0] + OUTPUTS[source][1],
                 'plan', 'BINDING_OUTPUT_UNKNOWN', place)
    if stage in BUILD_GROUP[1:]:
        _require(not inputs and not bindings, 'plan', 'INPUTS_ON_A_STAGE_WITHOUT_DISPATCH', where)
    return {'stage': stage, 'workflow': value['workflow'], 'inputs': dict(inputs),
            'bindings': {name: dict(bindings[name]) for name in bindings}}


def _plan_unit(value):
    _fields('plan', value, UNIT_FIELDS, 'unit ?')
    _require(_is(NAME, value['unit']), 'plan', 'UNIT_NAME', 'unit ?')
    where = f"unit {value['unit']}"
    members = value['members']
    _require(type(members) is list and members and all(_is(NAME, member) for member in members)
             and len(set(members)) == len(members), 'plan', 'MEMBERS', where)
    _require(type(value['selected']) is bool, 'plan', 'SELECTED', where)
    _require(type(value['reason']) is str and value['reason'] in REASONS, 'plan', 'REASON_UNKNOWN', where)
    _require(value['selected'] == (value['reason'] == REASONS[0]), 'plan', 'REASON_CONTRADICTS_SELECTION', where)
    origin = _origin('plan', value['origin'], f'{where} origin')
    _require(value['batch'] is None or _is(NAME, value['batch']), 'plan', 'BATCH', where)
    _require(value['selected'] or value['batch'] is None, 'plan', 'BATCH_ON_A_UNIT_NOT_SELECTED', where)
    chain = _each('plan', value['chain'], lambda stage: _plan_stage(stage, where), f'{where} chain')
    if not value['selected']:
        _require(not chain, 'plan', 'CHAIN_ON_A_UNIT_NOT_SELECTED', where)
    else:
        _require(tuple(stage['stage'] for stage in chain) == STAGES, 'plan', 'CHAIN_STAGES', where)
        _require(len({stage['workflow'] for stage in chain[:3]}) == 1, 'plan', 'BUILD_GROUP_WORKFLOW', where)
        _require(len({stage['workflow'] for stage in chain[2:]}) == len(chain[2:]), 'plan', 'WORKFLOW_REPEATED', where)
    return {'unit': value['unit'], 'members': list(members), 'selected': value['selected'],
            'reason': value['reason'], 'origin': origin, 'batch': value['batch'],
            'chain': {stage['stage']: stage for stage in chain}}


def read_plan(document):
    """The plan as the core consumes it, or Refused. Nothing is selected or derived here."""
    _fields('plan', document, PLAN_FIELDS, 'plan')
    _require(type(document['schema_version']) is int and document['schema_version'] == SCHEMA_VERSION,
             'plan', 'SCHEMA_VERSION', 'plan.schema_version')
    _require(document['environment'] == ENVIRONMENT, 'plan', 'ENVIRONMENT', 'plan.environment')
    _require(_is(SHA, document['source_sha']), 'plan', 'SOURCE_SHA', 'plan.source_sha')
    _require(_is(HASH, document['cycle']), 'plan', 'CYCLE', 'plan.cycle')
    _require(document['stages'] == list(STAGES), 'plan', 'STAGE_ORDER', 'plan.stages')
    stops = document['stop_on']
    _require(type(stops) is list and all(type(stop) is str for stop in stops), 'plan', 'STOP_ON', 'plan.stop_on')
    _require(all(stop in STOPS for stop in stops), 'plan', 'STOP_UNKNOWN', 'plan.stop_on')
    _require(len(set(stops)) == len(stops), 'plan', 'STOP_REPEATED', 'plan.stop_on')
    _require(set(stops) == set(STOPS), 'plan', 'STOP_MISSING', 'plan.stop_on')
    units = _each('plan', document['units'], _plan_unit, 'plan.units')
    names = sorted(unit['unit'] for unit in units)
    for name in names:
        _require(names.count(name) == 1, 'plan', 'UNIT_REPEATED', f'unit {name}')
    members = sorted(member for unit in units for member in unit['members'])
    for member in members:
        _require(members.count(member) == 1, 'plan', 'MEMBER_IN_TWO_UNITS', f'member {member}')
    units = {unit['unit']: unit for unit in units}
    for name in names:
        unit = units[name]
        if unit['batch'] is None:
            continue
        batch = [units[other] for other in names if units[other]['batch'] == unit['batch']]
        _require(len(batch) > 1, 'plan', 'BATCH_OF_ONE', f'unit {name}')
        for stage in STAGES:
            if stage not in PER_UNIT_IN_A_BATCH:
                _require(all(other['chain'][stage] == unit['chain'][stage] for other in batch),
                         'plan', 'BATCH_STAGE_DIFFERS', f'unit {name} stage {stage}')
    return {'environment': ENVIRONMENT, 'source_sha': document['source_sha'], 'cycle': document['cycle'],
            'units': units}


def _result(value, plan):
    _fields('results', value, RESULT_FIELDS, 'result ?')
    _require(_is(NAME, value['unit']) and type(value['stage']) is str and value['stage'] in STAGES,
             'results', 'RESULT_NAME', 'result ?')
    stage = value['stage']
    where = f"result {value['unit']} {stage}"
    _require(value['unit'] in plan['units'], 'results', 'UNIT_NOT_IN_THE_PLAN', where)
    _require(type(value['status']) is str and value['status'] in STATUSES, 'results', 'STATUS', where)
    failure = value['failure']
    _require((type(failure) is str and failure in FAILURES) if value['status'] == 'FAILED' else failure is None,
             'results', 'FAILURE', where)
    identity = value['identity']
    _fields('results', identity, IDENTITY_FIELDS, f'{where} identity')
    _require(_is(WORKFLOW, identity['workflow']) and _is(NUMBER, identity['run_id'])
             and _is(NUMBER, identity['attempt']) and _is(SHA, identity['workflow_sha'])
             and _is(SHA, identity['source_sha']), 'results', 'IDENTITY', where)
    previous = value['previous']
    if previous is not None:
        _fields('results', previous, PREVIOUS_FIELDS, f'{where} previous')
        _require(type(previous['stage']) is str and previous['stage'] in STAGES and _is(NUMBER, previous['run_id'])
                 and _is(NUMBER, previous['attempt']) and _is(HASH, previous['evidence_sha256']),
                 'results', 'PREVIOUS', where)
    digests = value['digests']
    if digests is not None:
        _require(type(digests) is dict and all(_is(NAME, member) and _is(DIGEST, digests[member])
                                               for member in digests), 'results', 'DIGESTS', where)
    evidence = value['evidence']
    if evidence is not None:
        _fields('results', evidence, EVIDENCE_FIELDS, f'{where} evidence')
        _require(_is(HASH, evidence['sha256']) and _is(TEXT, evidence['origin']), 'results', 'EVIDENCE', where)
    outputs = value['outputs']
    for name in _names('results', outputs, 'OUTPUTS', where):
        place = f'{where} output {_label(name)}'
        _require(name in OUTPUTS[stage][0] + OUTPUTS[stage][1],
                 'results', 'OUTPUT_UNKNOWN', place)
        _require(_is(FORMS[name], outputs[name]), 'results', 'OUTPUT_FORM', place)
    return {'unit': value['unit'], 'stage': stage, 'status': value['status'], 'failure': failure,
            'identity': dict(identity), 'previous': None if previous is None else dict(previous),
            'digests': None if digests is None else dict(digests),
            'evidence': None if evidence is None else dict(evidence), 'outputs': dict(outputs)}


def read_results(document, plan):
    """The results as the core consumes them, or Refused. The plan says which units exist."""
    _fields('results', document, RESULTS_FIELDS, 'results')
    _require(type(document['schema_version']) is int and document['schema_version'] == SCHEMA_VERSION,
             'results', 'SCHEMA_VERSION', 'results.schema_version')
    _require(_is(HASH, document['cycle']), 'results', 'CYCLE', 'results.cycle')
    _require(document['cycle'] == plan['cycle'], 'results', 'RESULTS_OF_ANOTHER_CYCLE', 'results.cycle')
    return _each('results', document['results'], lambda result: _result(result, plan), 'results.results')


def participants(plan, name, stage):
    """The units one operation of a stage covers: the unit, or its whole batch."""
    batch = plan['units'][name]['batch']
    if batch is None or stage in PER_UNIT_IN_A_BATCH:
        return [name]
    return sorted(other for other in plan['units'] if plan['units'][other]['batch'] == batch)


def _run(result):
    return result['identity']['run_id'], result['identity']['attempt']


def _candidate(found):
    """The one result of a unit and stage, or why none of the ones given is taken."""
    distinct = {}
    for result in found:
        distinct.setdefault(canonical(result), result)
    seen = sorted({_run(result) for result in distinct.values()}, key=lambda run: (int(run[0]), int(run[1])))
    entry = {'result': None, 'reasons': [], 'repeats': len(found) - len(distinct),
             'attempts_seen': [f'{run}/{attempt}' for run, attempt in seen]}
    if len(distinct) > 1:
        entry['reasons'].append('CONFLICTING_REPEAT' if len(seen) == 1 else 'MULTIPLE_ATTEMPTS')
    elif distinct:
        entry['result'] = next(iter(distinct.values()))
    return entry


def _across(plan, found, candidates):
    """Reasons that come from comparing results of different stages and units.

    A run is claimed by every result that names it: the ones not taken and the ones of units the
    plan did not select claim it too.
    """
    owners = {}
    for (name, stage), results in found.items():
        group = BUILD_GROUP[0] if stage in BUILD_GROUP else stage
        for result in results:
            owners.setdefault(result['identity']['run_id'], set()).add((group, tuple(participants(plan, name, stage))))
    for (name, stage), entry in candidates.items():
        if any(len(owners[result['identity']['run_id']]) > 1 for result in found[name, stage]):
            entry['reasons'].append('RUN_CLAIMED_TWICE')
        result = entry['result']
        if result is None:
            continue
        others = [candidates[other, stage]['result'] for other in participants(plan, name, stage)]
        others = [other for other in others if other is not None]
        if any(other['identity'] != result['identity'] for other in others):
            entry['reasons'].append('SET_IDENTITY_SPLIT')
        if any(other['outputs'].get('attestation') != result['outputs'].get('attestation') for other in others):
            entry['reasons'].append('ATTESTATION_SPLIT')


def _reasons(plan, unit, stage, result, records):
    """Why a result is not taken as it is given; empty when it agrees with the plan and the chain."""
    reasons, identity, outputs = [], result['identity'], result['outputs']
    index = STAGES.index(stage)
    if identity['workflow'] != unit['chain'][stage]['workflow']:
        reasons.append('WORKFLOW_MISMATCH')
    if identity['source_sha'] != plan['source_sha']:
        reasons.append('SOURCE_SHA_MISMATCH')
    if stage in BUILD_GROUP and identity['workflow_sha'] != identity['source_sha']:
        reasons.append('BUILD_RUN_IS_NOT_AT_THE_SOURCE')
    build = records[0] if index else None
    if index == 0:
        if result['previous'] is not None:
            reasons.append('PREVIOUS_STATE_MISMATCH')
        if 'release_id' in outputs and outputs['release_id'] != 'r{}-a{}'.format(*_run(result)):
            reasons.append('RELEASE_IS_NOT_THE_BUILD_RUN')
    else:
        before = records[index - 1]
        if before['state'] != 'PROVEN':
            reasons.append('STAGE_OUT_OF_ORDER')
        elif result['previous'] != {'stage': before['stage'], 'run_id': before['identity']['run_id'],
                                    'attempt': before['identity']['attempt'],
                                    'evidence_sha256': before['evidence']['sha256']}:
            reasons.append('PREVIOUS_STATE_MISMATCH')
        if stage in BUILD_GROUP and build['identity'] is not None and identity != build['identity']:
            reasons.append('BUILD_GROUP_SPLIT')
        if build['state'] == 'PROVEN':
            if 'release_id' in outputs and outputs['release_id'] != build['outputs']['release_id']:
                reasons.append('RELEASE_MISMATCH')
            if result['digests'] is not None and any(
                    result['digests'][member] != build['digests'][member]
                    for member in result['digests'] if member in build['digests']):
                reasons.append('DIGESTS_DIVERGE')
    if result['digests'] is not None and any(member not in unit['members'] for member in result['digests']):
        reasons.append('MEMBERS_NOT_OF_THE_UNIT')
    if stage == 'promote':
        if 'op_id' in outputs and outputs['op_id'] != 'op-promote-r{}-a{}'.format(*_run(result)):
            reasons.append('OPERATION_IS_NOT_THE_PROMOTE_RUN')
        promoted = outputs.get('unit_outcome') == 'PROMOTED'
        if result['status'] == 'SUCCEEDED':
            if not promoted or outputs.get('attestation') not in ('PROMOTED', 'PARTIAL'):
                reasons.append('OUTCOME_CONTRADICTS_STATUS')
        elif promoted or outputs.get('attestation') == 'PROMOTED':
            reasons.append('OUTCOME_CONTRADICTS_STATUS')
    if result['status'] == 'SUCCEEDED':
        if result['evidence'] is None:
            reasons.append('EVIDENCE_MISSING')
        if result['digests'] is None or any(member not in result['digests'] for member in unit['members']):
            reasons.append('DIGESTS_INCOMPLETE')
        if any(name not in outputs for name in OUTPUTS[stage][0]):
            reasons.append('OUTPUT_MISSING')
    return reasons


def _records(plan, unit, candidates):
    """The state of the nine stages of one unit, in order."""
    records = []
    for stage in STAGES:
        entry = candidates[unit['unit'], stage]
        result, reasons = entry['result'], list(entry['reasons'])
        if result is not None:
            reasons.extend(_reasons(plan, unit, stage, result, records))
        if result is None and not reasons:
            state = 'NOT_STARTED'
        elif reasons or result['status'] == 'UNKNOWN':
            state = 'UNKNOWN'
        else:
            state = 'PROVEN' if result['status'] == 'SUCCEEDED' else 'FAILED'
        if state == 'UNKNOWN' and not reasons:
            reasons.append('RESULT_UNKNOWN')
        taken = result or {}
        identity = taken.get('identity')
        records.append({
            'stage': stage, 'state': state, 'reasons': sorted(set(reasons)), 'repeats': entry['repeats'],
            'attempts_seen': entry['attempts_seen'], 'status': taken.get('status'), 'failure': taken.get('failure'),
            'identity': identity, 'previous': taken.get('previous'), 'digests': taken.get('digests'),
            'evidence': taken.get('evidence'), 'outputs': taken.get('outputs'),
            'workflow_sha_is_the_source': None if identity is None else identity['workflow_sha'] == plan['source_sha']})
    return records


def _own_stop(records):
    """What stops a unit by its own results: the first stage that failed or is not known."""
    for record in records:
        if record['state'] == 'FAILED':
            return {'reason': 'GATE_REFUSED' if record['failure'] == 'GATE_REFUSED' else 'STAGE_FAILED',
                    'stage': record['stage'], 'units': []}
        if record['state'] == 'UNKNOWN':
            return {'reason': 'STATE_UNKNOWN', 'stage': record['stage'], 'units': []}
    promote = records[STAGES.index('promote')]
    if promote['state'] == 'PROVEN' and promote['outputs']['attestation'] == 'PARTIAL':
        return {'reason': 'PARTIAL_PROMOTION', 'stage': 'promote', 'units': []}
    return None


def _value(unit, record, output):
    if output in ('run_id', 'attempt', 'workflow_sha'):
        return record['identity'][output]
    if output == 'evidence_sha256':
        return record['evidence']['sha256']
    if output == 'member_digests':
        return [{'member': member, 'digest': record['digests'][member]} for member in unit['members']]
    if output == 'unit_run':    # the unit and the run of one and the same record: they cannot be of two units
        return {'unit': unit['unit'], 'run': 'r{}-a{}'.format(record['identity']['run_id'], record['identity']['attempt'])}
    return record['outputs'].get(output)


def _bound(unit, records, stage):
    """The inputs of a stage bound to earlier results of one unit, and the ones no result brought."""
    planned, bindings, missing = unit['chain'][stage], {}, []
    for name in sorted(planned['bindings']):
        binding = planned['bindings'][name]
        source = records[STAGES.index(binding['from_stage'])]
        value = _value(unit, source, binding['output'])
        if value is None:
            missing.append(name)
        bindings[name] = {'from_stage': binding['from_stage'], 'output': binding['output'], 'value': value,
                          'run_id': source['identity']['run_id'], 'attempt': source['identity']['attempt'],
                          'evidence_sha256': source['evidence']['sha256']}
    return bindings, missing


def _decide(plan, unit, states):
    """State, stop, wait and next action of one selected unit; states holds every unit's records."""
    name = unit['unit']
    records = states[name]
    stop = _own_stop(records)
    if stop is not None:
        return 'STOPPED', stop, [], None
    # A batch stops as one: a stage of any of its units that failed or is not known, wherever it
    # is in the chain, holds the others. A unit with no batch has only itself here.
    batch = participants(plan, name, STAGES[0])
    bad = {other: next(record for record in states[other] if record['state'] in ('FAILED', 'UNKNOWN'))
           for other in batch if any(record['state'] in ('FAILED', 'UNKNOWN') for record in states[other])}
    if bad:
        first = min(STAGES.index(record['stage']) for record in bad.values())
        unknown = any(record['state'] == 'UNKNOWN' and record['stage'] == STAGES[first] for record in bad.values())
        return 'STOPPED', {'reason': 'SET_STATE_UNKNOWN' if unknown else 'SET_FAILED', 'stage': STAGES[first],
                           'units': sorted(bad)}, [], None
    # One operation of a batch has a result for every unit it covers or for none: one that ran
    # without some of them stops them all, the ones it has a result for included.
    for index, stage in enumerate(STAGES):
        lacking = [other for other in batch if states[other][index]['state'] == 'NOT_STARTED']
        if stage not in PER_UNIT_IN_A_BATCH and lacking and len(lacking) < len(batch):
            return 'STOPPED', {'reason': 'SET_RESULT_INCOMPLETE', 'stage': stage, 'units': lacking}, [], None
    if records[-1]['state'] == 'PROVEN':
        return 'COMPLETE', None, [], None
    index = next(i for i, record in enumerate(records) if record['state'] == 'NOT_STARTED')
    stage = STAGES[index]
    together = participants(plan, name, stage)
    # What is left is a stage a batch runs unit by unit: a unit ahead waits for the others.
    behind = [other for other in batch if any(record['state'] != 'PROVEN' for record in states[other][:index])]
    if behind:
        return 'WAITING_FOR_SET', None, behind, None
    # One operation is released for every unit it covers or for none of them.
    bound = {other: _bound(plan['units'][other], states[other], stage) for other in together}
    missing = sorted({entry for _, lacking in bound.values() for entry in lacking})
    if missing:
        return 'STOPPED', {'reason': 'INPUT_UNRESOLVED', 'stage': stage, 'inputs': missing,
                           'units': [other for other in together if bound[other][1]]}, [], None
    planned, bindings = unit['chain'][stage], bound[name][0]
    collect = stage in BUILD_GROUP[1:]
    last = records[index - 1] if index else None
    action = {
        'action': 'COLLECT_RESULT' if collect else 'RUN_STAGE', 'stage': stage, 'workflow': planned['workflow'],
        'units': together, 'requires': 'OPERATOR_READ' if collect else 'OPERATOR_AUTHORIZATION',
        'operation_key': fingerprint({'cycle': plan['cycle'], 'stage': stage, 'units': together}),
        'inputs': planned['inputs'], 'bindings': bindings,
        'previous': None if last is None else {
            'stage': last['stage'], 'run_id': last['identity']['run_id'], 'attempt': last['identity']['attempt'],
            'evidence_sha256': last['evidence']['sha256']},
        'evidence_required': ['identity'] + (['previous'] if index else []) + ['digests', 'evidence']
        + [f'outputs.{name}' for name in OUTPUTS[stage][0]]}
    return 'ACTION_PENDING', None, [], action


def _pending(unit, records, state, stop, action, unexpected):
    """What is left for the operator, by stage; the core never does any of it."""
    pending = []
    if not unit['selected']:
        if unit['reason'] != 'NOTHING_TO_DO':
            pending.append({'code': 'PLAN_' + unit['reason'], 'stage': None})
        if unexpected:
            pending.append({'code': 'RESULTS_FOR_A_UNIT_NOT_SELECTED', 'stage': None})
        return pending
    promoted = records[STAGES.index('promote')]['state'] == 'PROVEN'
    for record in records:
        if record['state'] == 'FAILED':
            code = 'REVIEW_GATE_REFUSAL' if record['failure'] == 'GATE_REFUSED' else 'INSPECT_FAILURE'
            pending.append({'code': code, 'stage': record['stage']})
        elif record['state'] == 'UNKNOWN':
            pending.append({'code': 'RECONCILE_UNKNOWN_STATE', 'stage': record['stage']})
        if record['stage'] == STAGES[-1] and record['state'] in ('FAILED', 'UNKNOWN') and promoted:
            pending.append({'code': 'PROMOTION_STANDS_WITHOUT_INDEPENDENT_READ', 'stage': record['stage']})
    if promoted and records[STAGES.index('promote')]['outputs']['attestation'] == 'PARTIAL':
        pending.append({'code': 'DECIDE_PARTIAL_PROMOTION', 'stage': 'promote'})
    if stop is not None and stop['reason'].startswith('SET_'):
        pending.append({'code': 'RECONCILE_THE_SET', 'stage': stop['stage']})
    if stop is not None and stop['reason'] == 'INPUT_UNRESOLVED':
        pending.append({'code': 'SUPPLY_MISSING_EVIDENCE', 'stage': stop['stage']})
    if action is not None:
        pending.append({'code': action['requires'], 'stage': action['stage']})
    return pending


def _digest_of_inputs(plan, results):
    units = [dict(plan['units'][name], chain=[plan['units'][name]['chain'][stage] for stage in STAGES
                                              if stage in plan['units'][name]['chain']])
             for name in sorted(plan['units'])]
    return (fingerprint({'cycle': plan['cycle'], 'source_sha': plan['source_sha'], 'units': units}),
            fingerprint(sorted(results, key=canonical)))


def _empty_summary():
    return {'execution': {'units': 0, 'selected': 0, 'states': {}, 'actions': [],
                          'results': {'given': 0, 'accepted': 0, 'repeated': 0, 'refused': 0, 'not_expected': 0}},
            'stops': [], 'pending': [], 'promotion': {'PROMOTED': [], 'PARTIAL': []}}


def _report(plan, results):
    names = sorted(plan['units'])
    found = {(name, stage): [] for name in names for stage in STAGES}
    for result in results:
        found[result['unit'], result['stage']].append(result)
    selected = [name for name in names if plan['units'][name]['selected']]
    candidates = {(name, stage): _candidate(found[name, stage]) for name in selected for stage in STAGES}
    _across(plan, found, candidates)
    states = {name: _records(plan, plan['units'][name], candidates) for name in selected}
    summary = _empty_summary()
    execution = summary['execution']
    execution['states'] = {state: 0 for state in ('ACTION_PENDING', 'COMPLETE', 'NOT_SELECTED', 'STOPPED',
                                                    'WAITING_FOR_SET')}
    actions, units = {}, []
    for name in names:
        unit = plan['units'][name]
        records = states.get(name, [])
        unexpected = 0 if unit['selected'] else sum(len(found[name, stage]) for stage in STAGES)
        state, stop, waiting, action = (_decide(plan, unit, states) if unit['selected']
                                        else ('NOT_SELECTED', None, [], None))
        promote = records[STAGES.index('promote')] if records else None
        promotion = promote['outputs']['attestation'] if promote and promote['state'] == 'PROVEN' else None
        pending = _pending(unit, records, state, stop, action, unexpected)
        units.append({
            'unit': name, 'members': unit['members'], 'selected': unit['selected'], 'reason': unit['reason'],
            'origin': unit['origin'], 'batch': unit['batch'],
            'build_isolation': None if not unit['selected'] else (
                'OWN_RUN' if unit['batch'] is None else 'NOT_GUARANTEED_IN_A_BATCH'),
            'state': state, 'stop': stop, 'waiting_for': waiting, 'next_action': action, 'promotion': promotion,
            'pending': pending, 'results_not_expected': unexpected, 'stages': records})
        execution['states'][state] += 1
        if stop is not None:
            summary['stops'].append({'unit': name, 'stage': stop['stage'], 'reason': stop['reason']})
        summary['pending'].extend({'unit': name, **item} for item in pending)
        if promotion in summary['promotion']:
            summary['promotion'][promotion].append(name)
        if action is not None:
            actions[action['operation_key']] = {key: action[key] for key in (
                'operation_key', 'action', 'stage', 'workflow', 'units', 'requires')}
        # Every result given is counted once: taken as the result of its stage, a repeat of one
        # already given, refused, or of a unit the plan did not select.
        counted = execution['results']
        counted['not_expected'] += unexpected
        for record in records:
            taken = int(record['identity'] is not None and record['reasons'] in ([], ['RESULT_UNKNOWN']))
            counted['accepted'] += taken
            counted['repeated'] += record['repeats']
            counted['refused'] += len(found[name, record['stage']]) - record['repeats'] - taken
    execution['results']['given'] = len(results)
    execution['units'], execution['selected'] = len(names), len(selected)
    execution['actions'] = [actions[key] for key in sorted(
        actions, key=lambda key: (STAGES.index(actions[key]['stage']), actions[key]['units']))]
    plan_sha256, results_sha256 = _digest_of_inputs(plan, results)
    return {'schema_version': SCHEMA_VERSION, 'mode': 'dry-run', 'accepted': True, 'refusal': None,
            'plan': {'environment': plan['environment'], 'source_sha': plan['source_sha'], 'cycle': plan['cycle'],
                     'sha256': plan_sha256, 'stop_on': sorted(STOPS)},
            'results_sha256': results_sha256, 'limits': sorted(LIMITS), 'summary': summary, 'units': units}


def orchestrate(plan_document, results_document):
    """The report of a plan and its results, as plain data. Neither input is changed."""
    try:
        plan = read_plan(plan_document)
        results = read_results(results_document, plan)
    except Refused as refusal:
        return refused(refusal)
    return _report(plan, results)


def refused(refusal):
    return {'schema_version': SCHEMA_VERSION, 'mode': 'dry-run', 'accepted': False,
            'refusal': {'document': refusal.document, 'code': refusal.code, 'where': refusal.where},
            'plan': None, 'results_sha256': None, 'limits': sorted(LIMITS), 'summary': _empty_summary(), 'units': []}


def _pairs(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError('repeated key')
        value[key] = item
    return value


def _constant(text):
    raise ValueError('not a finite number')


def load(path, document):
    """One JSON document read from a file, or Refused: unreadable, not JSON, repeated key, too deep."""
    try:
        with open(path, 'rb') as stream:
            data = stream.read()
    except (OSError, ValueError):
        raise Refused(document, 'UNREADABLE', document) from None
    try:
        return json.loads(data.decode('utf-8'), object_pairs_hook=_pairs, parse_constant=_constant)
    except (ValueError, RecursionError):
        raise Refused(document, 'NOT_THE_JSON_OF_THE_INTERFACE', document) from None


def main(argv=None, *, stdout=None, stderr=None):
    stdout, stderr = stdout or sys.stdout, stderr or sys.stderr
    parser = argparse.ArgumentParser(
        prog='cycle_orchestrator.py',
        description='Dry-run of the cycle: reads a plan and the results so far, writes what comes next. Runs nothing.')
    parser.add_argument('--plan', required=True, help='plan, JSON, interface version 1')
    parser.add_argument('--results', required=True, help='results of the stages that happened, JSON')
    parser.add_argument('--out', help='file to create with the report; default is the standard output')
    try:
        args = parser.parse_args(argv)
    except SystemExit as stop:
        return stop.code if type(stop.code) is int else 2
    try:
        report = orchestrate(load(args.plan, 'plan'), load(args.results, 'results'))
    except Refused as refusal:
        report = refused(refusal)
    text = canonical(report)
    if args.out is None:
        stdout.write(text)
    else:
        try:
            with open(args.out, 'x', encoding='utf-8') as stream:
                stream.write(text)
        except (OSError, ValueError) as error:
            stderr.write(f'cycle_orchestrator: the report was not written: {type(error).__name__}\n')
            return 2
    return 0 if report['accepted'] else 3


if __name__ == '__main__':
    sys.exit(main())
