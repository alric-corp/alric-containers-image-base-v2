"""Offline execution plans for the existing manual DEV chain (#179, first slice).

Usage (installed package pinned to source SHA; no workflow is executed)::

    python pipeline/scripts/execution_plan.py --cli .venv/bin/distroless-factory \
        --source-sha <40-hex> --window <authorized-window> --config-sha256 <64-hex> \
        --policy policies/promotion/DEV.json --observations observations.json \
        --previous-state previous.json

Input interface, version 1 (executable examples in the tests):

* observations: {schema_version: 1, units: [{unit, facts, wolfi?}]}.
  Each facts.<name> is {value, origin}; origin is {sha, run, attempt,
  evidence_sha256}. source and components are SHA-256 of material build inputs
  and components (recipes/locks/versions), never the whole checkout hash.
  reevaluation is SHA-256 of the requested assessment, unchanged when no new
  assessment is required.
  release: CURRENT/ABSENT/UNKNOWN; scan: PASSED/FAILED/ABSENT/UNKNOWN;
  block: CLEAR/BLOCKED/UNKNOWN. ABSENT requires an explicit reading with origin.
  Optional wolfi contains {source, origin, records}: records are native Wolfi
  monitor observations of one source, resolved by the existing helper.
* previous-state: {schema_version: 1, units: [{unit, last_successful, cycles}]}.
  last_successful is null (explicit initial cycle) or {basis, origin}; basis
  copies basis from the completed plan. cycles: [{key, stages: [{stage, status,
  origin}]}]. Status: SUCCEEDED/FAILED/RUNNING/UNKNOWN. The caller records only
  reconciled effects; a missing stage does not prove absence of an effect.
* Optional --support reads the native tools/catalog_support document;
  --reference-date is then required. Validation and temporal ordering reuse
  the existing helpers. There is no collection or additional upstream monitor.

bindings are NOT dispatch payloads. They describe typed dependencies on future
evidence; inputs contains only resolved values. The operator must verify that
evidence and authorization before forming a payload. TRUST/SCAN gates remain in
the workflows, including after a PASSED observation.

The chain, in order: build, scan, publish, sign, register, consumer_smoke,
approve, promote, independent_read. No stage is exclusive to a person (owner
decisions D20 and D51): every stage that starts a dispatch has the same
execution label.

* consumer_smoke is consumer-smoke-dev.yml, one run for one unit: the commit,
  the window, the configuration hash and the unit are literals; the release is a
  binding to the record the register stage created.
* approve is approve-policy-dev.yml, the approval by policy: the commit, the
  units, the window and the configuration hash are literals; the release is a
  binding to the record, and smoke_runs is a binding to the consumer smoke run
  of the unit (output unit_run: the unit with r<run>-a<attempt> of that run).
  A smoke run is never a literal of the plan: without a proven consumer smoke
  the approval has an input that is not resolved.

The plan approves nothing and judges no gate: the policy, TRUST, SCAN, coverage
and the consumer smoke result are judged inside the approval run, on what that
run reads by itself. A previous-state cycle is complete only with every stage
of this chain SUCCEEDED, consumer_smoke included: one that records an approval
without the consumer smoke before it is refused, as any stage before its
dependency is.

Limits: snapshots and origins are caller declarations; there is no remote read,
freshness proof or distributed lock. The CLI is checked by --version and its
installed catalog, not by checkout content. Explicit prior state prevents known
repetition but does not discover concurrent runs. Build/scan/publication share
one dispatch per unit, without isolation between members of that build. This
component does not accept batch aggregation: units of the approval is the one
unit of the chain. Every stage but the independent read is planned with the
source commit as its sha input; the workflows of sign, register, consumer
smoke, approval and promotion require that input to be the head of develop when
they run, so a develop that moved since is refused there, not here. Which
consumer smoke run the approval is given when a unit has more than one is not
decided here: a binding names the stage, and the result that proves it comes
from outside.

Exit 0: plan produced (including per-unit refusals); 1: refused input; 2: invalid
usage. Canonical UTF-8 output, without clock, local path or randomness.
"""
import sys
sys.dont_write_bytecode = True

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

# These repository helpers are deliberately not part of the installed CLI.
_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))
from pipeline.scripts import catalog_unit
from tools.catalog_support import schema as support_schema
from tools.catalog_support.validate import parse_date, validate_document
from tools.wolfi_monitor import observations as wolfi_observations

SHA = re.compile(r'[0-9a-f]{40}')
HASH = re.compile(r'[0-9a-f]{64}')
NUMBER = re.compile(r'[1-9][0-9]*')
WINDOW = re.compile(r'[a-z0-9][a-z0-9-]{2,62}')
STAGES = ('build', 'scan', 'publish', 'sign', 'register', 'consumer_smoke', 'approve', 'promote',
          'independent_read')
FACTS = ('source', 'components', 'reevaluation', 'release', 'scan', 'block')
BASIS = ('source', 'components', 'reevaluation', 'policy', 'monitor', 'support')
STOPS = ('FIRST_FAILURE_STOP_UNIT', 'UNKNOWN_RESULT_RECONCILE_BEFORE_RETRY',
         'BLOCKED_UNIT_NO_CHAIN', 'UNRESOLVED_INPUT_NO_DISPATCH', 'SOURCE_OR_POLICY_DRIFT_REPLAN',
         'MANUAL_AUTHORIZATION_REQUIRED', 'CURRENT_TRUST_AND_SCAN_EVIDENCE_REQUIRED')


class Refused(ValueError):
    """An input cannot describe a safe, unambiguous plan."""


def canonical(value):
    """Canonical JSON text; lists must already be in their semantic order."""
    return json.dumps(value, sort_keys=True, ensure_ascii=True, indent=2, allow_nan=False) + '\n'


def fingerprint(value):
    return hashlib.sha256(canonical(value).encode('utf-8')).hexdigest()


def unordered(value):
    """Normalize the set-like arrays of a validated catalog_support document."""
    if isinstance(value, dict):
        return {key: unordered(item) for key, item in value.items()}
    if isinstance(value, list):
        return sorted((unordered(item) for item in value), key=canonical)
    return value


def require(condition, message):
    if not condition:
        raise Refused(message)


def matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def fields(value, required, optional=(), where='input'):
    require(isinstance(value, dict), f'{where} must be an object')
    require(set(required) <= value.keys() <= set(required) | set(optional), f'{where} has missing or unknown fields')


def origin(value):
    fields(value, ('sha', 'run', 'attempt', 'evidence_sha256'), where='origin')
    require(matches(SHA, value['sha']) and matches(NUMBER, value['run'])
            and matches(NUMBER, value['attempt']) and matches(HASH, value['evidence_sha256']),
            'origin requires a full SHA, positive run/attempt strings and an evidence SHA-256')
    return value


def indexed(document, known, what):
    fields(document, ('schema_version', 'units'), where=what)
    require(type(document['schema_version']) is int and document['schema_version'] == 1,
            f'{what} schema_version must be 1')
    require(isinstance(document['units'], list), f'{what}.units must be a list')
    out = {}
    for item in document['units']:
        require(isinstance(item, dict) and isinstance(item.get('unit'), str), f'{what} has no unit id')
        unit = item['unit']
        require(unit in known, f'{what}: unknown unit {unit}')
        require(unit not in out, f'{what}: repeated or contradictory unit {unit}')
        out[unit] = item
    return out


def promotion_policy(document, units):
    fields(document, ('policy', 'schema_version', 'environment', 'enabled', 'units', 'soak_hours'), where='policy')
    require(document['policy'] == 'promotion' and type(document['schema_version']) is int
            and document['schema_version'] == 1, 'expected promotion policy schema 1')
    require(document['environment'] == 'DEV', 'only the existing DEV workflow interfaces are supported')
    require(type(document['enabled']) is bool and type(document['soak_hours']) is int
            and document['soak_hours'] >= 0, 'invalid enabled or soak_hours policy')
    entries = indexed({'schema_version': 1, 'units': document['units']}, dict(units), 'policy')
    ordered = []
    for unit, members in units:
        if unit not in entries:
            continue
        entry = entries[unit]
        fields(entry, ('unit', 'members'), where='policy unit')
        require(isinstance(entry['members'], list) and all(isinstance(m, str) for m in entry['members'])
                and len(entry['members']) == len(members)
                and set(entry['members']) == set(members), f'policy must cover exactly the members of {unit}')
        ordered.append({'unit': unit, 'members': list(members)})
    return {**document, 'units': ordered}, entries


def monitor(groups):
    """Reuse the native Wolfi observation ordering, never infer absence from a failed read."""
    require(isinstance(groups, list), 'wolfi must be a list of source groups')
    sources, public, material, complete = set(), [], [], True
    for group in sorted(groups, key=lambda g: canonical(g)):
        fields(group, ('source', 'origin', 'records'), where='wolfi source')
        source = group['source']
        require(isinstance(source, str) and source and source not in sources, 'wolfi has an invalid or repeated source')
        sources.add(source)
        origin(group['origin'])
        records = group['records']
        require(isinstance(records, list) and records, 'wolfi source has no records')
        labels, items = set(), []
        for record in records:
            require(isinstance(record, dict) and isinstance(record.get('label'), str)
                    and record['label'] not in labels, 'wolfi has an invalid or repeated label')
            labels.add(record['label'])
            require(isinstance(record.get('outcome'), str) and bool(record['outcome']), 'wolfi has no outcome')
            if record['outcome'] in wolfi_observations.READ:
                require(matches(HASH, record.get('sha256')), 'wolfi read has no content SHA-256')
            if record.get('method') == 'GET':
                start, end = wolfi_observations.window(record)
                require(start is not None and end is not None and start <= end
                        and record['outcome'] != 'declared', 'invalid wolfi read window')
            else:
                require(record.get('method') == 'declared' and record['outcome'] == 'declared'
                        and wolfi_observations.parse_instant(record.get('obtained_at_declared')) is not None,
                        'non-GET wolfi record must be a declared copy')
            items.append((source, 0, record))
        result = wolfi_observations.resolve(items, {source: source})
        public.append({'source': source, 'origin': group['origin'],
                       **wolfi_observations.summary('component', source, result)})
        complete = complete and result['state'] == wolfi_observations.STATE_READ
        current = result['current']
        material.append({'source': source, 'sha256': current[2].get('sha256') if current else None})
    material.sort(key=lambda item: item['source'])
    return fingerprint(material), sorted(public, key=lambda g: g['source']), complete


def support_inputs(document, reference_date, known):
    if document is None:
        return {}, None
    date = parse_date(reference_date)
    require(date is not None, 'support requires an explicit reference date YYYY-MM-DD')
    result = validate_document(document, date)
    require(result.valid, 'catalog_support refused: ' + '; '.join(f'{p.path}: {p.message}' for p in result.problems))
    require(all(item['unit'] in known for item in document['units']), 'catalog_support has an unknown unit')
    # The existing validator owns the channel/evidence semantics; these remain informational.
    return {item['unit']: item for item in document['units']}, fingerprint(unordered(document))


def support_basis(item):
    if item is None:
        return fingerprint(None), True
    channels = item['channels']
    complete = all(channels[name]['state'] not in (support_schema.INCONCLUSIVE, support_schema.NO_EVIDENCE)
                   for name in support_schema.CHANNELS)
    material = {'packages': sorted(item['packages']), 'channels': {}}
    for name in support_schema.CHANNELS:
        channel = channels[name]
        # Reading instants and review prose alone do not request another image build.
        material['channels'][name] = {
            key: value for key, value in channel.items() if key not in ('evidence', 'architectures')}
        material['channels'][name]['evidence'] = sorted(
            [{k: v for k, v in evidence.items() if k != 'read_at'} for evidence in channel.get('evidence', [])],
            key=canonical)
        if 'architectures' in channel:
            material['channels'][name]['architectures'] = {
                arch: {'state': value['state'], 'evidence': sorted(
                    [{k: v for k, v in e.items() if k != 'read_at'} for e in value['evidence']], key=canonical)}
                for arch, value in channel['architectures'].items()}
    return fingerprint(unordered(material)), complete


def previous_unit(item):
    fields(item, ('unit', 'last_successful', 'cycles'), where='previous unit')
    last = item['last_successful']
    if last is not None:
        fields(last, ('basis', 'origin'), where='last_successful')
        fields(last['basis'], BASIS, where='last_successful.basis')
        require(all(matches(HASH, value) for value in last['basis'].values()), 'invalid previous basis')
        origin(last['origin'])
    require(isinstance(item['cycles'], list), 'cycles must be a list')
    cycles = {}
    for cycle in item['cycles']:
        fields(cycle, ('key', 'stages'), where='cycle')
        require(matches(HASH, cycle['key']) and cycle['key'] not in cycles, 'invalid or repeated cycle key')
        require(isinstance(cycle['stages'], list), 'cycle stages must be a list')
        stages = {}
        for stage in cycle['stages']:
            fields(stage, ('stage', 'status', 'origin'), where='previous stage')
            require(stage['stage'] in STAGES and stage['stage'] not in stages, 'invalid or repeated stage')
            require(stage['status'] in ('SUCCEEDED', 'FAILED', 'RUNNING', 'UNKNOWN'), 'invalid stage status')
            origin(stage['origin'])
            stages[stage['stage']] = stage
        seen_incomplete = False
        for name in STAGES:
            success = stages.get(name, {}).get('status') == 'SUCCEEDED'
            require(not (success and seen_incomplete), 'a stage succeeded before its dependency')
            seen_incomplete = seen_incomplete or not success
        cycles[cycle['key']] = {**cycle, 'stages': [stages[name] for name in STAGES if name in stages]}
    return {**item, 'cycles': [cycles[key] for key in sorted(cycles)]}


def binding(stage, output, condition, **extra):
    return {'from_step': stage, 'output': output, 'resolve_when': condition, **extra}


def chain(unit, members, sha, window, config_sha256, *, reader_workflow_sha=None):
    """Existing workflow inputs only. Future values are not dispatch input values."""
    build = 'build-scan-publish-dev.yml'
    digest = binding('publish', 'member_digests', 'all member digests match publish evidence and independent read-back',
                     format='NAME=sha256:<64 lowercase hex>, in catalog order', members=list(members))
    release = binding('build', 'release_id', 'run id and attempt read back from the successful source run',
                      format='r<run_id>-a<attempt>')
    record = binding('register', 'release_id', 'create-once record read back')
    # One consumer smoke run per unit. The approval takes them as pairs; the run is a result, never a literal.
    smoke = binding('consumer_smoke', 'unit_run',
                    'consumer smoke run of this unit and this release, PASSED on every platform, run and attempt read back',
                    format='UNIT=r<run_id>-a<attempt>, one pair per unit of the release, in the order of units')
    reader_inputs = {'window': window, 'config_sha256': config_sha256,
                     'source_sha': sha, 'units': unit, 'observe_promotion': True}
    if reader_workflow_sha is not None:
        reader_inputs['sha'] = reader_workflow_sha
    specifications = [
        ('build', build, {'sha': sha, 'unit': unit, 'window': window, 'publish': True}, {}),
        ('scan', build, {}, {}),
        ('publish', build, {}, {}),
        ('sign', 'sign-dev.yml', {'sha': sha, 'unit': unit},
         {'digests': digest, 'build_run': binding('build', 'run_id', 'successful source run, head_sha verified')}),
        ('register', 'release-register-dev.yml', {'sha': sha, 'unit': unit, 'units': '', 'signatures': ''},
         {'release': release,
          'source_run': binding('build', 'run_id', 'successful source run, head_sha verified'),
          'source_attempt': binding('build', 'attempt', 'source attempt read back'),
          'build_evidence': binding('build', 'evidence_reference', 'build artifact verified, single-line ASCII reference'),
          'scan_evidence': binding('scan', 'evidence_reference', 'complete scanner evidence verified for every member/platform'),
          'signature': binding('sign', 'evidence_reference', 'signature evidence read back for the exact member digests')}),
        ('consumer_smoke', 'consumer-smoke-dev.yml',
         {'sha': sha, 'window': window, 'config_sha256': config_sha256, 'unit': unit}, {'release': record}),
        ('approve', 'approve-policy-dev.yml',
         {'sha': sha, 'units': unit, 'window': window, 'config_sha256': config_sha256},
         {'release': record, 'smoke_runs': smoke}),
        ('promote', 'promote-dev.yml', {'sha': sha, 'window': window, 'config_sha256': config_sha256, 'resume': False},
         {'release': binding('register', 'release_id', 'record and its approval by policy read back for this release')}),
        ('independent_read', 'independent-read-dev.yml', reader_inputs,
         {'release': binding('register', 'release_id', 'create-once record read back for every catalog member',
                             members=list(members)),
          'operation': binding('promote', 'op_id', 'operation id read from the completed promotion report'),
          'operation_sha': binding('promote', 'workflow_sha',
                                   'workflow SHA read from the promotion run and corroborated by its report executor revision')})]
    result = []
    for index, (name, workflow, inputs, bindings) in enumerate(specifications):
        result.append({'stage': name, 'workflow': workflow,
                       'workflow_sha': reader_workflow_sha if name == 'independent_read' else sha,
                       'dispatch_group': 'build_scan_publish' if index < 3 else name,
                       'starts_dispatch': index not in (1, 2),
                       'depends_on': [STAGES[index - 1]] if index else [],
                       'inputs': inputs, 'bindings': bindings,
                       'inputs_resolved': not bindings and index not in (1, 2),
                       'execution': 'MANUAL_AUTHORIZATION_REQUIRED',
                       'stop_on': list(STOPS),
                       'interface_gap': ('reader workflow SHA must be supplied independently of source_sha'
                                         if name == 'independent_read' and reader_workflow_sha is None else None)})
    return result


def plan(*, source_sha, window, config_sha256, policy, observations, previous, ask,
         support=None, reference_date=None, reader_workflow_sha=None):
    require(matches(SHA, source_sha), 'source_sha must be a full lowercase SHA')
    require(reader_workflow_sha is None or matches(SHA, reader_workflow_sha),
            'reader_workflow_sha must be a full lowercase SHA when supplied')
    require(matches(WINDOW, window), 'window must match the existing workflow input format')
    require(matches(HASH, config_sha256), 'config_sha256 must be 64 lowercase hexadecimal digits')
    units = catalog_unit.catalog(ask)
    for unit, members in units:
        require(catalog_unit.members_of(ask, unit) == members, 'catalog list/validate disagree')
    known = dict(units)
    policy, allowed = promotion_policy(policy, units)
    observed = indexed(observations, known, 'observations')
    earlier = {unit: previous_unit(item) for unit, item in indexed(previous, known, 'previous-state').items()}
    supported, support_hash = support_inputs(support, reference_date, known)
    catalog_hash = fingerprint([{'unit': unit, 'members': list(members)} for unit, members in units])
    policy_hash = fingerprint(policy)
    results = []
    for unit, members in units:
        item = observed.get(unit)
        facts, notices, missing = {}, [], []
        monitor_hash, readings, monitor_complete = monitor([])
        if item is not None:
            fields(item, ('unit', 'facts'), ('wolfi',), where='observation')
            require(isinstance(item['facts'], dict) and item['facts'].keys() <= set(FACTS), 'unknown observation fact')
            facts = item['facts']
            for name, fact in facts.items():
                fields(fact, ('value', 'origin'), where=f'fact {name}')
                origin(fact['origin'])
                valid = matches(HASH, fact['value']) if name in FACTS[:3] else fact['value'] in {
                    'release': ('CURRENT', 'ABSENT', 'UNKNOWN'),
                    'scan': ('PASSED', 'FAILED', 'ABSENT', 'UNKNOWN'),
                    'block': ('CLEAR', 'BLOCKED', 'UNKNOWN')}[name]
                require(valid, f'invalid fact {name}')
            monitor_hash, readings, monitor_complete = monitor(item.get('wolfi', []))
        missing.extend(name for name in FACTS if name not in facts or facts[name]['value'] == 'UNKNOWN')
        if 'source' in facts and facts['source']['origin']['sha'] != source_sha:
            missing.append('source observation for the requested SHA')
        if unit not in earlier:
            missing.append('explicit previous state')
        if not monitor_complete:
            missing.append('ordered successful Wolfi component reads')
        support_value, support_complete = support_basis(supported.get(unit))
        if support is not None and (unit not in supported or not support_complete):
            missing.append('conclusive catalog_support channels')
        basis = ({name: facts[name]['value'] for name in FACTS[:3]}
                 if all(name in facts for name in FACTS[:3]) else None)
        if basis is not None:
            basis.update(policy=policy_hash, monitor=monitor_hash, support=support_value)
        key = (fingerprint({'source_sha': source_sha, 'window': window, 'config_sha256': config_sha256,
                            'catalog': catalog_hash, 'unit': unit, 'members': list(members), 'basis': basis})
               if basis is not None else None)
        prior = earlier.get(unit, {})
        if prior.get('last_successful') is not None:
            for name in ('release', 'scan'):
                if facts.get(name, {}).get('value') == 'ABSENT':
                    missing.append(f'{name} absent after a successful cycle; reconcile the recorded state')
        cycles = prior.get('cycles', [])
        cycle = next((c for c in cycles if c['key'] == key), None)
        incomplete = [c for c in cycles if len(c['stages']) != len(STAGES)
                      or any(s['status'] != 'SUCCEEDED' for s in c['stages'])]
        if prior.get('last_successful') is None and cycles and not incomplete and cycle is None:
            missing.append('material basis of the completed historical cycle')
        blockers = [code for code, blocked in (
            ('POLICY_DISABLED', not policy['enabled']), ('UNIT_NOT_IN_POLICY', unit not in allowed),
            ('RECORDED_BLOCK', facts.get('block', {}).get('value') == 'BLOCKED'),
            ('RECORDED_SCAN_FAILURE', facts.get('scan', {}).get('value') == 'FAILED')) if blocked]
        if blockers:
            reason = 'BLOCKED'
        elif missing:
            reason = 'INSUFFICIENT_INFORMATION'
        elif incomplete:
            reason = ('PREVIOUS_FAILURE' if any(s['status'] == 'FAILED' for c in incomplete for s in c['stages'])
                      else 'INCOMPLETE_STAGE')
        elif cycle is not None:
            reason = 'DUPLICATE_CYCLE'
        elif prior['last_successful'] is not None and prior['last_successful']['basis'] == basis:
            reason = 'NOTHING_TO_DO'
        else:
            reason = 'ELIGIBLE'
        baseline = prior.get('last_successful')
        if basis is not None:
            notices = (['FIRST_EXPLICIT_CYCLE'] if baseline is None else
                       [f'{name.upper()}_CHANGED' for name in BASIS if baseline['basis'][name] != basis[name]])
        results.append({'unit': unit, 'members': list(members), 'selected': reason == 'ELIGIBLE',
                        'reason': reason, 'blockers': blockers, 'changes': notices,
                        'missing': sorted(missing), 'basis': basis,
                        'cycle_key': key, 'origin': {'facts': facts, 'wolfi': readings,
                                                   'previous': prior if unit in earlier else None},
                        'stages': chain(unit, members, source_sha, window, config_sha256,
                                        reader_workflow_sha=reader_workflow_sha) if reason == 'ELIGIBLE' else [],
                        'stop_on': list(STOPS)})
    return {'schema_version': 1, 'mode': 'plan-only', 'environment': 'DEV',
            'source_sha': source_sha, 'window': window, 'config_sha256': config_sha256,
            'catalog_sha256': catalog_hash, 'policy_sha256': policy_hash, 'support_sha256': support_hash,
            'catalog_origin': {'sha': source_sha, 'mechanism': 'installed CLI list/validate; revision checked at command entry'},
            'policy_origin': {'sha256': policy_hash, 'verification': 'caller-supplied snapshot, no remote read'},
            'previous_state_sha256': fingerprint([earlier[unit] for unit, _ in units if unit in earlier]),
            'correlation_key': fingerprint({'source_sha': source_sha, 'window': window,
                                            'config_sha256': config_sha256, 'catalog': catalog_hash,
                                            'policy': policy_hash, 'units': [row['cycle_key'] for row in results]}),
            'execution_model': 'one chain per release unit; build members share one run',
            'authorization': 'none granted by this plan; the approval by policy and the workflow gates remain required',
            'units': results}


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f'repeated JSON key {key}')
        result[key] = value
    return result


def load_json(path):
    def constant(value):
        raise Refused(f'non-finite JSON value {value}')
    return json.loads(Path(path).read_text(encoding='utf-8'), object_pairs_hook=_pairs, parse_constant=constant)


def installed_cli(cli, sha):
    """Only the requested installed CLI is run, never a shell or a workflow."""
    try:
        done = subprocess.run([cli, '--version'], capture_output=True, text=True,
                              timeout=catalog_unit.CLI_TIMEOUT, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise Refused(f'the installed CLI could not be read: {type(error).__name__}') from error
    expected = rf'distroless-factory [^\s]+\+g{sha} \(git {sha}\)\n?'
    require(done.returncode == 0 and re.fullmatch(expected, done.stdout) is not None and not done.stderr,
            'the installed CLI version/revision does not match source_sha')
    return catalog_unit.ask_cli(cli)


def main(argv=None, *, stdout=None, stderr=None):
    stdout, stderr = stdout or sys.stdout, stderr or sys.stderr
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for name in ('cli', 'source-sha', 'window', 'config-sha256', 'policy', 'observations', 'previous-state'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--support')
    parser.add_argument('--reference-date')
    parser.add_argument('--reader-workflow-sha',
                        help='known reader dispatch commit; omission leaves an explicit interface gap, never a source SHA fallback')
    args = parser.parse_args(argv)
    try:
        require(matches(SHA, args.source_sha), 'source_sha must be a full lowercase SHA')
        result = plan(source_sha=args.source_sha, window=args.window, config_sha256=args.config_sha256,
                      policy=load_json(args.policy), observations=load_json(args.observations),
                      previous=load_json(args.previous_state), ask=installed_cli(args.cli, args.source_sha),
                      support=load_json(args.support) if args.support else None, reference_date=args.reference_date,
                      reader_workflow_sha=args.reader_workflow_sha)
        stdout.write(canonical(result))
        return 0
    except (Refused, catalog_unit.Refused, OSError, ValueError, RecursionError) as error:
        stderr.write(f'execution_plan: {error}\n')
        return 1


if __name__ == '__main__':
    sys.exit(main())
