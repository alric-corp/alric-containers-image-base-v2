"""Classify the reports of a cycle that were already downloaded (offline: no network, no AWS, no GitHub).

Input: the JSON of up to three records, any subset of

* ``cycle-schedule-decision`` (the evaluation of the clock, ``cycle-schedule-decision.json``);
* ``cycle-record`` (the DEV cycle, ``cycle-record.json``);
* ``cycle-hom-result`` (the HOM continuation, ``result.json``).

Output, one class for the whole input, with the reasons that decided it:

* ``HEALTHY_DEV_HOM``: the DEV cycle is COMPLETE (every stage of the chain succeeded) and the HOM result is PROMOTED with a
  CONFIRMED effect, and the HOM result is bound to that DEV cycle (same sha, same unit, its child is that run).
* ``NOTHING_TO_DO``: the evaluation is NO_CHANGE for every unit of the catalog, with no write and no dispatch. The units with a declared
  state out of scope (``DECLARED_STATES``, F1 of #31) are not rows of the evaluation: the record names them under ``scope`` with its version, and this
  module accepts them only when the version and the table are the ones it carries. Any other scope is INCONCLUSIVE.
* ``LEGITIMATE_HOLD``: the system stopped on purpose, with a code known as a closed stop, no stage run failed and no write
  happened where the report says it must not.
* ``MANUAL_CONCURRENCY``: another flow holds the destination or the slot (a foreign run in flight, a lock, another path).
* ``OPERATIONAL_FAILURE``: anything else that is red: a failed stage run, an unread answer, an inconsistent or unknown
  report, an unknown code. It is the default: a code this module does not know is never legitimate.
* ``INCONCLUSIVE``: the reports are well formed and green but do not say that a cycle ended (an evaluation that found work
  to do, a cycle still RUNNING, a DEV cycle with no HOM result). It is never reported as healthy.

Precedence when several documents disagree: OPERATIONAL_FAILURE > MANUAL_CONCURRENCY > LEGITIMATE_HOLD > INCONCLUSIVE >
NOTHING_TO_DO > HEALTHY_DEV_HOM.

shortcut: the code tables below are copied from the reading of pipeline/scripts/cycle_schedule.py, cycle_runner.py and
cycle_hom.py at develop f8659391; a code added there falls in OPERATIONAL_FAILURE until it is added here (fail closed).
Upgrade: derive the tables from those modules once a contract exports them.
"""
import json
import re
import sys

HEALTHY_DEV_HOM = 'HEALTHY_DEV_HOM'
NOTHING_TO_DO = 'NOTHING_TO_DO'
LEGITIMATE_HOLD = 'LEGITIMATE_HOLD'
MANUAL_CONCURRENCY = 'MANUAL_CONCURRENCY'
OPERATIONAL_FAILURE = 'OPERATIONAL_FAILURE'
INCONCLUSIVE = 'INCONCLUSIVE'
CLASSES = (OPERATIONAL_FAILURE, MANUAL_CONCURRENCY, LEGITIMATE_HOLD, INCONCLUSIVE, NOTHING_TO_DO, HEALTHY_DEV_HOM)

DECISION, CYCLE, HOM = 'cycle-schedule-decision', 'cycle-record', 'cycle-hom-result'
STAGES = ('build', 'sign', 'register', 'consumer_smoke', 'approve', 'promote', 'independent_read')
VERDICTS = ('ELIGIBLE', 'NO_CHANGE', 'STRUCTURAL_ONLY', 'DEFERRED', 'HOLD')

# Evaluation (cycle_schedule.py): closed stops that name a state, not a fault.
DECISION_LEGITIMATE = frozenset({
    'UNIT_OPEN_HOLD', 'NO_BASELINE', 'BASELINE_EXPIRED', 'ROUTE_GATE_REFUSED',
    'DEVELOP_MOVED', 'DEVELOP_CI_RUNNING', 'DEVELOP_CI_NOT_GREEN', 'DEVELOP_CI_ABSENT', 'BUDGET_CYCLE_RUNS', 'BUDGET_REQUESTS'})
DECISION_CONCURRENCY = frozenset({'SCHEDULE_DESTINATION_NOT_FREE', 'SCHEDULE_INTERVENING_CYCLE', 'SCHEDULE_DUPLICATE'})
# Cycle record (cycle_runner.py): stops before or between effects, with no failed stage run.
CYCLE_LEGITIMATE = frozenset({
    'NOT_AUTHORIZED', 'GOVERNED_ADMISSION_REFUSED', 'GOVERNED_DECISION_EXPIRED', 'GOVERNED_RESUME_CONFLICT',
    'GOVERNED_RESUME_NOT_ADMITTED', 'BUDGET_HOLD', 'RESUME_EXISTS', 'DEVELOP_MOVED_CONSUMED', 'DEVELOP_MOVED_NOT_AHEAD',
    'DEVELOP_MOVED_INCOMPLETE'})
CYCLE_CONCURRENCY = frozenset({
    'SCHEDULE_DESTINATION_NOT_FREE', 'PIN_MERGE_DESTINATION_NOT_FREE', 'PROMOTE_BY_OTHER_PATH', 'HOLD_PROOF_OTHER_CYCLE',
    'RESUME_PRIOR_IN_FLIGHT'})
FAILED_RUN = frozenset({'failure', 'cancelled', 'timed_out', 'startup_failure', 'action_required', 'stale'})
# HOM continuation (cycle_hom.py).
HOM_LEGITIMATE = frozenset({'HOM_APPROVAL_PENDING', 'HOM_PROMOTION_PENDING', 'HOM_ORIGIN_REFUSED'})
# cycle_hom.py saves outcome REFUSED (neutral, exit 0, before any effect) for these two codes.
HOM_NEUTRAL_REFUSALS = frozenset({'HOM_NOT_SCHEDULE_ORIGIN', 'HOM_UNIT_OUTSIDE_POLICY'})
# cycle_runner.py STAGE_WORKFLOW: the workflow each stage run must belong to.
STAGE_WORKFLOW = {'build': 'build-scan-publish-dev.yml', 'sign': 'sign-dev.yml', 'register': 'release-register-dev.yml',
                  'consumer_smoke': 'consumer-smoke-dev.yml', 'approve': 'approve-policy-dev.yml',
                  'promote': 'promote-dev.yml', 'independent_read': 'independent-read-dev.yml'}
SHA = re.compile(r'[0-9a-f]{40}')
DIGEST = re.compile(r'sha256:[0-9a-f]{64}')
READ_MEMBER = 'independent-read.json'
# the exact keys the producer saves: _hold_artifact (cycle_runner.py) and then _hold_member's member_sha256 for a HOM
# report, artifact_members' members (cycle_hom.py) for the DEV read, at develop d85224be
PROOF_KEYS = frozenset({'run', 'attempt', 'workflow', 'sha', 'id', 'name', 'digest', 'member'})
DEV_PROOF_KEYS = PROOF_KEYS | {'members'}
HOM_PROOF_KEYS = PROOF_KEYS | {'member_sha256'}
HOM_REPORT_MEMBER = 'promotion.json'
# shortcut: the twelve runtimes of src/distroless_factory/catalog/units.py (members: the runtime and runtime + '-dev') at
# develop d85224be; a unit added there is refused as unknown until it is added here (fail closed). Upgrade: read the catalog.
CATALOG_RUNTIMES = frozenset({'dotnet10', 'go1-25', 'go1-26', 'go1-27', 'java21', 'java25', 'nodejs22', 'nodejs24',
                              'nodejs26', 'python3-13', 'python3-14', 'python3-15'})
# The scope of an evaluation (F1 of #31). The same version, the same table and the same out-of-scope states as ``SCOPE_VERSION``, ``DECLARED_STATES``
# and ``OUT_OF_SCOPE_STATES`` of pipeline/scripts/cycle_schedule.py (a test equates them): a NO_CHANGE record whose scope is of another version or lists
# another table is never NOTHING_TO_DO. A next declared state is one more row here and there. Change the table or the rule, change the version in both.
SCOPE_VERSION = 1
OUT_OF_SCOPE_STATES = ('WITHDRAWN',)
DECLARED_STATES = {'go1-25': ('WITHDRAWN', '#36/7594327722')}      # unit -> (state, where the Owner ratified it: P2.1 of OD-R140)
HOM_KNOWN_EFFECTS = ('NONE', 'LOCK_ONLY', 'APPROVAL_ONLY')   # an effect read: the others are UNKNOWN or not a HOLD's
HOM_CONCURRENCY = frozenset({'HOM_DESTINATION_PENDING', 'HOM_DESTINATION_LOCK_ACTIVE', 'HOM_OPERATION_ALREADY_SUBMITTED',
                             'HOM_APPROVAL_ALREADY_EXISTS'})


def _verdict(cls, *reasons, **extra):
    return {'class': cls, 'reasons': [list(r) if isinstance(r, tuple) else r for r in reasons], **extra}


def _obj(value):
    return value if isinstance(value, dict) else {}


def _whole(value):
    return type(value) is int and value > 0


def _chain(stages):
    """The legitimate DEV chain: the seven stages in order, each a success of a distinct, real run."""
    rows = [_obj(s) for s in stages]
    return ([r.get('stage') for r in rows] == list(STAGES) and all(r.get('conclusion') == 'success' for r in rows)
            and all(_whole(r.get('run_id')) and _whole(r.get('attempt')) for r in rows)
            and len({r['run_id'] for r in rows}) == len(rows))


def _hex64(value):
    return isinstance(value, str) and re.fullmatch(r'[0-9a-f]{64}', value) is not None


def _look(row, sha_key):
    """What a stage run says about itself, or None when any part is not a real value (None never equals None)."""
    row = _obj(row)
    workflow, sha = row.get('workflow'), row.get(sha_key)
    if not (isinstance(workflow, str) and _whole(row.get('run_id')) and _whole(row.get('attempt'))
            and isinstance(sha, str) and SHA.fullmatch(sha)):
        return None
    return workflow, row['run_id'], row['attempt'], sha


def _proof(value, name, run, attempt, sha):
    """An artifact proof (as cycle_hom.py saves it): the report of that very run, with a real id and digest."""
    value = _obj(value)
    return (value.get('name') == name and _whole(value.get('id')) and isinstance(value.get('digest'), str)
            and DIGEST.fullmatch(value['digest']) is not None
            and (run is None or (type(value.get('run')) is int and value['run'] == run
                                 and type(value.get('attempt')) is int and value['attempt'] == attempt
                                 and value.get('sha') == sha)))


def _same(value, expected):
    """The same keys and the same typed values (True is not 1)."""
    value = _obj(value)
    return set(value) == set(expected) and all(type(value[k]) is type(v) and value[k] == v for k, v in expected.items())


def _bound(cycle_doc, hom_doc):
    """HOM result bound to the DEV record by identity, attempt, checkout, release, digests, stage runs and HOM chain.

    Both sides must hold real values before they are compared: None == None never binds, and a bool or a float never
    stands for a run id or an attempt. The HOM side must carry the whole promotion chain the producer writes (operation,
    copy, independent read, receipt of this unit), each tied to the run it names.
    """
    cyc, stages = _obj(cycle_doc.get('cycle')), cycle_doc.get('stages')
    sha, unit, child = hom_doc.get('sha'), hom_doc.get('unit'), _obj(hom_doc.get('child'))
    if not (isinstance(sha, str) and SHA.fullmatch(sha) and sha == cyc.get('source_sha')
            and isinstance(unit, str) and unit != '' and cyc.get('units') == [unit]
            and isinstance(stages, list) and _chain(stages)):
        return False
    attempt = cyc.get('attempt')
    if not (isinstance(attempt, str) and attempt.isdigit() and int(attempt) > 0
            and _whole(child.get('id')) and child['id'] == int(cyc['run_id'])
            and _whole(child.get('run_attempt')) and child['run_attempt'] == int(attempt)
            and child.get('head_sha') == sha):
        return False
    by_stage = {r['stage']: r for r in map(_obj, stages)}
    if not all(r.get('sha') == sha and r.get('units') == [unit] and r.get('head_sha', sha) == sha
               and r.get('workflow') == STAGE_WORKFLOW[name] for name, r in by_stage.items()):
        return False
    result, dev, promoted = _obj(cycle_doc.get('dev_result')), _obj(hom_doc.get('dev')), _obj(hom_doc.get('hom'))
    digests, release = result.get('digests'), result.get('release')
    build = by_stage['build']
    # the producer requires exactly the members of the unit in the catalog: a reduced map or a stray key is not that
    if not (unit in CATALOG_RUNTIMES and isinstance(digests, dict) and set(digests) == {unit, unit + '-dev'}
            and all(DIGEST.fullmatch(v) if isinstance(v, str) else False for v in digests.values())
            and release == f"r{build['run_id']}-a{build['attempt']}"
            and result.get('source_sha') == sha and result.get('units') == [unit]):
        return False
    expected = {name: _look(by_stage[name], 'sha') for name in STAGES}

    def seen(rows, names):
        rows = _obj(rows)
        return set(rows) == set(names) and all(_look(rows[n], 'head_sha') == expected[n] is not None for n in names)

    late = ('approve', 'promote', 'independent_read')
    if not (dev.get('unit') == unit and dev.get('source_sha') == sha and dev.get('release') == release
            and dev.get('digests') == digests and promoted.get('release') == release and promoted.get('digests') == digests
            and seen(result.get('stages'), late) and seen(dev.get('stages'), STAGES)):
        return False
    promote, read = expected['promote'], expected['independent_read']
    dev_operation = f'op-promote-r{promote[1]}-a{promote[2]}'
    read_run = f'r{read[1]}-a{read[2]}'
    operation = promoted.get('operation')
    receipts = promoted.get('receipts')
    read_name = f'factory-v2-dev-independent-read-reports-{read_run}'
    proof, members = _obj(dev.get('independent')), _obj(_obj(dev.get('independent')).get('members'))
    if set(proof) != DEV_PROOF_KEYS:
        return False
    # what the HOM result carries of the DEV read is the very artifact the DEV record names in independent_evidence
    if not (dev.get('dev_operation') == dev_operation and dev.get('dev_read_run') == read_run
            and _proof(proof, read_name, read[1], read[2], sha)
            and proof.get('workflow') == f".github/workflows/{STAGE_WORKFLOW['independent_read']}"
            and proof.get('member') == READ_MEMBER and list(members) == [READ_MEMBER] and _hex64(members[READ_MEMBER])
            and _same(result.get('independent_evidence'),
                      {'artifact_id': proof['id'], 'name': read_name, 'digest': proof['digest'], 'member': READ_MEMBER,
                       'run_id': read[1], 'attempt': read[2], 'operation': dev_operation, 'stable': digests})):
        return False
    hom_read = _obj(promoted.get('independent'))
    # the producer names the HOM promotion with run_name(run['id']), which is always attempt 1, and refuses another attempt
    hom_run = re.fullmatch(r'op-promote-r([1-9][0-9]*)-a1', operation) if isinstance(operation, str) else None
    return (hom_run is not None and operation != dev_operation and set(hom_read) == HOM_PROOF_KEYS
            and _proof(hom_read, f"factory-v2-hom-promotion-reports-{operation[len('op-promote-'):]}",
                       int(hom_run[1]), 1, sha)
            and hom_read.get('workflow') == '.github/workflows/promote-hom.yml' and hom_read.get('member') == HOM_REPORT_MEMBER
            and _hex64(hom_read.get('member_sha256'))
            and isinstance(receipts, dict) and list(receipts) == [unit] and _hex64(receipts[unit])
            and _hex64(promoted.get('plan_sha256'))
            and _whole(promoted.get('copy_job')) and _whole(promoted.get('independent_job'))
            and promoted['copy_job'] != promoted['independent_job'])


def _foreign_runs(evidence, own):
    """Run ids seen active in the readings of a destination check, without the cycle's own run."""
    seen = set()
    for reading in _obj(evidence).get('readings') or []:
        for key in ('active_ids', 'active_runs'):
            for item in _obj(reading).get(key) or []:
                item = item.get('id') if isinstance(item, dict) else item
                if isinstance(item, int) and not isinstance(item, bool):
                    seen.add(item)
    return sorted(seen - {own})


def _decision(doc):
    verdict, writes, gates, units = (_obj(doc.get('verdict')), _obj(doc.get('writes')), doc.get('gates'),
                                     doc.get('units'))
    # the types are checked on the raw values: a list is not an empty object, and False is not the count 0
    if not isinstance(verdict.get('decision'), str) or verdict['decision'] not in VERDICTS or not isinstance(units, list) \
            or 'performed' not in writes or not isinstance(gates, dict) \
            or not isinstance(verdict.get('indeterminate'), list):
        return _verdict(OPERATIONAL_FAILURE, 'REPORT_INVALID')
    operational, concurrency, legitimate = [], [], []

    def file(unit, code):
        item = (unit, code)
        if code in DECISION_CONCURRENCY:
            concurrency.append(item)
        elif code in DECISION_LEGITIMATE:
            legitimate.append(item)
        else:
            operational.append(item)

    admission = _obj(doc.get('admission'))
    if admission.get('state') == 'HOLD':
        file(None, str(admission.get('code')))
    for name, gate in gates.items():
        gate = _obj(gate)
        if gate.get('state') == 'HOLD':
            file(None, str(gate.get('code')))
        elif gate.get('state') == 'DEFERRED' and name == 'active_runs':
            concurrency.append((None, str(gate.get('code'))))
        elif gate.get('state') not in ('OK', 'HOLD', 'DEFERRED'):
            operational.append((None, f'GATE_{name}_STATE_UNKNOWN'))
    schedule = _obj(doc.get('schedule'))
    if schedule.get('state') not in (None, 'OK'):
        operational.append((None, str(schedule.get('code') or 'SCHEDULE_NOT_OK')))
    for hold in verdict['indeterminate']:
        file(_obj(hold).get('unit'), str(_obj(hold).get('code')))
    if writes.get('performed') is not False or type(writes.get('dispatches')) is not int or writes['dispatches'] != 0:
        operational.append((None, 'WRITES_IN_AN_EVALUATION'))
    decision = verdict['decision']
    if decision == 'HOLD' and not (operational or concurrency or legitimate):
        operational.append((None, 'HOLD_WITHOUT_CODE'))
    if decision != 'HOLD' and verdict['indeterminate']:
        operational.append((None, 'VERDICT_DISAGREES_WITH_ITS_HOLDS'))
    notes = {'verdict': decision, 'eligible_not_actionable': list(verdict.get('eligible_not_actionable') or []),
             'event': _obj(doc.get('trigger')).get('event'), 'late_start': _obj(doc.get('trigger')).get('late_start')}
    if operational:
        return _verdict(OPERATIONAL_FAILURE, *operational, **notes)
    if concurrency:
        # the report lists the runs in flight, not their origin: a manual run is not proven by this report
        return _verdict(MANUAL_CONCURRENCY, *concurrency, basis='CODE', origin_of_the_other_run_not_read=True, **notes)
    if legitimate:
        return _verdict(LEGITIMATE_HOLD, *legitimate, **notes)
    if decision == 'NO_CHANGE':
        pins = [verdict.get(key) for key in ('pin_updates', 'pin_updates_not_actionable') if key in verdict]
        if any(not isinstance(p, list) or p for p in pins):
            # a pin request is remaining work: the report that says NO_CHANGE contradicts itself
            return _verdict(OPERATIONAL_FAILURE, (None, 'NO_CHANGE_WITH_PIN_UPDATES'), **notes)
        pending = [key for key in ('deferred', 'eligible_not_actionable', 'holds')
                   if key in verdict and (not isinstance(verdict[key], list) or verdict[key])]
        if pending:
            # a deferred unit, an eligible one that was not actionable or a hold is work or a stop that remains
            return _verdict(OPERATIONAL_FAILURE, (None, 'NO_CHANGE_WITH_PENDING_LISTS'), pending_lists=pending, **notes)
        proven = _obj(doc.get('admission')).get('state') == 'ADMITTED' and all(
            _obj(gates.get(name)).get('state') == 'OK' and _obj(gates.get(name)).get('code') is None
            for name in ('develop', 'ci', 'active_runs'))
        if not proven:
            # nothing to do is a conclusion about the state of develop, CI and the runs: it needs those readings
            return _verdict(INCONCLUSIVE, (None, 'NO_CHANGE_WITHOUT_PROVEN_GATES'), **notes)
        every = bool(units) and all(_obj(u).get('decision') == 'NO_CHANGE' for u in units) \
            and not verdict.get('eligible') and not verdict.get('structural')
        if not every:
            return _verdict(OPERATIONAL_FAILURE, (None, 'NO_CHANGE_WITH_OTHER_UNIT_DECISIONS'), **notes)
        # NO_CHANGE is a conclusion about the whole catalog: the verdict must agree with its own rows and name every unit once
        counts = verdict.get('counts')
        expected = {name: 0 for name in ('NO_CHANGE', 'ELIGIBLE', 'DEFERRED', 'HOLD')} | {'NO_CHANGE': len(units)}
        if not (isinstance(counts, dict) and set(counts) == set(expected)
                and all(type(counts[name]) is int and counts[name] == expected[name] for name in expected)):
            return _verdict(OPERATIONAL_FAILURE, (None, 'NO_CHANGE_COUNTS_DISAGREE_WITH_ROWS'), **notes)
        names = [_obj(u).get('unit') for u in units]
        if not all(isinstance(n, str) and n in CATALOG_RUNTIMES for n in names) or len(set(names)) != len(names):
            return _verdict(OPERATIONAL_FAILURE, (None, 'NO_CHANGE_UNITS_NOT_IN_THE_CATALOG'), **notes)
        rows = [_obj(u) for u in units]
        if any(row.get('code') != 'NO_CHANGE' or any(row.get(key) is not None for key in ('action', 'pin_update', 'dedup_key'))
               for row in rows):
            # the idle path of the producer writes code NO_CHANGE and no action, pin request or cycle key: a row that says a
            # block or work remains contradicts its own decision, whatever the rest of the report says
            return _verdict(OPERATIONAL_FAILURE, (None, 'NO_CHANGE_ROW_CONTRADICTS_ITSELF'), **notes)
        if verdict.get('structural_not_evaluated') != []:
            # a known block of a unit the evaluation did not reach is work outside it (the producer always writes the list,
            # so a missing or malformed one proves nothing): the report cannot call the cycle idle
            return _verdict(INCONCLUSIVE, (None, 'NO_CHANGE_WITH_UNITS_NOT_EVALUATED'), **notes)
        left_out = _left_out(doc.get('scope'))
        if isinstance(left_out, str):
            # the units the evaluation left out are told by a scope this module does not carry: it proves nothing about them
            return _verdict(INCONCLUSIVE, (None, left_out), **notes)
        if set(names) & left_out:
            return _verdict(INCONCLUSIVE, (None, 'NO_CHANGE_SCOPE_DISAGREES_WITH_ROWS'), **notes)
        if set(names) | left_out != CATALOG_RUNTIMES:
            # a subset keeps its local NO_CHANGE, but it proves nothing about the units left out
            return _verdict(INCONCLUSIVE, (None, 'NO_CHANGE_FOR_PART_OF_THE_CATALOG'),
                            missing=sorted(CATALOG_RUNTIMES - set(names) - left_out), **notes)
        return _verdict(NOTHING_TO_DO, 'NO_CHANGE', left_out=sorted(left_out), **notes)
    return _verdict(INCONCLUSIVE, (None, f'EVALUATION_{decision}_IS_NOT_A_FINISHED_CYCLE'), **notes)


def _left_out(scope):
    """The units a NO_CHANGE evaluation left out of its rows, or the code that says why its scope cannot be trusted.

    No ``scope`` is the evaluation of the whole catalog (no unit left out). A scope is accepted only of this module's version and with
    exactly this module's table, each unit with its state, reference and a reason: any other is a code, and the verdict is INCONCLUSIVE.
    The units left out are the ones whose state is out of scope."""
    if scope is None:
        return set()
    if not isinstance(scope, dict) or type(scope.get('version')) is not int or scope['version'] != SCOPE_VERSION:
        return 'NO_CHANGE_SCOPE_VERSION_DIFFERS'
    rows = scope.get('declared')
    if not isinstance(rows, list) or not all(isinstance(r, dict) and set(r) == {'unit', 'state', 'reference', 'reason'}
                                              and isinstance(r['reason'], str) and r['reason'] for r in rows):
        return 'NO_CHANGE_SCOPE_DISAGREES'
    if sorted((r['unit'], r['state'], r['reference']) for r in rows) != sorted((u, s, r) for u, (s, r) in DECLARED_STATES.items()):
        return 'NO_CHANGE_SCOPE_DISAGREES'
    return {unit for unit, (state, _) in DECLARED_STATES.items() if state in OUT_OF_SCOPE_STATES}


def _cycle(doc):
    cycle, stages, outcome, hold = _obj(doc.get('cycle')), doc.get('stages'), doc.get('outcome'), doc.get('hold')
    if outcome not in ('RUNNING', 'HOLD', 'COMPLETE') or not cycle.get('units') or not isinstance(stages, list) \
            or not isinstance(cycle.get('run_id'), str) or not cycle['run_id'].isdigit():
        return _verdict(OPERATIONAL_FAILURE, 'REPORT_INVALID')
    notes = {'units': list(cycle['units']), 'run_id': int(cycle['run_id']), 'sha': cycle.get('source_sha'),
             'origin': 'SCHEDULE' if doc.get('schedule_decision') else 'NO_SCHEDULE_DECISION'}
    failed = [(_obj(s).get('stage'), _obj(s).get('conclusion')) for s in stages if _obj(s).get('conclusion') in FAILED_RUN]
    if outcome == 'RUNNING':
        return _verdict(INCONCLUSIVE, (None, 'CYCLE_RUNNING'), **notes)
    if outcome == 'COMPLETE':
        done = {s.get('stage'): s.get('conclusion') for s in map(_obj, stages)}
        missing = [s for s in STAGES if done.get(s) != 'success']
        if hold is not None or failed or missing or not _chain(stages):
            return _verdict(OPERATIONAL_FAILURE, (None, 'COMPLETE_WITH_UNPROVEN_STAGES'), missing=missing, **notes)
        return _verdict(INCONCLUSIVE, (None, 'DEV_COMPLETE_HOM_RESULT_NOT_SUPPLIED'), dev_complete=True, **notes)
    hold = _obj(hold)
    code, cause = str(hold.get('code')), hold.get('cause')
    if failed:
        return _verdict(OPERATIONAL_FAILURE, *[(stage, f'STAGE_RUN_{conclusion}') for stage, conclusion in failed],
                        hold=code, **notes)
    if cause in CYCLE_CONCURRENCY or code in CYCLE_CONCURRENCY:
        evidence = hold.get('evidence')
        foreign = _foreign_runs(evidence, notes['run_id'])
        if foreign:
            return _verdict(MANUAL_CONCURRENCY, (hold.get('stage'), cause or code), basis='EVIDENCE',
                            foreign_runs=foreign, origin_of_the_other_run_not_read=True, **notes)
        if evidence:
            # the only run seen in flight is the cycle's own: the destination reader, not a second flow, refused it
            return _verdict(OPERATIONAL_FAILURE, (hold.get('stage'), 'DESTINATION_READ_INCONSISTENT'),
                            hold=code, cause=cause, reason=_obj(evidence).get('reason'), **notes)
        return _verdict(MANUAL_CONCURRENCY, (hold.get('stage'), cause or code), basis='CODE',
                        origin_of_the_other_run_not_read=True, **notes)
    if code in CYCLE_LEGITIMATE and (cause is None or cause in CYCLE_LEGITIMATE):
        return _verdict(LEGITIMATE_HOLD, (hold.get('stage'), cause or code), hold=code, **notes)
    return _verdict(OPERATIONAL_FAILURE, (hold.get('stage'), cause or code), hold=code, **notes)


def _hom(doc):
    outcome, code, effect = doc.get('outcome'), doc.get('code'), doc.get('effect')
    child = _obj(doc.get('child'))
    if not all(x is None or isinstance(x, str) for x in (outcome, code, effect)):
        return _verdict(OPERATIONAL_FAILURE, 'REPORT_INVALID')
    notes = {'unit': doc.get('unit'), 'sha': doc.get('sha'), 'dev_run': child.get('id')}
    if outcome == 'PROMOTED':
        if effect != 'CONFIRMED' or code is not None or type(child.get('id')) is not int:
            return _verdict(OPERATIONAL_FAILURE, (None, 'PROMOTED_WITHOUT_CONFIRMED_EFFECT_OR_CHILD'), **notes)
        return _verdict(INCONCLUSIVE, (None, 'HOM_PROMOTED_DEV_RECORD_NOT_SUPPLIED'), hom_promoted=True, **notes)
    if outcome == 'REFUSED' and code in HOM_NEUTRAL_REFUSALS and effect == 'NONE':
        return _verdict(LEGITIMATE_HOLD, (None, code), effect=effect, neutral_refusal=True, **notes)
    if outcome == 'HOLD' and code in HOM_CONCURRENCY and effect == 'UNKNOWN':
        # an effect that was not read proves neither a conflict nor that nothing was written
        return _verdict(INCONCLUSIVE, (None, code), effect=effect, effect_unknown=True, **notes)
    if outcome == 'HOLD' and code in HOM_CONCURRENCY:
        if effect not in HOM_KNOWN_EFFECTS:
            # an effect that is absent or outside the producer's list proves no conflict either
            return _verdict(OPERATIONAL_FAILURE, (None, 'HOM_EFFECT_NOT_PROVEN'), hold=code, effect=effect, **notes)
        return _verdict(MANUAL_CONCURRENCY, (None, code), basis='CODE', effect=effect, **notes)
    if outcome == 'HOLD' and code in HOM_LEGITIMATE and effect in ('NONE', 'APPROVAL_ONLY'):
        return _verdict(LEGITIMATE_HOLD, (None, code), effect=effect, **notes)
    return _verdict(OPERATIONAL_FAILURE, (None, str(code)), effect=effect, **notes)


HANDLERS = {DECISION: _decision, CYCLE: _cycle, HOM: _hom}


def classify(*documents):
    """One verdict for the given parsed documents; ``documents`` in the result has the verdict of each one."""
    results, seen = [], {}
    for document in documents:
        kind = document.get('record') if isinstance(document, dict) else None
        if not isinstance(kind, str) or kind not in HANDLERS or kind in seen:
            results.append((kind if isinstance(kind, str) else None,
                            _verdict(OPERATIONAL_FAILURE, 'REPORT_UNKNOWN_OR_DUPLICATED')))
            continue
        seen[kind] = document
        try:
            results.append((kind, HANDLERS[kind](document)))
        except (TypeError, KeyError, AttributeError, ValueError):
            # a shape the handler did not foresee is a diagnostic, never a crash
            results.append((kind, _verdict(OPERATIONAL_FAILURE, 'REPORT_INVALID')))
    if not results:
        results.append((None, _verdict(OPERATIONAL_FAILURE, 'NO_REPORT')))
    classes = [r['class'] for _, r in results]
    overall = min(classes, key=CLASSES.index)
    reasons = [reason for _, r in results if r['class'] == overall for reason in r['reasons']]
    healthy = False
    if CYCLE in seen and HOM in seen and overall == INCONCLUSIVE:
        by_kind = dict(results)
        cycle, hom = seen[CYCLE], seen[HOM]
        if by_kind[CYCLE].get('dev_complete') and by_kind[HOM].get('hom_promoted'):   # both shapes were checked
            try:
                bound = _bound(cycle, hom)
            except (TypeError, KeyError, AttributeError, ValueError):
                bound = False
            if bound:
                healthy, overall, reasons = True, HEALTHY_DEV_HOM, ['DEV_COMPLETE_AND_HOM_PROMOTED']
            else:
                overall, reasons = OPERATIONAL_FAILURE, ['HOM_NOT_BOUND_TO_THE_DEV_CYCLE']
    return {'class': overall, 'reasons': reasons, 'healthy': healthy,
            'documents': [{'record': kind, **r} for kind, r in results],
            'does_not_prove': ['that the registry, the release record or the destination hold what the reports say: the '
                               'reports are read, nothing is read back from AWS or GitHub',
                               'the origin (manual or scheduled) of a run reported only by id']}


def main(argv=None):
    paths = sys.argv[1:] if argv is None else argv
    try:
        documents = []
        for path in paths:
            with open(path, encoding='utf-8') as stream:
                documents.append(json.load(stream))
    except (OSError, ValueError) as error:
        print(f'cycle_classifier: cannot read the input: {type(error).__name__}', file=sys.stderr)
        return 2
    print(json.dumps(classify(*documents), indent=2, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
