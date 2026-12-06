"""Classify the reports of a cycle that were already downloaded (offline: no network, no AWS, no GitHub).

Input: the JSON of up to three records, any subset of

* ``cycle-schedule-decision`` (the evaluation of the clock, ``cycle-schedule-decision.json``);
* ``cycle-record`` (the DEV cycle, ``cycle-record.json``);
* ``cycle-hom-result`` (the HOM continuation, ``result.json``).

Output, one class for the whole input, with the reasons that decided it:

* ``HEALTHY_DEV_HOM``: the DEV cycle is COMPLETE (every stage of the chain succeeded) and the HOM result is PROMOTED with a
  CONFIRMED effect, and the HOM result is bound to that DEV cycle (same sha, same unit, its child is that run).
* ``NOTHING_TO_DO``: the evaluation is NO_CHANGE for every unit, with no write and no dispatch.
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
SHA = re.compile(r'[0-9a-f]{40}')
HOM_CONCURRENCY = frozenset({'HOM_DESTINATION_PENDING', 'HOM_DESTINATION_LOCK_ACTIVE', 'HOM_OPERATION_ALREADY_SUBMITTED',
                             'HOM_APPROVAL_ALREADY_EXISTS'})


def _verdict(cls, *reasons, **extra):
    return {'class': cls, 'reasons': [list(r) if isinstance(r, tuple) else r for r in reasons], **extra}


def _obj(value):
    return value if isinstance(value, dict) else {}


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
    verdict, writes, gates, units = (_obj(doc.get('verdict')), _obj(doc.get('writes')), _obj(doc.get('gates')),
                                     doc.get('units'))
    if verdict.get('decision') not in VERDICTS or not isinstance(units, list) or 'performed' not in writes \
            or not isinstance(gates, dict) or not isinstance(verdict.get('indeterminate'), list):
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
    if writes.get('performed') is not False or writes.get('dispatches') != 0:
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
        every = bool(units) and all(_obj(u).get('decision') == 'NO_CHANGE' for u in units) \
            and not verdict.get('eligible') and not verdict.get('structural')
        if every:
            return _verdict(NOTHING_TO_DO, 'NO_CHANGE', **notes)
        return _verdict(OPERATIONAL_FAILURE, (None, 'NO_CHANGE_WITH_OTHER_UNIT_DECISIONS'), **notes)
    return _verdict(INCONCLUSIVE, (None, f'EVALUATION_{decision}_IS_NOT_A_FINISHED_CYCLE'), **notes)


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
        if hold is not None or failed or missing:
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
    notes = {'unit': doc.get('unit'), 'sha': doc.get('sha'), 'dev_run': child.get('id')}
    if outcome == 'PROMOTED':
        if effect != 'CONFIRMED' or code is not None or type(child.get('id')) is not int:
            return _verdict(OPERATIONAL_FAILURE, (None, 'PROMOTED_WITHOUT_CONFIRMED_EFFECT_OR_CHILD'), **notes)
        return _verdict(INCONCLUSIVE, (None, 'HOM_PROMOTED_DEV_RECORD_NOT_SUPPLIED'), hom_promoted=True, **notes)
    if outcome == 'REFUSED' and code in HOM_NEUTRAL_REFUSALS and effect == 'NONE':
        return _verdict(LEGITIMATE_HOLD, (None, code), effect=effect, neutral_refusal=True, **notes)
    if outcome == 'HOLD' and code in HOM_CONCURRENCY:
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
        if kind not in HANDLERS or kind in seen:
            results.append((kind, _verdict(OPERATIONAL_FAILURE, 'REPORT_UNKNOWN_OR_DUPLICATED')))
            continue
        seen[kind] = document
        results.append((kind, HANDLERS[kind](document)))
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
            sha, unit = hom.get('sha'), hom.get('unit')
            # both sides must be real values before they are compared: None == None never binds
            bound = (isinstance(sha, str) and SHA.fullmatch(sha) is not None
                     and sha == cycle['cycle'].get('source_sha')
                     and isinstance(unit, str) and unit != '' and unit in cycle['cycle']['units']
                     and _obj(hom.get('child')).get('id') == int(cycle['cycle']['run_id']))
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
