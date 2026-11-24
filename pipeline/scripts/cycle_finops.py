"""FinOps of the cycle (#238, #179): what a cycle consumed, the budget check before a dispatch, and the alert.

The cycle runner calls this module; nothing here calls a service, reads a clock or prints on its own. It does not
replace ``finops_usage_report`` and ``finops_budget_preflight`` (#244, #247): it hands them the data the runner has and
turns their answers into what the runner records and decides.

* ``measure``: the consumption of the runs of one cycle, from the jobs of each run (``GET .../runs/{id}/jobs?filter=all``,
  which includes the earlier attempts). Seconds are measured from the timestamps of the jobs (``MEDIDO_API_RUNS``);
  minutes are the per-job round-up of the report module (``ESTIMADO``: a measured time is not an invoice, and no
  rate is applied here, so no amount of money is produced). A job that has not ended, or whose time is not valid, is
  not counted and makes the report ``complete: false``, so every number is then a lower bound.
* ``check``: ``finops_budget_preflight.evaluate`` before each dispatch, with the parameters the caller declares. The
  Owner's rule is to monitor and report, so an estimate never stops a necessary update by default: only the reasons in
  ``ALWAYS_HOLD`` stop the dispatch (a limit of #235 exceeded, a cap that is reached, an input that is not valid),
  and every other reason is reported. ``on_threshold: hold`` turns the module's own HOLDs on (the threshold, a reading
  that is missing, old or from the future); that is a decision of the Owner, off by default. A HOLD here is the end
  of the dispatch, never a bypass: no gate, scan or test is skipped or lowered by this module, and there is no
  parameter that turns a refusal of another gate into a pass.
* ``Alerts``: the levels (50, 75, 90 by default) of the consumption read, each emitted once per run to the one
  destination the parameters declare. The destinations in code are ``record`` (the alert is in the cycle record) and
  ``log`` (also a workflow annotation). WHO receives it beyond that is not decided here (see the contract note).

What it does not cover: the consumption of the month of the organisation is an input (``consumed``), because the read
of it needs a permission of the organisation that the runner does not have and Billing is not changed; without it the
measurement of the cycle is still made, the alert is not computed, and the check reports ``CONSUMO_AUSENTE_OU_ILEGIVEL``.
Other repositories, storage, the included quota and larger runners are not covered, as in the report module.
"""
from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cycle_limits_contract as contract  # noqa: E402
import finops_budget_preflight as preflight  # noqa: E402

usage = preflight.usage

SCHEMA = 1
PASS, HOLD = 'PASS', 'HOLD'
ON_THRESHOLD = ('report', 'hold')
DESTINATIONS = ('record', 'log')
# The reasons that always stop a dispatch: a limit of #235 that is exceeded (attempts, duration, concurrency), the cap
# (the platform stops starting jobs, so what happens next is not known) and an input that is not valid.
ALWAYS_HOLD = frozenset({'ENTRADA_INVALIDA', 'TENTATIVAS_ACIMA_DO_LIMITE', 'DURACAO_ACIMA_DO_LIMITE',
                         'CONCORRENCIA_ACIMA_DO_LIMITE', 'TETO_ATINGIDO'})
REQUIRED = ('budget_usd', 'hold_percent', 'rates', 'max_age_seconds', 'limits', 'planned_jobs', 'alert_destination')
OPTIONAL = ('consumed', 'observed_at', 'alert_percents', 'on_threshold')
MAX_PREFLIGHTS_KEPT = 30


class ParamsError(ValueError):
    """The parameters are not usable. The runner refuses to start (nothing is dispatched)."""


@dataclass(frozen=True)
class Params:
    budget_usd: object
    hold_percent: object
    rates: dict
    max_age_seconds: int
    limits: dict
    planned_jobs: tuple
    alert_destination: str
    consumed: dict | None
    observed_at: datetime | None
    alert_percents: tuple
    on_threshold: str


def load_params(text):
    """The parameters of a document (JSON text), or ``ParamsError``. No key but the optional ones has a default."""
    try:
        document = json.loads(text)
    except (TypeError, ValueError) as error:
        raise ParamsError('the FinOps parameters are not JSON') from error
    if not isinstance(document, dict):
        raise ParamsError('the FinOps parameters are not a JSON object')
    missing = [name for name in REQUIRED if name not in document]
    unknown = sorted(str(name) for name in document if name not in REQUIRED + OPTIONAL)
    if missing or unknown:
        raise ParamsError(f'the FinOps parameters: missing {missing}, unknown {unknown}')
    try:
        limits = contract.finops_limits(document['limits'])
        rates = usage.validate_rates(document['rates'])
        budget = usage.dec(document['budget_usd'], 'budget_usd')
        if budget <= 0:
            raise usage.FinopsError('budget_usd: must be positive')
        percent = usage.dec(document['hold_percent'], 'hold_percent')
        if not 0 < percent <= 100:
            raise usage.FinopsError('hold_percent: must be in (0, 100]')
        age = usage.positive_int(document['max_age_seconds'], 'max_age_seconds')
        jobs = document['planned_jobs']
        if not isinstance(jobs, list) or not jobs:
            raise usage.FinopsError('planned_jobs: missing')
        for job in jobs:
            if not isinstance(job, dict) or set(job) != {'arch', 'minutes'} or job['arch'] not in usage.ARCHS:
                raise usage.FinopsError('planned_jobs: each job is {arch, minutes} with a measured architecture')
            usage.positive_int(job['minutes'], 'planned_jobs.minutes')
        percents = document.get('alert_percents', list(usage.DEFAULT_ALERT_PERCENTS))
        usage.alerts(0, usage.ORIGIN_ESTIMATED, budget, percents)  # the same check the report applies
        consumed, observed = document.get('consumed'), document.get('observed_at')
        if consumed is not None:
            if not isinstance(consumed, dict) or set(consumed) != {'usd', 'origin'} \
                    or consumed['origin'] not in (usage.ORIGIN_ESTIMATED, usage.ORIGIN_BILLING):
                raise usage.FinopsError('consumed: {usd, origin} with an origin that is not a guess')
            usage.dec(consumed['usd'], 'consumed.usd')
            observed = usage.parse_ts(observed)
            if observed is None:
                raise usage.FinopsError('observed_at: a time with its zone is required with consumed')
        elif observed is not None:
            raise usage.FinopsError('observed_at: given without consumed')
    except (usage.FinopsError, contract.LimitsError) as error:
        raise ParamsError(f'the FinOps parameters: {error}') from error
    on_threshold, destination = document.get('on_threshold', 'report'), document['alert_destination']
    if on_threshold not in ON_THRESHOLD:
        raise ParamsError(f'on_threshold is one of {ON_THRESHOLD}')
    if destination not in DESTINATIONS:
        raise ParamsError(f'alert_destination is one of {DESTINATIONS}')
    return Params(budget_usd=document['budget_usd'], hold_percent=document['hold_percent'], rates=document['rates'],
                  max_age_seconds=age, limits=limits, planned_jobs=tuple(dict(job) for job in jobs),
                  alert_destination=destination, consumed=dict(consumed) if consumed else None, observed_at=observed,
                  alert_percents=tuple(percents), on_threshold=on_threshold)


def check(params, *, attempts, now):
    """The budget check of one dispatch: ``decision`` PASS or HOLD, with what was blocking and what was only reported.

    ``attempts`` is the number of the attempt this dispatch is for (1 for the first run of a stage); ``now`` is the
    time of the caller (seconds since the epoch). The planned concurrency is 1: the runner dispatches one step at a time.
    """
    result = preflight.evaluate(
        budget_usd=params.budget_usd, consumed=params.consumed,
        planned={'jobs': [dict(job) for job in params.planned_jobs], 'attempts': attempts, 'concurrency': 1},
        rates=params.rates, limits=params.limits, hold_percent=params.hold_percent, observed_at=params.observed_at,
        now=datetime.fromtimestamp(now, timezone.utc), max_age_seconds=params.max_age_seconds)
    reasons = list(result['reasons'])
    blocking = [reason for reason in reasons if params.on_threshold == 'hold' or reason in ALWAYS_HOLD]
    numbers = result.get('numbers', {})
    percent = numbers.get('projected_percent_of_budget')
    return {'decision': HOLD if blocking else PASS, 'mode': params.on_threshold, 'state': result['state'],
            'attempt': attempts, 'reasons': reasons, 'blocking': blocking,
            'reported': [reason for reason in reasons if reason not in blocking],
            # a percentage only: the amounts of money and the budget stay in the parameters, not in the record
            'projected_percent_of_budget': percent}


class Alerts:
    """The consumption alert: the level reached, emitted once per level to the destination of the parameters."""

    def __init__(self, params, say):
        self.params, self._say, self._emitted = params, say, set()

    def level(self):
        """The alert as the report module computes it (percent and thresholds, no amount), or None without a reading."""
        params = self.params
        if params.consumed is None:
            return None
        found = usage.alerts(params.consumed['usd'], params.consumed['origin'], params.budget_usd, params.alert_percents)
        return {'level': found['level'], 'percent_of_budget': found['percent_of_budget'],
                'thresholds': found['thresholds'], 'basis_origin': found['basis_origin'],
                'observed_at': params.observed_at.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
                'destination': params.alert_destination}

    def consider(self):
        """The alert when a level is reached that this run has not emitted yet (emitted to the destination), else None."""
        found = self.level()
        if found is None or found['level'] is None or found['level'] in self._emitted:
            return None
        self._emitted.add(found['level'])
        if self.params.alert_destination == 'log':
            # ``::error::`` at the highest level only; an annotation never fails the step and never stops the cycle
            kind = 'error' if found['level'] >= max(self.params.alert_percents) else 'warning'
            self._say(f"::{kind}::FinOps: the consumption read is at the {found['level']}% level of the budget "
                      f"({found['basis_origin']}, read at {found['observed_at']})")
        return found


def measure(listing, repository, runs):
    """The consumption of the runs of one cycle: {'complete', 'problems', 'total', 'by_workflow', 'by_unit', 'by_arch', ...}.

    ``listing(path, query, key)`` is a whole listing read to its end (``('OK', rows)`` or ``(state, reason)``); ``runs`` is a
    list of {'run_id', 'workflow', 'cycle', 'unit'}. A run whose jobs are not read is a problem, and the report is then
    incomplete: its numbers are lower bounds.
    """
    problems, listed, jobs_by_run, attribution = [], [], {}, {}
    seen = set()
    for item in runs:
        run_id = item['run_id']
        if run_id in seen:
            continue
        seen.add(run_id)
        listed.append({'id': run_id, 'name': item['workflow'], 'path': item['workflow'], 'run_attempt': 1})
        attribution[run_id] = {'cycle': item['cycle'], 'unit': item['unit']}
        state, rows = listing(f'/repos/{repository}/actions/runs/{run_id}/jobs', {'filter': 'all'}, 'jobs')
        if state == 'OK':
            jobs_by_run[run_id] = rows
        else:
            jobs_by_run[run_id] = []
            problems.append(f'JOBS_NOT_READ run={run_id}')
    records, skipped = usage.job_records(listed, jobs_by_run, attribution=attribution)
    complete = not problems and not skipped.get('incomplete') and not skipped.get('invalid')

    def rollup(key):
        groups = {}
        for record in records:
            group = groups.setdefault(key(record), {'run_ids': set(), 'jobs': 0, 'seconds': 0, 'minutes': 0})
            group['run_ids'].add(record['run_id'])
            group['jobs'] += 1
            group['seconds'] += record['seconds']
            group['minutes'] += record['minutes']
        return {name: {'runs': usage.num(len(group['run_ids']), usage.ORIGIN_MEASURED),
                       'jobs': usage.num(group['jobs'], usage.ORIGIN_MEASURED),
                       'measured_seconds': usage.num(group['seconds'], usage.ORIGIN_MEASURED),
                       'billable_minutes': usage.num(group['minutes'], usage.ORIGIN_ESTIMATED)}
                for name, group in sorted(groups.items(), key=lambda pair: str(pair[0]))}

    archs = {record['arch'] for record in records}
    return {
        'schema': SCHEMA, 'complete': complete, 'problems': problems,
        'jobs_not_counted': skipped,
        'runs_read': len(listed),
        'total': rollup(lambda record: 'total').get('total'),
        'by_workflow': rollup(lambda record: record['workflow']),
        'by_unit': rollup(lambda record: record['unit']),
        'by_arch': rollup(lambda record: record['arch']),
        'by_run': rollup(lambda record: str(record['run_id'])),
        'peak_concurrent_jobs': usage.num(usage.peak_concurrency(records), usage.ORIGIN_MEASURED),
        'architectures_not_measured': [arch for arch in usage.ARCHS if arch not in archs],
        'not_covered': [
            'a measured time is not an invoice: minutes are the per-job round-up and no rate is applied',
            'the run of the cycle that is still in progress is not counted: its job has not ended',
            'other repositories, storage, the included quota and larger runners'],
    }
