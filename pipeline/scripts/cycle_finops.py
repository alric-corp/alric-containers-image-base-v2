"""FinOps of the cycle (#238, #179): what a cycle consumed, the budget check before a dispatch, and the alert.

The cycle runner calls this module; nothing here calls a service, reads a clock or prints on its own. It does not
replace ``finops_usage_report`` and ``finops_budget_preflight`` (#244, #247): it hands them the data the runner has and
turns their answers into what the runner records and decides. Owner decision D60 section 8 (#36): the first destinations
of the alert are the cycle record and the annotations of the Actions run (and the daily summary of #220 reads the record);
the default policy is to report; a necessary update is never held because of a financial estimate; the technical limits
and the mandatory gates stay; no ``budget_usd`` and no rate is invented here; no permission, integration or credential is
created.

* ``measure``: the consumption of the runs of one cycle, from the jobs of each run (``GET .../runs/{id}/jobs?filter=all``,
  which includes the earlier attempts). Seconds are measured from the timestamps of the jobs (``MEDIDO_API_RUNS``);
  minutes are the per-job round-up of the report module (``ESTIMADO``: a measured time is not an invoice, and no
  rate is applied here, so no amount of money is produced). A job that has not ended, a run whose jobs were not read and
  the run in progress that measures (its job has not ended, so it is always left out) make the report ``complete: false``:
  every number is then a lower bound.
* ``check``: the check before each dispatch. The TECHNICAL part is always made: the attempts of the stage, the planned
  duration (when ``planned_jobs`` is given) and the concurrency against the limits of #235. It needs no money. The FINANCIAL part
  exists only when the parameters carry the whole block (``budget_usd``, ``hold_percent``, ``rates``, ``max_age_seconds`` and
  ``planned_jobs``, all of them, never part of them): without it there is no financial estimate and nothing can be held for
  money. With it, ``finops_budget_preflight.evaluate`` is run. Only the reasons in ``TECHNICAL_HOLD`` and the cap read from a real
  billing (``TETO_ATINGIDO`` with a ``COBRANCA_REAL`` reading: the platform stops starting jobs, so what happens next is not
  known) stop the dispatch. Every other reason (the threshold, a reading that is missing, old or from the future, a cap read
  from an estimate) is reported, unless ``on_threshold: hold`` says otherwise: that is a decision of the Owner, off by default,
  and it is the only way the criterion "the check blocks above the threshold" of #238 holds. A HOLD here is the end of the
  dispatch, never a bypass: no gate, scan or test is skipped or lowered by this module, and there is no parameter that turns
  a refusal of another gate into a pass.
* ``Alerts``: the levels (50, 75, 90 by default) of the consumption read, each emitted once per cycle and not once per run:
  the levels that earlier runs of the cycle emitted come from their record. The destinations are ``record`` (the alert is
  in the cycle record, ``finops.alert``, a stable shape for the daily summary) and ``log`` (the default: also an annotation of
  the run, ``::notice::`` at the first level and ``::warning::`` above it). No amount of money is emitted.

What it does not cover: the consumption of the month of the organisation is an input (``consumed``), because the read
of it needs a permission of the organisation that the runner does not have and Billing is not changed; without it, or
without the budget, the measurement of the cycle is still made and the alert is not computed. Other repositories,
storage, the included quota and larger runners are not covered, as in the report module.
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
DEFAULT_DESTINATION = 'log'
# The technical reasons that always stop a dispatch: a limit of #235 that is exceeded (attempts, duration, concurrency)
# and an input that is not valid. None of them needs money.
TECHNICAL_HOLD = frozenset({'ENTRADA_INVALIDA', 'TENTATIVAS_ACIMA_DO_LIMITE', 'DURACAO_ACIMA_DO_LIMITE',
                            'CONCORRENCIA_ACIMA_DO_LIMITE'})
CAP = 'TETO_ATINGIDO'
REQUIRED = ('limits',)
FINANCIAL = ('budget_usd', 'hold_percent', 'rates', 'max_age_seconds')   # the block: all of it or none of it
OPTIONAL = ('planned_jobs', 'alert_destination', 'consumed', 'observed_at', 'alert_percents', 'on_threshold')
MAX_PREFLIGHTS_KEPT = 30
ALERT_SCHEMA = 1


class ParamsError(ValueError):
    """The parameters are not usable. The runner refuses to start (nothing is dispatched)."""


@dataclass(frozen=True)
class Params:
    limits: dict
    planned_jobs: tuple              # may be empty: then the planned duration is not checked
    alert_destination: str
    on_threshold: str
    financial: bool                  # the whole block is there; False means no financial estimate at all
    budget_usd: object = None
    hold_percent: object = None
    rates: dict | None = None
    max_age_seconds: int | None = None
    consumed: dict | None = None
    observed_at: datetime | None = None
    alert_percents: tuple = tuple(usage.DEFAULT_ALERT_PERCENTS)


def load_params(text):
    """The parameters of a document (JSON text), or ``ParamsError``. No amount of money has a default: without the
    financial block there is no estimate, and the technical limits are all that is checked."""
    try:
        document = json.loads(text)
    except (TypeError, ValueError) as error:
        raise ParamsError('the FinOps parameters are not JSON') from error
    if not isinstance(document, dict):
        raise ParamsError('the FinOps parameters are not a JSON object')
    allowed = REQUIRED + FINANCIAL + OPTIONAL
    missing = [name for name in REQUIRED if name not in document]
    unknown = sorted(str(name) for name in document if name not in allowed)
    if missing or unknown:
        raise ParamsError(f'the FinOps parameters: missing {missing}, unknown {unknown}')
    present = [name for name in FINANCIAL if name in document]
    financial = len(present) == len(FINANCIAL)
    if present and not financial:
        raise ParamsError(f'the financial block is all of {list(FINANCIAL)} or none of it: only {present} given')
    if not financial and any(name in document for name in ('consumed', 'observed_at', 'alert_percents')):
        raise ParamsError('consumed, observed_at and alert_percents need the financial block')
    if financial and 'planned_jobs' not in document:
        raise ParamsError('the financial block needs planned_jobs')
    try:
        limits = contract.finops_limits(document['limits'])
        rates = usage.validate_rates(document['rates']) if financial else None
        budget = percent = age = None
        if financial:
            budget = usage.dec(document['budget_usd'], 'budget_usd')
            if budget <= 0:
                raise usage.FinopsError('budget_usd: must be positive')
            percent = usage.dec(document['hold_percent'], 'hold_percent')
            if not 0 < percent <= 100:
                raise usage.FinopsError('hold_percent: must be in (0, 100]')
            age = usage.positive_int(document['max_age_seconds'], 'max_age_seconds')
        jobs = document.get('planned_jobs', [])
        if not isinstance(jobs, list) or ('planned_jobs' in document and not jobs):
            raise usage.FinopsError('planned_jobs: a list of jobs')
        for job in jobs:
            if not isinstance(job, dict) or set(job) != {'arch', 'minutes'} or job['arch'] not in usage.ARCHS:
                raise usage.FinopsError('planned_jobs: each job is {arch, minutes} with a measured architecture')
            usage.positive_int(job['minutes'], 'planned_jobs.minutes')
            if financial and job['arch'] not in rates:
                raise usage.FinopsError(f"planned_jobs: no rate for the architecture {job['arch']}")
        percents = document.get('alert_percents', list(usage.DEFAULT_ALERT_PERCENTS))
        consumed, observed = document.get('consumed'), document.get('observed_at')
        if financial:
            usage.alerts(0, usage.ORIGIN_ESTIMATED, budget, percents)  # the same check the report applies
            if consumed is not None:
                if not isinstance(consumed, dict) or set(consumed) != {'usd', 'origin'} \
                        or consumed['origin'] not in (usage.ORIGIN_ESTIMATED, usage.ORIGIN_BILLING):
                    raise usage.FinopsError('consumed: {usd, origin} with an origin that is not a guess')
                usage.dec(consumed['usd'], 'consumed.usd')
                observed = usage.parse_ts(observed)
                if observed is None:
                    raise usage.FinopsError('observed_at: a time with its zone is required with consumed')
                usage.alerts(consumed['usd'], consumed['origin'], budget, percents)   # an amount the arithmetic cannot take
            elif observed is not None:
                raise usage.FinopsError('observed_at: given without consumed')
    except ArithmeticError as error:
        raise ParamsError(f'the FinOps parameters: a number the arithmetic cannot take ({type(error).__name__})') from error
    except (usage.FinopsError, contract.LimitsError) as error:
        raise ParamsError(f'the FinOps parameters: {error}') from error
    on_threshold = document.get('on_threshold', 'report')
    destination = document.get('alert_destination', DEFAULT_DESTINATION)
    if on_threshold not in ON_THRESHOLD:
        raise ParamsError(f'on_threshold is one of {ON_THRESHOLD}')
    if destination not in DESTINATIONS:
        raise ParamsError(f'alert_destination is one of {DESTINATIONS}')
    return Params(limits=limits, planned_jobs=tuple(dict(job) for job in jobs), alert_destination=destination,
                  on_threshold=on_threshold, financial=financial,
                  budget_usd=document.get('budget_usd'), hold_percent=document.get('hold_percent'),
                  rates=document.get('rates'), max_age_seconds=age, consumed=dict(consumed) if consumed else None,
                  observed_at=observed if consumed else None, alert_percents=tuple(percents))


def _technical(params, attempts):
    """The reasons of the limits of #235 against this dispatch, with no money: attempts, planned duration, concurrency."""
    reasons = []
    if attempts > params.limits['max_attempts']:
        reasons.append('TENTATIVAS_ACIMA_DO_LIMITE')
    if params.planned_jobs and contract.minutes_to_seconds(
            max(job['minutes'] for job in params.planned_jobs)) > params.limits['max_duration_seconds']:
        reasons.append('DURACAO_ACIMA_DO_LIMITE')
    if 1 > params.limits['max_concurrent_jobs']:   # the runner dispatches one step at a time
        reasons.append('CONCORRENCIA_ACIMA_DO_LIMITE')
    return reasons


def check(params, *, attempts, now):
    """The budget check of one dispatch: ``decision`` PASS or HOLD, with what was blocking and what was only reported.

    ``attempts`` is the number of the attempt this dispatch is for (1 for the first run of a stage); ``now`` is the
    time of the caller (seconds since the epoch). The planned concurrency is 1: the runner dispatches one step at a time.
    """
    state, percent, detail = 'KNOWN', None, None
    try:
        reasons = _technical(params, attempts)
    except (KeyError, TypeError, ValueError) as error:   # a plan that cannot be read is invalid input, not a crash
        reasons, detail = ['ENTRADA_INVALIDA'], f'planned_jobs: {type(error).__name__}'
    if params.financial:
        try:
            result = preflight.evaluate(
                budget_usd=params.budget_usd, consumed=params.consumed,
                planned={'jobs': [dict(job) for job in params.planned_jobs], 'attempts': attempts, 'concurrency': 1},
                rates=params.rates, limits=params.limits, hold_percent=params.hold_percent,
                observed_at=params.observed_at, now=datetime.fromtimestamp(now, timezone.utc),
                max_age_seconds=params.max_age_seconds)
        except ArithmeticError as error:   # an amount the arithmetic cannot take is invalid input, not a crash
            result = {'reasons': ['ENTRADA_INVALIDA'], 'state': 'UNKNOWN', 'numbers': {},
                      'detail': f'arithmetic: {type(error).__name__}'}
        reasons += [reason for reason in result['reasons'] if reason not in reasons]
        state, detail = result['state'], result.get('detail') or detail
        percent = result.get('numbers', {}).get('projected_percent_of_budget')
    real_cap = bool(params.consumed) and params.consumed['origin'] == usage.ORIGIN_BILLING

    def stops(reason):
        return params.on_threshold == 'hold' or reason in TECHNICAL_HOLD or (reason == CAP and real_cap)

    blocking = [reason for reason in reasons if stops(reason)]
    return {'decision': HOLD if blocking else PASS, 'mode': params.on_threshold, 'state': state,
            'financial': params.financial, 'attempt': attempts, 'reasons': reasons, 'blocking': blocking,
            'reported': [reason for reason in reasons if reason not in blocking], 'detail': detail,
            # a percentage only: the amounts of money and the budget stay in the parameters, not in the record
            'projected_percent_of_budget': percent}


def alert_status(params):
    """Why ``finops.alert`` can be ``None``, with a code. A missing financial input is "no data", never "no alert":
    ``DISPONIVEL`` means the level can be computed (``None`` level is then a real "below the first threshold")."""
    if params is None:
        return {'state': 'INDISPONIVEL', 'code': 'PARAMETROS_AUSENTES'}
    if not params.financial:
        return {'state': 'INDISPONIVEL', 'code': 'BLOCO_FINANCEIRO_AUSENTE'}
    if params.consumed is None:
        return {'state': 'INDISPONIVEL', 'code': 'LEITURA_DE_CONSUMO_AUSENTE'}
    return {'state': 'DISPONIVEL', 'code': None}


class Alerts:
    """The consumption alert: the level reached, emitted once per level for the whole cycle to the declared destination.

    ``emitted`` are the levels that the earlier runs of the cycle already emitted (read from their record by the caller),
    so a resume does not say it again.
    """

    def __init__(self, params, say, emitted=()):
        self.params, self._say, self._emitted = params, say, {level for level in emitted if isinstance(level, int)}

    def seed(self, levels):
        """Add the levels an earlier run of the cycle emitted (only integers are taken)."""
        self._emitted |= {level for level in levels if isinstance(level, int) and not isinstance(level, bool)}

    def level(self):
        """The alert as it goes in the record (the shape the daily summary reads) or None without a reading of the consumption.

        ``{"schema", "level", "percent_of_budget", "thresholds", "basis_origin", "observed_at", "destination", "emitted_levels"}``;
        ``level`` is the highest threshold reached or None. No amount of money.
        """
        params = self.params
        if not params.financial or params.consumed is None:
            return None
        found = usage.alerts(params.consumed['usd'], params.consumed['origin'], params.budget_usd, params.alert_percents)
        return {'schema': ALERT_SCHEMA, 'level': found['level'], 'percent_of_budget': found['percent_of_budget'],
                'thresholds': found['thresholds'], 'basis_origin': found['basis_origin'],
                'observed_at': params.observed_at.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
                'destination': params.alert_destination, 'emitted_levels': sorted(self._emitted)}

    def consider(self):
        """The alert when a level is reached that no run of the cycle emitted yet (emitted to the destination), else None."""
        found = self.level()
        if found is None or found['level'] is None or found['level'] in self._emitted:
            return None
        self._emitted.add(found['level'])
        found['emitted_levels'] = sorted(self._emitted)
        if self.params.alert_destination == 'log':
            # an annotation never fails the step and never stops the cycle: ``::notice::`` at the first level
            kind = 'notice' if found['level'] <= min(self.params.alert_percents) else 'warning'
            self._say(f"::{kind}::FinOps: the consumption read is at the {found['level']}% level of the budget "
                      f"({found['basis_origin']}, read at {found['observed_at']})")
        return found


def measure(listing, repository, runs, in_progress=(), visibility=None, billing=None):
    """The consumption of the runs of one cycle: {'complete', 'problems', 'total', 'by_workflow', 'by_unit', 'by_arch', ...}.

    ``listing(path, query, key)`` is a whole listing read to its end (``('OK', rows)`` or ``(state, reason)``); ``runs`` is a
    list of {'run_id', 'workflow', 'cycle', 'unit'}. A run whose jobs are not read is a problem, and the report is then
    incomplete: its numbers are lower bounds. ``in_progress`` are the runs that are running now and that this measurement
    leaves out (the run of the runner itself: its job has not ended); each one is named in ``problems`` and the report
    cannot say ``complete``.

    ``billing_concepts`` (added, the other keys are unchanged) keeps three concepts apart: the measured technical time, the
    billable minutes by the documented policy (needs ``visibility``, declared by the caller) and the observed cost (needs an
    injected ``billing`` read). A missing input is ``INDISPONIVEL`` with a code, never zero. No rate is applied.
    """
    problems, listed, jobs_by_run, attribution = [f'RUN_IN_PROGRESS_NOT_COUNTED run={run_id}' for run_id in in_progress], [], {}, {}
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
        'billing_concepts': usage.billing_view(records, visibility=visibility, billing=billing, complete=complete),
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
            'a run that is still in progress is not counted: its job has not ended',
            'other repositories, storage, the included quota and larger runners'],
    }
