#!/usr/bin/env python3
"""FinOps: consumption report of GitHub Actions from runs and jobs already read (offline core).

The module makes no network call and edits no workflow, Billing or Settings. The source of
evidence is the Actions API of the repository (``/actions/runs`` and
``/actions/runs/{id}/jobs?filter=all``). ``collect`` receives an injected ``fetch(path, params)``
transport, so a future workflow can pass a client bound to its own token and the tests pass
canned responses. Everything else is a pure function of data already in memory.

Every number carries an origin label, because a measured time is not an invoice:

* ``MEDIDO_API_RUNS``: counts and seconds taken from job timestamps returned by the runs API.
* ``ESTIMADO``: minutes rounded up per job and cost computed with the caller's rates.
* ``COBRANCA_REAL``: figures from a billing read injected by the caller (never read here).
* ``ATRIBUIDO``: the cycle or unit of a row was attributed (explicit map or job-name pattern).
* ``NAO_ATRIBUIDO`` / ``NAO_MEDIDO``: the dimension or the architecture could not be established.

Retry, duration and concurrency limits belong to the contract of #235. This module has no
default for them: ``limits`` is a parameter and a missing or invalid one is an error.
Rates, budget, anomaly factor and baseline size have no default either.

Usage (offline): finops_usage_report.py INPUT.json PARAMS.json
"""
from collections import defaultdict
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
import json
import math
from pathlib import Path
import re
import statistics
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cycle_limits_contract as contract  # noqa: E402

ORIGIN_MEASURED = 'MEDIDO_API_RUNS'
ORIGIN_ESTIMATED = 'ESTIMADO'
ORIGIN_BILLING = 'COBRANCA_REAL'
ORIGIN_ATTRIBUTED = 'ATRIBUIDO'
ORIGIN_NOT_ATTRIBUTED = 'NAO_ATRIBUIDO'
ORIGIN_NOT_MEASURED = 'NAO_MEDIDO'

DEFAULT_ALERT_PERCENTS = (50, 75, 90)
UNATTRIBUTED = 'NAO_ATRIBUIDO'
ARCHS = ('x64', 'arm64')


class FinopsError(ValueError):
    """Invalid input; the report is not produced rather than produced from guesses."""


def num(value, origin):
    return {'value': value, 'origin': origin}


def dec(value, name):
    if isinstance(value, bool) or value is None:
        raise FinopsError(f'{name}: not a number')
    try:
        result = Decimal(str(value))
    except InvalidOperation:
        raise FinopsError(f'{name}: not a number') from None
    if not result.is_finite() or result < 0:
        raise FinopsError(f'{name}: must be finite and not negative')
    return result


def positive_int(value, name):
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise FinopsError(f'{name}: must be a positive integer')
    return value


def validate_limits(limits):
    """Limits come from the #235 contract by parameter; no key has a default here."""
    try:
        return contract.finops_limits(limits)
    except contract.LimitsError as exc:
        raise FinopsError(str(exc)) from None


def validate_rates(rates):
    if not isinstance(rates, dict) or not rates:
        raise FinopsError('rates: missing')
    out = {}
    for arch, value in rates.items():
        if arch not in ARCHS:
            raise FinopsError(f'rates: unknown architecture {arch!r}')
        out[arch] = dec(value, f'rates.{arch}')
    return out


def parse_ts(value):
    if not isinstance(value, str):
        return None
    try:
        stamp = datetime.fromisoformat(value)
    except ValueError:
        return None
    if stamp.tzinfo is None:
        return None
    return stamp.astimezone(timezone.utc)


def classify_arch(labels):
    """x64 or arm64 for hosted labels; anything else is not measured (never guessed)."""
    low = [str(item).lower() for item in labels or ()]
    if not low or 'self-hosted' in low:
        return 'unknown'
    if any(re.search(r'(^|[-_.])arm(64)?($|[-_.])', item) for item in low):
        return 'arm64'
    if any(item.startswith(('ubuntu', 'linux')) or item in ('x64', 'amd64') for item in low):
        return 'x64'
    return 'unknown'


def collect(fetch, *, repository, per_page, max_pages, created=None):
    """Read runs and the jobs of every attempt through the injected transport.

    Returns the runs, the jobs per run id and ``problems``. ``complete`` is False when the
    page cap cut the listing, when a total disagrees with what was read, or when a run came
    from another repository. A false ``complete`` makes every number a lower bound.
    """
    positive_int(per_page, 'per_page')
    positive_int(max_pages, 'max_pages')
    problems, runs, seen, total = [], [], set(), None
    for page in range(1, max_pages + 1):
        params = {'per_page': per_page, 'page': page}
        if created:
            params['created'] = created
        reply = fetch('/actions/runs', params)
        items = reply.get('workflow_runs') if isinstance(reply, dict) else None
        if not isinstance(items, list):
            problems.append(f'RUNS_RESPOSTA_INVALIDA page={page}')
            break
        total = reply.get('total_count')
        for run in items:
            full = (run.get('repository') or {}).get('full_name')
            if full is not None and full != repository:
                problems.append(f'RUN_OUTRO_REPOSITORIO run={run.get("id")}')
            elif run.get('id') in seen:
                problems.append(f'RUN_DUPLICADO run={run.get("id")}')
            else:
                seen.add(run.get('id'))
                runs.append(run)
        if len(items) < per_page:
            break
    else:
        if not isinstance(total, int) or len(runs) < total:
            problems.append('TRUNCADO_PELO_LIMITE_DE_PAGINAS')
    if isinstance(total, int) and len(runs) < total and not any(
            p.startswith(('TRUNCADO', 'RUNS_RESPOSTA')) for p in problems):
        problems.append(f'TOTAL_DIVERGENTE lidos={len(runs)} total={total}')
    jobs_by_run = {}
    for run in runs:
        jobs, ok = [], True
        for page in range(1, max_pages + 1):
            reply = fetch(f'/actions/runs/{run["id"]}/jobs',
                          {'filter': 'all', 'per_page': per_page, 'page': page})
            items = reply.get('jobs') if isinstance(reply, dict) else None
            if not isinstance(items, list):
                problems.append(f'JOBS_RESPOSTA_INVALIDA run={run["id"]}')
                ok = False
                break
            jobs.extend(items)
            if len(items) < per_page:
                break
        else:
            problems.append(f'JOBS_TRUNCADO run={run["id"]}')
        jobs_by_run[run['id']] = jobs if ok else []
    return {'runs': runs, 'jobs_by_run': jobs_by_run, 'problems': problems,
            'complete': not problems}


def job_seconds(job):
    """(seconds, state): state is ok, skipped, incomplete or invalid."""
    if job.get('status') != 'completed':
        return None, 'incomplete'
    if job.get('conclusion') == 'skipped':
        return 0, 'skipped'
    start, end = parse_ts(job.get('started_at')), parse_ts(job.get('completed_at'))
    if start is None or end is None or end < start:
        return None, 'invalid'
    return int((end - start).total_seconds()), 'ok'


def billable_minutes(seconds):
    """GitHub rounds each job up to a whole minute; this is the rule, not an invoice."""
    return math.ceil(seconds / 60)


# Standard GitHub-hosted runner labels (exact names only). A larger runner has a custom label and a
# self-hosted one says so: neither is "standard", and neither is guessed from a partial match.
STANDARD_RUNNER = re.compile(r'^(ubuntu-(latest|\d{2}\.\d{2})(-arm)?|windows-(latest|\d{4})|macos-(latest|\d{2}))$')
VISIBILITIES = ('public', 'private', 'internal')
POLICY_SOURCE = 'https://docs.github.com/en/billing/concepts/product-billing/github-actions'
POLICY_NOTE = ('standard GitHub-hosted runners are free in public repositories; larger runners are billed; '
               'a private or internal repository draws from the included compute usage')
UNAVAILABLE = 'INDISPONIVEL'
FREE_BY_POLICY = 'GRATUITO_POLITICA'
BILLABLE_ROUNDED = 'COBRAVEL_ARREDONDADO'
ORIGIN_POLICY = 'POLITICA_DOCUMENTADA'
ORIGIN_DECLARED = 'DECLARADO_PELO_CHAMADOR'


def classify_runner(labels):
    """standard_hosted, self_hosted or unclassified (a larger runner, a custom label, no label)."""
    low = [str(item).lower() for item in labels or ()]
    if not low:
        return 'unclassified'
    if 'self-hosted' in low:
        return 'self_hosted'
    if len(low) == 1 and STANDARD_RUNNER.match(low[0]):
        return 'standard_hosted'
    return 'unclassified'


def _charge_class(rec, visibility):
    """(class, code): what the minutes of one job are. Never a zero that was not established."""
    if visibility is None:
        return UNAVAILABLE, 'VISIBILIDADE_DESCONHECIDA'
    if rec['runner_kind'] != 'standard_hosted':
        return UNAVAILABLE, 'RUNNER_NAO_CLASSIFICADO'
    if visibility == 'public':
        return FREE_BY_POLICY, None
    return BILLABLE_ROUNDED, None


def billing_view(records, *, visibility=None, billing=None, complete=True):
    """Three separate concepts, each with its origin; an unknown is ``INDISPONIVEL`` with a code, never zero.

    * ``technical_seconds``: measured job time (``MEDIDO_API_RUNS``); a lower bound when ``complete`` is false.
    * ``rounded_minutes``: the per-job round-up (``ESTIMADO``), whatever the runner or the repository.
    * ``billable_minutes``: minutes that the policy of ``POLICY_SOURCE`` makes billable, by runner kind and
      repository visibility (``visibility`` is declared by the caller, never inferred). ``DETERMINADO`` only when
      every job was classified and the read is complete; ``PARCIAL`` is a lower bound; ``INDISPONIVEL`` has no value.
    * ``observed_charge``: only from an injected billing read (``COBRANCA_REAL``, with its scope). Without it the value
      is absent and the code says so: a free policy is not an observed cost of zero.
    """
    if visibility is not None and visibility not in VISIBILITIES:
        raise FinopsError(f'visibility: one of {VISIBILITIES} or absent')
    by_kind, codes = defaultdict(lambda: {'jobs': 0, 'seconds': 0, 'rounded_minutes': 0, 'billable_minutes': 0,
                                           'unavailable_jobs': 0}), set()
    determined = unavailable_minutes = unavailable_jobs = 0
    for rec in records:
        cls, code = _charge_class(rec, visibility)
        row = by_kind[rec['runner_kind']]
        row['jobs'] += 1
        row['seconds'] += rec['seconds']
        row['rounded_minutes'] += rec['minutes']
        if cls == UNAVAILABLE:
            row['unavailable_jobs'] += 1
            unavailable_jobs += 1
            unavailable_minutes += rec['minutes']
            codes.add(code)
        elif cls == BILLABLE_ROUNDED:
            row['billable_minutes'] += rec['minutes']
            determined += rec['minutes']
    if not records and not complete:
        status, value, codes = UNAVAILABLE, None, {'SEM_JOB_LIDO'}
    elif records and unavailable_jobs == len(records):
        status, value = UNAVAILABLE, None
    elif unavailable_jobs or not complete:
        status, value = 'PARCIAL', determined
        if not complete:
            codes.add('MEDICAO_INCOMPLETA')
    else:
        status, value = 'DETERMINADO', determined
    if billing is not None:
        if not isinstance(billing, dict) or not billing.get('scope'):
            raise FinopsError('billing: scope is required')
        observed = {'status': 'OBSERVADO', 'value': str(dec(billing.get('gross_usd'), 'billing.gross_usd')),
                    'origin': ORIGIN_BILLING, 'scope': billing['scope']}
    else:
        observed = {'status': UNAVAILABLE, 'value': None, 'code': 'CUSTO_OBSERVADO_AUSENTE'}
    return {
        'schema': 1,
        'repository_visibility': ({'value': visibility, 'origin': ORIGIN_DECLARED} if visibility
                                  else {'status': UNAVAILABLE, 'value': None, 'code': 'VISIBILIDADE_DESCONHECIDA'}),
        'technical_seconds': {'value': sum(r['seconds'] for r in records), 'origin': ORIGIN_MEASURED,
                              'partial': not complete},
        'rounded_minutes': num(sum(r['minutes'] for r in records), ORIGIN_ESTIMATED),
        'billable_minutes': {'status': status, 'value': value,
                             'origin': ORIGIN_POLICY if visibility else None, 'codes': sorted(codes),
                             'unavailable_rounded_minutes': unavailable_minutes},
        'observed_charge': observed,
        'by_runner_kind': {kind: dict(row) for kind, row in sorted(by_kind.items())},
        'policy': {'source': POLICY_SOURCE, 'note': POLICY_NOTE}}


def _attribution(run, job, attribution, unit_pattern):
    explicit = (attribution or {}).get(run['id']) or {}
    cycle = explicit.get('cycle')
    unit = explicit.get('unit')
    if unit is None and unit_pattern is not None:
        match = re.search(unit_pattern, str(job.get('name', '')))
        if match and 'unit' in match.groupdict():
            unit = match.group('unit')
    return (cycle or UNATTRIBUTED), (unit or UNATTRIBUTED)


def job_records(runs, jobs_by_run, *, attribution=None, unit_pattern=None):
    records, skipped = [], defaultdict(list)
    for run in runs:
        for job in jobs_by_run.get(run['id'], ()):
            seconds, state = job_seconds(job)
            if state in ('incomplete', 'invalid'):
                skipped[state].append(job.get('id'))
                continue
            cycle, unit = _attribution(run, job, attribution, unit_pattern)
            records.append({
                'run_id': run['id'], 'job_id': job.get('id'),
                'workflow': run.get('name') or run.get('path') or UNATTRIBUTED,
                'cycle': cycle, 'unit': unit, 'seconds': seconds,
                'minutes': billable_minutes(seconds),
                'arch': classify_arch(job.get('labels')),
                'runner_kind': classify_runner(job.get('labels')),
                'run_attempt': job.get('run_attempt', run.get('run_attempt', 1)),
                'start': parse_ts(job.get('started_at')),
                'end': parse_ts(job.get('completed_at')),
                'name': job.get('name')})
    return records, {key: sorted(value, key=str) for key, value in skipped.items()}


def _cost(minutes_by_arch, rates):
    total, unmeasured = Decimal(0), 0
    for arch, minutes in minutes_by_arch.items():
        if arch in rates:
            total += rates[arch] * minutes
        else:
            unmeasured += minutes
    return total, unmeasured


def _rollup(records, key, rates):
    groups = defaultdict(list)
    for rec in records:
        groups[key(rec)].append(rec)
    out = {}
    for name, items in sorted(groups.items(), key=lambda kv: str(kv[0])):
        by_arch = defaultdict(int)
        for rec in items:
            by_arch[rec['arch']] += rec['minutes']
        cost, unmeasured = _cost(by_arch, rates)
        out[name] = {
            'runs': num(len({r['run_id'] for r in items}), ORIGIN_MEASURED),
            'jobs': num(len(items), ORIGIN_MEASURED),
            'measured_seconds': num(sum(r['seconds'] for r in items), ORIGIN_MEASURED),
            'billable_minutes': num(sum(by_arch.values()), ORIGIN_ESTIMATED),
            'cost_usd': num(str(cost), ORIGIN_ESTIMATED),
            'minutes_without_rate': num(unmeasured, ORIGIN_NOT_MEASURED)}
    return out


def alerts(consumed_usd, origin, budget_usd, percents=DEFAULT_ALERT_PERCENTS):
    budget = dec(budget_usd, 'budget_usd')
    if budget <= 0:
        raise FinopsError('budget_usd: must be positive')
    if (not percents or any(isinstance(p, bool) or not isinstance(p, (int, float))
                            or not 0 < p <= 100 for p in percents)):
        raise FinopsError('percents: each value must be in (0, 100]')
    used = dec(consumed_usd, 'consumed_usd')
    percent = used / budget * 100
    reached = [p for p in sorted(set(percents)) if percent >= Decimal(str(p))]
    return {'basis_origin': origin, 'consumed_usd': num(str(used), origin),
            'budget_usd': str(budget), 'percent_of_budget': num(str(percent), origin),
            'thresholds': [{'percent': p, 'reached': p in reached}
                           for p in sorted(set(percents))],
            'level': reached[-1] if reached else None}


def peak_concurrency(records):
    """Highest number of jobs running at once; an end is processed before a start at the
    same instant, so back-to-back jobs do not count as concurrent."""
    events = []
    for rec in records:
        if rec['start'] is not None and rec['end'] is not None and rec['seconds'] > 0:
            events += [(rec['start'], 1), (rec['end'], -1)]
    events.sort(key=lambda e: (e[0], e[1]))
    peak = current = 0
    for _, delta in events:
        current += delta
        peak = max(peak, current)
    return peak


def anomalies(runs, records, *, factor, min_baseline_runs, limits=None):
    """Runs far above the median of the other runs of the same workflow, plus any run, job
    or overlap above the #235 limits when ``limits`` is given. Nothing here has a default."""
    factor = dec(factor, 'factor')
    if factor <= 0:
        raise FinopsError('factor: must be positive')
    positive_int(min_baseline_runs, 'min_baseline_runs')
    limits = validate_limits(limits) if limits is not None else None
    per_run = defaultdict(int)
    for rec in records:
        per_run[rec['run_id']] += rec['minutes']
    by_workflow = defaultdict(list)
    for run in runs:
        by_workflow[run.get('name') or run.get('path') or UNATTRIBUTED].append(run['id'])
    found = []
    for workflow, ids in by_workflow.items():
        for run_id in ids:
            base = [per_run.get(i, 0) for i in ids if i != run_id]
            if len(base) < min_baseline_runs:
                continue
            median = statistics.median(base)
            if median > 0 and per_run.get(run_id, 0) > factor * Decimal(str(median)):
                found.append({'kind': 'MINUTOS_ACIMA_DA_MEDIANA', 'workflow': workflow,
                              'run_id': run_id, 'minutes': num(per_run[run_id], ORIGIN_ESTIMATED),
                              'baseline_median': num(median, ORIGIN_ESTIMATED)})
    if limits is not None:
        for run in runs:
            if run.get('run_attempt', 1) > limits['max_attempts']:
                found.append({'kind': 'TENTATIVAS_ACIMA_DO_LIMITE', 'run_id': run['id'],
                              'attempts': num(run['run_attempt'], ORIGIN_MEASURED)})
        for rec in records:
            if rec['seconds'] > limits['max_duration_seconds']:
                found.append({'kind': 'DURACAO_ACIMA_DO_LIMITE', 'run_id': rec['run_id'],
                              'job_id': rec['job_id'],
                              'seconds': num(rec['seconds'], ORIGIN_MEASURED)})
        peak = peak_concurrency(records)
        if peak > limits['max_concurrent_jobs']:
            found.append({'kind': 'CONCORRENCIA_ACIMA_DO_LIMITE',
                          'peak': num(peak, ORIGIN_MEASURED)})
    return found


def redundancy_candidates(runs, records):
    """Candidates only: the same workflow, commit and event, seen again after a success, or a
    cancelled run that still consumed minutes. A run that failed before the success is a
    retry and is listed with ``counts_as_redundant`` false."""
    per_run = defaultdict(int)
    for rec in records:
        per_run[rec['run_id']] += rec['minutes']
    groups = defaultdict(list)
    for run in runs:
        if run.get('status') == 'completed':
            groups[(run.get('name'), run.get('head_sha'), run.get('event'))].append(run)
    out = []
    for key, items in groups.items():
        items.sort(key=lambda r: (str(r.get('created_at')), r['id']))
        first_success = next((r['id'] for r in items if r.get('conclusion') == 'success'), None)
        for run in items:
            minutes = per_run.get(run['id'], 0)
            if run.get('conclusion') == 'success' and run['id'] != first_success:
                kind, counts = 'SUCESSO_DUPLICADO', True
            elif run.get('conclusion') == 'cancelled' and minutes > 0:
                kind, counts = 'CANCELADA_COM_CONSUMO', True
            elif (run.get('conclusion') == 'failure' and first_success is not None
                  and str(run.get('created_at')) < str(
                      next(r for r in items if r['id'] == first_success).get('created_at'))):
                kind, counts = 'RETRY_ANTES_DO_SUCESSO', False
            else:
                continue
            out.append({'kind': kind, 'run_id': run['id'], 'workflow': key[0],
                        'head_sha': key[1], 'event': key[2], 'counts_as_redundant': counts,
                        'billable_minutes': num(minutes, ORIGIN_ESTIMATED)})
    return sorted(out, key=lambda e: e['run_id'])


def build_report(runs, jobs_by_run, *, rates, budget_usd, alert_percents=DEFAULT_ALERT_PERCENTS,
                 attribution=None, unit_pattern=None, billing=None, limits=None,
                 anomaly_factor, min_baseline_runs, complete=True, problems=(), visibility=None):
    """One report from data already read. ``billing`` is optional and, when given, is the
    basis of the alerts (COBRANCA_REAL) with its own scope; otherwise the basis is the
    estimate for this repository alone. ``visibility`` (public, private or internal) is declared by the caller and
    drives only ``billing_concepts``; the other numbers do not change with it."""
    rates = validate_rates(rates)
    records, skipped = job_records(runs, jobs_by_run, attribution=attribution,
                                   unit_pattern=unit_pattern)
    by_arch = defaultdict(int)
    for rec in records:
        by_arch[rec['arch']] += rec['minutes']
    cost, _ = _cost(by_arch, rates)
    total = _rollup(records, lambda r: 'total', rates).get('total', {})
    if billing is not None:
        if not isinstance(billing, dict) or not billing.get('scope'):
            raise FinopsError('billing: scope is required')
        basis, origin = dec(billing.get('gross_usd'), 'billing.gross_usd'), ORIGIN_BILLING
        reconciliation = {'billing_scope': billing['scope'],
                          'billing_gross_usd': num(str(basis), ORIGIN_BILLING),
                          'estimate_usd': num(str(cost), ORIGIN_ESTIMATED)}
    else:
        basis, origin, reconciliation = cost, ORIGIN_ESTIMATED, None
    archs = {a: _rollup([r for r in records if r['arch'] == a], lambda r: a, rates).get(a)
             for a in ARCHS}
    archs = {a: v for a, v in archs.items() if v is not None}
    not_measured = [a for a in ARCHS if a not in archs]
    is_complete = bool(complete) and not skipped.get('incomplete') and not skipped.get('invalid')
    return {
        'schema_version': 1,
        'complete': is_complete,
        'billing_concepts': billing_view(records, visibility=visibility, billing=billing, complete=is_complete),
        'problems': list(problems),
        'jobs_not_counted': skipped,
        'total': total,
        'by_workflow': _rollup(records, lambda r: r['workflow'], rates),
        'by_cycle': _rollup(records, lambda r: r['cycle'], rates),
        'by_unit': _rollup(records, lambda r: r['unit'], rates),
        'by_arch': _rollup(records, lambda r: r['arch'], rates),
        'by_workflow_cycle_unit': {
            ' | '.join(k): v for k, v in _rollup(
                records, lambda r: (r['workflow'], r['cycle'], r['unit']), rates).items()},
        'dimension_origin': {'cycle_unit': ORIGIN_ATTRIBUTED, 'unmatched': ORIGIN_NOT_ATTRIBUTED},
        'architectures_not_measured': [num(a, ORIGIN_NOT_MEASURED) for a in not_measured],
        'alerts': alerts(basis, origin, budget_usd, alert_percents),
        'reconciliation': reconciliation,
        'anomalies': anomalies(runs, records, factor=anomaly_factor,
                               min_baseline_runs=min_baseline_runs, limits=limits),
        'redundancy_candidates': redundancy_candidates(runs, records),
        'coverage_notes': [
            'only this repository and only the runs read; other repositories, storage and '
            'the included quota are not covered',
            'minutes are rounded up per job; multipliers of other systems and larger runners '
            'are not applied']}


def main(argv):
    if len(argv) != 3:
        print('usage: finops_usage_report.py INPUT.json PARAMS.json', file=sys.stderr)
        return 2
    try:
        data = json.loads(Path(argv[1]).read_text(encoding='utf-8'))
        params = json.loads(Path(argv[2]).read_text(encoding='utf-8'))
        jobs = {int(k): v for k, v in data['jobs_by_run'].items()}
        params['attribution'] = {int(k): v for k, v in (params.get('attribution') or {}).items()}
        report = build_report(data['runs'], jobs, complete=data.get('complete', False),
                              problems=data.get('problems', ()), **params)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f'finops_usage_report: {exc}', file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True, indent=2))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
