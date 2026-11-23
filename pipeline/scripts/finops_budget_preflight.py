#!/usr/bin/env python3
"""FinOps budget preflight: PASS or HOLD before a planned operation, never a bypass.

Pure function over data already read (no network, no clock of its own: ``now`` is injected).
It never overrides a gate: HOLD is a decision to wait for a person, and there is no
parameter that turns a HOLD into a PASS. Every input problem is a HOLD with a reason, so the
gate fails closed instead of raising and being skipped.

``state`` says what the decision rests on:

* ``KNOWN``: the consumption was read, is recent, and the cap is not reached.
* ``UNKNOWN``: the consumption is missing, unreadable, stale, from the future, or the cap was
  reached. At the cap the platform stops starting jobs, so a reading taken then cannot be
  trusted as complete; that is UNKNOWN, not a measured value.

Retry, duration and concurrency limits belong to the contract of #235 and arrive by
parameter (``limits``), with no default here, under the canonical names of ``cycle_limits_contract``
(``max_duration_seconds`` in seconds, ``max_concurrent_jobs``). Rates, the hold percent and the maximum age of
the reading also have no default. Each number returned keeps its origin label, as in
``finops_usage_report``.
"""
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cycle_limits_contract as contract  # noqa: E402
import finops_usage_report as usage  # noqa: E402

PASS = 'PASS'
HOLD = 'HOLD'
KNOWN = 'KNOWN'
UNKNOWN = 'UNKNOWN'
_ORIGINS = (usage.ORIGIN_ESTIMATED, usage.ORIGIN_BILLING)


def _planned(planned, rates, limits):
    """Validate the plan and return (minutes per architecture, attempts, concurrency, longest)."""
    if not isinstance(planned, dict) or not isinstance(planned.get('jobs'), list) \
            or not planned['jobs']:
        raise usage.FinopsError('planned: jobs missing')
    attempts = usage.positive_int(planned.get('attempts'), 'planned.attempts')
    concurrency = usage.positive_int(planned.get('concurrency'), 'planned.concurrency')
    minutes, longest = {}, 0
    for job in planned['jobs']:
        arch = job.get('arch') if isinstance(job, dict) else None
        if arch not in usage.ARCHS:
            raise usage.FinopsError('planned: architecture not measured')
        amount = usage.positive_int(job.get('minutes'), 'planned.minutes')
        minutes[arch] = minutes.get(arch, 0) + amount
        longest = max(longest, amount)
    return minutes, attempts, concurrency, longest


def evaluate(*, budget_usd, consumed, planned, rates, limits, hold_percent,
             observed_at, now, max_age_seconds):
    """Return {'decision': PASS|HOLD, 'state': KNOWN|UNKNOWN, 'reasons': [...], 'numbers': {...}}.

    ``consumed`` is {'usd': value, 'origin': ESTIMADO|COBRANCA_REAL}. The projection is the
    planned minutes times the attempts times the rate, an ESTIMADO number. HOLD when the
    projected consumption is strictly above ``hold_percent`` of the budget.
    """
    reasons, state, numbers = [], KNOWN, {}

    def hold(code, unknown=False):
        nonlocal state
        reasons.append(code)
        if unknown:
            state = UNKNOWN

    try:
        budget = usage.dec(budget_usd, 'budget_usd')
        if budget <= 0:
            raise usage.FinopsError('budget_usd: must be positive')
        percent = usage.dec(hold_percent, 'hold_percent')
        if not 0 < percent <= 100:
            raise usage.FinopsError('hold_percent: must be in (0, 100]')
        age_limit = usage.positive_int(max_age_seconds, 'max_age_seconds')
        rates = usage.validate_rates(rates)
        limits = usage.validate_limits(limits)
        minutes, attempts, concurrency, longest = _planned(planned, rates, limits)
    except usage.FinopsError as exc:
        return {'decision': HOLD, 'state': UNKNOWN, 'reasons': ['ENTRADA_INVALIDA'],
                'detail': str(exc), 'numbers': {}}
    if any(arch not in rates for arch in minutes):
        hold('ARQUITETURA_SEM_TARIFA', unknown=True)
    if attempts > limits['max_attempts']:
        hold('TENTATIVAS_ACIMA_DO_LIMITE')
    if contract.minutes_to_seconds(longest) > limits['max_duration_seconds']:
        hold('DURACAO_ACIMA_DO_LIMITE')
    if concurrency > limits['max_concurrent_jobs']:
        hold('CONCORRENCIA_ACIMA_DO_LIMITE')
    used = None
    try:
        if not isinstance(consumed, dict) or consumed.get('origin') not in _ORIGINS:
            raise usage.FinopsError('consumed: missing or origin not allowed')
        used = usage.dec(consumed.get('usd'), 'consumed.usd')
    except usage.FinopsError:
        hold('CONSUMO_AUSENTE_OU_ILEGIVEL', unknown=True)
    if not (isinstance(observed_at, datetime) and isinstance(now, datetime)
            and observed_at.tzinfo is not None and now.tzinfo is not None):
        hold('LEITURA_SEM_HORARIO', unknown=True)
    else:
        age = (now.astimezone(timezone.utc) - observed_at.astimezone(timezone.utc)).total_seconds()
        if age < 0:
            hold('LEITURA_NO_FUTURO', unknown=True)
        elif age > age_limit:
            hold('LEITURA_VELHA', unknown=True)
    if used is not None:
        numbers['consumed_usd'] = usage.num(str(used), consumed['origin'])
        if used >= budget:
            hold('TETO_ATINGIDO', unknown=True)
    if 'ARQUITETURA_SEM_TARIFA' not in reasons:
        projected = sum((rates[arch] * m for arch, m in minutes.items()), Decimal(0)) * attempts
        numbers['projected_usd'] = usage.num(str(projected), usage.ORIGIN_ESTIMATED)
        if used is not None:
            after = (used + projected) / budget * 100
            numbers['projected_percent_of_budget'] = usage.num(
                str(after), usage.ORIGIN_ESTIMATED)
            if after > percent:
                hold('ACIMA_DO_LIMIAR')
    return {'decision': HOLD if reasons else PASS, 'state': state, 'reasons': reasons,
            'numbers': numbers}
