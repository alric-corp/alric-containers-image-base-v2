"""Canonical names, validation and unit conversions of the shared limits (#235 and #238, D54 §7).

Pure functions, no I/O, no clock. Three names exist and each has one meaning and one unit:

  max_duration_seconds   seconds, an integer in [1, MAX_DURATION_CEILING] (#235 owns the ceiling)
  max_concurrent_jobs    jobs running at the same time (#238: peak of overlapping jobs)
  max_active_units       units being processed at the same time (#235: ``plan_units``)

``max_concurrency`` is not accepted anywhere: it meant units in #235 and jobs in #238, so a value
under that name cannot be placed. ``max_job_duration_minutes`` (#238, minutes) is accepted only by
``from_finops_minutes``, the one declared input adapter, which converts it with ``minutes_to_seconds``.
A value is never read as the other unit: the converters take an integer and return an integer, and
``seconds_to_minutes`` refuses a number of seconds that is not a whole number of minutes instead of
rounding it up or down.

Every problem raises ``LimitsError``; callers turn it into HOLD (fail closed). A missing, negative,
zero, non-integer, boolean or string value is a problem. Not covered: the real values of the limits
(the Owner fixes them), the orchestrator wiring (#179, a later item) and the upper bound of
``max_concurrent_jobs`` and ``max_attempts`` (no ceiling was decided for them).
"""

DURATION = 'max_duration_seconds'
CONCURRENT_JOBS = 'max_concurrent_jobs'
ACTIVE_UNITS = 'max_active_units'
ATTEMPTS = 'max_attempts'
LEGACY_MINUTES = 'max_job_duration_minutes'
AMBIGUOUS = 'max_concurrency'

# Ceiling of one operation: the role session lasts 3600 s and a run must end before its last 10
# minutes (CL-09 section 10.4).
MAX_DURATION_CEILING = 3000

# What #238 consumes: attempts, duration and jobs. #235's own set adds backoff and units, and it is
# validated by RetryLimits itself.
FINOPS_KEYS = (ATTEMPTS, DURATION, CONCURRENT_JOBS)


class LimitsError(ValueError):
    """The limits are not usable; the decision is HOLD."""


def _int(value, name, minimum):
    if isinstance(value, bool) or not isinstance(value, int):
        raise LimitsError(f'{name}: must be an integer')
    if value < minimum:
        raise LimitsError(f'{name}: must be >= {minimum}')
    return value


def minutes_to_seconds(minutes):
    """Whole minutes to seconds. 0 stays 0; a bool, float, string or negative is refused."""
    return _int(minutes, 'minutes', 0) * 60


def seconds_to_minutes(seconds):
    """Seconds to whole minutes. A value that is not a multiple of 60 is refused, never rounded."""
    value = _int(seconds, 'seconds', 0)
    if value % 60:
        raise LimitsError('seconds: not a whole number of minutes')
    return value // 60


def duration_seconds(value, name=DURATION):
    """A duration limit in seconds: integer, >= 1 and not above the ceiling."""
    value = _int(value, name, 1)
    if value > MAX_DURATION_CEILING:
        raise LimitsError(f'{name}: above {MAX_DURATION_CEILING}')
    return value


def _reject_foreign(raw, allowed):
    if AMBIGUOUS in raw:
        raise LimitsError(f'{AMBIGUOUS}: ambiguous (units or jobs); use {ACTIVE_UNITS} or {CONCURRENT_JOBS}')
    if LEGACY_MINUTES in raw:
        raise LimitsError(f'{LEGACY_MINUTES}: minutes are accepted only by from_finops_minutes')
    extra = sorted(str(key) for key in raw if key not in allowed)
    if extra:
        raise LimitsError(f'limits: unknown key {extra[0]}')


def finops_limits(raw):
    """The limits #238 consumes, canonical names only: {max_attempts, max_duration_seconds,
    max_concurrent_jobs}. No key has a default."""
    if not isinstance(raw, dict):
        raise LimitsError('limits: missing')
    _reject_foreign(raw, FINOPS_KEYS)
    for key in FINOPS_KEYS:
        if key not in raw:
            raise LimitsError(f'limits: missing {key}')
    return {ATTEMPTS: _int(raw[ATTEMPTS], ATTEMPTS, 1),
            DURATION: duration_seconds(raw[DURATION]),
            CONCURRENT_JOBS: _int(raw[CONCURRENT_JOBS], CONCURRENT_JOBS, 1)}


def from_finops_minutes(raw):
    """Input adapter for a caller that still holds the #238 minutes: ``max_job_duration_minutes``
    plus ``max_attempts`` and ``max_concurrent_jobs``. Returns the canonical dict (seconds).
    ``max_duration_seconds`` together with the minutes key is refused;
    ``max_concurrency`` and any other key are refused by ``finops_limits``. 0 minutes is refused there too (a limit is >= 1)."""
    if not isinstance(raw, dict):
        raise LimitsError('limits: missing')
    if DURATION in raw:
        raise LimitsError(f'{DURATION}: given together with {LEGACY_MINUTES}')
    if LEGACY_MINUTES not in raw:
        raise LimitsError(f'limits: missing {LEGACY_MINUTES}')
    canonical = dict(raw)
    canonical[DURATION] = minutes_to_seconds(canonical.pop(LEGACY_MINUTES))
    return finops_limits(canonical)
