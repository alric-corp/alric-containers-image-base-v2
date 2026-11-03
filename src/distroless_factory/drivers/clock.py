"""The two ``Clock`` implementations (CL-08 §10). The only module of the package that reads the clock.

``SystemClock`` reads the host clock at every call, in UTC, with no cache and no state.
It promises neither monotonic time nor synchronization: a host running late or early
moves the soak and the timestamps, and the operator keeps the host synchronized; the
plan keeps the ``now`` it used, which the report publishes (CL-09).

``FixedClock`` always answers one UTC instant. It is for tests; any use outside them is
decided by CL-09 (CL-08 §14, item 4), not here.
"""
from datetime import datetime, timezone


class SystemClock:
    """The host clock, timezone-aware UTC."""

    __slots__ = ()

    def now(self) -> datetime:
        return datetime.now(timezone.utc)

    def __repr__(self):
        return 'SystemClock()'


class FixedClock:
    """Always one UTC instant: tests and, only where CL-09 allows it, controlled runs."""

    __slots__ = ('_instant',)

    def __init__(self, instant: datetime) -> None:
        if not isinstance(instant, datetime) or instant.tzinfo is not timezone.utc:
            raise ValueError(f'FixedClock needs a datetime whose tzinfo is timezone.utc, got {instant!r}')
        self._instant = instant

    def now(self) -> datetime:
        return self._instant

    def __repr__(self):
        return f'FixedClock({self._instant!r})'
