"""Shared catalog contract: the types every capability uses for release units.

Owned by the integrator (docs/engineering/acordo-de-trabalho.md). This module
holds shapes and issue codes only. Membership, order and selection rules live
in ``distroless_factory.catalog.units``, which must export:

``canonical_units() -> tuple[ReleaseUnit, ...]``
    The nine canonical units (ADR-0010 D1) in canonical order.
``catalog_artifacts() -> tuple[str, ...]``
    Every artifact the units cover, in unit order, runtime before dev.
``check_coverage(artifacts: Iterable[str]) -> None``
    Raise ``ValueError`` unless ``artifacts`` equals the covered set exactly.
``validate_selection(names: Sequence[object]) -> Selection``
    Accept a selection of artifact names or raise ``SelectionError`` carrying
    every issue found, never only the first.

Pure: no I/O, no environment, no infrastructure.
"""
from dataclasses import dataclass
from enum import StrEnum

DEV_SUFFIX = '-dev'


@dataclass(frozen=True)
class ReleaseUnit:
    """Artifacts released together: one runtime and at most its -dev companion."""

    runtime: str
    dev: str | None = None

    def __post_init__(self):
        if not isinstance(self.runtime, str) or not self.runtime or self.runtime.endswith(DEV_SUFFIX):
            raise ValueError(f'invalid runtime artifact name: {self.runtime!r}')
        if self.dev is not None and self.dev != self.runtime + DEV_SUFFIX:
            raise ValueError(f'{self.runtime}: dev companion must be '
                             f'{self.runtime + DEV_SUFFIX!r}, got {self.dev!r}')

    @property
    def unit_id(self) -> str:
        """A unit is identified by its runtime artifact (ADR-0010)."""
        return self.runtime

    @property
    def members(self) -> tuple[str, ...]:
        return (self.runtime,) if self.dev is None else (self.runtime, self.dev)


class IssueCode(StrEnum):
    """Why a selection was refused. Values are part of the JSON contract."""

    EMPTY_SELECTION = 'EMPTY_SELECTION'
    INVALID_NAME = 'INVALID_NAME'
    DUPLICATE_NAME = 'DUPLICATE_NAME'
    UNKNOWN_NAME = 'UNKNOWN_NAME'
    INCOMPLETE_UNIT = 'INCOMPLETE_UNIT'


@dataclass(frozen=True)
class SelectionIssue:
    """One problem with a selection.

    ``subject`` is the artifact name as given (``repr()`` for a non-string),
    the ``unit_id`` for ``INCOMPLETE_UNIT`` and empty for ``EMPTY_SELECTION``.
    ``detail`` is one English sentence for people.
    """

    code: IssueCode
    subject: str
    detail: str


@dataclass(frozen=True)
class Selection:
    """A valid selection: complete units in canonical order."""

    units: tuple[ReleaseUnit, ...]

    def __post_init__(self):
        if not isinstance(self.units, tuple) or not self.units \
                or not all(isinstance(unit, ReleaseUnit) for unit in self.units):
            raise ValueError('a selection holds at least one release unit')
        if len(set(self.artifacts)) != len(self.artifacts):
            raise ValueError('a selection cannot repeat an artifact')

    @property
    def artifacts(self) -> tuple[str, ...]:
        return tuple(name for unit in self.units for name in unit.members)


class SelectionError(ValueError):
    """A refused selection, with every issue found."""

    def __init__(self, issues):
        issues = tuple(issues)
        if not issues or not all(isinstance(issue, SelectionIssue) for issue in issues):
            raise ValueError('SelectionError needs at least one SelectionIssue')
        self.issues = issues
        super().__init__('; '.join(issue.detail for issue in issues))
