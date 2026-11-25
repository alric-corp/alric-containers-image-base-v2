"""Canonical release membership and pure, atomic artifact selection.

Only complete units can become a Selection. Input order never changes the
catalog order, and a refused selection reports every issue before returning.
"""
from collections import Counter
from collections.abc import Iterable, Sequence

from distroless_factory.catalog.model import (
    DEV_SUFFIX, IssueCode, ReleaseUnit, Selection, SelectionError, SelectionIssue,
)

__all__ = (
    'canonical_units', 'catalog_artifacts', 'check_coverage', 'validate_selection',
)

_CANONICAL_UNITS = tuple(
    ReleaseUnit(runtime, runtime + DEV_SUFFIX)
    for runtime in (
        'dotnet10', 'go1-25', 'go1-26', 'go1-27', 'java21', 'java25', 'nodejs22', 'nodejs24',
        'nodejs26', 'python3-13', 'python3-14', 'python3-15',
    )
)
_CATALOG_ARTIFACTS = tuple(name for unit in _CANONICAL_UNITS for name in unit.members)
_ARTIFACT_SET = frozenset(_CATALOG_ARTIFACTS)


def canonical_units() -> tuple[ReleaseUnit, ...]:
    """Return the twelve immutable units in canonical order (ADR-0010 D1; ADR-0004 of the V2)."""
    return _CANONICAL_UNITS


def catalog_artifacts() -> tuple[str, ...]:
    """Return all twenty-four artifacts in unit order, runtime before dev."""
    return _CATALOG_ARTIFACTS


def check_coverage(artifacts: Iterable[str]) -> None:
    """Require exact, disjoint coverage; report sorted differences and repeats.

    The iterable is consumed once, so callers can also supply recipe generators.
    """
    counts = Counter(artifacts)
    missing = sorted(_ARTIFACT_SET - counts.keys())
    unknown = sorted(counts.keys() - _ARTIFACT_SET)
    duplicates = sorted(name for name, count in counts.items() if count > 1)
    if missing or unknown or duplicates:
        raise ValueError(
            f'Catalog coverage mismatch: missing={missing!r}, unknown={unknown!r}, '
            f'duplicates={duplicates!r}.'
        )


def validate_selection(names: Sequence[object]) -> Selection:
    """Validate a list or tuple and return complete units in canonical order.

    Invalid values receive INVALID_NAME and are excluded from name-based checks.
    Duplicate and unknown names are reported once each, in first-appearance
    order. Issues are grouped by IssueCode declaration order; incomplete units
    follow canonical order. No partial selection is returned on failure.
    """
    if not isinstance(names, (list, tuple)):
        raise TypeError('Artifact selection must be a list or tuple.')
    if not names:
        raise SelectionError((SelectionIssue(
            IssueCode.EMPTY_SELECTION, '', 'Select at least one catalog artifact.',
        ),))

    issues = {code: [] for code in IssueCode}
    valid_names = []
    for name in names:
        if not isinstance(name, str) or not name:
            subject = name if isinstance(name, str) else repr(name)
            issues[IssueCode.INVALID_NAME].append(SelectionIssue(
                IssueCode.INVALID_NAME, subject, f'Artifact name {subject!r} must be a non-empty string.',
            ))
        else:
            valid_names.append(name)

    counts = Counter(valid_names)
    for name, count in counts.items():
        if count > 1:
            issues[IssueCode.DUPLICATE_NAME].append(SelectionIssue(
                IssueCode.DUPLICATE_NAME, name, f'Artifact {name!r} is selected more than once.',
            ))
        if name not in _ARTIFACT_SET:
            issues[IssueCode.UNKNOWN_NAME].append(SelectionIssue(
                IssueCode.UNKNOWN_NAME, name, f'Artifact {name!r} is not in the catalog.',
            ))

    selected = frozenset(counts)
    units = []
    for unit in _CANONICAL_UNITS:
        if selected.intersection(unit.members):
            missing = tuple(name for name in unit.members if name not in selected)
            if missing:
                issues[IssueCode.INCOMPLETE_UNIT].append(SelectionIssue(
                    IssueCode.INCOMPLETE_UNIT, unit.unit_id,
                    f'Unit {unit.unit_id!r} requires missing artifacts: {", ".join(missing)}.',
                ))
            else:
                units.append(unit)

    ordered_issues = tuple(issue for code in IssueCode for issue in issues[code])
    if ordered_issues:
        raise SelectionError(ordered_issues)
    return Selection(tuple(units))
