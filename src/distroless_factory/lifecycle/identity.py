"""Lifecycle identities: which build made a release, which unit, which operation.

Owned by the integrator (docs/engineering/acordo-de-trabalho.md). Three identities
never stand in for one another (ADR-0011 D-IDENTITY):

``ReleaseId``
    ``r<build_run>-a<build_attempt>``: the build that produced a release.
``UnitId``
    The runtime artifact of a canonical release unit (ADR-0010).
``OperationId``
    ``op-<action>-r<operational_run>-a<operational_attempt>``: one promotion or
    recovery. A rerun (attempt + 1) is a new operation, and so is every recovery.

Build runs and operational runs are both ``RunAttempt`` values but never the same
field: a release id carries the build run, an operation id the run that acts.

A release is qualified by its producer (``ReleaseRef``). Run numbers are only known
to be unique and ordered within one producer repository, so ordering releases of
different producers raises ``ProducerOrderUndefined``.

Pure: no I/O, no environment, no clock.
"""
from dataclasses import dataclass
from enum import StrEnum
import re

from distroless_factory.catalog.model import ReleaseUnit
from distroless_factory.catalog.units import canonical_units

_RUN = r'r([1-9][0-9]*)-a([1-9][0-9]*)'
_RELEASE_ID = re.compile(_RUN)
_STAMP = re.compile(r'[0-9]{6}-[0-9]{4}')
_BUILD_TAG = re.compile(r'([0-9]{6}-[0-9]{4})-' + _RUN)
_OPERATION_ID = re.compile(r'op-([a-z]+)-' + _RUN)
_REPOSITORY = re.compile(r'[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+')
_UNITS = {unit.unit_id: unit for unit in canonical_units()}
_POSITION = {unit.unit_id: index for index, unit in enumerate(canonical_units())}


class IdentityError(ValueError):
    """A value is not a valid identity of the expected kind."""


class ProducerOrderUndefined(ValueError):
    """Releases of different producers were ordered without a verified contract."""


def _match(pattern, text, kind):
    match = pattern.fullmatch(text) if isinstance(text, str) else None
    if match is None:
        raise IdentityError(f'not a {kind}: {text!r}')
    return match


def _positive(owner, *names):
    for name in names:
        value = getattr(owner, name)
        if type(value) is not int or value <= 0:
            raise IdentityError(f'{name} must be a positive integer, got {value!r}')


@dataclass(frozen=True, order=True)
class RunAttempt:
    """One GitHub Actions run attempt, ordered by run and then by attempt."""

    run: int
    attempt: int

    def __post_init__(self):
        _positive(self, 'run', 'attempt')

    def __str__(self):
        return f'r{self.run}-a{self.attempt}'


@dataclass(frozen=True)
class ReleaseId:
    """The build run attempt that produced a release: ``r<build_run>-a<build_attempt>``."""

    build: RunAttempt

    def __post_init__(self):
        if not isinstance(self.build, RunAttempt):
            raise IdentityError(f'a release id needs the build RunAttempt, got {self.build!r}')

    @classmethod
    def parse(cls, text):
        match = _match(_RELEASE_ID, text, 'release id (r<run>-a<attempt>)')
        return cls(RunAttempt(int(match[1]), int(match[2])))

    def __str__(self):
        return str(self.build)


@dataclass(frozen=True)
class BuildTag:
    """Immutable registry tag of a release image: ``DDMMAA-HHMM-r<run>-a<attempt>``."""

    stamp: str
    release_id: ReleaseId

    def __post_init__(self):
        if not isinstance(self.stamp, str) or _STAMP.fullmatch(self.stamp) is None:
            raise IdentityError(f'build tag stamp must be DDMMAA-HHMM, got {self.stamp!r}')
        if not isinstance(self.release_id, ReleaseId):
            raise IdentityError(f'a build tag binds a ReleaseId, got {self.release_id!r}')

    @classmethod
    def parse(cls, text):
        match = _match(_BUILD_TAG, text, 'build tag (DDMMAA-HHMM-r<run>-a<attempt>)')
        return cls(match[1], ReleaseId(RunAttempt(int(match[2]), int(match[3]))))

    def __str__(self):
        return f'{self.stamp}-{self.release_id}'


class OperationAction(StrEnum):
    """What an operation does. Values are part of every operation id."""

    PROMOTE = 'promote'
    RECOVER = 'recover'


@dataclass(frozen=True)
class OperationId:
    """One concrete operation: ``op-<action>-r<operational_run>-a<operational_attempt>``.

    ``run`` is the workflow run that acts, never the build run of the release.
    """

    action: OperationAction
    run: RunAttempt

    def __post_init__(self):
        if not isinstance(self.action, OperationAction) or not isinstance(self.run, RunAttempt):
            raise IdentityError('an operation id needs an OperationAction and a RunAttempt')

    @classmethod
    def parse(cls, text):
        match = _match(_OPERATION_ID, text, 'operation id (op-<action>-r<run>-a<attempt>)')
        try:
            action = OperationAction(match[1])
        except ValueError:
            raise IdentityError(f'unknown operation action {match[1]!r} in {text!r}') from None
        return cls(action, RunAttempt(int(match[2]), int(match[3])))

    def __str__(self):
        return f'op-{self.action}-{self.run}'


@dataclass(frozen=True)
class UnitId:
    """A canonical release unit, identified by its runtime artifact (ADR-0010)."""

    value: str

    def __post_init__(self):
        if not isinstance(self.value, str) or self.value not in _UNITS:
            raise IdentityError(f'not a canonical release unit: {self.value!r}')

    @classmethod
    def parse(cls, text):
        return cls(text)

    @classmethod
    def of(cls, unit):
        """The identity of a canonical ``ReleaseUnit``; any other unit is refused."""
        if not isinstance(unit, ReleaseUnit) or _UNITS.get(unit.unit_id) != unit:
            raise IdentityError(f'not a canonical release unit: {unit!r}')
        return cls(unit.unit_id)

    @property
    def unit(self) -> ReleaseUnit:
        return _UNITS[self.value]

    @property
    def position(self) -> int:
        """Index in canonical unit order."""
        return _POSITION[self.value]

    def __str__(self):
        return self.value


@dataclass(frozen=True)
class ProducerIdentity:
    """A repository whose builds may become releases, bound by its immutable GitHub ids.

    V1 manifests record ``repository``; OIDC subjects and signing identities bind
    ``repository_id`` and ``owner_id`` (V1 inventory §1, trap T1). V1 and V2 are
    different producers, and a policy may accept both at once.
    """

    repository: str
    repository_id: int
    owner_id: int

    def __post_init__(self):
        if not isinstance(self.repository, str) or _REPOSITORY.fullmatch(self.repository) is None:
            raise IdentityError(f'repository must be owner/name, got {self.repository!r}')
        _positive(self, 'repository_id', 'owner_id')


@dataclass(frozen=True)
class ReleaseRef:
    """A release of one producer. A release id alone is unique only within its producer."""

    producer: ProducerIdentity
    release_id: ReleaseId

    def __post_init__(self):
        if not isinstance(self.producer, ProducerIdentity) or not isinstance(self.release_id, ReleaseId):
            raise IdentityError('a release ref needs a ProducerIdentity and a ReleaseId')

    def precedes(self, other):
        """Whether this release was built strictly before ``other`` by the same producer."""
        if not isinstance(other, ReleaseRef):
            raise TypeError(f'cannot order a release against {other!r}')
        if other.producer != self.producer:
            raise ProducerOrderUndefined(f'{self} and {other} come from different producers')
        return self.release_id.build < other.release_id.build

    def __str__(self):
        return f'{self.producer.repository}@{self.release_id}'
