"""Deterministic ECR increment of the authorized catalog (issue 236, phase 1; D52 section 3).

The function ``compute_increment`` answers one question: which ECR resources must be created so that every
artifact of the catalog (``distroless_factory.catalog.units``) has its repository and its lifecycle policy. The
catalog is the only source of names. The observation of the resources that already exist is an input (a list of
``{"type", "name"}`` entries); this module never opens a connection, reads a credential, runs Terraform or reads
the clock.

The policy is create only, and only two resource types: the image-base repository and its lifecycle policy.
Anything else is a refusal that reports every issue found, never only the first (HOLD in the language of D52):

* an observed resource of another type, a name outside ``image-base-<catalog artifact>``, a repeated entry, or a
  lifecycle policy without its repository;
* in ``check_plan_changes``, an Increment that ``compute_increment`` would not produce (``INVALID_INCREMENT``), an
  address listed twice (``DUPLICATE_CHANGE``), any action other than ``create`` of an address of the increment (``update``, ``delete``,
  ``replace``, ``forget``, ``read``: a data source read is refused here, which only sees managed changes; the raw plan verifier applies the
  rule of infra/tools/verify_plan.py, where only the caller identity may be read), a moved address, a creation outside the increment, a change outside the two
  admitted types, or an address of the increment that the plan does not create.

The addresses use the layouts of the D17 verifier (``verify_plan_increment.py``, which this module reads and does
not change): ``indexed`` is the current layout of infra/dev (lifecycle policy at ``[0]``), ``singleton`` is the
layout before the ECR module adopted count. ``Increment.manifest`` has the format of the ``--created`` file of that
verifier, and the addresses must belong to the contract of infra/dev/tests/expected/plan-addresses.txt.

Standard library and the package only. Known limit (shortcut): this checks the desired set and the actions, not the
settings of each resource (tags, encryption, lifecycle document); those stay with the plan verifier of D17 and with
the phase 2 verifier. Upgrade when phase 2 extends infra/tools/verify_plan.py.
"""
import importlib.util
from dataclasses import dataclass
from pathlib import Path

from distroless_factory.catalog.units import catalog_artifacts

__all__ = ('Creation', 'Increment', 'IncrementRefused', 'Issue', 'check_plan_changes', 'compute_increment')

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location('infra_plan_verify_plan_increment', HERE / 'verify_plan_increment.py')
d17 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(d17)

REPOSITORY_TYPE = 'aws_ecr_repository'
LIFECYCLE_TYPE = 'aws_ecr_lifecycle_policy'
ADMITTED_TYPES = (REPOSITORY_TYPE, LIFECYCLE_TYPE)
NAME_PREFIX = 'image-base-'
LAYOUTS = ('indexed', 'singleton')
_FORBIDDEN_ACTIONS = ('update', 'delete', 'forget', 'read')


@dataclass(frozen=True)
class Issue:
    code: str
    subject: str
    message: str


class IncrementRefused(Exception):
    """Carries every issue found; the increment or the plan is refused as a whole."""

    def __init__(self, issues):
        self.issues = tuple(issues)
        super().__init__('; '.join(f'{issue.code}: {issue.message}' for issue in self.issues))


@dataclass(frozen=True)
class Creation:
    artifact: str
    resource_type: str
    address: str


@dataclass(frozen=True)
class Increment:
    layout: str
    creations: tuple[Creation, ...]

    @property
    def addresses(self) -> tuple[str, ...]:
        return tuple(sorted(creation.address for creation in self.creations))

    @property
    def artifacts(self) -> tuple[str, ...]:
        """Artifacts with at least one creation, in catalog order."""
        return tuple(dict.fromkeys(creation.artifact for creation in self.creations))

    @property
    def manifest(self) -> str:
        """The ``--created`` file of the D17 verifier: sorted addresses, one per line, ASCII."""
        return ''.join(f'{address}\n' for address in self.addresses)


def _address(artifact, resource_type, layout):
    base = f'module.image_base_repository["{artifact}"].{resource_type}.this'
    return base + '[0]' if resource_type == LIFECYCLE_TYPE and layout == 'indexed' else base


def _check_layout(layout):
    if layout not in LAYOUTS:
        raise ValueError(f'layout must be one of {LAYOUTS}, got {layout!r}')


def _artifact_of_name(name):
    """The artifact a repository name stands for, or None when the name is not image-base-<catalog artifact>."""
    if not name.startswith(NAME_PREFIX):
        return None
    artifact = name[len(NAME_PREFIX):]
    return artifact if artifact in frozenset(catalog_artifacts()) else None


def _read_observation(observed):
    """Return (repositories, policies) as sets of artifacts, and the issues of the observation."""
    if not isinstance(observed, (list, tuple)):
        raise TypeError('The observation must be a list or tuple of {"type", "name"} entries.')
    issues, found = [], {REPOSITORY_TYPE: set(), LIFECYCLE_TYPE: set()}
    for entry in observed:
        if not (isinstance(entry, dict) and set(entry) == {'type', 'name'}
                and all(isinstance(entry[key], str) and entry[key] for key in entry)):
            issues.append(Issue('INVALID_OBSERVATION', repr(entry), f'Entry {entry!r} is not {{"type", "name"}} strings.'))
            continue
        kind, name = entry['type'], entry['name']
        if kind not in ADMITTED_TYPES:
            issues.append(Issue('OUT_OF_SCOPE_RESOURCE', f'{kind}:{name}',
                                f'Resource type {kind!r} is outside the policy (only {", ".join(ADMITTED_TYPES)}).'))
            continue
        artifact = _artifact_of_name(name)
        if artifact is None:
            issues.append(Issue('OUT_OF_CATALOG', f'{kind}:{name}',
                                f'Name {name!r} is not image-base-<artifact> of the catalog.'))
            continue
        if artifact in found[kind]:
            issues.append(Issue('DUPLICATE_OBSERVATION', f'{kind}:{name}', f'{kind} {name!r} is observed more than once.'))
        found[kind].add(artifact)
    for artifact in sorted(found[LIFECYCLE_TYPE] - found[REPOSITORY_TYPE]):
        issues.append(Issue('ORPHAN_LIFECYCLE', artifact,
                            f'Lifecycle policy of {NAME_PREFIX}{artifact} is observed without its repository.'))
    return found[REPOSITORY_TYPE], found[LIFECYCLE_TYPE], issues


def compute_increment(observed, layout='indexed') -> Increment:
    """The creations that bring the observed resources to the catalog; empty when nothing is missing.

    Order is the catalog order, repository before lifecycle policy, so equal inputs give equal outputs and the
    order of ``observed`` never matters. Raises IncrementRefused with every issue of the observation.
    """
    _check_layout(layout)
    repositories, policies, issues = _read_observation(observed)
    if issues:
        raise IncrementRefused(issues)
    creations = []
    for artifact in catalog_artifacts():
        if artifact not in repositories:
            creations.append(Creation(artifact, REPOSITORY_TYPE, _address(artifact, REPOSITORY_TYPE, layout)))
        if artifact not in policies:
            creations.append(Creation(artifact, LIFECYCLE_TYPE, _address(artifact, LIFECYCLE_TYPE, layout)))
    increment = Increment(layout, tuple(creations))
    outside = sorted(set(increment.addresses) - set(d17.increment_contract(list(increment.addresses))))
    if outside:
        raise IncrementRefused([Issue('OUTSIDE_INFRA_CONTRACT', address,
                                      f'{address} is not in infra/dev/tests/expected/plan-addresses.txt.')
                                for address in outside])
    return increment


def _classify(address, layout):
    """(resource_type, artifact) of an image-base address in this layout, else None."""
    for resource_type, pattern in ((REPOSITORY_TYPE, d17.REPOSITORY), (LIFECYCLE_TYPE, d17.LIFECYCLE)):
        match = pattern.fullmatch(address)
        if match:
            exact = _address(match[1], resource_type, layout)
            return (resource_type, match[1]) if address == exact else ('LAYOUT', match[1])
    return None


def _check_increment(increment):
    """Refuse an Increment that compute_increment would not have produced (a hand-built one is not trusted)."""
    if not (isinstance(increment, Increment) and increment.layout in LAYOUTS
            and isinstance(increment.creations, tuple)):
        raise IncrementRefused([Issue('INVALID_INCREMENT', 'increment', 'The increment is not an Increment of a known layout.')])
    issues, seen, catalog = [], set(), frozenset(catalog_artifacts())
    for creation in increment.creations:
        valid = (isinstance(creation, Creation) and creation.artifact in catalog
                 and creation.resource_type in ADMITTED_TYPES
                 and creation.address == _address(creation.artifact, creation.resource_type, increment.layout))
        if not valid or creation.address in seen:
            issues.append(Issue('INVALID_INCREMENT', repr(creation), f'Creation {creation!r} is not a catalog creation, or is repeated.'))
        elif isinstance(creation, Creation):
            seen.add(creation.address)
    outside = sorted(seen - set(d17.increment_contract(sorted(seen)))) if seen else []
    issues += [Issue('INVALID_INCREMENT', address, f'{address} is not in infra/dev/tests/expected/plan-addresses.txt.')
               for address in outside]
    if issues:
        raise IncrementRefused(issues)


def check_plan_changes(increment, changes):
    """Refuse a plan whose changes are not exactly the create of the increment; ``changes`` is the resource_changes list.

    Each change needs ``address`` and ``actions`` and may carry ``previous_address``. A change of an address outside
    the two admitted types is allowed only as ``no-op``. Raises IncrementRefused with every issue; returns None.
    """
    if not isinstance(changes, (list, tuple)):
        raise TypeError('The changes must be a list or tuple.')
    _check_increment(increment)
    issues, created, listed = [], set(), set()
    expected = set(increment.addresses)
    for change in changes:
        address = change.get('address') if isinstance(change, dict) else None
        actions = change.get('actions') if isinstance(change, dict) else None
        if not (isinstance(address, str) and address and isinstance(actions, list)
                and actions and all(isinstance(action, str) for action in actions)):
            issues.append(Issue('INVALID_CHANGE', repr(address), f'Change {change!r} needs an address and a list of actions.'))
            continue
        if address in listed:
            issues.append(Issue('DUPLICATE_CHANGE', address, f'{address} appears more than once in the plan.'))
            continue
        listed.add(address)
        if change.get('previous_address') is not None:
            issues.append(Issue('MOVE', address, f'{address} is moved from another address.'))
        known = _classify(address, increment.layout)
        if known is None:
            if actions != ['no-op']:
                issues.append(Issue('OUT_OF_SCOPE_CHANGE', address, f'{address} is outside the policy, actions {actions}.'))
            continue
        if known[0] == 'LAYOUT':
            issues.append(Issue('LAYOUT', address, f'{address} is not in the {increment.layout} layout.'))
        elif actions == ['create']:
            if address in expected:
                created.add(address)
            else:
                issues.append(Issue('UNEXPECTED_CREATE', address, f'{address} is not part of the increment.'))
        elif actions == ['no-op']:
            if address in expected:
                issues.append(Issue('MISSING_CREATE', address, f'{address} must be created and the plan leaves it as it is.'))
        elif len(actions) > 1:
            issues.append(Issue('REPLACE', address, f'{address} is replaced ({", ".join(actions)}).'))
        elif actions[0] in _FORBIDDEN_ACTIONS:
            issues.append(Issue(actions[0].upper(), address, f'{address} has the action {actions[0]!r}.'))
        else:
            issues.append(Issue('UNKNOWN_ACTION', address, f'{address} has the action {actions[0]!r}.'))
    for address in sorted(expected - created):
        if not any(isinstance(change, dict) and change.get('address') == address for change in changes):
            issues.append(Issue('MISSING_CREATE', address, f'{address} must be created and the plan does not mention it.'))
    if issues:
        raise IncrementRefused(issues)
