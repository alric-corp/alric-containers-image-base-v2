"""``PolicyProvider`` over the four V2 policy files, read once into a snapshot (CL-08 §8).

Pure: the files arrive through an injected ``PolicySource``, which reads the bytes and
computes their SHA-256 (``drivers.policy_files.PolicyDirectory`` on disk). ``FilePolicies``
reads every name of ``POLICY_FILES`` once, in that order, at construction and validates
each file completely before reading the next; the first problem ends the construction.
Afterwards no method reads a source, reads a clock or calls a port, so a plan and its
replan under the lock see the same policies (CL-08 §8.3).

The snapshot shows which bytes were read (``provenance``), not that the four files come
from one revision: a file changed between two reads of the same construction yields a
mixed snapshot, and only the provenance shows it (CL-08 §8.3). The digest of each file is
the source's; this side checks its form only.
"""
from dataclasses import dataclass
import re
from typing import Protocol, runtime_checkable

from distroless_factory.adapters.policy_codec import (
    PolicyConfigurationError, PolicyErrorCode, QuarantineEntry, decode_producers, decode_promotion,
    decode_quarantine,
)
from distroless_factory.lifecycle.identity import ProducerIdentity
from distroless_factory.lifecycle.model import Environment, PromotionPolicy

PRODUCERS_FILE = 'producers.json'
QUARANTINE_FILE = 'quarantine.json'
MAX_POLICY_BYTES = 1_048_576

_SHA256 = re.compile(r'[0-9a-f]{64}')


def promotion_file(environment: Environment) -> str:
    """'promotion/<ENV>.json', relative to the policies root; TypeError unless an Environment."""
    if not isinstance(environment, Environment):
        raise TypeError(f'environment must be an Environment, got {environment!r}')
    return f'promotion/{environment.value}.json'


_PROMOTION_FILES = tuple((promotion_file(environment), environment) for environment in Environment)
POLICY_FILES: tuple[str, ...] = (*(name for name, _ in _PROMOTION_FILES), PRODUCERS_FILE, QUARANTINE_FILE)


@dataclass(frozen=True)
class PolicyFile:
    """The exact bytes of one policy file and their SHA-256, as the source read them."""

    name: str                    # one of POLICY_FILES
    content: bytes
    sha256: str                  # 64 lowercase hex characters

    def __post_init__(self):
        if not isinstance(self.name, str) or self.name not in POLICY_FILES:
            raise ValueError(f'not a policy file name: {self.name!r}')
        if not isinstance(self.content, bytes):
            raise ValueError(f'{self.name}: content must be bytes, got {type(self.content).__name__}')
        if not isinstance(self.sha256, str) or _SHA256.fullmatch(self.sha256) is None:
            raise ValueError(f'{self.name}: sha256 must be 64 lowercase hex characters, got {self.sha256!r}')


@runtime_checkable
class PolicySource(Protocol):
    """Reads one policy file by its name relative to the policies root."""

    def read(self, name: str) -> PolicyFile:
        """The file, or PolicyConfigurationError (MISSING_FILE, NOT_A_REGULAR_FILE,
        UNREADABLE_FILE, FILE_TOO_LARGE) naming it."""
        ...


class FilePolicies:
    """PolicyProvider over the V2 policy files, every file read once, at construction (CL-08)."""

    __slots__ = ('_promotion', '_producers', '_entries', '_quarantined', '_provenance')

    def __init__(self, source: PolicySource) -> None:
        if not isinstance(source, PolicySource):
            raise TypeError(f'source must be a PolicySource, got {source!r}')
        environments, promotion, provenance = dict(_PROMOTION_FILES), {}, []
        producers = entries = None
        for name in POLICY_FILES:
            policy_file = source.read(name)
            if not isinstance(policy_file, PolicyFile) or policy_file.name != name:
                raise TypeError(f'the source answered {name!r} with {policy_file!r}')
            if len(policy_file.content) > MAX_POLICY_BYTES:
                raise PolicyConfigurationError(
                    PolicyErrorCode.FILE_TOO_LARGE, name,
                    f'{len(policy_file.content)} bytes, more than {MAX_POLICY_BYTES}')
            if name in environments:
                environment = environments[name]
                promotion[environment] = decode_promotion(name, environment, policy_file.content)
            elif name == PRODUCERS_FILE:
                producers = decode_producers(name, policy_file.content)
            else:
                entries = decode_quarantine(name, policy_file.content)
            provenance.append((name, policy_file.sha256))
        self._promotion = promotion
        self._producers = producers
        self._entries = entries
        self._quarantined = frozenset(entry.digest for entry in entries)
        self._provenance = tuple(provenance)

    def promotion(self, environment: Environment) -> PromotionPolicy:
        """The promotion policy of ``environment``. Text such as ``'DEV'`` is a TypeError (CL-08 §8.2)."""
        if not isinstance(environment, Environment):
            raise TypeError(f'environment must be an Environment, got {environment!r}')
        return self._promotion[environment]

    def accepted_producers(self) -> tuple[ProducerIdentity, ...]:
        """The producers of ``producers.json``, in file order."""
        return self._producers

    def quarantined(self) -> frozenset[str]:
        """The index digests of ``quarantine.json``."""
        return self._quarantined

    @property
    def quarantine_entries(self) -> tuple[QuarantineEntry, ...]:
        """The quarantine entries, in file order."""
        return self._entries

    @property
    def provenance(self) -> tuple[tuple[str, str], ...]:
        """(name, sha256) of the bytes read, in POLICY_FILES order."""
        return self._provenance
