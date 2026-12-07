"""``ScanJudge`` of DEC-23 (Owner, 2026-11-07): the DEV scan policy over the Trivy report (CL-14 §9).

This is the injected scan policy the ``ArtifactVerifier`` of CL-14 calls after it runs Trivy,
per platform, bound to the candidate's digest. The verifier already proved the report is the
pinned Trivy's, schema 2, for the exact reference and platform, and parsed it into
``PlatformScan`` objects; a report that could not conclude, was unreadable, named another
digest or lacked a required field never reaches here (it is ``Indeterminate`` in the verifier,
never PASSED). This judge decides only the policy over the parsed findings.

DEC-23, verbatim decision of the Owner, for DEV only:

- a fixable CRITICAL or HIGH vulnerability: FAILED;
- a confirmed secret: FAILED;
- MEDIUM/LOW: recorded and reported, no failure by severity in this DEV cut;
- vulnerabilities without a fix: recorded explicitly, without claiming an absence of CVEs;
- scanner without conclusion, unreadable result, incompatible origin/digest, or a missing
  required metadata field: never PASSED (handled by the verifier, upstream of this judge).

It does not reduce the decision to exit code 0, does not fabricate counts and is no AlwaysPass:
the counts come from the real findings the verifier parsed, and the detail records them. This
policy is DEV only and does not settle HOM/production, quarantine or future exceptions.

Increment 3 (CL-14 §9): every vulnerability gets exactly one class of ``FindingClass``:

- ``SEM_CORRECAO``: Trivy reports no ``FixedVersion``. Recorded (DEC-23).
- ``ANUNCIADA_INSTALAVEL``: a fix is announced and a fresh index of the same architecture offers
  that package at a version at or above it (``apk_index.compare_versions``, the scanner's order).
- ``ANUNCIADA_NAO_INSTALAVEL``: a fix is announced and that fresh index offers no such version.
- ``ANUNCIADA_SEM_PROVA``: a fix is announced and installability is not proven, with one
  ``InstallabilityGap``: no source, a stale observation, another architecture, a finding outside
  the indexed distribution, or a version this module does not read.
- ``EXCECAO_VIGENTE``: under alternative (c) only, a CRITICAL/HIGH ``ANUNCIADA_NAO_INSTALAVEL``
  covered by an owner exception in force for this environment, artifact, platform,
  vulnerability and package.

The effect on the verdict, for CRITICAL and HIGH: ``ANUNCIADA_INSTALAVEL`` and
``ANUNCIADA_SEM_PROVA`` fail (the DEC-23 "fixable", as judged since the J2: an announced fix);
``SEM_CORRECAO`` and ``EXCECAO_VIGENTE`` are recorded; ``ANUNCIADA_NAO_INSTALAVEL`` follows
``NotInstallableEffect``. The Owner chose (c), REPROVA_SALVO_EXCECAO (D23, #111 7011386740): it is
``NOT_INSTALLABLE_EFFECT_IN_FORCE``. The DEV composition builds this judge with no installability
source and no exception, so no finding is ``ANUNCIADA_NAO_INSTALAVEL`` there yet and its verdict
is the one of the J2 for every report. Evidence that is missing, stale, of another architecture
or unreadable only removes a relaxation: it never fails a scan that passes without it and never
ends the call.

Premise registered (confirmed secret): a *confirmed secret* is any secret finding the pinned
Trivy reports after its own built-in rules, i.e. every entry in ``PlatformScan.secrets``. Trivy
only emits a secret finding when its rule matched; the Factory does not re-judge the match, and
never reads the secret value (``Match``/``Code`` are not parsed). shortcut: this trusts Trivy's
built-in secret rules as-is; revisit if the Owner adds an allowlist of accepted secret rules.

``FAILABLE_SEVERITIES`` is CRITICAL and HIGH. ``Status`` is recorded but the class rests on
``FixedVersion`` (the ``--ignore-unfixed`` the build used is not applied here, so unfixed
findings are present and recorded). Pure: no I/O; the instant comes from the injected clock, read
once per call and only when a source was given.
"""
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
import re

from distroless_factory.adapters.apk_index import (InstallabilityObservation, PLATFORM_ARCHITECTURE,
                                                   compare_versions, valid_version)
from distroless_factory.adapters.verifier import Conclusion, PlatformScan, ScanFinding
from distroless_factory.adapters.verifier_report import SCAN_CLASSES, SCAN_SEVERITIES, ScanEvidence
from distroless_factory.lifecycle.model import Environment, ImageCandidate

FAILABLE_SEVERITIES = ('CRITICAL', 'HIGH')
# Only an OS package of the indexed distribution has its fix in the index (Trivy ``Class``).
OS_PACKAGES = 'os-pkgs'
# Decided by the Owner (D23, item 4): the oldest observation that still counts, and the longest
# validity of one exception.
MAX_OBSERVATION_AGE = timedelta(hours=6)
MAX_EXCEPTION_VALIDITY = timedelta(days=30)
_DECISION = re.compile(r'[1-9][0-9]{0,19}')


class FindingClass(StrEnum):
    """The closed class of one vulnerability (CL-14 §9.2)."""

    ANUNCIADA_INSTALAVEL = 'ANUNCIADA_INSTALAVEL'
    ANUNCIADA_NAO_INSTALAVEL = 'ANUNCIADA_NAO_INSTALAVEL'
    ANUNCIADA_SEM_PROVA = 'ANUNCIADA_SEM_PROVA'
    SEM_CORRECAO = 'SEM_CORRECAO'
    EXCECAO_VIGENTE = 'EXCECAO_VIGENTE'


class InstallabilityGap(StrEnum):
    """Why installability was not proven, in the order it is checked (CL-14 §9.3)."""

    FONTE_INDISPONIVEL = 'FONTE_INDISPONIVEL'
    ARQUITETURA_DIVERGENTE = 'ARQUITETURA_DIVERGENTE'
    DATA_VENCIDA = 'DATA_VENCIDA'
    FORA_DA_FONTE = 'FORA_DA_FONTE'
    VERSAO_ILEGIVEL = 'VERSAO_ILEGIVEL'


class ExceptionGap(StrEnum):
    """Why no exception covers a failing ``ANUNCIADA_NAO_INSTALAVEL`` under (c) (CL-14 §9.4)."""

    FONTE_INDISPONIVEL = 'FONTE_INDISPONIVEL'
    SEM_EXCECAO = 'SEM_EXCECAO'
    ARQUITETURA_DIVERGENTE = 'ARQUITETURA_DIVERGENTE'
    DATA_VENCIDA = 'DATA_VENCIDA'


class NotInstallableEffect(StrEnum):
    """The effect of a CRITICAL/HIGH ``ANUNCIADA_NAO_INSTALAVEL``; the Owner chose (c) in D23."""

    REPROVA = 'REPROVA'                                  # (a) FAILED, as today
    REGISTRA = 'REGISTRA'                                # (b) recorded, like SEM_CORRECAO
    REPROVA_SALVO_EXCECAO = 'REPROVA_SALVO_EXCECAO'      # (c) FAILED unless an exception is in force


# In force in DEV by the Owner's D23, item 2 (CL-14 §9.4). Changing it is a reviewed code change;
# the DEV composition never passes another value.
NOT_INSTALLABLE_EFFECT_IN_FORCE = NotInstallableEffect.REPROVA_SALVO_EXCECAO
# The exceptions file of one environment (D23, item 3): ``policies/scan-exceptions/<environment>.json``.
EXCEPTIONS_SCHEMA = 1
_EXCEPTION_KEYS = ('artifact', 'platform', 'vulnerability_id', 'package', 'valid_from', 'valid_until', 'decision')
_INSTANT = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z')


def _utc(moment, name):
    if type(moment) is not datetime or moment.tzinfo is None or moment.utcoffset() != timedelta(0):
        raise ValueError(f'{name} must be an aware datetime in UTC')
    return moment


def _text(value, name):
    if type(value) is not str or not value or value != value.strip():
        raise ValueError(f'{name} must be non-empty text without surrounding space')
    return value


@dataclass(frozen=True)
class ScanException:
    """One owner exception: this vulnerability of this package, in this artifact and platform, for a while."""

    environment: Environment
    artifact: str
    platform: str
    vulnerability_id: str
    package: str
    valid_from: datetime
    valid_until: datetime
    decision: str                 # id of the OWNER_DECISION comment that grants it

    def __post_init__(self):
        if type(self.environment) is not Environment:
            raise TypeError('environment must be an Environment')
        for name in ('artifact', 'platform', 'vulnerability_id', 'package'):
            _text(getattr(self, name), name)
        _utc(self.valid_from, 'valid_from')
        _utc(self.valid_until, 'valid_until')
        if not self.valid_from < self.valid_until:
            raise ValueError('an exception ends after it starts')
        if self.valid_until - self.valid_from > MAX_EXCEPTION_VALIDITY:
            raise ValueError(f'an exception lasts at most {MAX_EXCEPTION_VALIDITY.days} days')
        if type(self.decision) is not str or _DECISION.fullmatch(self.decision) is None:
            raise ValueError('decision must be the id of the OWNER_DECISION comment')


def _instant(text, name):
    """A UTC instant written ``YYYY-MM-DDThh:mm:ssZ``; any other form is refused."""
    if type(text) is not str or _INSTANT.fullmatch(text) is None:
        raise ValueError(f'{name} must be written YYYY-MM-DDThh:mm:ssZ')
    return datetime.fromisoformat(text)


def scan_exceptions_from_document(document, environment: Environment) -> tuple[ScanException, ...]:
    """The exceptions of one environment, from the parsed ``policies/scan-exceptions/<environment>.json``.

    D23, item 3: the Conductor records each exception from an OWNER_DECISION. The document is
    ``{"schema": 1, "environment": "<DEV|HOM|...>", "exceptions": [{...}]}``, each exception with
    exactly the keys of ``_EXCEPTION_KEYS``. A document of another environment, of another schema,
    with a missing or an extra key, or with an exception that ``ScanException`` refuses raises
    ValueError or TypeError: the caller then reads no exception at all, which never relaxes (CL-14 §9.3).
    """
    if type(environment) is not Environment:
        raise TypeError('environment must be an Environment')
    if type(document) is not dict or set(document) != {'schema', 'environment', 'exceptions'}:
        raise ValueError('an exceptions document has exactly schema, environment and exceptions')
    if type(document['schema']) is not int or document['schema'] != EXCEPTIONS_SCHEMA:
        raise ValueError(f'the exceptions schema must be {EXCEPTIONS_SCHEMA}')
    if document['environment'] != environment.value:
        raise ValueError(f'an exceptions document of {document["environment"]!r} read for {environment.value}')
    items = document['exceptions']
    if type(items) is not list:
        raise ValueError('exceptions must be a list')
    exceptions = []
    for number, item in enumerate(items, 1):
        if type(item) is not dict or set(item) != set(_EXCEPTION_KEYS):
            raise ValueError(f'exception {number} must have exactly the keys {", ".join(_EXCEPTION_KEYS)}')
        exceptions.append(ScanException(environment, item['artifact'], item['platform'], item['vulnerability_id'],
                                        item['package'], _instant(item['valid_from'], 'valid_from'),
                                        _instant(item['valid_until'], 'valid_until'), item['decision']))
    return tuple(exceptions)


@dataclass(frozen=True)
class ClassifiedFinding:
    """One vulnerability with its class, why installability was not proven, and its effect."""

    platform: str
    finding: ScanFinding
    finding_class: FindingClass
    installability_gap: InstallabilityGap | None
    exception_gap: ExceptionGap | None
    exception_decision: str | None
    fails: bool

    def describe(self):
        finding = self.finding
        text = (f'{self.platform} {finding.severity} {finding.vulnerability_id} '
                f'({finding.package} {finding.installed_version}->{finding.fixed_version}) [{self.finding_class}')
        if self.installability_gap is not None:
            text += f': {self.installability_gap}'
        if self.exception_gap is not None:
            text += f'; exception: {self.exception_gap}'
        if self.exception_decision is not None:
            text += f': {self.exception_decision}'
        return text + ']'


def _observations(installability):
    if installability is None:
        return None
    if type(installability) is not tuple or not installability \
            or not all(type(item) is InstallabilityObservation for item in installability):
        raise TypeError('installability must be None or a non-empty tuple of InstallabilityObservation')
    by_architecture = {}
    for item in installability:
        if item.architecture in by_architecture:
            raise ValueError(f'two observations of {item.architecture}')
        by_architecture[item.architecture] = item
    return by_architecture


class DecScanJudge:
    """The DEC-23 scan policy with the closed classes of CL-14 §9."""

    def __init__(self, *, installability: tuple[InstallabilityObservation, ...] | None = None,
                 exceptions: tuple[ScanException, ...] | None = None,
                 clock: Callable[[], datetime] | None = None,
                 not_installable: NotInstallableEffect = NOT_INSTALLABLE_EFFECT_IN_FORCE,
                 max_observation_age: timedelta = MAX_OBSERVATION_AGE) -> None:
        if type(not_installable) is not NotInstallableEffect:
            raise TypeError('not_installable must be a NotInstallableEffect')
        if exceptions is not None:
            if type(exceptions) is not tuple or not all(type(item) is ScanException for item in exceptions):
                raise TypeError('exceptions must be None or a tuple of ScanException')
            if not_installable is not NotInstallableEffect.REPROVA_SALVO_EXCECAO:
                raise ValueError('exceptions are read only under REPROVA_SALVO_EXCECAO (alternative c)')
        if type(max_observation_age) is not timedelta or max_observation_age <= timedelta(0):
            raise ValueError('max_observation_age must be a positive timedelta')
        self._observations = _observations(installability)
        if (self._observations is not None or exceptions is not None) and not callable(clock):
            raise ValueError('a source of installability or of exceptions needs a clock')
        self._exceptions = exceptions
        self._clock = clock
        self._not_installable = not_installable
        self._max_age = max_observation_age

    # --- the classes ------------------------------------------------------------------------
    def _now(self):
        """The instant of this call, or None when no source needs one or the clock gives no UTC instant."""
        if self._clock is None:
            return None
        try:
            moment = self._clock()
        except Exception:                      # a clock that fails proves no date: nothing relaxes
            return None
        try:
            return _utc(moment, 'the clock')
        except ValueError:
            return None

    def _installability(self, platform, finding, now):
        """``(FindingClass, InstallabilityGap | None)`` of a finding with an announced fix."""
        gap = None
        observation = None
        architecture = PLATFORM_ARCHITECTURE.get(platform)
        if self._observations is None:
            gap = InstallabilityGap.FONTE_INDISPONIVEL
        elif architecture is None:
            gap = InstallabilityGap.ARQUITETURA_DIVERGENTE
        else:
            observation = self._observations.get(architecture)
            if observation is None:
                gap = InstallabilityGap.ARQUITETURA_DIVERGENTE
            elif now is None or not timedelta(0) <= now - observation.observed_at <= self._max_age:
                gap = InstallabilityGap.DATA_VENCIDA
            elif finding.result_class != OS_PACKAGES or finding.result_type != observation.distribution:
                gap = InstallabilityGap.FORA_DA_FONTE
            elif not valid_version(finding.fixed_version):
                gap = InstallabilityGap.VERSAO_ILEGIVEL
        if gap is not None:
            return FindingClass.ANUNCIADA_SEM_PROVA, gap
        offered = observation.versions(finding.package)
        if offered is None:
            return FindingClass.ANUNCIADA_SEM_PROVA, InstallabilityGap.FORA_DA_FONTE
        if not all(valid_version(item) for item in offered):
            return FindingClass.ANUNCIADA_SEM_PROVA, InstallabilityGap.VERSAO_ILEGIVEL
        if any(compare_versions(item, finding.fixed_version) >= 0 for item in offered):
            return FindingClass.ANUNCIADA_INSTALAVEL, None
        return FindingClass.ANUNCIADA_NAO_INSTALAVEL, None

    def _exception(self, environment, image, platform, finding, now):
        """``(decision, None)`` of the exception in force (the oldest decision, by id), or ``(None, ExceptionGap)``."""
        if self._exceptions is None:
            return None, ExceptionGap.FONTE_INDISPONIVEL
        same = [item for item in self._exceptions
                if item.environment is environment and item.artifact == image.artifact
                and item.vulnerability_id == finding.vulnerability_id and item.package == finding.package]
        if not same:
            return None, ExceptionGap.SEM_EXCECAO
        here = [item for item in same if item.platform == platform]
        if not here:
            return None, ExceptionGap.ARQUITETURA_DIVERGENTE
        in_force = sorted((item.decision for item in here
                           if now is not None and item.valid_from <= now < item.valid_until), key=int)
        if not in_force:
            return None, ExceptionGap.DATA_VENCIDA
        return in_force[0], None

    def classify(self, environment: Environment, image: ImageCandidate,
                 scans: tuple[PlatformScan, ...]) -> tuple[ClassifiedFinding, ...]:
        """Every vulnerability of every scan, in report order, with its class and effect."""
        now = self._now() if (self._observations is not None or self._exceptions is not None) else None
        classified = []
        for scan in scans:
            for finding in scan.findings:
                gap = exception_gap = decision = None
                if not finding.fixed_version:
                    finding_class = FindingClass.SEM_CORRECAO
                else:
                    finding_class, gap = self._installability(scan.platform, finding, now)
                failable = finding.severity in FAILABLE_SEVERITIES
                if finding_class in (FindingClass.ANUNCIADA_INSTALAVEL, FindingClass.ANUNCIADA_SEM_PROVA):
                    fails = failable
                elif finding_class is FindingClass.ANUNCIADA_NAO_INSTALAVEL:
                    fails = failable and self._not_installable is not NotInstallableEffect.REGISTRA
                    if fails and self._not_installable is NotInstallableEffect.REPROVA_SALVO_EXCECAO:
                        decision, exception_gap = self._exception(environment, image, scan.platform, finding, now)
                        if decision is not None:
                            finding_class, fails = FindingClass.EXCECAO_VIGENTE, False
                else:
                    fails = False
                classified.append(ClassifiedFinding(scan.platform, finding, finding_class, gap, exception_gap,
                                                    decision, fails))
        return tuple(classified)

    # --- the verdict ------------------------------------------------------------------------
    def judge(self, environment, image: ImageCandidate,
              scans: tuple[PlatformScan, ...]) -> Conclusion:
        if not isinstance(scans, tuple) or not scans \
                or not all(isinstance(scan, PlatformScan) for scan in scans):
            # Defensive: the verifier passes a non-empty tuple of PlatformScan. An empty or wrong
            # shape is not a clean scan, so never satisfied.
            return Conclusion(False, 'the scan policy received no readable platform scan')

        classified = self.classify(environment, image, scans)
        counts = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'UNKNOWN': 0, 'OTHER': 0}
        classes = dict.fromkeys(FindingClass, 0)
        for item in classified:
            counts[item.finding.severity if item.finding.severity in counts else 'OTHER'] += 1
            classes[item.finding_class] += 1
        evidence = ScanEvidence(tuple((name, counts[name]) for name in SCAN_SEVERITIES),
                                tuple((name, classes[name]) for name in SCAN_CLASSES),
                                sum(len(scan.secrets) for scan in scans))
        secrets = [f'{scan.platform} {secret.severity} {secret.rule_id}' for scan in scans for secret in scan.secrets]
        fixable = sorted(item.describe() for item in classified if item.fails
                         and item.finding_class is not FindingClass.ANUNCIADA_NAO_INSTALAVEL)
        not_installable = sorted(item.describe() for item in classified if item.fails
                                 and item.finding_class is FindingClass.ANUNCIADA_NAO_INSTALAVEL)

        # The detail records counts and every class explicitly, and never claims "no CVEs".
        tally = ', '.join(f'{name}={counts[name]}' for name in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN')
                          if counts[name]) or 'no vulnerabilities reported by this scan'
        detail_parts = [f'vulnerabilities by severity: {tally}',
                        f'without an available fix: {classes[FindingClass.SEM_CORRECAO]} '
                        '(recorded, not a claim of no CVEs)',
                        f'secrets: {len(secrets)}',
                        'classes: ' + ', '.join(f'{name}={classes[name]}' for name in FindingClass),
                        f'announced but not installable: {self._not_installable}']

        if fixable or not_installable or secrets:
            reasons = []
            if fixable:
                reasons.append('fixable CRITICAL/HIGH: ' + '; '.join(fixable))
            if not_installable:
                reasons.append('announced but not installable CRITICAL/HIGH: ' + '; '.join(not_installable))
            if secrets:
                reasons.append('confirmed secrets: ' + '; '.join(sorted(secrets)))
            return Conclusion(False, 'FAILED by DEC-23 — ' + ' | '.join(reasons)
                              + ' || ' + '; '.join(detail_parts), evidence)
        # Nothing fails: MEDIUM/LOW, SEM_CORRECAO, EXCECAO_VIGENTE and, under (b), the announced
        # but not installable are recorded.
        return Conclusion(True, 'PASSED by DEC-23 (no fixable CRITICAL/HIGH, no secret) — '
                          + '; '.join(detail_parts), evidence)
