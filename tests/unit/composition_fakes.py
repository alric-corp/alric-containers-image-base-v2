"""Stand-in compositions for ``main(argv, compose=...)`` (CL-09 §11.1); the M2-02 uses them too.

``stand_in(ports, ...)`` returns a ``compose`` that records each ``Invocation`` and hands back
a ``Composition`` over the given ports, with the DEV configuration of
``tests/fixtures/config/dev.toml``, a ``MATCH`` preflight and fixed destination checks. It
proves nothing about AWS: no session, preflight or check runs for real. The policy digests
are synthetic, because the stand-in's policy port is the use-case fake, not the files.

As ``compose`` does, each invocation wraps ``ports.verifier`` in a new ``VerifierCallLog``
(CL-09 §9.9, item 1), with ``verifier_evidence`` as its channel: without one, the stand-in is
the explicitly identified double of §9.9, item 7, and the report's channel is ``NOT_PROVIDED``.
"""
from dataclasses import replace
from datetime import datetime, timezone
import hashlib
from pathlib import Path

from distroless_factory.adapters.destination import CheckResult, DestinationCheck
from distroless_factory.adapters.verifier_report import (
    Cause, DatabaseEvidence, Source, ToolEvidence, VerificationEvidence, VerifierCallLog,
)
from distroless_factory.composition import (
    CallerIdentity, Composition, ConfigurationError, PolicyDigest, Preflight, PreflightRefused, PreflightResult,
    parse_configuration,
)
from distroless_factory.lifecycle.ports import Indeterminate

ROOT = Path(__file__).resolve().parents[2]
DEV_TOML = ROOT / 'tests' / 'fixtures' / 'config' / 'dev.toml'
FIXTURES = ROOT / 'tests' / 'fixtures' / 'cli'
DEV_BYTES = DEV_TOML.read_bytes()
DEV_CONFIGURATION = parse_configuration(DEV_BYTES.decode('utf-8')).environments[0]
CONFIG_SHA256 = hashlib.sha256(DEV_BYTES).hexdigest()
POLICIES = tuple(PolicyDigest(name, hashlib.sha256(f'stand-in {name}'.encode()).hexdigest())
                 for name in ('producers.json', 'promotion/DEV.json', 'promotion/HOM.json', 'quarantine.json'))

ROLE = DEV_CONFIGURATION.role_arn.rpartition('/')[2]
SESSION_NAME = 'github-r200-a1'
CALLER_ARN = f'arn:aws:sts::{DEV_CONFIGURATION.account}:assumed-role/{ROLE}/{SESSION_NAME}'
MATCH = Preflight(PreflightResult.MATCH, DEV_CONFIGURATION.account, DEV_CONFIGURATION.role_arn,
                  CallerIdentity(DEV_CONFIGURATION.account, CALLER_ARN, f'AROAEXAMPLE:{SESSION_NAME}'))
MISMATCH = Preflight(PreflightResult.MISMATCH, DEV_CONFIGURATION.account, DEV_CONFIGURATION.role_arn,
                     CallerIdentity(DEV_CONFIGURATION.account,
                                    f'arn:aws:sts::{DEV_CONFIGURATION.account}:assumed-role/other-role/{SESSION_NAME}',
                                    f'AROAOTHEREXAMPLE:{SESSION_NAME}'),
                     f'assumed role other-role of account {DEV_CONFIGURATION.account} '
                     f'(Account {DEV_CONFIGURATION.account}), expected role {ROLE} of account '
                     f'{DEV_CONFIGURATION.account}')

VERSIONING_PASSED = DestinationCheck('records-bucket-versioning', CheckResult.PASSED, 's3:GetBucketVersioning',
                                     'Status is Enabled')
VERSIONING_FAILED = DestinationCheck('records-bucket-versioning', CheckResult.FAILED, 's3:GetBucketVersioning',
                                     'Status is Suspended')
VERSIONING_NOT_CONCLUDED = DestinationCheck(
    'records-bucket-versioning', CheckResult.NOT_CONCLUDED, 's3:GetBucketVersioning',
    'records-bucket-versioning: the answer was lost (versioning_status: GetBucketVersioning: ReadTimeoutError)')
POLICY_PASSED = DestinationCheck('records-bucket-policy', CheckResult.PASSED, 's3:GetBucketPolicy',
                                 'each of the 6 expected Sids is in exactly one Deny statement')
REGISTRY_PASSED = DestinationCheck('registry-repositories', CheckResult.PASSED, 'ecr:DescribeRepositories',
                                   'the 16 repositories of the catalog conform')
PASSED_CHECKS = (VERSIONING_PASSED, POLICY_PASSED, REGISTRY_PASSED)
FAILED_CHECKS = (VERSIONING_FAILED, POLICY_PASSED, REGISTRY_PASSED)
NOT_CONCLUDED_CHECKS = (VERSIONING_NOT_CONCLUDED, POLICY_PASSED, REGISTRY_PASSED)

STARTED = datetime(2026, 10, 19, 12, 0, 0, tzinfo=timezone.utc)
FINISHED = datetime(2026, 10, 19, 12, 0, 1, 500000, tzinfo=timezone.utc)


def wall_clock(*instants):
    """A wall clock for ``main(..., wall_clock=...)``: start, then end of the invocation."""
    moments = iter(instants or (STARTED, FINISHED))
    return lambda: next(moments)


def stand_in(ports, *, configuration=DEV_CONFIGURATION, preflight=MATCH, checks=PASSED_CHECKS,
             policies=POLICIES, config_sha256=CONFIG_SHA256, verifier_evidence=None):
    """A compose for ``main``; ``checks`` is a tuple or a callable that returns one.

    ``verifier_evidence`` is the verifier's evidence channel, or None for none (§9.9, item 7).
    Each invocation gets its own ``VerifierCallLog``, kept in ``compose.logs``.
    """
    def compose(invocation):
        compose.invocations.append(invocation)
        log = VerifierCallLog(ports.verifier, environment=configuration.environment, op_id=invocation.op_id,
                              evidence=verifier_evidence)
        compose.logs.append(log)

        def destination():
            compose.destination_calls += 1
            return checks() if callable(checks) else checks
        return Composition(replace(ports, verifier=log), configuration, preflight, config_sha256, policies,
                           destination, log, verifier_evidence)
    compose.invocations, compose.destination_calls, compose.logs = [], 0, []
    return compose


def refusing(error):
    """A compose that records the invocation and raises ``error`` (ConfigurationError, PreflightRefused)."""
    def compose(invocation):
        compose.invocations.append(invocation)
        raise error
    compose.invocations = []
    return compose


def configuration_error(text):
    """The ConfigurationError the real validation gives for ``text``, with its digest."""
    try:
        parse_configuration(text)
    except ConfigurationError as error:
        return ConfigurationError(error.detail, config_sha256=hashlib.sha256(text.encode('utf-8')).hexdigest())
    raise AssertionError('the text is a valid configuration')


def preflight_refused(preflight=MISMATCH):
    return PreflightRefused(preflight, config_sha256=CONFIG_SHA256, policies=POLICIES,
                            configuration=DEV_CONFIGURATION)


# --- a verifier backend with an evidence channel (CL-09 §9.9, item 4) ------------------------------

COSIGN_PIN, TRIVY_PIN, DATABASE_VERSION = '2.4.1', '0.58.0', '2'   # synthetic, as in CL-09 §9.7
DATABASE_UPDATED_AT, DATABASE_DOWNLOADED_AT = '2026-10-19T08:00:00.000000Z', '2026-10-19T11:00:00.000000Z'
AT_PIN = (ToolEvidence(Source.RUNNING_TOOL, COSIGN_PIN, COSIGN_PIN),
          ToolEvidence(Source.RUNNING_TOOL, TRIVY_PIN, TRIVY_PIN))
DATABASE_READ = DatabaseEvidence(Source.RUNNING_TOOL, DATABASE_VERSION, DATABASE_UPDATED_AT, DATABASE_DOWNLOADED_AT,
                                 None)
COSIGN_ABSENT = ToolEvidence(Source.NOT_DETERMINED, COSIGN_PIN, None)


def read_evidence(environment, image, cause=None, cosign=AT_PIN[0], trivy=AT_PIN[1], database=DATABASE_READ):
    """The evidence of a call whose tools ran at their pins, unless a field says otherwise."""
    return VerificationEvidence(environment, image, cause, cosign, trivy, database)


class EvidenceVerifier:
    """A verifier backend over another (the use-case fake), with an evidence channel.

    Each call delegates to ``inner``, so the World's call log stays the one of the use case, and
    records the call's evidence before returning or raising, as the contract asks of a backend.
    The default evidence is coherent: tools at their pins and the database read, or, when the
    call raised ``Indeterminate``, cause ``TOOL_ABSENT`` with cosign not read and its pin kept.
    Scripted per call number ``k``: ``gates[k](found, image)`` rewrites the tuple returned,
    ``evidence[k](evidence)`` rewrites the evidence recorded, and ``read(recorded, k)`` rewrites
    what the channel gives while call ``k`` is the last one. It proves nothing about a real backend.
    """

    def __init__(self, inner, *, gates=None, evidence=None, read=None):
        self.inner, self.recorded = inner, []
        self.gates, self.evidence, self.read = gates or {}, evidence or {}, read

    def verify(self, environment, producer, image):
        k = len(self.recorded) + 1
        found = error = None
        try:
            found = self.inner.verify(environment, producer, image)
        except Exception as raised:   # noqa: BLE001 -- recorded, then raised as it is
            error = raised
        if isinstance(error, Indeterminate):
            recorded = read_evidence(environment, image, Cause.TOOL_ABSENT, cosign=COSIGN_ABSENT)
        else:
            recorded = read_evidence(environment, image)
        self.recorded.append(self.evidence.get(k, lambda item: item)(recorded))
        if error is not None:
            raise error
        return self.gates[k](found, image) if k in self.gates else found

    def channel(self):
        recorded = tuple(self.recorded)
        return recorded if self.read is None else self.read(recorded, len(recorded))
