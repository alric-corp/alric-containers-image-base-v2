"""Stand-in compositions for ``main(argv, compose=...)`` (CL-09 §11.1); the M2-02 uses them too.

``stand_in(ports, ...)`` returns a ``compose`` that records each ``Invocation`` and hands back
a ``Composition`` over the given ports, with the DEV configuration of
``tests/fixtures/config/dev.toml``, a ``MATCH`` preflight and fixed destination checks. It
proves nothing about AWS: no session, preflight or check runs for real. The policy digests
are synthetic, because the stand-in's policy port is the use-case fake, not the files.
"""
from datetime import datetime, timezone
import hashlib
from pathlib import Path

from distroless_factory.adapters.destination import CheckResult, DestinationCheck
from distroless_factory.composition import (
    CallerIdentity, Composition, ConfigurationError, PolicyDigest, Preflight, PreflightRefused, PreflightResult,
    parse_configuration,
)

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
             policies=POLICIES, config_sha256=CONFIG_SHA256):
    """A compose for ``main``; ``checks`` is a tuple or a callable that returns one."""
    def compose(invocation):
        compose.invocations.append(invocation)

        def destination():
            compose.destination_calls += 1
            return checks() if callable(checks) else checks
        return Composition(ports, configuration, preflight, config_sha256, policies, destination)
    compose.invocations, compose.destination_calls = [], 0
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
