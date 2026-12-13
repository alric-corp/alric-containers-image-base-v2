"""KI-10: the hosted conformance of the CO-08 ECR adapter and driver (CL-13 §11), by manual dispatch.

Usage, from the root of a clean checkout (the workflow ``.github/workflows/ki10-ecr-conformance.yml``)::

    python -E -s -m hosted.ecr_conformance.run_conformance --check-config <configuration>
    python -E -s -m hosted.ecr_conformance.run_conformance <configuration> --profile <profile> --out <dir>

    <configuration>: --account --region --role-arn --session-name --repository --absent-repository
                     --window --sha

``--check-config`` creates no client and sends nothing. Otherwise, in this order:

1. **Usage (exit 2), before any client.** Refused: a variable ``AWS_ENDPOINT_URL`` or
   ``AWS_ENDPOINT_URL_*``, ``AWS_USE_FIPS_ENDPOINT`` or ``AWS_USE_DUALSTACK_ENDPOINT``; an account or a
   region other than the DEV pair of D-A2; a role ARN with a path or of another account; a session name
   other than ``kiro-ki10-<AAAAMMDD>`` with the UTC date of the window (today or, for a run that crosses
   midnight, yesterday); repository names other than the two of CL-10 D-A4 and CL-13 §11.1; a window
   off ``WINDOW_PATTERN``; a ``--sha`` that is not the HEAD of this checkout; a checkout that is not
   clean; an ``--out`` that exists, has no parent or lies inside a Git worktree; a profile that is not
   the job's web identity profile (``role_arn``, ``web_identity_token_file``, ``role_session_name`` and
   ``region`` only, with the configured values; no ``source_profile`` nor any local principal). No
   message repeats a configured value.
2. **Session (CL-09 §4.4).** A botocore session pinned before any client or credential exists: region,
   regional STS, configured endpoints ignored, FIPS and dual-stack off, one attempt, 10 s and 30 s, the
   providers after the profile's own removed. The internal ``AssumeRoleWithWebIdentity`` gets the same
   pins.
3. **Identity (K-01, NO_GO and exit 3).** ``GetCallerIdentity`` from a client whose endpoint is the
   regional STS one, before any ECR client: the account is the configured one and the ARN is exactly
   ``arn:aws:sts::<account>:assumed-role/<role of the configured ARN>/<session>`` (STS-01).
4. **ECR clients.** The CO-08 driver over ``new_ecr_client`` and a raw client with the same ``Config``
   for the probes. On both, before any send, ``Boundary`` refuses every call outside CL-13 §11.1: another
   operation, ``registryId`` absent or of another account, a ``nextToken``, no repository name, any name
   but the conformance repository (and, for reads of the raw client, the absent name), a
   ``DescribeRepositories`` without exactly one name, a ``BatchDeleteImage`` of anything but a digest
   this run owns and a ``BatchCheckLayerAvailability`` of anything but one layer digest this run sent to
   the conformance repository. ``Recorder`` notes every call: parameters, sends, status, ``RetryAttempts`` and answer.
5. **Pre-existence (NO_GO and exit 3).** Images have fixed bytes within the validated window. Confirm
   absence of each target digest, the four window tags and stable. Presence or an insufficient answer
   stops the run before writing. These reads do not establish authorship or mutual exclusion.
6. **Cases** K-02 to K-14 and K-17, then K-01 over every driver answer; K-15 and K-16 are NAO_EXECUTADO
   (owner decision of 2026-11-04 on #21), with no code that runs them. Each case is CONFORME, DIVERGENTE,
   INCONCLUSIVO, OBSERVADO or NAO_EXECUTADO, and each hypothesis CONFIRMADA, REFUTADA or INCONCLUSIVA; the
   rule of each is in ``HYPOTHESES``. NAO_EXECUTADO never counts as conformance.
7. **Cleanup (K-18), in a ``finally``.** Confirmed test writes only, under the Owner's A+U1 external
   exclusivity premise (#21/6689092637). Validate response content/resource/digest/tag, retaining the
   sent identity when confirmation is unusable. AlreadyExists never confirms creation. Before deleting,
   reread the digest and preserve external references or insufficient confirmation, including known
   children of a retained test index. Delete indexes first and confirm absence. This is not atomic:
   an authorized writer violating exclusivity can still race the last read and deletion.
8. **Report.** ``report.json`` and ``report.md`` in ``--out``, masked: the account, ARNs, URIs, the role,
   the session and the repository names become fixed markers; each check keeps only its result; a residue
   of any of them after masking writes no report (exit 6). The standard output is masked the same way.

Exits: 0, every case of the executed scope CONFORME or OBSERVADO and the cleanup confirmed; 1, some case
DIVERGENTE or a premise of CL-13 refuted; 2, usage; 3, NO_GO (before any write); 4, cleanup not
confirmed or a possible residue; 5, no divergence, but some case INCONCLUSIVO or NAO_EXECUTADO outside
K-15 and K-16; 6, a harness fault (a refused call, a transport defect or an error of this code). After a
write, 4 prevails over 6, 6 over 1 and 1 over 5.

What this does not prove: anything about the hosted ECR before a run (it is offline-tested only); the
IAM of the single role, the OIDC trust and the GitHub runner; consistency beyond the measured reads; the
cases K-15 and K-16; the HOM extension. It imports the CO-08 adapter and driver unchanged.
Any real execution requires a separately authorized Owner window covering all mutators, in-flight
operations, the entire target repository and the absent name through cleanup. Neither this code,
an IAM role, workflow concurrency nor an identifier is proof of that operational exclusivity.
"""
from __future__ import annotations

import argparse
import calendar
import dataclasses
import datetime
import email.utils
import hashlib
import json
import math
import os
import pathlib
import re
import subprocess
import sys
import time
from typing import Callable, Optional

import boto3
import botocore
import botocore.config
import botocore.credentials
import botocore.exceptions
import botocore.parsers
import botocore.session
import urllib3

from distroless_factory.adapters.ecr_registry import (
    ACCEPTED_MEDIA_TYPES, INDEX_MEDIA_TYPES, STABLE_TAG, EcrImageRegistry, RegistryDestination,
)
from distroless_factory.adapters.s3_receipts import ResponseLost, StorageError
from distroless_factory.drivers.ecr import Boto3EcrTransport, new_ecr_client
from distroless_factory.drivers.s3 import TransportDefect
from distroless_factory.lifecycle.identity import BuildTag
from distroless_factory.lifecycle.model import Environment, ImageCandidate
from distroless_factory.lifecycle.ports import AccessDenied, Indeterminate, PortError, RecordIntegrityError

from hosted.ecr_conformance import images as test_images

# --- fixed configuration (D-A2, CL-10 D-A4, CL-13 §4.1 and §11.1) ----------------------------------------

DEV_ACCOUNT = '712107929769'
DEV_REGION = 'us-east-1'
CONFORMANCE_REPOSITORY = 'distroless-v2-conformance'
ABSENT_REPOSITORY = 'distroless-v2-conformance-absent'
CONFORMANCE_ARTIFACT = 'go1-26'  # CL-13 §4.1: the KI-10 destination maps this artifact to the repository
ENVIRONMENT = Environment.DEV
CONTRACT = 'CL-13 §11'
SCHEMA_VERSION = 1

WINDOW_PATTERN = test_images.WINDOW_PATTERN
SESSION_PATTERN = re.compile(r'kiro-ki10-([0-9]{8})')
ROLE_ARN_PATTERN = re.compile(r'arn:aws:iam::([0-9]{12}):role/([A-Za-z0-9+=,.@_-]{1,64})')  # no path
PROFILE_PATTERN = re.compile(r'[A-Za-z0-9][A-Za-z0-9._@+=,-]{0,127}')
SHA_PATTERN = re.compile(r'[0-9a-f]{40}')
REFUSED_VARIABLES = ('AWS_USE_FIPS_ENDPOINT', 'AWS_USE_DUALSTACK_ENDPOINT')
REFUSED_PREFIX = 'AWS_ENDPOINT_URL'
PROFILE_KEYS = frozenset({'role_arn', 'web_identity_token_file', 'role_session_name', 'region'})

CONNECT_TIMEOUT_SECONDS = 10
READ_TIMEOUT_SECONDS = 30
RETRIES = {'total_max_attempts': 1, 'mode': 'standard'}
# Providers after the profile's own in botocore's chain (CL-09 §4.4); none of them reads the profile.
NOT_THE_PROFILE = ('ec2-credentials-file', 'boto-config', 'container-role', 'iam-role')

# K-06 and K-08: the immediate read, then READS_PER_STEP reads at each spacing, in milliseconds.
READ_SCHEDULE_MS = (0, 100, 500, 1000)
READS_PER_STEP = 20
# The build tag of the candidate the adapter receives; write_stable never uses it (CL-13 §6.1, P-11).
CANDIDATE_BUILD_TAG = '010126-0000-r1-a1'
DOCUMENTED_MEDIA_TYPES = (  # the three values BatchGetImage documents for acceptedMediaTypes (BGI-01)
    'application/vnd.docker.distribution.manifest.v1+json',
    'application/vnd.docker.distribution.manifest.v2+json',
    'application/vnd.oci.image.manifest.v1+json',
)

EXIT_OK, EXIT_DIVERGENT, EXIT_USAGE, EXIT_NO_GO, EXIT_CLEANUP, EXIT_INCONCLUSIVE, EXIT_FAULT = 0, 1, 2, 3, 4, 5, 6

CONFORME, DIVERGENTE, INCONCLUSIVO, OBSERVADO, NAO_EXECUTADO = (
    'CONFORME', 'DIVERGENTE', 'INCONCLUSIVO', 'OBSERVADO', 'NAO_EXECUTADO')
CONFIRMADA, REFUTADA, INCONCLUSIVA = 'CONFIRMADA', 'REFUTADA', 'INCONCLUSIVA'
NOT_EXECUTED_BY_DECISION = ('K-15', 'K-16')

# --- the cases and hypotheses of CL-13 §11.3 and §11.4 ---------------------------------------------------

CASES = (
    ('K-01', 'identity; driver with RetryAttempts == 0 in every answer', ('H-01',)),
    ('K-02', 'check_destination of the conformance repository is True', ('DR-02', 'E-14')),
    ('K-03', 'read_stable before any stable is None', ('H-30',)),
    ('K-04', 'DescribeImages and BatchGetImage on the absent name; DescribeRepositories of the absent name (TE-2)',
     ('H-31',)),
    ('K-05', 'upload of A; BatchGetImage by digest with and without index types; BatchCheckLayerAvailability '
             'of a layer of A (TE-1w)', ('H-05', 'H-32', 'BGI-05')),
    ('K-06', 'write_stable(A); read_stable at once and at each spacing', ('H-07', 'E-20', 'PI-09')),
    ('K-07', 'write_stable(A) again, through ImageAlreadyExistsException', ('Q-R3', 'PI-05')),
    ('K-08', 'upload of B; write_stable(B); read_stable; the answer to imageIds=[stable]', ('H-13', 'DR-03', 'H-07')),
    ('K-09', 'raw PutImage of B and of A with the build tag of A', ('H-06',)),
    ('K-10', 'raw PutImage of stable with the digest of A and the bytes of B', ('PI-04', 'H-33')),
    ('K-11', 'raw PutImage of A-nl with the digest of A, and without a digest', ('H-33', 'PI-08')),
    ('K-12', 'write_stable(S) refused before any PutImage', ('W8', 'H-05')),
    ('K-13', 'write_stable of an absent digest; the shape of images and failures', ('H-12', 'H-35')),
    ('K-14', 'raw imageIds=[stable] with maxResults, and with filter imageStatus ANY', ('H-34', 'DI-02', 'DI-03')),
    ('K-15', 'archive and restore stable (only with authorisation)', ('H-03',)),
    ('K-16', 'session policy that denies DescribeImages (optional)', ('H-11',)),
    ('K-17', 'presence of imageStatus in ACTIVE entries', ('H-32',)),
    ('K-18', 'cleanup of the images this run created', ()),
)
CASE_TITLES = {case: title for case, title, _ in CASES}
CASE_DECIDES = {case: decides for case, _, decides in CASES}

# statement, classification rule, cases, whether CL-13 assumes it (a refutation revises CL-13, §11.5)
HYPOTHESES = {
    'H-01': ('the SDK sends each driver call once (boto3)', 'CONFIRMADA: every driver answer with RetryAttempts '
             '0 and one send per call; REFUTADA: a retry or a second send; INCONCLUSIVA: no answer observed',
             ('K-01',), False),
    'H-03': ('an archived image in the reads', 'decided only by K-15, NAO_EXECUTADO', ('K-15',), False),
    'H-05': ('BatchGetImage with the index types in acceptedMediaTypes returns the stored index (CL-13 §6.2)',
             'CONFIRMADA: the driver read of A by digest returns A with the OCI index type; REFUTADA: a refusal, '
             'a failure or another type; the raw variants are recorded', ('K-05', 'K-12'), True),
    'H-06': ('an identical push with an immutable tag answers ImageAlreadyExistsException (KI-07 default)',
             'CONFIRMADA: that code; REFUTADA: ImageTagAlreadyExistsException or a 200', ('K-09',), False),
    'H-07': ('read after write is consistent: no old stable after write_stable', 'CONFIRMADA: every read of K-06 '
             'and K-08 gives the new digest; REFUTADA: one old value; INCONCLUSIVA: reads that did not conclude',
             ('K-06', 'K-08'), False),
    'H-11': ('partial permission gives AccessDenied (in part)', 'decided only by K-16, NAO_EXECUTADO', ('K-16',),
             False),
    'H-12': ('a batch read answers once per requested id (one id); equal images of the one digest count as '
             'one (CL-13 W2)', 'CONFIRMADA: exactly one item between images and failures, or, with failures '
             'an empty list, two or more images equal in registryId, repositoryName, imageId.imageDigest, '
             'imageManifestMediaType and imageManifest (as recorded, its SHA-256 and length), whatever their '
             'imageTag; REFUTADA: another count, images that differ in any of those fields, an image whose '
             'imageId.imageDigest is not text (missing or null included), an entry that is not an object or '
             'another field that is not text or null', ('K-13',), False),
    'H-13': ('DescribeImages by tag gives one entry per image, with every tag (CL-13 V4)', 'CONFIRMADA: one '
             'entry for stable, with stable and the build tag of B; REFUTADA: one entry per tag or a missing tag',
             ('K-08',), True),
    'H-30': ('DescribeImages by a missing tag in an existing repository answers 400 ImageNotFoundException',
             'CONFIRMADA: that pair; REFUTADA: another answer; INCONCLUSIVA: stable already present or no answer',
             ('K-03',), True),
    'H-31': ('in a missing repository, DescribeImages and BatchGetImage answer 400 RepositoryNotFoundException, '
             'never ImageNotFoundException nor 200', 'CONFIRMADA: both answer that pair; REFUTADA: '
             'ImageNotFoundException, a 200 or a failure item', ('K-04',), True),
    'H-32': ('ImageDetail and Image always carry registryId and repositoryName, Image carries '
             'imageManifestMediaType (CL-13 V6, W7); imageStatus in ACTIVE entries is recorded',
             'CONFIRMADA: every entry observed carries them; REFUTADA: one lacks one', ('K-05', 'K-17'), True),
    'H-33': ('PutImage keeps the bytes sent and, with imageDigest, refuses bytes of another digest, even with '
             'only extra whitespace', 'CONFIRMADA: K-10 and the first K-11 refused, and A-nl read back by its '
             'own digest with the bytes sent; REFUTADA: an acceptance, another digest or other bytes',
             ('K-10', 'K-11'), True),
    'H-34/maxResults': ('imageIds with maxResults is refused by the server (DI-02)', 'CONFIRMADA: 400 '
                        'InvalidParameterException or ValidationException; REFUTADA: a 200', ('K-14',), False),
    'H-34/filter': ('imageIds with filter imageStatus ANY is accepted and returns the ACTIVE stable', 'CONFIRMADA: '
                    'a 200 with the one entry of stable; REFUTADA: a refusal or another answer', ('K-14',), False),
    'H-35': ('BatchGetImage of a missing digest: images present and empty, and one ImageNotFound failure that '
             'names the digest', 'CONFIRMADA: that shape; REFUTADA: another shape', ('K-13',), False),
}

_TWELVE_DIGITS = re.compile(r'(?<![0-9A-Za-z])[0-9]{12}(?![0-9A-Za-z])')
_ARN = re.compile(r'arn:aws[A-Za-z-]*:[^\s"\'<>\\,]*')
_REGISTRY_URI = re.compile(r'[0-9]{12}\.dkr\.ecr\.[a-z0-9-]+\.amazonaws\.com[^\s"\'<>\\,]*')


# --- small helpers ---------------------------------------------------------------------------------------


def utc_now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def iso(moment: datetime.datetime) -> str:
    return moment.astimezone(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%fZ')


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def build_tag(window: str, name: str) -> str:
    """The immutable build tag of one test image in this window (CL-13 §11.2)."""
    return f'ki10-{window}-{name}'


def role_name(role_arn: str) -> str:
    return ROLE_ARN_PATTERN.fullmatch(role_arn)[2]


def expected_caller_arn(account: str, role_arn: str, session_name: str) -> str:
    """The ARN of a session of an assumed role (STS-01)."""
    return f'arn:aws:sts::{account}:assumed-role/{role_name(role_arn)}/{session_name}'


def sts_endpoint(region: str) -> str:
    return f'https://sts.{region}.amazonaws.com'


def ecr_endpoint(region: str) -> str:
    return f'https://api.ecr.{region}.amazonaws.com'


# --- configuration and usage (exit 2) --------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class RunConfig:
    account: str
    region: str
    role_arn: str
    session_name: str
    repository: str
    absent_repository: str
    window: str
    sha: str
    profile: Optional[str] = None
    out: Optional[str] = None


class Git:
    """The two Git facts the usage rules need, from the checkout that holds this file."""

    def __init__(self, root: pathlib.Path):
        self.root = root

    def _run(self, *args) -> Optional[str]:
        try:
            result = subprocess.run(['git', '-C', str(self.root), *args], capture_output=True, text=True,
                                    timeout=60, check=False)
        except (OSError, subprocess.SubprocessError):
            return None
        return result.stdout if result.returncode == 0 else None

    def head(self) -> Optional[str]:
        out = self._run('rev-parse', 'HEAD')
        return None if out is None else out.strip()

    def clean(self) -> Optional[bool]:
        out = self._run('status', '--porcelain', '--untracked-files=all')
        return None if out is None else out == ''


def checkout_root() -> pathlib.Path:
    return pathlib.Path(__file__).resolve().parents[2]


def inside_git_worktree(path: pathlib.Path) -> bool:
    """Whether ``path`` or an ancestor holds ``.git`` (a worktree, a submodule or a repository)."""
    return any((candidate / '.git').exists() for candidate in (path, *path.parents))


def session_date_problem(session_name: str, today: datetime.date) -> Optional[str]:
    match = SESSION_PATTERN.fullmatch(session_name)
    if match is None:
        return '--session-name is not kiro-ki10-<AAAAMMDD>'
    text = match[1]
    year, month, day = int(text[:4]), int(text[4:6]), int(text[6:])
    if not (1 <= month <= 12 and 1 <= day <= calendar.monthrange(year, month)[1]):
        return '--session-name does not carry a calendar date'
    date = datetime.date(year, month, day)
    if date not in (today, today - datetime.timedelta(days=1)):
        return '--session-name does not carry the UTC date of the window (today, or yesterday past midnight)'
    return None


def environment_problems(environ) -> list:
    names = sorted(name for name in environ
                   if name == REFUSED_PREFIX or name.startswith(REFUSED_PREFIX + '_') or name in REFUSED_VARIABLES)
    return [f'the variable {name} is set; the harness refuses it' for name in names]


def configuration_problems(config: RunConfig, *, today: datetime.date, git: Git, run: bool) -> list:
    """Every usage rule ``config`` breaks; the messages never repeat a configured value."""
    problems = []
    if config.account != DEV_ACCOUNT:
        problems.append('--account is not the DEV account of D-A2')
    if config.region != DEV_REGION:
        problems.append('--region is not the DEV region of D-A2')
    match = ROLE_ARN_PATTERN.fullmatch(config.role_arn) if isinstance(config.role_arn, str) else None
    if match is None:
        problems.append('--role-arn is not an IAM role ARN without a path')
    elif match[1] != config.account:
        problems.append('--role-arn is not a role of --account')
    problem = session_date_problem(config.session_name, today) if isinstance(config.session_name, str) else \
        '--session-name is missing'
    if problem:
        problems.append(problem)
    if config.repository != CONFORMANCE_REPOSITORY:
        problems.append('--repository is not the conformance repository of CL-10 D-A4 and CL-13 §11.1')
    if config.absent_repository != ABSENT_REPOSITORY:
        problems.append('--absent-repository is not the absent name of CL-13 §11.1')
    if not isinstance(config.window, str) or WINDOW_PATTERN.fullmatch(config.window) is None:
        problems.append(f'--window does not match {WINDOW_PATTERN.pattern}')
    if not isinstance(config.sha, str) or SHA_PATTERN.fullmatch(config.sha) is None:
        problems.append('--sha is not 40 lowercase hexadecimal digits')
    else:
        head = git.head()
        if head is None:
            problems.append('the HEAD of this checkout could not be read')
        elif head != config.sha:
            problems.append('--sha is not the HEAD of this checkout')
    clean = git.clean()
    if clean is None:
        problems.append('the status of this checkout could not be read')
    elif not clean:
        problems.append('this checkout is not clean')
    if run:
        profile = config.profile
        if not isinstance(profile, str) or PROFILE_PATTERN.fullmatch(profile) is None or profile.lower() == 'default':
            problems.append('--profile is not an explicit named profile')
        out = config.out
        if not isinstance(out, str) or not out or not os.path.isabs(out):
            problems.append('--out is not an absolute path')
        else:
            path = pathlib.Path(out)
            if path.exists() or path.is_symlink():
                problems.append('--out already exists')
            elif not path.parent.is_dir():
                problems.append('the parent of --out is not a directory')
            elif inside_git_worktree(path.parent.resolve()):
                problems.append('--out lies inside a Git worktree')
    return problems


# --- masking (KI-11 mould; request item 4) ---------------------------------------------------------------


class Masker:
    """Fixed markers for the account, ARNs, URIs, role, session and repository names."""

    def __init__(self, config: RunConfig):
        self.names = [(config.absent_repository, '<ABSENT_REPOSITORY>'),
                      (config.repository, '<REPOSITORY>'),
                      (config.session_name, '<SESSION>')]
        match = ROLE_ARN_PATTERN.fullmatch(config.role_arn or '')
        if match:
            self.names.append((match[2], '<ROLE>'))
        self.names = [(real, alias) for real, alias in self.names if real]
        self.names.sort(key=lambda pair: -len(pair[0]))
        self.account = config.account

    def __call__(self, text: str) -> str:
        text = _ARN.sub('<ARN>', text)
        text = _REGISTRY_URI.sub('<REPOSITORY_URI>', text)
        for real, alias in self.names:
            text = text.replace(real, alias)
        return _TWELVE_DIGITS.sub('<ACCOUNT>', text)

    def residue(self, text: str) -> list:
        """What the masking would have to hide and is still in ``text``: a kind per finding, never a value."""
        found = []
        if _TWELVE_DIGITS.search(text) or (self.account and self.account in text):
            found.append('twelve-digit number')
        if 'arn:aws' in text:
            found.append('ARN')
        if '.dkr.ecr.' in text:
            found.append('registry URI')
        found += [f'name {alias}' for real, alias in self.names if real in text]
        return found


# --- the session of CL-09 §4.4 ---------------------------------------------------------------------------


class ProfileRefused(Exception):
    """The profile is missing or is not the job's web identity profile (a usage fact, exit 2)."""


def session_variables(region: str) -> dict:
    return {
        'region': region,
        'sts_regional_endpoints': 'regional',
        'retry_mode': 'standard',
        'max_attempts': 1,
        'ignore_configured_endpoint_urls': True,
        'use_fips_endpoint': False,
        'use_dualstack_endpoint': False,
    }


def client_config(region: str) -> botocore.config.Config:
    """The default Config of the session and the Config of the STS client."""
    return botocore.config.Config(region_name=region, connect_timeout=CONNECT_TIMEOUT_SECONDS,
                                  read_timeout=READ_TIMEOUT_SECONDS, retries=dict(RETRIES),
                                  ignore_configured_endpoint_urls=True, use_fips_endpoint=False,
                                  use_dualstack_endpoint=False)


def profile_problems(core: botocore.session.Session, config: RunConfig) -> list:
    """Every way the profile differs from the job's web identity profile; never repeats a value."""
    profiles = core.full_config.get('profiles', {})
    profile = profiles.get(config.profile)
    if not isinstance(profile, dict):
        return ['the profile is not in the AWS configuration']
    problems = [f'the profile has the key {key}, outside the web identity profile' for key in sorted(profile)
                if key not in PROFILE_KEYS]
    problems += [f'the profile lacks {key}' for key in sorted(PROFILE_KEYS - set(profile))]
    if profile.get('role_arn') not in (None, config.role_arn):
        problems.append('the role_arn of the profile is not --role-arn')
    if profile.get('role_session_name') not in (None, config.session_name):
        problems.append('the role_session_name of the profile is not --session-name')
    if profile.get('region') not in (None, config.region):
        problems.append('the region of the profile is not --region')
    return problems


def open_session(config: RunConfig, core: Optional[botocore.session.Session] = None) -> boto3.session.Session:
    """A boto3 session bound to the job's profile, over a botocore session pinned as in CL-09 §4.4."""
    core = core or botocore.session.Session()
    for name, value in session_variables(config.region).items():
        core.set_config_variable(name, value)
    core.set_default_client_config(client_config(config.region))
    problems = profile_problems(core, config)
    if problems:
        raise ProfileRefused('; '.join(problems))
    try:
        session = boto3.session.Session(botocore_session=core, profile_name=config.profile)
    except botocore.exceptions.ProfileNotFound as error:
        raise ProfileRefused('the profile is not in the AWS configuration') from error
    resolver = botocore.credentials.create_credential_resolver(core, region_name=config.region)
    for name in NOT_THE_PROFILE:
        resolver.remove(name)
    core.register_component('credential_provider', resolver)
    return session


def client_problems(client, service: str, region: str) -> list:
    """The pins of the session and of CL-13 §3.4 a client breaks; reads only its declared state."""
    meta = client.meta
    expected = sts_endpoint(region) if service == 'sts' else ecr_endpoint(region)
    problems = []
    if meta.service_model.service_name != service:
        problems.append(f'client of service {meta.service_model.service_name}, expected {service}')
    if meta.region_name != region:
        problems.append('client region differs from --region')
    if meta.endpoint_url != expected:
        problems.append(f'client endpoint is not {expected}')
    retries = meta.config.retries
    if not isinstance(retries, dict) or retries.get('total_max_attempts') != 1 or retries.get('mode') != 'standard':
        problems.append('client retries are not one attempt in standard mode')
    if (meta.config.connect_timeout, meta.config.read_timeout) != (CONNECT_TIMEOUT_SECONDS, READ_TIMEOUT_SECONDS):
        problems.append('client timeouts are not 10 s and 30 s')
    return problems


# --- boundary and recorder on every client ---------------------------------------------------------------


class BoundaryRefused(Exception):
    """A call outside CL-13 §11.1, refused before it was built (a harness fault, exit 6)."""


READS = frozenset({'DescribeImages', 'BatchGetImage', 'DescribeRepositories'})
DRIVER_OPERATIONS = frozenset({'DescribeImages', 'BatchGetImage', 'PutImage', 'DescribeRepositories'})
RAW_OPERATIONS = frozenset({'DescribeImages', 'BatchGetImage', 'DescribeRepositories', 'PutImage',
                            'InitiateLayerUpload', 'UploadLayerPart', 'CompleteLayerUpload', 'BatchDeleteImage',
                            'BatchCheckLayerAvailability'})


class Boundary:
    """The ``before-parameter-build`` check of one client: every form of every call (KI-11 review, F2)."""

    def __init__(self, *, service: str, account: str, operations: frozenset, reads: frozenset,
                 writes: frozenset, owned: Callable[[], frozenset],
                 layers: Callable[[], frozenset] = lambda: frozenset()):
        self.service, self.account, self.operations = service, account, operations
        self.reads, self.writes, self.owned, self.layers = reads, writes, owned, layers
        self.refused = []

    def problems(self, operation: str, params: dict) -> list:
        if self.service == 'sts':
            if operation != 'GetCallerIdentity':
                return [f'{operation} is not the identity call']
            return ['GetCallerIdentity takes no parameter'] if params else []
        if operation not in self.operations:
            return [f'{operation} is not an operation of CL-13 §11.1 for this client']
        problems = []
        if 'nextToken' in params:
            problems.append('nextToken is never sent')
        if params.get('registryId') != self.account:
            problems.append('registryId is absent or not --account')
        allowed = self.reads if operation in READS else self.writes
        if operation == 'DescribeRepositories':
            names = params.get('repositoryNames')
            if 'repositoryName' in params:
                problems.append('DescribeRepositories takes repositoryNames')
            if not isinstance(names, list) or len(names) != 1:
                problems.append('DescribeRepositories needs exactly one repository name')
            elif names[0] not in allowed:
                problems.append('the repository is outside CL-13 §11.1')
        else:
            name = params.get('repositoryName')
            if name is None:
                problems.append('the call has no repository name')
            elif name not in allowed:
                problems.append('the repository is outside CL-13 §11.1')
        if operation == 'BatchCheckLayerAvailability':
            # not in READS: the repository is checked against ``writes`` (the conformance repository only,
            # never the absent name), and the digest must be a layer this run sent and confirmed (TE-1w)
            digests = params.get('layerDigests')
            if not isinstance(digests, list) or len(digests) != 1:
                problems.append('BatchCheckLayerAvailability needs exactly one layer digest')
            elif digests[0] not in self.layers():
                problems.append('BatchCheckLayerAvailability of a layer this run did not send')
        if operation == 'BatchDeleteImage':
            ids = params.get('imageIds')
            owned = self.owned()
            if not isinstance(ids, list) or not ids:
                problems.append('BatchDeleteImage needs image ids')
            elif not all(isinstance(item, dict) and set(item) == {'imageDigest'} and item['imageDigest'] in owned
                         for item in ids):
                problems.append('BatchDeleteImage of an image this run does not own')
        return problems

    def __call__(self, params=None, model=None, **kwargs):
        operation = getattr(model, 'name', None) or (kwargs.get('event_name') or '').rpartition('.')[2]
        problems = self.problems(operation, params if isinstance(params, dict) else {})
        if problems:
            self.refused.append((operation, problems))
            raise BoundaryRefused(f'{self.service} {operation}: ' + '; '.join(problems))


def sanitize(value):
    """The recorded form of parameters and answers: no metadata but status and retries, and the manifest
    texts and layer bytes replaced by their SHA-256 and length."""
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            if key == 'ResponseMetadata' and isinstance(item, dict):
                result[key] = {name: item.get(name) for name in ('HTTPStatusCode', 'RetryAttempts')}
            elif key in ('imageManifest', 'layerPartBlob') and isinstance(item, (str, bytes)):
                data = item.encode('utf-8') if isinstance(item, str) else item
                result[key] = {'sha256': sha256_hex(data), 'length': len(data)}
            else:
                result[key] = sanitize(item)
        return result
    if isinstance(value, (list, tuple)):
        return [sanitize(item) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if isinstance(value, bytes):
        return {'sha256': sha256_hex(value), 'length': len(value)}
    return repr(value)


def h12_items(images, failures) -> int:
    """The H-12 count of one recorded BatchGetImage answer for one id (K-13): the items of images and
    failures, except that two or more images, with failures an empty list, count as one when they are
    equal in the five fields CL-13 W2 compares (§6.2) and their imageId.imageDigest is text: equal images
    "of the same digest" (#110). The tag is not compared: the driver does not keep it. An entry that is
    not an object, an imageId that is not an object, a digest that is not text (missing or null
    included), or another field of another type never matches. Here the classifier is stricter than W2,
    which matches None with None and then refuses the image (W6 to W9)."""
    items = sum(len(part) for part in (images, failures) if isinstance(part, list))
    if items > 1 and isinstance(failures, list) and not failures and isinstance(images, list):
        first = _h12_fields(images[0])
        if first is not None and all(_h12_fields(entry) == first for entry in images[1:]):
            return 1
    return items


def _h12_fields(entry):
    """registryId, repositoryName and imageManifestMediaType of one recorded image, each text or None,
    then imageId.imageDigest, which must be text, and imageManifest, as recorded (its SHA-256 and length,
    ``sanitize``) or as text. None when the entry can never be equal to another."""
    if not isinstance(entry, dict):
        return None
    image_id = entry.get('imageId')
    if not (image_id is None or isinstance(image_id, dict)):
        return None
    manifest = entry.get('imageManifest')
    if isinstance(manifest, dict):
        recorded = manifest.get('sha256'), manifest.get('length')
        if set(manifest) != {'sha256', 'length'} or not isinstance(recorded[0], str) \
                or type(recorded[1]) is not int:
            return None
        manifest = recorded
    elif not (manifest is None or isinstance(manifest, str)):
        return None
    digest = (image_id or {}).get('imageDigest')
    fields = (entry.get('registryId'), entry.get('repositoryName'), entry.get('imageManifestMediaType'))
    if not isinstance(digest, str) or not all(field is None or isinstance(field, str) for field in fields):
        return None
    return fields + (digest, manifest)


class Recorder:
    """Call evidence and received-byte validation; never supplies a response or changes a request."""

    def __init__(self, label: str, now: Callable[[], datetime.datetime], monotonic: Callable[[], float]):
        self.label, self.now, self.monotonic = label, now, monotonic
        self.calls = []
        self._current = None

    def on_params(self, params=None, model=None, **kwargs):
        self._current = {'client': self.label, 'operation': getattr(model, 'name', None),
                         'request': sanitize(params or {}), 'at': iso(self.now()), 'sends': 0,
                         'status': None, 'retry_attempts': None, 'answer': None, 'outcome': 'NO_ANSWER',
                         '_start': self.monotonic()}
        self.calls.append(self._current)

    def on_send(self, **kwargs):
        if self._current is not None:
            self._current['sends'] += 1

    def on_wire(self, response_dict=None, operation_model=None, **kwargs):
        """Validate received ECR JSON before the SDK converts it, without replaying the converter.

        The evidence is the actual status/bytes and their schema, not an exception
        class, a stack frame, or the mere fact that before-parse ran. Unexpected
        decoder/converter/program errors propagate. No SDK exception is relabelled
        here. STS remains under its separate identity check.
        """
        current = self._current
        if current is None or getattr(operation_model, 'name', None) != current['operation']:
            raise TransportDefect('ECR response without its active request')
        if type(response_dict) is not dict or type(response_dict.get('status_code')) is not int \
                or type(response_dict.get('body')) is not bytes:
            raise TransportDefect('ECR response event without status and bytes')
        body, status = response_dict['body'], response_dict['status_code']
        current.update(response_received=True, status=status, wire_sha256=sha256_hex(body), wire_length=len(body))
        problem, error_code = wire_problem(body, operation_model.output_shape if status < 300 else None)
        current['wire_error_code'] = error_code
        if problem is not None:
            current['wire_validation'] = problem
            raise UnusableResponse(problem)
        current['wire_validation'] = 'VALID'
        if current['operation'] == 'DescribeImages' and status < 300:
            # The SDK drops null structure members. Preserve only this bounded fact
            # from the received bytes; DR-03 alone interprets it, on its own call.
            details = json.loads(body).get('imageDetails')
            if isinstance(details, list) and any(isinstance(item, dict) and 'imageTags' in item
                                                 and item['imageTags'] is None for item in details):
                current['image_tags_null_on_wire'] = True

    def on_after_call(self, http_response=None, parsed=None, model=None, **kwargs):
        current = self._current
        if current is None:
            return
        parsed = parsed if isinstance(parsed, dict) else {}
        metadata = parsed.get('ResponseMetadata') if isinstance(parsed.get('ResponseMetadata'), dict) else {}
        status = getattr(http_response, 'status_code', None)
        current['status'] = status if isinstance(status, int) else metadata.get('HTTPStatusCode')
        current['retry_attempts'] = metadata.get('RetryAttempts')
        current['answer'] = sanitize(parsed)
        error = parsed.get('Error') if isinstance(parsed.get('Error'), dict) else None
        current['outcome'] = 'ERROR' if error is not None or (isinstance(current['status'], int)
                                                              and current['status'] >= 300) else 'OK'
        current['code'] = error.get('Code') if error else None
        # A numeric SDK fallback, an unknown name or a header override is not
        # proof of a functional refusal. Bind the parsed code to the received
        # JSON envelope; Stubber/after-call data alone supplies no such proof.
        current['functional_put_refusal'] = (
            current['operation'] == 'PutImage' and current.get('wire_validation') == 'VALID'
            and current.get('wire_error_code') == current['code']
            and ((current['status'] == 400 and current['code'] in PUT_REFUSAL_CODES)
                 or (current['status'] in (401, 403) and current['code'] in AUTH_REFUSAL_CODES)))
        current['duration_ms'] = round((self.monotonic() - current.pop('_start')) * 1000, 1)

    def since(self, mark: int) -> list:
        return self.calls[mark:]

    def finish(self):
        for call in self.calls:
            call.pop('_start', None)


def instrument(client, *, label, boundary: Boundary, recorder: Recorder) -> None:
    service = client.meta.service_model.service_name
    events = client.meta.events
    # The recorder sees every attempt first, even one the boundary then refuses (register_first keeps order).
    events.register_first(f'before-parameter-build.{service}', recorder.on_params)
    events.register_first(f'before-parameter-build.{service}', boundary)
    events.register_first(f'before-send.{service}', recorder.on_send)
    if service == 'ecr':
        events.register_first('before-parse.ecr', recorder.on_wire)
    events.register(f'after-call.{service}', recorder.on_after_call)


# --- the run ---------------------------------------------------------------------------------------------


class Stop(Exception):
    """A fault that ends the cases; the cleanup still runs."""


class UnusableResponse(Exception):
    """A received response failed a concrete bytes/structure check; not a program error."""


def wire_problem(body: bytes, shape) -> tuple[Optional[str], Optional[str]]:
    """Return (problem, explicit error code); the SDK converter is never replayed.

    This does not validate semantic observations such as an accepted negative
    probe. Missing optional members are left to their case, except PutImage's
    confirmation envelope, checked by put_confirmation_problem below. VALID
    means these bounded checks passed, not that all conversion is infallible.
    """
    try:
        text = body.decode('utf-8')
    except UnicodeDecodeError:
        return 'response bytes are not UTF-8', None
    try:
        document = json.loads(text)
    except json.JSONDecodeError:
        return 'response bytes are not a JSON object', None
    if type(document) is not dict:
        return 'response JSON root is not an object', None

    def scalar_problem(value):
        if type(value) is float and not math.isfinite(value):
            return 'response JSON contains a nonfinite number'
        if type(value) is str:
            try:
                value.encode('utf-8')
            except UnicodeEncodeError:
                return 'response JSON contains a non-scalar string'
        children = value.values() if type(value) is dict else value if type(value) is list else ()
        return next((problem for child in children if (problem := scalar_problem(child))), None)

    def shape_problem(value, expected):
        kind = expected.type_name
        if kind == 'structure':
            if type(value) is not dict:
                return 'response structure is not an object'
            for name, member in expected.members.items():
                if name in value and value[name] is not None:
                    problem = shape_problem(value[name], member)
                    if problem:
                        return problem
        elif kind == 'list':
            if type(value) is not list:
                return 'response collection is not an array'
            for item in value:
                problem = shape_problem(item, expected.member)
                if problem:
                    return problem
        elif kind == 'map':
            if type(value) is not dict:
                return 'response map is not an object'
            for key, item in value.items():
                problem = shape_problem(key, expected.key) or shape_problem(item, expected.value)
                if problem:
                    return problem
        elif kind == 'timestamp':
            return timestamp_problem(value)
        elif kind == 'string' and type(value) is not str:
            return 'response string has another type'
        elif kind in ('integer', 'long') and type(value) is not int:
            return 'response integer has another type'
        elif kind == 'boolean' and type(value) is not bool:
            return 'response boolean has another type'
        return None

    problem = scalar_problem(document)
    if problem:
        return problem, None
    if shape is None:
        if any(name in document and type(document[name]) is not str for name in ('__type', 'message', 'Message')):
            return 'response error fields have invalid types', None
        # Match the JSON protocol's namespace/suffix normalization, never its
        # numeric fallback. A syntactically valid unknown code remains only an
        # observation; PUT_REFUSAL_CODES determines usable negative receipts.
        code = document.get('__type', '').split(':', 1)[0].rsplit('#', 1)[-1]
        if re.fullmatch(r'[A-Za-z][A-Za-z0-9]*', code) is None:
            return 'response error lacks an explicit functional code', None
        return None, code
    return shape_problem(document, shape), None


# Restrict lexical forms before stdlib calendar checks. fromisoformat alone
# accepts arbitrary separators, week dates and offsets with seconds which the
# pinned native JSON timestamp converter does not accept. Neither check calls
# or replays that converter. Dates/offsets still undergo range validation.
WIRE_ISO_TIMESTAMP = re.compile(
    r'(?:[0-9]{4}-[0-9]{2}-[0-9]{2}|[0-9]{8})'
    r'(?:[Tt\s][0-9]{2}(?::?[0-9]{2}(?::?[0-9]{2}(?:[.,][0-9]+)?)?)?'
    r'(?:[Zz]|[+-][0-9]{2}(?::?[0-9]{2})?)?)?')


def timestamp_problem(value) -> Optional[str]:
    """Check the SDK's documented epoch/ISO-8601/RFC-822 forms independently.

    No SDK parser/converter is called here or replayed after an exception. The
    value is left untouched for its single native conversion. This is a wire
    input check, not evidence about unexpected exceptions in program code.
    """
    if type(value) not in (int, float, str):
        return 'response timestamp has another type'
    try:
        number = float(value)
    except OverflowError:
        return 'response timestamp is outside the supported range'
    except ValueError:
        number = None
    if number is not None:
        try:
            datetime.datetime.fromtimestamp(number, datetime.timezone.utc)
        except (OverflowError, OSError, ValueError):
            return 'response timestamp is outside the supported range'
        return None
    if WIRE_ISO_TIMESTAMP.fullmatch(value):
        try:
            datetime.datetime.fromisoformat(value.replace('z', 'Z'))
            return None
        except ValueError:
            return 'response ISO timestamp has invalid date/time fields'
    # Preserve the existing RFC check, including named zones and short years;
    # the incompatible ISO constructions above are not RFC dates either.
    try:
        email.utils.parsedate_to_datetime(value)
        return None
    except (TypeError, ValueError, IndexError, OverflowError):
        return 'response timestamp is outside the supported epoch/ISO/RFC wire forms'


# Positive functional negatives of PutImage and common request rejection,
# paired with HTTP 400 (CL-13 §§6.5/7.2). Auth negatives below need 401/403.
# Unknown errors are not evidence that a possibly sent write had no effect.
PUT_REFUSAL_CODES = frozenset({
    'ImageAlreadyExistsException', 'ImageDigestDoesNotMatchException',
    'ImageTagAlreadyExistsException', 'InvalidParameterException', 'KmsException',
    'LayersNotFoundException', 'LimitExceededException', 'ReferencedImagesNotFoundException',
    'RepositoryNotFoundException', 'ThrottlingException', 'ValidationException', 'ValidationError',
})
# CL-13 §5.6 and ERR-01 name all six. The port maps any 401/403 to
# AccessDenied, but this journal still requires an identifiable contracted
# negative, not status alone or an arbitrary new code as proof of no write.
AUTH_REFUSAL_CODES = frozenset({
    'AccessDeniedException', 'ExpiredTokenException', 'UnrecognizedClientException',
    'IncompleteSignature', 'OptInRequired', 'NotAuthorized',
})


def put_confirmation_problem(call: dict) -> Optional[str]:
    """Validate a PutImage receipt against the exact request bytes, resource and tag.

    A negative probe may intentionally supply another imageDigest: retain that
    field as an observation, but a returned manifest must still bind its own
    digest to the bytes actually sent. Confirmation is not proof of creation.
    """
    answer, request = call.get('answer'), call['request']
    image = answer.get('image') if isinstance(answer, dict) else None
    identity = image.get('imageId') if isinstance(image, dict) else None
    if not isinstance(identity, dict) or not isinstance(request.get('imageManifest'), dict):
        return 'PutImage response lacks image/imageId/manifest'
    if any(type(image.get(name)) is not str or not image[name]
           for name in ('registryId', 'repositoryName', 'imageManifestMediaType')):
        return 'PutImage response lacks resource/media identity'
    expected = 'sha256:' + request['imageManifest']['sha256']
    if image.get('registryId') != request.get('registryId') or \
            image.get('repositoryName') != request.get('repositoryName'):
        return 'PutImage response resource differs from request'
    if identity.get('imageDigest') != expected or image.get('imageManifest') != request['imageManifest']:
        return 'PutImage response digest/content differs from sent manifest'
    if image.get('imageManifestMediaType') != request.get('imageManifestMediaType'):
        return 'PutImage response media type differs from request'
    if identity.get('imageTag') != request.get('imageTag'):
        return 'PutImage response tag differs from request'
    return None


@dataclasses.dataclass
class CaseRecord:
    id: str
    result: str = NAO_EXECUTADO
    notes: list = dataclasses.field(default_factory=list)
    steps: list = dataclasses.field(default_factory=list)
    started_at: Optional[str] = None
    finished_at: Optional[str] = None

    def as_dict(self) -> dict:
        return {'id': self.id, 'title': CASE_TITLES[self.id], 'decides': list(CASE_DECIDES[self.id]),
                'result': self.result, 'notes': self.notes, 'steps': self.steps, 'started_at': self.started_at,
                'finished_at': self.finished_at}


def error_pair(error) -> tuple:
    """(status, code) of a ClientError or StorageError, also as the cause of a port error; (None, kind)
    otherwise (a lost answer, or a port error with no remote answer)."""
    if isinstance(error, PortError) and isinstance(error.__cause__, (StorageError, botocore.exceptions.ClientError)):
        error = error.__cause__
    if isinstance(error, StorageError):
        return error.status, error.code
    if isinstance(error, botocore.exceptions.ClientError):
        response = error.response if isinstance(error.response, dict) else {}
        meta = response.get('ResponseMetadata') if isinstance(response.get('ResponseMetadata'), dict) else {}
        info = response.get('Error') if isinstance(response.get('Error'), dict) else {}
        return meta.get('HTTPStatusCode'), info.get('Code')
    return None, type(error).__name__


# Transport loss subset of CL-11 (CL-13 §3.4, rule 2). A ResponseParserError
# alone proves neither malformed remote bytes nor loss; concrete bad wire data
# is diagnosed above, and unexpected parser/program exceptions retain fault.
RESPONSE_LOST = (
    botocore.exceptions.ConnectionError,
    botocore.exceptions.HTTPClientError,
    botocore.exceptions.IncompleteReadError,
    botocore.exceptions.FlexibleChecksumError,
    urllib3.exceptions.HTTPError,
)
# What a step records as an answer that did not conclude: no status, 401/403, throttling, 5xx.
UNCONCLUDING_CODES = frozenset({'ThrottlingException', 'ServiceUnavailable', 'ServerException',
                                'InternalFailure', 'RequestTimeoutException'})


def unconcluding(pair: tuple) -> bool:
    status, code = pair
    return status is None or status in (401, 403) or (isinstance(status, int) and status >= 500) or \
        code in UNCONCLUDING_CODES


class Run:
    """One window: the cases of CL-13 §11.3 over the injected session, with the record of every step."""

    def __init__(self, config: RunConfig, session: boto3.session.Session, *, now, monotonic, sleep, log):
        self.config, self.session = config, session
        self.now, self.monotonic, self.sleep, self.log = now, monotonic, sleep, log
        self.images = test_images.build(config.window)
        self.cases = {case: CaseRecord(case) for case, _, _ in CASES}
        self.hypotheses = {name: {'results': [], 'observed': []} for name in HYPOTHESES}
        self.identity = {'checks': [], 'result': None}
        self.preexistence = {'checks': [], 'result': None}
        self.owned: list = []          # confirmed test writes under the Owner's external exclusivity premise
        self.layers: list = []         # layer digests this run sent and the repository confirmed (TE-1w)
        self.residues: list = []       # possible residues: writes without a conclusive answer
        self.write_attempts: list = []
        self.wrote = False
        self.fault: Optional[str] = None
        self.cleanup: dict = {'executed': False, 'deleted': [], 'already_absent': [], 'not_deleted': [],
                              'confirmed_absent': [], 'not_confirmed': [], 'complete': None}
        self.recorders: dict = {}
        self.boundaries: dict = {}
        self.sts = self.driver_client = self.raw = self.transport = self.registry = None
        self.stable_now: Optional[str] = None
        self.uploaded: dict = {}

    # --- clients -----------------------------------------------------------------------------------------

    def _instrument(self, client, label, operations, reads, writes):
        service = client.meta.service_model.service_name
        boundary = Boundary(service=service, account=self.config.account, operations=operations, reads=reads,
                            writes=writes, owned=lambda: frozenset(self.owned),
                            layers=lambda: frozenset(self.layers))
        recorder = Recorder(label, self.now, self.monotonic)
        instrument(client, label=label, boundary=boundary, recorder=recorder)
        self.boundaries[label], self.recorders[label] = boundary, recorder

    def check_identity(self) -> bool:
        config = self.config
        sts = self.session.client('sts', region_name=config.region, config=client_config(config.region))
        self._instrument(sts, 'sts', frozenset({'GetCallerIdentity'}), frozenset(), frozenset())
        self.sts = sts
        problems = client_problems(sts, 'sts', config.region)
        self.identity['checks'].append({'check': 'STS client endpoint, region, retries and timeouts',
                                        'result': CONFORME if not problems else DIVERGENTE, 'problems': problems})
        if problems:
            self.identity['result'] = 'NO_GO'
            return False
        try:
            answer = sts.get_caller_identity()
        except (botocore.exceptions.ClientError, botocore.exceptions.BotoCoreError, urllib3.exceptions.HTTPError) \
                as error:
            status, code = error_pair(error)
            self.identity['checks'].append({'check': 'GetCallerIdentity answered', 'result': INCONCLUSIVO,
                                            'status': status, 'code': code})
            self.identity['result'] = 'NO_GO'
            return False
        account = answer.get('Account') if isinstance(answer, dict) else None
        arn = answer.get('Arn') if isinstance(answer, dict) else None
        account_ok = account == config.account
        arn_ok = arn == expected_caller_arn(config.account, config.role_arn, config.session_name)
        self.identity['checks'] += [
            {'check': 'Account is --account', 'result': CONFORME if account_ok else DIVERGENTE},
            {'check': 'Arn is the assumed-role session of the configured role and session',
             'result': CONFORME if arn_ok else DIVERGENTE}]
        self.identity['result'] = 'GO' if account_ok and arn_ok else 'NO_GO'
        return account_ok and arn_ok

    def open_ecr(self) -> bool:
        config = self.config
        repository = frozenset({config.repository})
        self.driver_client = new_ecr_client(self.session, config.region)
        self.raw = new_ecr_client(self.session, config.region)
        problems = client_problems(self.raw, 'ecr', config.region) + client_problems(self.driver_client, 'ecr',
                                                                                    config.region)
        if problems:
            self.identity['checks'].append({'check': 'ECR clients', 'result': DIVERGENTE, 'problems': problems})
            return False
        self._instrument(self.driver_client, 'driver', DRIVER_OPERATIONS, repository, repository)
        self._instrument(self.raw, 'raw', RAW_OPERATIONS, frozenset({config.repository, config.absent_repository}),
                         repository)
        try:
            self.transport = Boto3EcrTransport(self.driver_client, region=config.region)
            destination = RegistryDestination(environment=ENVIRONMENT, registry_id=config.account,
                                              region=config.region,
                                              repositories=((CONFORMANCE_ARTIFACT, config.repository),),
                                              transport=self.transport)
            self.registry = EcrImageRegistry((destination,))
        except ValueError as error:
            self.identity['checks'].append({'check': 'driver and adapter construction', 'result': DIVERGENTE,
                                            'problems': [str(error)]})
            return False
        self.identity['checks'].append({'check': 'ECR clients and the CO-08 driver and adapter', 'result': CONFORME})
        return True

    # --- one step of a case ------------------------------------------------------------------------------

    def _mark(self) -> dict:
        return {label: len(recorder.calls) for label, recorder in self.recorders.items()}

    def _calls_since(self, mark: dict) -> list:
        found = []
        for label, recorder in self.recorders.items():
            found += recorder.since(mark.get(label, 0))
        return sorted(found, key=lambda call: call['at'])

    def step(self, case: CaseRecord, label: str, action: Callable, *, record=True):
        """Run one action; return ('ok', value) or ('error', exception). A boundary refusal or a transport
        defect stops the cases."""
        mark = self._mark()
        started = self.monotonic()
        entry = {'step': label, 'at': iso(self.now())}
        try:
            value = action()
            outcome = ('ok', value)
            entry['outcome'] = 'returned'
        except (BoundaryRefused, TransportDefect) as error:
            entry['outcome'] = type(error).__name__
            entry['detail'] = str(error)
            entry['calls'] = self._calls_since(mark)
            case.steps.append(entry)
            raise Stop(f'{case.id} {label}: {type(error).__name__}') from error
        except (PortError, StorageError, ResponseLost, UnusableResponse,
                botocore.exceptions.ClientError, *RESPONSE_LOST) as error:
            # Do not inherit the protected driver's broad converter-error translation.
            # Concrete bad bytes are diagnosed by on_wire; arbitrary program errors
            # remain defects, with any unfinished write separately recorded below.
            origin = error
            while origin.__cause__ is not None:
                origin = origin.__cause__
            if isinstance(origin, (AttributeError, TypeError, ValueError, botocore.parsers.ResponseParserError)):
                raise origin
            observed_calls = self._calls_since(mark)
            if isinstance(origin, RESPONSE_LOST) and (
                    not any(call['sends'] or call.get('response_received') for call in observed_calls)
                    or (observed_calls and observed_calls[-1].get('response_received'))):
                # No dispatch occurred, or the entire nonstreaming body was
                # received. A lookalike transport exception at either point
                # is not evidence of a lost HTTP response on this pinned path.
                raise origin
            outcome = ('error', error)
            status, code = error_pair(error)
            entry.update(outcome=type(error).__name__, status=status, code=code, detail=str(error))
        finally:
            self._capture_writes(self._calls_since(mark))
        entry['duration_ms'] = round((self.monotonic() - started) * 1000, 1)
        entry['calls'] = self._calls_since(mark)
        if record:
            case.steps.append(entry)
        return outcome

    def _residue(self, digest: str, reason: str, **detail):
        value = {'digest': digest, 'reason': reason, **detail}
        if value not in self.residues:
            self.residues.append(value)

    def _capture_writes(self, calls):
        """Record attempts/confirmations separately, retaining the sent manifest's identity.

        A before-send marker is not proof of server execution. Missing confirmation
        after a dispatch attempt is conservatively uncertain; a program exception
        is never converted into a remote exception by this journal.
        """
        for call in calls:
            if call['operation'] != 'PutImage':
                continue
            request = call['request']
            manifest = request.get('imageManifest')
            if not isinstance(manifest, dict) or not isinstance(manifest.get('sha256'), str):
                continue
            digest = 'sha256:' + manifest['sha256']
            status = call.get('status')
            attempt = {'digest': digest, 'requested_digest': request.get('imageDigest'),
                       'tag': request.get('imageTag'), 'client': call['client'], 'at': call['at'],
                       'sends': call['sends'], 'status': status, 'code': call.get('code'),
                       'wire_error_code': call.get('wire_error_code'),
                       'wire_validation': call.get('wire_validation'), 'result': 'NOT_SENT'}
            reason = None
            if status == 200:
                reason = put_confirmation_problem(call)
                attempt['result'] = 'CONFIRMED_RESPONSE' if reason is None else 'UNCONFIRMED'
            elif type(status) is int and 400 <= status < 500 and call.get('outcome') == 'ERROR' \
                    and call.get('functional_put_refusal') is True:
                attempt['result'] = 'REFUSED'
            elif call['sends'] or call.get('response_received') or status is not None:
                reason = 'PutImage attempted without a usable confirmation'
                attempt['result'] = 'UNCONFIRMED'
            if reason is not None:
                image = (call.get('answer') or {}).get('image')
                identity = image.get('imageId') if isinstance(image, dict) else None
                echoed = identity.get('imageDigest') if isinstance(identity, dict) else None
                self._residue(digest, reason, requested_digest=request.get('imageDigest'),
                              tag=request.get('imageTag'), reported_digest=echoed,
                              wire_validation=call.get('wire_validation'))
                attempt['reason'] = reason
            self.write_attempts.append(attempt)

    def confirmed_put(self, case: CaseRecord) -> bool:
        calls = [call for call in case.steps[-1]['calls'] if call['operation'] == 'PutImage']
        return bool(calls) and calls[-1]['status'] == 200 and put_confirmation_problem(calls[-1]) is None

    def _driver_calls(self, entry_calls, operation=None) -> list:
        return [call for call in entry_calls if call['client'] == 'driver'
                and (operation is None or call['operation'] == operation)]

    # --- raw helpers -------------------------------------------------------------------------------------

    def _raw(self, method: str, **params):
        return getattr(self.raw, method)(registryId=self.config.account, repositoryName=self.config.repository,
                                         **params)

    def upload(self, case: CaseRecord, image: test_images.ConformanceImage, tag: Optional[str]) -> bool:
        """U1: children without a tag, top with its tag, no extra top PutImage.

        Confirmed writes remain conditional on the Owner's external exclusivity.
        """
        for blob in image.blobs:
            ok, upload = self.step(case, f'InitiateLayerUpload {blob.digest[:19]}',
                                   lambda: self._raw('initiate_layer_upload'))
            if ok != 'ok':
                case.notes.append(f'the layer upload of {blob.digest} did not start')
                return False
            upload_id = upload.get('uploadId')
            ok, _ = self.step(case, f'UploadLayerPart {blob.digest[:19]}',
                              lambda: self._raw('upload_layer_part', uploadId=upload_id, partFirstByte=0,
                                                partLastByte=blob.size - 1, layerPartBlob=blob.data))
            if ok != 'ok':
                case.notes.append(f'the layer part of {blob.digest} was not accepted')
                return False
            ok, done = self.step(case, f'CompleteLayerUpload {blob.digest[:19]}',
                                 lambda: self._raw('complete_layer_upload', uploadId=upload_id,
                                                   layerDigests=[blob.digest]))
            if ok == 'error' and error_pair(done) == (400, 'LayerAlreadyExistsException'):
                self.layers.append(blob.digest)
                continue  # the layer is already in the repository; layers are never deleted by the API
            if ok != 'ok' or done.get('layerDigest') != blob.digest:
                case.notes.append(f'the layer {blob.digest} was not confirmed')
                return False
            self.layers.append(blob.digest)
        for child in image.children:
            if not self.put_manifest(case, child, tag=None):
                return False
        return self.put_manifest(case, image.top, tag=tag)

    def put_manifest(self, case: CaseRecord, manifest: test_images.Manifest, *, tag: Optional[str]) -> bool:
        """Confirm the exact response binding; a 200 is not universal proof of creation."""
        params = {'imageManifest': manifest.text, 'imageManifestMediaType': manifest.media_type,
                  'imageDigest': manifest.digest}
        if tag is not None:
            params['imageTag'] = tag
        self.wrote = True
        ok, answer = self.step(case, f'PutImage {manifest.digest[:19]} tag={tag}',
                               lambda: self._raw('put_image', **params))
        if ok == 'ok':
            if self.confirmed_put(case):
                if manifest.digest in self.expected_digests() and manifest.digest not in self.owned:
                    self.owned.append(manifest.digest)
                return True
            case.notes.append(f'the PutImage response does not confirm the write of {manifest.digest}')
            return False
        status, code = error_pair(answer)
        if code == 'ImageAlreadyExistsException':
            case.notes.append(f'{manifest.digest} already existed: not owned by this run')
        case.notes.append(f'the PutImage of {manifest.digest} failed: {status} {code}')
        return False

    def expected_digests(self) -> list:
        """Every manifest digest this run may create: checked absent before any write."""
        found = []
        for name in ('A', 'B', 'S', 'A-nl'):
            image = self.images[name]
            for manifest in (*image.children, image.top):
                if manifest.digest not in found:
                    found.append(manifest.digest)
        return found

    def describe_digest(self, case: CaseRecord, digest: str, label: str):
        return self.step(case, label, lambda: self._raw('describe_images', imageIds=[{'imageDigest': digest}]))

    # --- pre-existence (step 5) --------------------------------------------------------------------------

    def check_preexistence(self) -> bool:
        holder = CaseRecord('K-18')
        ok_all = True
        references = [{'imageDigest': digest} for digest in self.expected_digests()] + \
            [{'imageTag': tag} for tag in [STABLE_TAG, *[build_tag(self.config.window, name)
                                                       for name in ('A', 'B', 'S', 'nl')]]]
        for reference in references:
            ok, answer = self.step(holder, f'DescribeImages {reference}', lambda: self._raw(
                'describe_images', imageIds=[reference]))
            if ok == 'error' and error_pair(answer) == (400, 'ImageNotFoundException'):
                result = 'ABSENT'
            elif ok == 'ok':
                result = 'PRESENT'
                ok_all = False
            else:
                result = 'NOT_CONFIRMED'
                ok_all = False
            self.preexistence['checks'].append({'reference': reference, 'result': result})
        self.preexistence['steps'] = holder.steps
        self.preexistence['result'] = 'GO' if ok_all else 'NO_GO'
        return ok_all

    # --- the cases ---------------------------------------------------------------------------------------

    def begin(self, case_id: str) -> CaseRecord:
        case = self.cases[case_id]
        case.started_at = iso(self.now())
        return case

    def end(self, case: CaseRecord, result: str, *notes):
        case.result = result
        case.notes += list(notes)
        case.finished_at = iso(self.now())
        self.log(f'{case.id} {result}')

    def classify(self, name: str, result: str, observed: str):
        entry = self.hypotheses[name]
        entry['results'].append(result)
        entry['observed'].append(f'{result}: {observed}')

    def verdict(self, name: str) -> str:
        """The worst of the observations: REFUTADA over INCONCLUSIVA over CONFIRMADA; none is INCONCLUSIVA."""
        results = self.hypotheses[name]['results']
        if REFUTADA in results:
            return REFUTADA
        if not results or INCONCLUSIVA in results:
            return INCONCLUSIVA
        return CONFIRMADA

    def k02(self):
        case = self.begin('K-02')
        ok, check = self.step(case, 'check_destination',
                              lambda: self.registry.check_destination(ENVIRONMENT, (CONFORMANCE_ARTIFACT,)))
        if ok != 'ok':
            return self.end(case, INCONCLUSIVO, 'check_destination raised')
        result = {True: CONFORME, False: DIVERGENTE}.get(check.passed, INCONCLUSIVO)
        self.end(case, result, *[f'finding: {finding}' for finding in check.findings])

    def k03(self):
        case = self.begin('K-03')
        ok, value = self.step(case, 'read_stable', lambda: self.registry.read_stable(ENVIRONMENT, CONFORMANCE_ARTIFACT))
        calls = self._driver_calls(case.steps[-1]['calls'], 'DescribeImages')
        pair = (calls[-1]['status'], calls[-1].get('code')) if calls else (None, None)
        if ok == 'ok' and value.digest is None and pair == (400, 'ImageNotFoundException'):
            self.classify('H-30', CONFIRMADA, 'read_stable None from 400 ImageNotFoundException')
            return self.end(case, CONFORME)
        if ok == 'ok' and value.digest is not None:
            self.classify('H-30', INCONCLUSIVA, 'stable was already present before the run')
            return self.end(case, INCONCLUSIVO, 'stable already designates an image: the precondition failed')
        if not unconcluding(pair):
            self.classify('H-30', REFUTADA, f'answer {pair}')
            return self.end(case, DIVERGENTE, f'the read answered {pair}')
        self.classify('H-30', INCONCLUSIVA, f'answer {pair}')
        self.end(case, INCONCLUSIVO, f'the read did not conclude: {pair}')

    def k04(self):
        case = self.begin('K-04')
        absent = self.config.absent_repository
        pairs = []
        for label, method, params in (
                ('DescribeImages on the absent name', 'describe_images', {'imageIds': [{'imageTag': STABLE_TAG}]}),
                ('BatchGetImage on the absent name', 'batch_get_image',
                 {'imageIds': [{'imageDigest': self.images['A'].digest}],
                  'acceptedMediaTypes': list(ACCEPTED_MEDIA_TYPES)})):
            ok, answer = self.step(case, label, lambda: getattr(self.raw, method)(
                registryId=self.config.account, repositoryName=absent, **params))
            pairs.append((200, None) if ok == 'ok' else error_pair(answer))
        notes = []
        if all(pair == (400, 'RepositoryNotFoundException') for pair in pairs):
            self.classify('H-31', CONFIRMADA, f'{pairs}')
            result = CONFORME
        elif any(pair[1] == 'ImageNotFoundException' or pair[0] == 200 for pair in pairs):
            self.classify('H-31', REFUTADA, f'{pairs}')
            result, notes = DIVERGENTE, [f'answers {pairs}']
        else:
            self.classify('H-31', INCONCLUSIVA, f'{pairs}')
            result, notes = INCONCLUSIVO, [f'answers {pairs}']
        # TE-2: the registry-level read of the absent name. Only a signed 400 RepositoryNotFoundException
        # counts; a 403 or another answer that does not conclude leaves the case INCONCLUSIVO; an answer
        # that names a repository means the absent name exists. H-31 is decided by the two reads above.
        ok, answer = self.step(case, 'DescribeRepositories on the absent name (TE-2)',
                               lambda: self.raw.describe_repositories(registryId=self.config.account,
                                                                      repositoryNames=[absent]))
        pair = (200, None) if ok == 'ok' else error_pair(answer)
        if pair == (400, 'RepositoryNotFoundException') and not self.te2_bound(case):
            # the SDK names the code, but the received bytes of this very call do not support it
            if result == CONFORME:
                result = INCONCLUSIVO
            notes.append('TE-2: the registered answer does not carry the typed 400 RepositoryNotFoundException '
                         '(bytes, status or code disagree): the read does not count')
        elif pair == (400, 'RepositoryNotFoundException'):
            notes.append(f'TE-2: DescribeRepositories of the absent name answered {pair}')
        elif ok == 'ok':
            result = DIVERGENTE
            notes.append('TE-2: DescribeRepositories of the absent name answered a repository: the name exists')
        else:
            if result == CONFORME:
                result = INCONCLUSIVO
            notes.append(f'TE-2: DescribeRepositories of the absent name did not conclude: {pair}')
        self.end(case, result, *notes)

    @staticmethod
    def te2_bound(case: CaseRecord) -> bool:
        """The TE-2 answer counts only if the one recorded call received valid bytes, status 400, and the
        error code of those bytes is the typed RepositoryNotFoundException, as for the PutImage refusal."""
        calls = [call for call in case.steps[-1].get('calls', []) if call['operation'] == 'DescribeRepositories']
        if len(calls) != 1:
            return False
        call = calls[0]
        return (call.get('status') == 400 and call.get('wire_validation') == 'VALID'
                and call.get('wire_error_code') == 'RepositoryNotFoundException'
                and call.get('code') == 'RepositoryNotFoundException')

    def k05(self):
        case = self.begin('K-05')
        image = self.images['A']
        if not self.upload(case, image, build_tag(self.config.window, 'A')):
            return self.end(case, INCONCLUSIVO, 'the upload of A did not complete')
        self.uploaded['A'] = True
        ok, fetch = self.step(case, 'driver get_manifest of A with ACCEPTED_MEDIA_TYPES',
                              lambda: self.transport.get_manifest(self.config.account, self.config.repository,
                                                                  image.digest, ACCEPTED_MEDIA_TYPES))
        verdict = INCONCLUSIVO
        if ok == 'ok' and isinstance(fetch.images, tuple) and len(fetch.images) == 1 and not fetch.failures:
            item = fetch.images[0]
            exact = isinstance(item.manifest, str) and \
                'sha256:' + sha256_hex(item.manifest.encode('utf-8')) == image.digest
            index_type = item.media_type == test_images.OCI_INDEX
            echoes = item.registry_id == self.config.account and item.repository == self.config.repository
            case.notes.append(f'bytes exact: {exact}; type OCI index: {index_type}; echoes present: {echoes}')
            if exact and index_type:
                self.classify('H-05', CONFIRMADA, 'A returned with the OCI index type')
                verdict = CONFORME if echoes else DIVERGENTE
            else:
                self.classify('H-05', REFUTADA, f'type {item.media_type}, bytes exact {exact}')
                verdict = DIVERGENTE
        elif ok == 'ok':
            self.classify('H-05', REFUTADA, 'no single image returned for A')
            verdict = DIVERGENTE
        else:
            status, code = error_pair(fetch)
            if code in ('InvalidParameterException',):
                self.classify('H-05', REFUTADA, f'{status} {code}')
                verdict = DIVERGENTE
            else:
                self.classify('H-05', INCONCLUSIVA, f'{status} {code}')
        for label, extra in (('raw BatchGetImage of A, index types only',
                              {'acceptedMediaTypes': list(INDEX_MEDIA_TYPES)}),
                             ('raw BatchGetImage of A, no acceptedMediaTypes', {}),
                             ('raw BatchGetImage of A, the three documented types',
                              {'acceptedMediaTypes': list(DOCUMENTED_MEDIA_TYPES)})):
            self.step(case, label, lambda: self._raw('batch_get_image', imageIds=[{'imageDigest': image.digest}],
                                                     **extra))
        layer_result, layer_note = self.layer_check(case, image)
        if verdict == CONFORME and layer_result != CONFORME:
            verdict = layer_result
        self.end(case, verdict, layer_note)

    @staticmethod
    def layer_digests(image: test_images.ConformanceImage) -> list:
        """The digests of the ``layers`` of the manifests of ``image``, in order; the configs are not layers."""
        return [descriptor['digest'] for child in image.children
                for descriptor in json.loads(child.text).get('layers', []) if isinstance(descriptor, dict)
                and isinstance(descriptor.get('digest'), str)]

    def layer_check(self, case: CaseRecord, image: test_images.ConformanceImage) -> tuple:
        """TE-1w: BatchCheckLayerAvailability of one layer of A that this run sent and the repository
        confirmed, in the conformance repository, before the cleanup. The digest is one of the ``layers`` of a
        manifest of A, never its config. Counts only an HTTP status of exactly 200 that reports exactly that
        digest AVAILABLE and no failure. Any other answer that concluded is DIVERGENTE; an error, a refusal or
        no confirmed layer does not conclude."""
        digest = next((layer for layer in self.layer_digests(image) if layer in self.layers), None)
        if digest is None:
            return INCONCLUSIVO, 'TE-1w: no layer of A was confirmed, the check was not made'
        ok, answer = self.step(case, 'BatchCheckLayerAvailability of a layer of A (TE-1w)',
                               lambda: self.raw.batch_check_layer_availability(
                                   registryId=self.config.account, repositoryName=self.config.repository,
                                   layerDigests=[digest]))
        if ok != 'ok':
            return INCONCLUSIVO, f'TE-1w: the check did not conclude: {error_pair(answer)}'
        calls = [call for call in case.steps[-1].get('calls', [])
                 if call['operation'] == 'BatchCheckLayerAvailability']
        status = calls[0].get('status') if len(calls) == 1 else None
        if status != 200:
            return DIVERGENTE, f'TE-1w: the status of the answer is {status}, not exactly 200'
        layers, failures = answer.get('layers'), answer.get('failures')
        if not failures and isinstance(layers, list) and len(layers) == 1 and isinstance(layers[0], dict) \
                and layers[0].get('layerDigest') == digest and layers[0].get('layerAvailability') == 'AVAILABLE':
            return CONFORME, 'TE-1w: the layer is reported AVAILABLE, no failure'
        return DIVERGENTE, 'TE-1w: the answer is not exactly the layer AVAILABLE with no failure'

    def read_series(self, case: CaseRecord, expected: str, old: Optional[str]) -> tuple:
        """The immediate read and READS_PER_STEP reads at each spacing; (fresh, stale, unconcluded)."""
        fresh = stale = unconcluded = 0
        schedule = [0] + [spacing for spacing in READ_SCHEDULE_MS for _ in range(READS_PER_STEP)]
        reads = []
        for index, spacing in enumerate(schedule):
            if index:
                self.sleep(spacing / 1000)
            ok, value = self.step(case, f'read_stable {index}', lambda: self.registry.read_stable(
                ENVIRONMENT, CONFORMANCE_ARTIFACT), record=False)
            if ok == 'ok' and value.digest == expected:
                fresh += 1
                reads.append({'index': index, 'spacing_ms': spacing, 'at': iso(self.now()), 'value': 'NEW'})
            elif ok == 'ok':
                stale += 1
                reads.append({'index': index, 'spacing_ms': spacing, 'at': iso(self.now()),
                              'value': 'OLD' if value.digest == old else 'OTHER', 'digest': value.digest})
            else:
                unconcluded += 1
                # Why the read did not conclude: the status and code of the remote answer, if any (error_pair),
                # and the class of the deepest cause, as ``step`` reads it; never the free text of the error.
                status, code = error_pair(value)
                origin = value
                while origin.__cause__ is not None:
                    origin = origin.__cause__
                reads.append({'index': index, 'spacing_ms': spacing, 'at': iso(self.now()),
                              'value': type(value).__name__, 'status': status, 'code': code,
                              'class': type(origin).__name__})
        case.steps.append({'step': 'read series', 'reads': reads, 'fresh': fresh, 'stale': stale,
                           'unconcluded': unconcluded})
        return fresh, stale, unconcluded

    def _write_stable(self, case: CaseRecord, digest: str, label: str):
        candidate = ImageCandidate(CONFORMANCE_ARTIFACT, digest, BuildTag.parse(CANDIDATE_BUILD_TAG))
        self.wrote = True
        outcome = self.step(case, label, lambda: self.registry.write_stable(ENVIRONMENT, candidate))
        puts = self._driver_calls(case.steps[-1]['calls'], 'PutImage')
        if outcome[0] == 'ok' and puts and puts[-1]['status'] == 200 and not self.confirmed_put(case):
            return 'error', UnusableResponse('write_stable response does not confirm the requested write')
        return outcome

    def _h07(self, fresh, stale, unconcluded, label):
        if stale:
            self.classify('H-07', REFUTADA, f'{label}: {stale} old reads')
        elif unconcluded:
            self.classify('H-07', INCONCLUSIVA, f'{label}: {unconcluded} reads did not conclude')
        else:
            self.classify('H-07', CONFIRMADA, f'{label}: {fresh} reads, all new')

    def k06(self):
        case = self.begin('K-06')
        if not self.uploaded.get('A'):
            return self.end(case, NAO_EXECUTADO, 'prerequisite K-05 (A uploaded) did not complete')
        ok, error = self._write_stable(case, self.images['A'].digest, 'write_stable(A)')
        if ok != 'ok':
            self.classify('H-07', INCONCLUSIVA, 'K-06: write_stable(A) raised')
            return self.end(case, DIVERGENTE if isinstance(error, RecordIntegrityError) else INCONCLUSIVO,
                            f'write_stable(A) raised {type(error).__name__}')
        self.stable_now = self.images['A'].digest
        fresh, stale, unconcluded = self.read_series(case, self.images['A'].digest, None)
        self._h07(fresh, stale, unconcluded, 'K-06')
        case.notes.append('PI-09 for an index: write_stable(A) returned and the reads give A' if fresh else
                          'PI-09 for an index not observed')
        self.end(case, DIVERGENTE if stale else INCONCLUSIVO if unconcluded else CONFORME)

    def k07(self):
        case = self.begin('K-07')
        if self.stable_now != self.images['A'].digest:
            return self.end(case, NAO_EXECUTADO, 'prerequisite K-06 (stable on A) did not complete')
        ok, error = self._write_stable(case, self.images['A'].digest, 'write_stable(A) again')
        puts = self._driver_calls(case.steps[-1]['calls'], 'PutImage')
        pair = (puts[-1]['status'], puts[-1].get('code')) if puts else (None, None)
        ok_read, value = self.step(case, 'read_stable', lambda: self.registry.read_stable(ENVIRONMENT,
                                                                                         CONFORMANCE_ARTIFACT))
        read_a = ok_read == 'ok' and value.digest == self.images['A'].digest
        if ok == 'ok' and pair == (400, 'ImageAlreadyExistsException') and read_a:
            return self.end(case, CONFORME)
        if ok == 'ok' and pair[0] == 200 and read_a:
            return self.end(case, OBSERVADO, 'the unchanged PutImage answered 200: the ImageAlreadyExistsException '
                                             'path was not exercised')
        if ok_read != 'ok' or unconcluding(pair) or (ok == 'error' and isinstance(error, (Indeterminate,
                                                                                          AccessDenied))):
            return self.end(case, INCONCLUSIVO, f'PutImage answered {pair}')
        self.end(case, DIVERGENTE, f'PutImage answered {pair}; stable read A: {read_a}')

    def k08(self):
        case = self.begin('K-08')
        image = self.images['B']
        if not self.upload(case, image, build_tag(self.config.window, 'B')):
            return self.end(case, INCONCLUSIVO, 'the upload of B did not complete')
        self.uploaded['B'] = True
        if self.stable_now != self.images['A'].digest:
            return self.end(case, NAO_EXECUTADO, 'prerequisite K-06 (stable on A) did not complete')
        ok, error = self._write_stable(case, image.digest, 'write_stable(B)')
        if ok != 'ok':
            self.classify('H-07', INCONCLUSIVA, 'K-08: write_stable(B) raised')
            return self.end(case, DIVERGENTE if isinstance(error, RecordIntegrityError) else INCONCLUSIVO,
                            f'write_stable(B) raised {type(error).__name__}')
        self.stable_now = image.digest
        fresh, stale, unconcluded = self.read_series(case, image.digest, self.images['A'].digest)
        self._h07(fresh, stale, unconcluded, 'K-08')
        ok, answer = self.step(case, 'raw DescribeImages imageIds=[stable]',
                               lambda: self._raw('describe_images', imageIds=[{'imageTag': STABLE_TAG}]))
        verdict = DIVERGENTE if stale else INCONCLUSIVO if unconcluded else CONFORME
        if ok == 'ok':
            details = answer.get('imageDetails')
            tags = [sorted(entry.get('imageTags') or []) for entry in details] if isinstance(details, list) else None
            expected_tags = sorted([STABLE_TAG, build_tag(self.config.window, 'B')])
            case.notes.append(f'imageIds=[stable]: {len(details) if isinstance(details, list) else None} entries')
            if isinstance(details, list) and len(details) == 1 and details[0].get('imageDigest') == image.digest \
                    and tags[0] == expected_tags:
                self.classify('H-13', CONFIRMADA, 'one entry, with stable and the build tag of B')
            else:
                self.classify('H-13', REFUTADA, f'entries {tags}')
                verdict = DIVERGENTE
        else:
            self.classify('H-13', INCONCLUSIVA, f'{error_pair(answer)}')
            verdict = INCONCLUSIVO if verdict == CONFORME else verdict
        ok, answer = self.describe_digest(case, self.images['A'].digest, 'raw DescribeImages of A (DR-03)')
        digest_a = self.images['A'].digest
        if ok != 'ok':
            case.notes.append(f'DR-03: the read of A failed {error_pair(answer)}')
            verdict = INCONCLUSIVO if verdict == CONFORME else verdict
        else:
            details = answer.get('imageDetails') if isinstance(answer, dict) else None
            entries = details if isinstance(details, list) else []
            if any(isinstance(item, dict) and item.get('imageDigest') == digest_a
                   and isinstance(item.get('imageTags'), list) and STABLE_TAG in item['imageTags']
                   for item in entries):
                case.notes.append('DR-03: stable left A: False')
                verdict = DIVERGENTE
            elif len(entries) == 1 and isinstance(entries[0], dict) and entries[0].get('imageDigest') == digest_a \
                    and ('imageTags' not in entries[0] or (isinstance(entries[0]['imageTags'], list)
                                                           and all(isinstance(tag, str)
                                                                   for tag in entries[0]['imageTags']))):
                if any(call.get('image_tags_null_on_wire') is True for call in case.steps[-1]['calls']
                       if call['client'] == 'raw' and call['operation'] == 'DescribeImages'):
                    case.notes.append('DR-03: imageTags is null on the wire (insufficient evidence)')
                    verdict = INCONCLUSIVO if verdict == CONFORME else verdict
                else:
                    case.notes.append('DR-03: stable left A: True')
            else:
                case.notes.append('DR-03: the answer is not proof about A (no single valid entry of its digest)')
                verdict = INCONCLUSIVO if verdict == CONFORME else verdict
        self.end(case, verdict)

    def k09(self):
        case = self.begin('K-09')
        if not (self.uploaded.get('A') and self.uploaded.get('B')):
            return self.end(case, NAO_EXECUTADO, 'prerequisites K-05 and K-08 (A and B uploaded) did not complete')
        tag_a = build_tag(self.config.window, 'A')
        pairs = {}
        for name in ('B', 'A'):
            manifest = self.images[name].top
            self.wrote = True
            ok, answer = self.step(case, f'raw PutImage of {name} with the build tag of A', lambda: self._raw(
                'put_image', imageManifest=manifest.text, imageManifestMediaType=manifest.media_type,
                imageTag=tag_a, imageDigest=manifest.digest))
            pairs[name] = ((200, None) if self.confirmed_put(case) else (None, 'UnconfirmedPutImage')) \
                if ok == 'ok' else error_pair(answer)
        verdict = OBSERVADO
        if pairs['B'] == (200, None):
            verdict = DIVERGENTE
            case.notes.append('the immutable build tag of A accepted another image')
        elif pairs['B'] != (400, 'ImageTagAlreadyExistsException'):
            case.notes.append(f'B with the tag of A answered {pairs["B"]}')
            verdict = INCONCLUSIVO
        code_a = pairs['A'][1]
        if code_a == 'ImageAlreadyExistsException':
            self.classify('H-06', CONFIRMADA, 'ImageAlreadyExistsException')
        elif code_a == 'ImageTagAlreadyExistsException' or pairs['A'][0] == 200:
            self.classify('H-06', REFUTADA, f'{pairs["A"]}')
        else:
            self.classify('H-06', INCONCLUSIVA, f'{pairs["A"]}')
            verdict = INCONCLUSIVO if verdict == OBSERVADO else verdict
        self.end(case, verdict, f'answers: B {pairs["B"]}, A {pairs["A"]}')

    def k10(self):
        case = self.begin('K-10')
        if self.stable_now != self.images['B'].digest:
            return self.end(case, NAO_EXECUTADO, 'prerequisite K-08 (stable on B) did not complete')
        b, a = self.images['B'].top, self.images['A'].top
        self.wrote = True
        ok, answer = self.step(case, 'raw PutImage of stable with the digest of A and the bytes of B',
                               lambda: self._raw('put_image', imageManifest=b.text,
                                                 imageManifestMediaType=b.media_type, imageTag=STABLE_TAG,
                                                 imageDigest=a.digest))
        pair = (200, None) if ok == 'ok' else error_pair(answer)
        ok_read, value = self.step(case, 'read_stable', lambda: self.registry.read_stable(ENVIRONMENT,
                                                                                         CONFORMANCE_ARTIFACT))
        untouched = ok_read == 'ok' and value.digest == b.digest
        if pair == (400, 'ImageDigestDoesNotMatchException') and untouched:
            self.classify('H-33', CONFIRMADA, 'K-10 refused bytes of another digest')
            return self.end(case, CONFORME)
        if pair[0] == 200 or (ok_read == 'ok' and not untouched):
            self.classify('H-33', REFUTADA, f'K-10 answered {pair}; stable untouched {untouched}')
            return self.end(case, DIVERGENTE, f'answered {pair}; stable untouched {untouched}')
        self.classify('H-33', INCONCLUSIVA, f'K-10 answered {pair}')
        self.end(case, INCONCLUSIVO, f'answered {pair}')

    def k11(self):
        case = self.begin('K-11')
        if not self.uploaded.get('A'):
            return self.end(case, NAO_EXECUTADO, 'prerequisite K-05 (A uploaded) did not complete')
        a, nl = self.images['A'].top, self.images['A-nl'].top
        self.wrote = True
        ok, answer = self.step(case, 'raw PutImage of A-nl with the digest of A', lambda: self._raw(
            'put_image', imageManifest=nl.text, imageManifestMediaType=nl.media_type, imageDigest=a.digest))
        first = (200, None) if ok == 'ok' else error_pair(answer)
        if ok == 'ok':
            echoed = ((answer.get('image') or {}).get('imageId') or {}).get('imageDigest')
            if self.confirmed_put(case) and echoed == nl.digest and nl.digest not in self.owned:
                self.owned.append(nl.digest)
        verdicts = []
        if first == (400, 'ImageDigestDoesNotMatchException'):
            verdicts.append(CONFIRMADA)
        elif first[0] == 200:
            verdicts.append(REFUTADA)
        else:
            verdicts.append(INCONCLUSIVA)
        if self.residues:
            self.classify('H-33', verdicts[0], f'K-11: first {first}; second not attempted after uncertainty')
            return self.end(case, DIVERGENTE if verdicts[0] == REFUTADA else INCONCLUSIVO,
                            'K-11 stopped after an unconfirmed first write')
        ok, answer = self.step(case, 'raw PutImage of A-nl without imageDigest', lambda: self._raw(
            'put_image', imageManifest=nl.text, imageManifestMediaType=nl.media_type,
            imageTag=build_tag(self.config.window, 'nl')))
        stored = None
        if ok == 'ok':
            stored = ((answer.get('image') or {}).get('imageId') or {}).get('imageDigest')
            if stored == nl.digest and self.confirmed_put(case):
                if nl.digest not in self.owned:
                    self.owned.append(nl.digest)
        case.notes.append(f'A-nl without imageDigest stored as its own digest: {stored == nl.digest}; '
                          f'as the digest of A (PI-08): {stored == a.digest}')
        if stored is not None:
            ok, fetch = self.step(case, 'raw BatchGetImage of the stored digest', lambda: self._raw(
                'batch_get_image', imageIds=[{'imageDigest': stored}], acceptedMediaTypes=list(ACCEPTED_MEDIA_TYPES)))
            images = fetch.get('images') if ok == 'ok' else None
            if isinstance(images, list) and len(images) == 1 and isinstance(images[0].get('imageManifest'), str):
                same = images[0]['imageManifest'].encode('utf-8') == nl.data
                case.notes.append(f'bytes read back are the bytes sent: {same}')
                verdicts.append(CONFIRMADA if same and stored == nl.digest else REFUTADA)
            else:
                verdicts.append(INCONCLUSIVA)
        elif ok == 'error' and not unconcluding(error_pair(answer)) \
                and error_pair(answer)[1] != 'ImageAlreadyExistsException':
            verdicts.append(REFUTADA)
        else:
            verdicts.append(INCONCLUSIVA)
        overall = REFUTADA if REFUTADA in verdicts else INCONCLUSIVA if INCONCLUSIVA in verdicts else CONFIRMADA
        self.classify('H-33', overall, f'K-11: first {first}; second {verdicts[1]}')
        self.end(case, {CONFIRMADA: CONFORME, REFUTADA: DIVERGENTE, INCONCLUSIVA: INCONCLUSIVO}[overall],
                 f'first answer {first}')

    def k12(self):
        case = self.begin('K-12')
        image = self.images['S']
        if not self.upload(case, image, build_tag(self.config.window, 'S')):
            return self.end(case, INCONCLUSIVO, 'the upload of S did not complete')
        ok, error = self._write_stable(case, image.digest, 'write_stable(S)')
        calls = case.steps[-1]['calls']
        puts = self._driver_calls(calls, 'PutImage')
        fetches = self._driver_calls(calls, 'BatchGetImage')
        returned_type = None
        if fetches and isinstance(fetches[-1].get('answer'), dict):
            items = fetches[-1]['answer'].get('images') or []
            returned_type = items[0].get('imageManifestMediaType') if items else None
        case.notes.append(f'BatchGetImage returned S with the type {returned_type}; PutImage sent: {len(puts)}')
        if returned_type == test_images.OCI_MANIFEST:
            self.classify('H-05', CONFIRMADA, 'S returned with its manifest type')
        if ok == 'error' and isinstance(error, RecordIntegrityError) and not puts:
            return self.end(case, CONFORME)
        if puts or ok == 'ok':
            return self.end(case, DIVERGENTE, 'write_stable(S) did not stop before PutImage')
        self.end(case, INCONCLUSIVO, f'write_stable(S) raised {type(error).__name__}')

    def k13(self):
        case = self.begin('K-13')
        digest = test_images.absent_digest(self.config.window)
        ok, error = self._write_stable(case, digest, 'write_stable of an absent digest')
        calls = case.steps[-1]['calls']
        puts = self._driver_calls(calls, 'PutImage')
        fetches = self._driver_calls(calls, 'BatchGetImage')
        answer = fetches[-1].get('answer') if fetches else None
        if isinstance(answer, dict) and fetches[-1]['status'] == 200:
            images, failures = answer.get('images'), answer.get('failures')
            items = h12_items(images, failures)
            merged = items == 1 and isinstance(images, list) and len(images) > 1
            self.classify('H-12', CONFIRMADA if items == 1 else REFUTADA,
                          f'{items} items' + (f' ({len(images)} equal images)' if merged else ''))
            shape = images == [] and isinstance(failures, list) and len(failures) == 1 and \
                (failures[0].get('imageId') or {}).get('imageDigest') == digest and \
                failures[0].get('failureCode') == 'ImageNotFound'
            self.classify('H-35', CONFIRMADA if shape else REFUTADA, f'images {images!r}; failures {failures!r}')
        else:
            self.classify('H-12', INCONCLUSIVA, 'no 200 answer')
            self.classify('H-35', INCONCLUSIVA, 'no 200 answer')
        if ok == 'error' and isinstance(error, RecordIntegrityError) and not puts:
            return self.end(case, CONFORME)
        if puts or ok == 'ok':
            return self.end(case, DIVERGENTE, 'write_stable of an absent digest did not stop before PutImage')
        self.end(case, INCONCLUSIVO, f'write_stable raised {type(error).__name__}')

    def k14(self):
        case = self.begin('K-14')
        if self.stable_now is None:
            return self.end(case, NAO_EXECUTADO, 'prerequisite: stable written by this run')
        ok, answer = self.step(case, 'raw DescribeImages imageIds=[stable] maxResults=1', lambda: self._raw(
            'describe_images', imageIds=[{'imageTag': STABLE_TAG}], maxResults=1))
        pair = (200, None) if ok == 'ok' else error_pair(answer)
        if pair[0] == 400 and pair[1] in ('InvalidParameterException', 'ValidationException'):
            self.classify('H-34/maxResults', CONFIRMADA, f'{pair}')
        elif pair[0] == 200:
            self.classify('H-34/maxResults', REFUTADA, '200')
        else:
            self.classify('H-34/maxResults', INCONCLUSIVA, f'{pair}')
        ok, answer = self.step(case, 'raw DescribeImages imageIds=[stable] filter imageStatus ANY', lambda: self._raw(
            'describe_images', imageIds=[{'imageTag': STABLE_TAG}], filter={'imageStatus': 'ANY'}))
        if ok == 'ok':
            details = answer.get('imageDetails')
            one = isinstance(details, list) and len(details) == 1 and details[0].get('imageDigest') == self.stable_now
            self.classify('H-34/filter', CONFIRMADA if one else REFUTADA, f'{len(details or [])} entries')
        else:
            status, code = error_pair(answer)
            refused = status == 400 and code not in ('ThrottlingException',)
            self.classify('H-34/filter', REFUTADA if refused else INCONCLUSIVA, f'{status} {code}')
        inconclusive = any(self.verdict(name) == INCONCLUSIVA for name in ('H-34/maxResults', 'H-34/filter'))
        self.end(case, INCONCLUSIVO if inconclusive else OBSERVADO)

    def k17_and_h32(self):
        case = self.begin('K-17')
        details = images = 0
        with_status = without_status = 0
        lacking = []
        for recorder in self.recorders.values():
            for call in recorder.calls:
                answer = call.get('answer') if call.get('status') == 200 else None
                if not isinstance(answer, dict):
                    continue
                for entry in answer.get('imageDetails') or []:
                    details += 1
                    if not (entry.get('registryId') and entry.get('repositoryName')):
                        lacking.append('ImageDetail without registryId or repositoryName')
                    if entry.get('imageStatus') is None:
                        without_status += 1
                    else:
                        with_status += 1
                for entry in answer.get('images') or []:
                    images += 1
                    if not (entry.get('registryId') and entry.get('repositoryName')
                            and entry.get('imageManifestMediaType')):
                        lacking.append('Image without registryId, repositoryName or imageManifestMediaType')
        observed = f'{details} ImageDetail and {images} Image observed; imageStatus in {with_status}, ' \
                   f'absent in {without_status}'
        if not (details or images):
            self.classify('H-32', INCONCLUSIVA, observed)
        else:
            self.classify('H-32', REFUTADA if lacking else CONFIRMADA, observed + (f'; {sorted(set(lacking))}'
                                                                                   if lacking else ''))
        self.end(case, OBSERVADO if details else INCONCLUSIVO, observed)

    def k01(self):
        case = self.cases['K-01']
        case.started_at = case.started_at or iso(self.now())
        calls = self.recorders['driver'].calls if 'driver' in self.recorders else []
        answered = [call for call in calls if type(call.get('retry_attempts')) is int
                    and call['retry_attempts'] >= 0]
        retried = [call for call in calls if (type(call.get('retry_attempts')) is int
                                             and call['retry_attempts'] > 0)
                   or (type(call.get('sends')) is int and call['sends'] > 1)]
        unknown = [call for call in calls if type(call.get('retry_attempts')) is not int
                   or call['retry_attempts'] < 0 or type(call.get('sends')) is not int or call['sends'] != 1]
        observed = f'{len(calls)} driver calls, {len(answered)} with valid RetryAttempts, ' \
                   f'{len(retried)} retried or sent more than once, {len(unknown)} not fully evidenced'
        if retried:
            self.classify('H-01', REFUTADA, observed)
            return self.end(case, DIVERGENTE, observed)
        if not calls or unknown:
            self.classify('H-01', INCONCLUSIVA, observed)
            return self.end(case, INCONCLUSIVO, observed)
        self.classify('H-01', CONFIRMADA, observed)
        self.end(case, CONFORME, 'identity: ' + str(self.identity['result']), observed)

    def not_executed_by_decision(self):
        for case_id in NOT_EXECUTED_BY_DECISION:
            case = self.cases[case_id]
            case.result = NAO_EXECUTADO
            case.notes.append('not executed in slice 1 by the owner decision of 2026-11-04 on #21: no code runs it')
        self.classify('H-03', INCONCLUSIVA, 'K-15 not executed')
        self.classify('H-11', INCONCLUSIVA, 'K-16 not executed')

    def run_cases(self):
        for method in (self.k02, self.k03, self.k04, self.k05, self.k06, self.k07, self.k08, self.k09, self.k10,
                       self.k11, self.k12, self.k13, self.k14):
            method()
            if self.residues:
                break  # finish the current observation (including both K-09 probes), then stop dependent cases
        self.k17_and_h32()
        self.k01()

    # --- cleanup (K-18) ----------------------------------------------------------------------------------

    def run_cleanup(self):
        case = self.begin('K-18')
        self.cleanup['executed'] = True
        self.cleanup['retained'] = []
        tops = [image.top.digest for image in (self.images['A-nl'], self.images['A'], self.images['B'],
                                               self.images['S'])]
        order = [digest for digest in tops if digest in self.owned] + \
                [digest for digest in self.owned if digest not in tops]
        held_children = set()

        def retain(digest, reason):
            self.cleanup['not_deleted'].append(digest)
            self.cleanup['retained'].append({'digest': digest, 'reason': reason})
            self._residue(digest, reason)
            # Keep the known children of a retained test index too. This does not
            # claim discovery of arbitrary external referrers or close a race.
            for image in self.images.values():
                if image.digest == digest:
                    held_children.update(child.digest for child in image.children)

        for digest in order:
            uncertain = {entry.get(key) for entry in self.residues for key in ('digest', 'reported_digest')}
            if digest in uncertain or digest in held_children:
                retain(digest, 'unconfirmed write or retained parent: no deletion authority')
                continue
            ok, before = self.describe_digest(case, digest, f'before-delete {digest[:19]}')
            if ok == 'error' and error_pair(before) == (400, 'ImageNotFoundException'):
                self.cleanup['already_absent'].append(digest)
                continue
            details = before.get('imageDetails') if ok == 'ok' and isinstance(before, dict) else None
            entry = details[0] if isinstance(details, list) and len(details) == 1 else None
            # The service leaves imageTags out of an untagged image (a child of an index, written without a tag):
            # an absent key is no tag. A present imageTags must still be a list of non-empty strings.
            tags = entry.get('imageTags', []) if isinstance(entry, dict) else None
            expected_tags = {write['tag'] for write in self.write_attempts
                             if write['digest'] == digest and write['result'] == 'CONFIRMED_RESPONSE'
                             and write['tag'] is not None}
            bound = isinstance(entry, dict) and entry.get('registryId') == self.config.account \
                and entry.get('repositoryName') == self.config.repository and entry.get('imageDigest') == digest
            usable_tags = isinstance(tags, list) and all(type(tag) is str and tag for tag in tags)
            if not bound or not usable_tags or not set(tags) <= expected_tags:
                retain(digest, 'before-delete read unconfirmed or external reference detected')
                continue
            ok, answer = self.step(case, f'BatchDeleteImage {digest[:19]}', lambda: self._raw(
                'batch_delete_image', imageIds=[{'imageDigest': digest}]))
            deleted = ok == 'ok' and any((item or {}).get('imageDigest') == digest
                                         for item in answer.get('imageIds') or [])
            gone = ok == 'ok' and any((item or {}).get('failureCode') == 'ImageNotFound' and
                                      ((item or {}).get('imageId') or {}).get('imageDigest') == digest
                                      for item in answer.get('failures') or [])
            (self.cleanup['deleted'] if deleted else self.cleanup['already_absent'] if gone else
             self.cleanup['not_deleted']).append(digest)
        # The read-back decides: an owned image the service already removed (with its index) is fine once
        # it reads back absent; a deleted one that still reads back is not.
        for digest in self.cleanup['deleted'] + self.cleanup['already_absent']:
            ok, answer = self.describe_digest(case, digest, f'read-back {digest[:19]}')
            absent = ok == 'error' and error_pair(answer) == (400, 'ImageNotFoundException')
            (self.cleanup['confirmed_absent'] if absent else self.cleanup['not_confirmed']).append(digest)
        self.cleanup['residues'] = self.residues
        complete = not self.cleanup['not_deleted'] and not self.cleanup['not_confirmed'] and not self.residues
        self.cleanup['complete'] = complete
        self.end(case, CONFORME if complete else DIVERGENTE,
                 f'{len(self.cleanup["confirmed_absent"])} images deleted and confirmed absent; '
                 f'{len(self.residues)} possible residues')

    # --- outcome -----------------------------------------------------------------------------------------

    def exit_code(self) -> int:
        if self.wrote and self.cleanup.get('complete') is not True:
            return EXIT_CLEANUP
        if self.fault:
            return EXIT_FAULT
        results = {case.id: case.result for case in self.cases.values()}
        refuted = [name for name, (_, _, _, assumed) in HYPOTHESES.items()
                   if assumed and self.verdict(name) == REFUTADA]
        if DIVERGENTE in results.values() or refuted:
            return EXIT_DIVERGENT
        scope = [result for case, result in results.items() if case not in NOT_EXECUTED_BY_DECISION]
        if any(result in (INCONCLUSIVO, NAO_EXECUTADO) for result in scope):
            return EXIT_INCONCLUSIVE
        return EXIT_OK

    def m3_06(self) -> dict:
        executed = all(self.cases[f'K-{n:02d}'].result != NAO_EXECUTADO for n in range(1, 15)
                       if f'K-{n:02d}' not in NOT_EXECUTED_BY_DECISION)
        refuted = [name for name, (_, _, _, assumed) in HYPOTHESES.items()
                   if assumed and self.verdict(name) == REFUTADA]
        stale = sum(step.get('stale', 0) for case_id in ('K-06', 'K-08') for step in self.cases[case_id].steps)
        return {'k01_to_k14_executed_outside_k15_k16': executed, 'cl13_premises_refuted': refuted,
                'h07_old_reads': stale, 'k15_k16': NAO_EXECUTADO,
                'note': 'CL-13 §11.5: M3-06 needs K-01 to K-14 executed; K-15 and K-16 are outside slice 1'}


# --- the report ------------------------------------------------------------------------------------------


def versions() -> dict:
    return {'python': sys.version.split()[0], 'boto3': boto3.__version__, 'botocore': botocore.__version__,
            'urllib3': urllib3.__version__}


def build_report(run: Optional[Run], config: RunConfig, *, started: str, finished: str, code: int,
                 argv: list) -> dict:
    report = {
        'schema_version': SCHEMA_VERSION, 'contract': CONTRACT, 'task': 'KI-10', 'window': config.window,
        'started_at': started, 'finished_at': finished,
        'runner': {'sha': config.sha, 'clean': True, 'argv': argv, 'versions': versions(),
                   'sts_endpoint': sts_endpoint(config.region), 'ecr_endpoint': ecr_endpoint(config.region),
                   'region': config.region},
        'exit_code': code,
    }
    if run is None:
        return report
    for recorder in run.recorders.values():
        recorder.finish()
    report.update({
        'identity': run.identity,
        'preexistence': run.preexistence,
        'cases': [run.cases[case].as_dict() for case, _, _ in CASES],
        'hypotheses': [{'id': name, 'statement': statement, 'rule': rule, 'cases': list(cases),
                        'assumed_by_cl13': assumed, 'result': run.verdict(name),
                        'observed': run.hypotheses[name]['observed']}
                       for name, (statement, rule, cases, assumed) in HYPOTHESES.items()],
        'cleanup': run.cleanup,
        'owned': list(run.owned),
        'write_attempts': run.write_attempts,
        'ownership_basis': {
            'decision': 'Owner #21/6689092637: A+U1',
            'external_exclusivity': 'required for the whole repository and absent name, from preflight through cleanup',
            'verified_by_harness': False,
            'limitation': 'no preservation guarantee against an authorized writer violating that exclusivity; '
                          'a pre-delete read is not atomic deletion; a 200 is not universal creation proof',
            'operational_window': 'requires separate specific Owner authorization; this code grants none',
        },
        'image_generation': {'rule': 'KI-10 window appended to each synthetic layer; historical build(None) unused',
                             'window': config.window,
                             'top_digests': {name: image.digest for name, image in run.images.items()},
                             'catalog': {name: {'manifests': [{'digest': item.digest, 'bytes': len(item.data)}
                                                             for item in (*image.children, image.top)],
                                                 'blobs': [{'digest': item.digest, 'bytes': item.size}
                                                           for item in image.blobs]}
                                         for name, image in run.images.items()}},
        'm3_06': run.m3_06(),
        'refused_calls': {label: boundary.refused for label, boundary in run.boundaries.items()},
        'fault': run.fault,
        'calls': {label: len(recorder.calls) for label, recorder in run.recorders.items()},
    })
    return report


def markdown(report: dict) -> str:
    lines = [f"# KI-10 — conformidade hospedada do ECR ({report['contract']})", '',
             f"- janela: `{report['window']}`; início `{report['started_at']}`; fim `{report['finished_at']}`",
             f"- SHA: `{report['runner']['sha']}`; versões: {json.dumps(report['runner']['versions'])}",
             f"- saída: {report['exit_code']}", '']
    if 'cases' in report:
        lines += ['| Caso | Resultado | Decide | Notas |', '| --- | --- | --- | --- |']
        lines += [f"| {case['id']} | {case['result']} | {', '.join(case['decides'])} | "
                  f"{'; '.join(case['notes'])[:300]} |" for case in report['cases']]
        lines += ['', '| Hipótese | Resultado | CL-13 assume | Observado |', '| --- | --- | --- | --- |']
        lines += [f"| {item['id']} | {item['result']} | {'sim' if item['assumed_by_cl13'] else 'não'} | "
                  f"{'; '.join(item['observed'])[:300]} |" for item in report['hypotheses']]
        cleanup = report['cleanup']
        lines += ['', f"Limpeza: completa {cleanup.get('complete')}; apagadas e confirmadas "
                      f"{len(cleanup.get('confirmed_absent', []))}; possíveis resíduos "
                      f"{len(cleanup.get('residues', []))}.",
                  '', f"M3-06: {json.dumps(report['m3_06'], ensure_ascii=False)}",
                  '', 'Premissa A+U1: exclusividade operacional externa do repositório inteiro e nome ausente, '
                  'do preflight ao fim da limpeza. O harness não a comprova. Uma resposta 200 não prova criação '
                  'exclusiva, e a releitura antes de apagar não fecha a corrida com outro escritor.',
                  '', 'Execução real exige janela específica autorizada pelo Owner; este relatório não a autoriza.']
    return '\n'.join(lines) + '\n'


def write_report(report: dict, out: str, masker: Masker) -> Optional[str]:
    """Write the masked report; return None, or the kinds of residue that stopped the writing."""
    text = masker(json.dumps(report, indent=1, ensure_ascii=True, default=repr) + '\n')
    summary = masker(markdown(json.loads(text)))
    residue = masker.residue(text) + masker.residue(summary)
    path = pathlib.Path(out)
    path.mkdir(mode=0o700)
    if residue:
        (path / 'report-refused.json').write_text(json.dumps({'refused': 'masking residue',
                                                              'kinds': sorted(set(residue))}) + '\n')
        return ', '.join(sorted(set(residue)))
    (path / 'report.json').write_text(text, encoding='ascii')
    (path / 'report.md').write_text(summary, encoding='utf-8')
    return None


# --- entry point -----------------------------------------------------------------------------------------


class UsageError(Exception):
    """The command line is not the documented one (exit 2); the message never repeats an argument."""


class _Parser(argparse.ArgumentParser):
    def error(self, message):  # argparse would print the offending values
        raise UsageError('the arguments are not the documented ones (see the module docstring)')


def parser() -> argparse.ArgumentParser:
    parse = _Parser(prog='hosted.ecr_conformance.run_conformance', allow_abbrev=False, add_help=False,
                    description='KI-10: hosted conformance of the CO-08 ECR adapter and driver')
    for name in ('--account', '--region', '--role-arn', '--session-name', '--repository', '--absent-repository',
                 '--window', '--sha'):
        parse.add_argument(name, required=True)
    parse.add_argument('--profile')
    parse.add_argument('--out')
    parse.add_argument('--check-config', action='store_true')
    return parse


def main(argv=None, *, environ=None, stdout=None, now=utc_now, monotonic=time.monotonic, sleep=time.sleep,
         git=None, session_factory=None) -> int:
    """Return the exit code; ``session_factory(config)`` gives the boto3 session (tests inject one)."""
    argv = list(sys.argv[1:] if argv is None else argv)
    environ = os.environ if environ is None else environ
    stdout = stdout or sys.stdout
    try:
        args = parser().parse_args(argv)
    except UsageError as error:
        stdout.write(f'usage: {error}\n')
        return EXIT_USAGE
    config = RunConfig(account=args.account, region=args.region, role_arn=args.role_arn,
                       session_name=args.session_name, repository=args.repository,
                       absent_repository=args.absent_repository, window=args.window, sha=args.sha,
                       profile=args.profile, out=args.out)
    masker = Masker(config)

    def log(message: str):
        stdout.write(masker(message) + '\n')
        stdout.flush()

    started = now()
    git = git or Git(checkout_root())
    problems = environment_problems(environ) + configuration_problems(
        config, today=started.date(), git=git, run=not args.check_config)
    if not args.check_config and args.profile is None:
        problems.append('--profile is required to run')
    if problems:
        for problem in problems:
            log(f'usage: {problem}')
        return EXIT_USAGE
    catalog = test_images.build(config.window)
    if len({image.digest for image in catalog.values()}) != len(catalog):
        log('usage: two test images share a digest')
        return EXIT_USAGE
    if args.check_config:
        log('configuration accepted')
        return EXIT_OK
    try:
        session = (session_factory or open_session)(config)
    except ProfileRefused as error:
        log(f'usage: {error}')
        return EXIT_USAGE
    run = Run(config, session, now=now, monotonic=monotonic, sleep=sleep, log=log)
    code = None
    try:
        if not run.check_identity():
            code = EXIT_NO_GO
            log('NO_GO: identity')
        elif not run.open_ecr():
            code = EXIT_NO_GO
            log('NO_GO: ECR clients')
        elif not run.check_preexistence():
            code = EXIT_NO_GO
            log('NO_GO: a test image of an earlier window is present or not confirmed absent')
        else:
            run.not_executed_by_decision()
            run.run_cases()
    except Stop as stop:
        run.fault = str(stop)
        log(f'stopped: {stop}')
    except Exception as error:  # noqa: BLE001 - a harness fault still runs the cleanup and writes the report
        run.fault = f'{type(error).__name__}: {error}'
        log(f'harness fault: {type(error).__name__}')
    finally:
        if run.wrote:
            try:
                run.run_cleanup()
            except Exception as error:  # noqa: BLE001 - a cleanup failure is reported, never hidden
                run.cleanup['complete'] = False
                run.cleanup['error'] = type(error).__name__
                log(f'cleanup fault: {type(error).__name__}')
    if code is None:
        code = run.exit_code()
    try:
        report = build_report(run, config, started=iso(started), finished=iso(now()), code=code, argv=argv)
        residue = write_report(report, config.out, masker)
    except Exception as error:  # noqa: BLE001 - the exit status must still tell the job
        log(f'report not written: {type(error).__name__}')
        return EXIT_CLEANUP if code == EXIT_CLEANUP else EXIT_FAULT
    if residue:
        log(f'report refused: masking residue ({residue})')
        return EXIT_CLEANUP if code == EXIT_CLEANUP else EXIT_FAULT
    log(f'exit {code}')
    return code


if __name__ == '__main__':
    sys.exit(main())
