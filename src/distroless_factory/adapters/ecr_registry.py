"""ImageRegistry over the ECR API of each configured environment (CL-13, DEV subset).

``EcrImageRegistry`` maps an environment to (registry, region, transport) and an
artifact to its repository, builds each request, checks every transport answer
explicitly and translates it into the four outcomes of the port. It never imports a
driver, boto3 or botocore, never parses or re-serializes JSON, never repeats an
operation and never reads a manifest by tag.

What each guarantee rests on, and what it does not cover:

- ``read_stable`` concludes absence only from the exact pair
  ``(400, ImageNotFoundException)`` of a ``DescribeImages`` by tag in the configured
  repository. That reading holds only while nothing archives images in the
  ``image-base-*`` repositories (premise P-ARC of CL-13 §4.3, kept by IaC and IAM, not
  by this code): an archived ``stable`` may be hidden by the service as the same error.
- ``write_stable`` proves ``sha256(bytes) == image.digest`` over the exact text that
  ``BatchGetImage`` returned by digest, and sends that same text object to
  ``PutImage``. It does not prove that ECR stored or computes the digest over those
  bytes (LIKELY, decided by the hosted conformance KI-10), and an accepted ``PutImage``
  is never a confirmation: only a later ``read_stable`` is (CL-13 §6.5).
- ``check_destination`` reads each repository once; it describes the repositories at
  the moment of the read, not at the moment of a later write.

The destination binds every request to one environment: ``registryId`` is sent
explicitly, the transport region is checked at construction, and the ``registryId``
and ``repositoryName`` echoes of every answer are compared with the request.
"""
from dataclasses import dataclass
import hashlib
import re
from typing import Protocol

from distroless_factory.adapters.s3_receipts import ResponseLost, StorageError
from distroless_factory.lifecycle.model import (
    DIGEST, Environment, ImageCandidate, StableObservation,
)
from distroless_factory.lifecycle.ports import (
    AccessDenied, Indeterminate, PortError, RecordIntegrityError,
)

INDEX_MEDIA_TYPES = (
    'application/vnd.oci.image.index.v1+json',
    'application/vnd.docker.distribution.manifest.list.v2+json',
)
ACCEPTED_MEDIA_TYPES = INDEX_MEDIA_TYPES + (
    'application/vnd.oci.image.manifest.v1+json',
    'application/vnd.docker.distribution.manifest.v2+json',
)
STABLE_TAG = 'stable'
COPY_IMAGE_UNAVAILABLE = ('copy_image is not available in the CL-13 ECR composition (DEV only); '
                          'the HOM copy is a later extension')

# The model patterns of botocore 1.43.114 (RegistryId; RepositoryName with 2..256
# characters) and the region syntax of CL-13 §3.4. Always fullmatch (CL-13 §2).
_REGISTRY_ID = re.compile(r'[0-9]{12}')
_REGION = re.compile(r'^[a-z]{2}-[a-z]+-[0-9]$')
_REPOSITORY_NAME = re.compile(
    r'[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*(\/[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*)*')
_REPOSITORY_NAME_LENGTH = (2, 256)
_EXPECTED_MUTABILITY = 'IMMUTABLE_WITH_EXCLUSION'
_EXPECTED_EXCLUSIONS = (('WILDCARD', STABLE_TAG),)
# Statuses that are a valid ECR fact the V2 policy refuses (CL-13 §5.5).
_INACTIVE_STATUSES = ('ARCHIVED', 'ACTIVATING')
# PutImage refusals that are a valid ECR fact the V2 policy refuses (CL-13 §6.5).
_PUT_INTEGRITY = {
    'ImageTagAlreadyExistsException':
        'stable is immutable in this repository (configuration drift); nothing written',
    'ImageDigestDoesNotMatchException':
        'ECR computed another digest for bytes the Factory proved; nothing written',
    'LayersNotFoundException':
        'the candidate is incomplete in its own repository; nothing written',
    'ReferencedImagesNotFoundException':
        'the candidate is incomplete in its own repository; nothing written',
}
# 400 refusals with their own common line (CL-13 §7.2): the server refused the request.
_REFUSED_400 = frozenset({
    'ThrottlingException', 'InvalidParameterException', 'ValidationException', 'ValidationError',
    'LimitExceededException', 'KmsException', 'UnableToGetUpstreamImageException',
})


@dataclass(frozen=True)
class DescribedImage:
    """One ImageDetail of a DescribeImages answer, copied as received; any field may be None."""

    registry_id: str | None
    repository: str | None
    digest: str | None
    tags: tuple[str, ...] | None
    status: str | None


@dataclass(frozen=True)
class ImageDescription:
    """One DescribeImages answer; ``entries`` is None when imageDetails was absent."""

    entries: tuple[DescribedImage, ...] | None
    next_token: str | None


@dataclass(frozen=True)
class FetchedManifest:
    """One Image of a BatchGetImage answer; ``manifest`` is the exact text received."""

    registry_id: str | None
    repository: str | None
    digest: str | None
    media_type: str | None
    manifest: str | None


@dataclass(frozen=True)
class FetchFailure:
    """One ImageFailure of a BatchGetImage answer; ``reason`` is diagnostic only."""

    digest: str | None
    tag: str | None
    code: str | None
    reason: str | None


@dataclass(frozen=True)
class ManifestFetch:
    """One BatchGetImage answer; a field is None when the answer lacked it."""

    images: tuple[FetchedManifest, ...] | None
    failures: tuple[FetchFailure, ...] | None


@dataclass(frozen=True)
class PutImageEcho:
    """The Image a PutImage answer echoes: diagnostic, never a confirmation."""

    registry_id: str | None
    repository: str | None
    digest: str | None
    tag: str | None


@dataclass(frozen=True)
class DescribedRepository:
    """One Repository of a DescribeRepositories answer, copied as received."""

    registry_id: str | None
    name: str | None
    arn: str | None
    tag_mutability: str | None
    exclusion_filters: tuple[tuple[str | None, str | None], ...] | None


@dataclass(frozen=True)
class RepositoryDescription:
    """One DescribeRepositories answer."""

    repositories: tuple[DescribedRepository, ...] | None
    next_token: str | None


class RegistryTransport(Protocol):
    """ECR API operations in one region; one request per call, never retried (CL-13 §3)."""

    region: str

    def describe_tag(self, registry_id: str, repository: str, tag: str) -> ImageDescription:
        """DescribeImages with imageIds=[{'imageTag': tag}] and no other parameter."""
        ...

    def get_manifest(self, registry_id: str, repository: str, digest: str,
                     accepted_media_types: tuple[str, ...]) -> ManifestFetch:
        """BatchGetImage of imageIds=[{'imageDigest': digest}] with these acceptedMediaTypes."""
        ...

    def put_image(self, registry_id: str, repository: str, manifest: str,
                  media_type: str, tag: str, digest: str) -> PutImageEcho:
        """PutImage of exactly ``manifest``, declaring media type, tag and digest."""
        ...

    def describe_repository(self, registry_id: str, repository: str) -> RepositoryDescription:
        """DescribeRepositories with repositoryNames=[repository] and no other parameter."""
        ...


def _is_text(value) -> bool:
    return isinstance(value, str)


def _is_status(value, *statuses) -> bool:
    """An integer HTTP status among ``statuses``; ``bool`` and other types never match."""
    return type(value) is int and value in statuses


def _is_pair(error: StorageError, status: int, code: str) -> bool:
    """The exact (status, code) pair; a status or a code alone never classifies (CL-13 §7.1)."""
    return _is_status(error.status, status) and type(error.code) is str and error.code == code


def _is_server_error(error: StorageError) -> bool:
    return type(error.status) is int and 500 <= error.status <= 599


def _repository_name_problem(name) -> str | None:
    if not _is_text(name):
        return f'repository name {name!r} is not text'
    low, high = _REPOSITORY_NAME_LENGTH
    if not low <= len(name) <= high or _REPOSITORY_NAME.fullmatch(name) is None:
        return f'repository name {name!r} is outside the ECR RepositoryName pattern or 2-256 characters'
    return None


def image_base_repositories(artifacts: tuple[str, ...]) -> tuple[tuple[str, str], ...]:
    """The decided names: (artifact, 'image-base-' + artifact), in the given order."""
    if not isinstance(artifacts, tuple) or not all(_is_text(artifact) for artifact in artifacts):
        raise ValueError(f'artifacts must be a tuple of text, got {artifacts!r}')
    return tuple((artifact, 'image-base-' + artifact) for artifact in artifacts)


@dataclass(frozen=True)
class RegistryDestination:
    """The ECR registry that serves one environment (CL-13 §4.1)."""

    environment: Environment
    registry_id: str                           # 12-digit AWS account id, sent as registryId
    region: str                                # the transport's region
    repositories: tuple[tuple[str, str], ...]  # (artifact, repository name)
    transport: RegistryTransport

    def __post_init__(self):
        problems = []
        if not isinstance(self.environment, Environment):
            problems.append(f'environment must be an Environment, got {self.environment!r}')
        if not _is_text(self.registry_id) or _REGISTRY_ID.fullmatch(self.registry_id) is None:
            problems.append('registry_id must be 12 digits')
        region_valid = _is_text(self.region) and _REGION.fullmatch(self.region) is not None
        if not region_valid:
            problems.append(f'region must match {_REGION.pattern}, got {self.region!r}')
        problems += self._repository_problems()
        transport_region = getattr(self.transport, 'region', None)
        if transport_region != self.region or not _is_text(transport_region):
            problems.append(f'transport region {transport_region!r} differs from {self.region!r}')
        if problems:
            raise ValueError('RegistryDestination rejected: ' + '; '.join(problems))
        # adapters never imports catalog: the observation constructor checks each artifact
        # against the catalog (CL-13 §4.1) and raises its own ValueError; nothing is caught.
        for artifact, _ in self.repositories:
            StableObservation(self.environment, artifact, None)

    def _repository_problems(self) -> list:
        pairs = self.repositories
        if not isinstance(pairs, tuple) or not pairs \
                or not all(isinstance(pair, tuple) and len(pair) == 2 for pair in pairs):
            return ['repositories must be a non-empty tuple of (artifact, repository name) pairs']
        problems = []
        for artifact, name in pairs:
            if not _is_text(artifact):
                problems.append(f'artifact {artifact!r} is not text')
            problem = _repository_name_problem(name)
            if problem is not None:
                problems.append(problem)
        artifacts = [artifact for artifact, _ in pairs]
        names = [name for _, name in pairs]
        if len(set(map(repr, artifacts))) != len(artifacts):
            problems.append('an artifact is mapped twice')
        if len(set(map(repr, names))) != len(names):
            problems.append('a repository name is mapped twice')
        return problems

    def repository_of(self, artifact) -> str | None:
        if not _is_text(artifact):
            return None
        for mapped, name in self.repositories:
            if mapped == artifact:
                return name
        return None


@dataclass(frozen=True)
class RepositoryCheck:
    """ECR repository checks of one environment, one input of global_gates_passed (CL-13 §4.2)."""

    environment: Environment
    passed: bool | None        # True: all as expected; False: some differs; None: unconcluded
    findings: tuple[str, ...]  # one line per repository that differs or did not conclude


class _Call:
    """Diagnostic context of one port method call (CL-13 §7.5); never a cache."""

    def __init__(self, method: str, environment: Environment, artifact: str,
                 destination: RegistryDestination, repository: str, subject: str) -> None:
        self.method = method
        self.environment = environment
        self.artifact = artifact
        self.destination = destination
        self.repository = repository
        self.subject = subject
        self.put_sent: bool | None = None

    @property
    def location(self) -> str:
        return f'{self.destination.registry_id}/{self.repository}'

    def fail(self, error_type: type[PortError], operation: str, condition: str,
             cause: BaseException | None = None, *, may_have_occurred: bool = False) -> None:
        message = (f'{self.method} {self.environment.value}/{self.artifact}: {operation} '
                   f'{self.location} {self.subject}: {condition}')
        if self.put_sent is not None:
            message += f'; put_sent={self.put_sent}'
        if may_have_occurred:
            message += '; the write may have occurred'
        raise error_type(message) from cause

    def remote(self, operation: str, error: StorageError | ResponseLost) -> None:
        """The common lines of CL-13 §7.2, after the operation lines of the caller."""
        written = bool(self.put_sent)
        if isinstance(error, ResponseLost):
            self.fail(Indeterminate, operation, f'response lost: {error}', error,
                      may_have_occurred=written)
        condition = f'status={error.status!r} code={error.code!r}: {error.message}'
        if _is_status(error.status, 401, 403):
            refused = '; the write was refused' if written else ''
            self.fail(AccessDenied, operation, condition + refused, error)
        if _is_pair(error, 400, 'RepositoryNotFoundException'):
            self.fail(Indeterminate, operation,
                      f'{condition}; configured repository not found in '
                      f'{self.destination.registry_id}/{self.destination.region}: not absence', error)
        if _is_server_error(error):
            self.fail(Indeterminate, operation, condition, error, may_have_occurred=written)
        if _is_status(error.status, 400) and type(error.code) is str and error.code in _REFUSED_400:
            self.fail(Indeterminate, operation, condition, error)
        # Fallback: any other status or code, without claiming the failure is transient.
        self.fail(Indeterminate, operation, f'{condition} (no classification of its own)', error,
                  may_have_occurred=written)


class EcrImageRegistry:
    """ImageRegistry over the ECR API of each configured environment (CL-13)."""

    def __init__(self, destinations: tuple[RegistryDestination, ...]) -> None:
        if not isinstance(destinations, tuple) or not destinations \
                or not all(isinstance(item, RegistryDestination) for item in destinations):
            raise ValueError('destinations must be a non-empty tuple of RegistryDestination')
        environments = [item.environment for item in destinations]
        if len(set(environments)) != len(environments):
            raise ValueError('two destinations serve the same environment')
        self._destinations = destinations

    # --- inputs (CL-13 §7.4 C: ValueError before any transport call) -------------------

    def _destination(self, environment) -> RegistryDestination:
        if isinstance(environment, Environment):
            for destination in self._destinations:
                if destination.environment is environment:
                    return destination
        raise ValueError(f'environment {environment!r} is not served by this registry')

    @staticmethod
    def _repository(destination: RegistryDestination, artifact) -> str:
        repository = destination.repository_of(artifact)
        if repository is None:
            raise ValueError(f'artifact {artifact!r} is not mapped in {destination.environment.value}')
        return repository

    # --- read_stable (CL-13 §5) --------------------------------------------------------

    def read_stable(self, environment: Environment, artifact: str) -> StableObservation:
        destination = self._destination(environment)
        repository = self._repository(destination, artifact)
        call = _Call('read_stable', environment, artifact, destination, repository, f'tag={STABLE_TAG}')
        operation = 'DescribeImages'
        try:
            answer = destination.transport.describe_tag(destination.registry_id, repository, STABLE_TAG)
        except StorageError as error:
            if _is_pair(error, 400, 'ImageNotFoundException'):
                return StableObservation(environment, artifact, None)
            call.remote(operation, error)
        except ResponseLost as error:
            call.remote(operation, error)
        digest = self._stable_digest(call, operation, answer)
        return StableObservation(environment, artifact, digest)

    @staticmethod
    def _stable_digest(call: _Call, operation: str, answer) -> str:
        """V1 to V9 of CL-13 §5.2, in order; the first that fails decides."""
        def indeterminate(rule, condition):
            call.fail(Indeterminate, operation, f'{rule}: {condition}')

        if not isinstance(answer, ImageDescription):
            indeterminate('V1', f'the transport returned {type(answer).__name__}, not ImageDescription')
        if answer.next_token is not None:
            indeterminate('V2', 'nextToken is not a documented form of an answer to imageIds')
        if not isinstance(answer.entries, tuple):
            indeterminate('V3', f'imageDetails is {answer.entries!r}, not a list: absent is not zero entries')
        if len(answer.entries) != 1:
            digests = [getattr(entry, 'digest', entry) for entry in answer.entries]
            indeterminate('V4', f'expected exactly one entry for the tag, got {len(answer.entries)} '
                                f'(digests {digests!r}); absence is concluded only by ImageNotFoundException')
        entry = answer.entries[0]
        if not isinstance(entry, DescribedImage):
            indeterminate('V5', f'the entry is {type(entry).__name__}, not DescribedImage')
        destination = call.destination
        if not (_is_text(entry.registry_id) and entry.registry_id == destination.registry_id
                and _is_text(entry.repository) and entry.repository == call.repository):
            indeterminate('V6', f'the answer binds {entry.registry_id!r}/{entry.repository!r}, '
                                f'not the requested destination')
        if not (isinstance(entry.tags, tuple) and all(_is_text(tag) for tag in entry.tags)
                and STABLE_TAG in entry.tags):
            indeterminate('V7', f'imageTags {entry.tags!r} is not a list of text holding {STABLE_TAG!r}')
        if not (_is_text(entry.digest) and DIGEST.fullmatch(entry.digest) is not None):
            indeterminate('V8', f'imageDigest {entry.digest!r} is not a sha256 digest')
        status = entry.status
        if status is not None and not (_is_text(status) and status == 'ACTIVE'):
            if _is_text(status) and status in _INACTIVE_STATUSES:
                call.fail(RecordIntegrityError, operation,
                          f'V9: stable designates {entry.digest} with imageStatus={status}; '
                          f'archiving is excluded in V2 (P-ARC)')
            indeterminate('V9', f'imageStatus {status!r} is not a known status')
        return entry.digest

    # --- copy_image (CL-13 §1.2) -------------------------------------------------------

    def copy_image(self, image: ImageCandidate, source: Environment, target: Environment) -> None:
        raise NotImplementedError(COPY_IMAGE_UNAVAILABLE)

    # --- write_stable (CL-13 §6) -------------------------------------------------------

    def write_stable(self, environment: Environment, image: ImageCandidate) -> None:
        destination = self._destination(environment)
        if not isinstance(image, ImageCandidate):
            raise ValueError(f'image must be an ImageCandidate, got {image!r}')
        repository = self._repository(destination, image.artifact)
        call = _Call('write_stable', environment, image.artifact, destination, repository,
                     f'digest={image.digest}')
        call.put_sent = False
        transport = destination.transport
        operation = 'BatchGetImage'
        try:
            fetch = transport.get_manifest(destination.registry_id, repository, image.digest,
                                           ACCEPTED_MEDIA_TYPES)
        except (StorageError, ResponseLost) as error:
            call.remote(operation, error)
        fetched = self._original_index(call, operation, fetch, image)
        try:
            data = fetched.manifest.encode('utf-8')
        except UnicodeEncodeError as error:
            # The only capture outside the transport exceptions (CL-13 §6.1 step 4).
            call.fail(Indeterminate, operation, 'the manifest text cannot be encoded as UTF-8', error)
        if 'sha256:' + hashlib.sha256(data).hexdigest() != image.digest:
            call.fail(RecordIntegrityError, operation,
                      'the bytes received do not prove the candidate digest; nothing written')
        operation = 'PutImage'
        call.subject = f'tag={STABLE_TAG} digest={image.digest}'
        call.put_sent = True
        try:
            echo = transport.put_image(destination.registry_id, repository, fetched.manifest,
                                       fetched.media_type, STABLE_TAG, image.digest)
        except StorageError as error:
            if _is_pair(error, 400, 'ImageAlreadyExistsException'):
                return None  # already in place (Q-R3); only a later read_stable confirms
            if _is_status(error.status, 400) and type(error.code) is str and error.code in _PUT_INTEGRITY:
                call.fail(RecordIntegrityError, operation,
                          f'status={error.status!r} code={error.code!r}: {error.message}; '
                          f'{_PUT_INTEGRITY[error.code]}', error)
            call.remote(operation, error)
        except ResponseLost as error:
            call.remote(operation, error)
        if not isinstance(echo, PutImageEcho):
            call.fail(Indeterminate, operation,
                      f'the transport returned {type(echo).__name__}, not PutImageEcho',
                      may_have_occurred=True)
        requested = (('registry_id', destination.registry_id), ('repository', repository),
                     ('digest', image.digest), ('tag', STABLE_TAG))
        contradicting = [(name, getattr(echo, name)) for name, expected in requested
                         if getattr(echo, name) is not None and getattr(echo, name) != expected]
        if contradicting:
            call.fail(Indeterminate, operation,
                      f'write accepted; echo contradicts the request: {contradicting!r}',
                      may_have_occurred=True)
        return None

    @staticmethod
    def _original_index(call: _Call, operation: str, fetch, image: ImageCandidate) -> FetchedManifest:
        """W1 to W9 of CL-13 §6.2, in order; any failure ends the call without PutImage."""
        def fail(error_type, rule, condition):
            call.fail(error_type, operation, f'{rule}: {condition}')

        if not (isinstance(fetch, ManifestFetch) and isinstance(fetch.images, tuple)
                and isinstance(fetch.failures, tuple)):
            fail(Indeterminate, 'W1', 'the answer is not a ManifestFetch with images and failures lists')
        untyped = object()

        def compared(entry):
            """What W2 compares: the five fields, when each is text or None. An entry that is not a
            FetchedManifest is left to W6, which refuses it; a field of another type never matches."""
            if not isinstance(entry, FetchedManifest):
                return untyped
            fields = (entry.registry_id, entry.repository, entry.digest, entry.media_type, entry.manifest)
            return fields if all(field is None or _is_text(field) for field in fields) else object()

        items = len(fetch.images) + len(fetch.failures)
        if items > 1 and not fetch.failures:
            first = compared(fetch.images[0])
            if all(compared(entry) == first for entry in fetch.images[1:]):
                items = 1  # identical entries are one image (observed in the K-07 window, one per tag)
        if items != 1:
            fail(Indeterminate, 'W2', f'expected one item for one id, or only equal images and no failure, '
                                      f'got {len(fetch.images)} images and {len(fetch.failures)} failures')
        destination = call.destination
        if fetch.failures:
            failure = fetch.failures[0]
            if not (isinstance(failure, FetchFailure) and _is_text(failure.digest)
                    and failure.digest == image.digest):
                fail(Indeterminate, 'W3', f'the failure {failure!r} does not bind the requested digest')
            if _is_text(failure.code) and failure.code == 'ImageNotFound':
                fail(RecordIntegrityError, 'W4',
                     'the candidate approved in this environment is not in its repository by digest; '
                     'nothing written')
            fail(Indeterminate, 'W5', f'failure code {failure.code!r}: {failure.reason!r}')
        fetched = fetch.images[0]
        if not (isinstance(fetched, FetchedManifest)
                and _is_text(fetched.registry_id) and fetched.registry_id == destination.registry_id
                and _is_text(fetched.repository) and fetched.repository == call.repository
                and _is_text(fetched.digest) and fetched.digest == image.digest):
            fail(Indeterminate, 'W6', 'the image does not bind the requested registry, repository and digest')
        if not _is_text(fetched.media_type):
            fail(Indeterminate, 'W7', f'imageManifestMediaType {fetched.media_type!r} is not text')
        if fetched.media_type not in INDEX_MEDIA_TYPES:
            fail(RecordIntegrityError, 'W8',
                 f'the digest designates {fetched.media_type}, not the index the port requires; nothing written')
        if not (_is_text(fetched.manifest) and fetched.manifest != ''):
            fail(Indeterminate, 'W9', 'imageManifest is not non-empty text')
        return fetched

    # --- check_destination (CL-13 §4.2) ------------------------------------------------

    def check_destination(self, environment: Environment,
                          artifacts: tuple[str, ...]) -> RepositoryCheck:
        destination = self._destination(environment)
        if not isinstance(artifacts, tuple) or not artifacts:
            raise ValueError('artifacts must be a non-empty tuple')
        repositories = tuple(self._repository(destination, artifact) for artifact in artifacts)
        if len(set(artifacts)) != len(artifacts):
            raise ValueError('artifacts must be distinct')
        diverged = unconcluded = False
        findings = []
        for artifact, repository in zip(artifacts, repositories):
            verdict, condition = self._repository_verdict(destination, repository)
            if verdict is True:
                continue
            if verdict is False:
                diverged = True
                label = 'diverges'
            else:
                unconcluded = True
                label = 'not concluded'
            findings.append(f'{artifact}: DescribeRepositories {destination.registry_id}/{repository}: '
                            f'{label}: {condition}')
        passed = False if diverged else (None if unconcluded else True)
        return RepositoryCheck(environment, passed, tuple(findings))

    @staticmethod
    def _repository_verdict(destination: RegistryDestination, repository: str):
        """D1 to D6 for one repository: (True|False|None, condition)."""
        try:
            answer = destination.transport.describe_repository(destination.registry_id, repository)
        except StorageError as error:
            condition = f'status={error.status!r} code={error.code!r}: {error.message}'
            if _is_pair(error, 400, 'RepositoryNotFoundException'):
                return False, f'D1: {condition}; the configured repository does not exist'
            return None, f'D1: {condition}'
        except ResponseLost as error:
            return None, f'D1: response lost: {error}'
        if not (isinstance(answer, RepositoryDescription) and answer.next_token is None
                and isinstance(answer.repositories, tuple) and len(answer.repositories) == 1
                and isinstance(answer.repositories[0], DescribedRepository)):
            return None, 'D2: the answer is not exactly one repository without nextToken'
        described = answer.repositories[0]
        if not all(_is_text(value) for value in (described.name, described.registry_id,
                                                 described.arn, described.tag_mutability)):
            return None, 'D2: name, registryId, repositoryArn or imageTagMutability is not text'
        arn = f'arn:aws:ecr:{destination.region}:{destination.registry_id}:repository/{repository}'
        if described.name != repository or described.registry_id != destination.registry_id \
                or described.arn != arn:
            return False, (f'D3: the answer describes {described.registry_id}/{described.name} '
                           f'({described.arn}), not {arn}')
        if described.tag_mutability != _EXPECTED_MUTABILITY:
            return False, f'D4: imageTagMutability is {described.tag_mutability}, not {_EXPECTED_MUTABILITY}'
        filters = described.exclusion_filters
        if not (isinstance(filters, tuple) and all(
                isinstance(item, tuple) and len(item) == 2 and all(_is_text(part) for part in item)
                for item in filters)):
            return None, f'D5: imageTagMutabilityExclusionFilters {filters!r} is not a list of text pairs'
        if filters != _EXPECTED_EXCLUSIONS:
            return False, f'D6: exclusion filters are {filters!r}, not {_EXPECTED_EXCLUSIONS!r}'
        return True, ''
