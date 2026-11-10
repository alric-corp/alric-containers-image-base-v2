"""Index read over the CL-13 ECR transport: the ``IndexReader`` and the per-platform resolver.

Two things the verifier gates need, both from one ``get_manifest`` (BatchGetImage by digest, an
action already in the inline), never by tag (CL-13 §6.1):

- ``EcrIndexReader`` implements the verifier's ``IndexReader``: it reads the candidate's index by
  digest and returns an ``IndexObservation`` with the platforms, or ``None`` on confirmed
  absence, or a ``PortError`` (``AccessDenied``, ``Indeterminate`` or ``RecordIntegrityError``;
  the verifier keeps the class, never a pass). This closes the CL-14 increment-1 gap where the
  real index read "arrives with the composition, after CO-08".
- ``manifest_digests`` is the resolver the ``CosignTrustCheck`` needs to verify the
  per-architecture SBOMs: ``(environment, artifact, digest) -> {platform: manifest_digest}``,
  read from the same index. The ``IndexObservation`` carries only the platforms, not their
  manifest digests, so this resolver is the separate read that supplies them.

Mechanism and what it does not cover:

- The index is read by digest, and the bytes ``BatchGetImage`` returns are proven to hash back
  to that digest before anything is parsed: ``sha256(manifest.encode('utf-8')) == digest``. The
  binding rests on that proof and on the transport's echo of ``registryId``/``repositoryName``.
- Only the JSON an OCI/Docker index writes is read: ``mediaType`` an index type, a
  ``manifests`` list of objects each with a string ``digest`` of the digest form and an object
  ``platform`` with string ``os``/``architecture`` (optional string ``variant``). Any other
  shape, a repeated key or a non-JSON constant is refused (``RecordIntegrityError``), never an
  empty index. Attestation/signature referrer entries (those with a ``subject``, or without a
  ``platform``) are skipped: they are not platform manifests.
- It does not prove ECR stores the index under that digest (that is the hosted conformance,
  KI-10), only that the bytes returned for the requested digest are that index. It reads one
  registry; it says nothing about another writer (G1).

Classification (CL-14 §2.3 and D-5; CL-13 §7.2 and W3; ARG-CP-P2-04), always without a write:

- 401 or 403, any code: ``AccessDenied``, never absence.
- Confirmed absence (``None``; ``{}`` from ``manifest_digests``): only a per-item failure
  ``ImageNotFound`` whose ``digest`` is the requested one, in an answer with exactly one item.
  ``BatchGetImage`` does not declare ``ImageNotFoundException`` (BGI-04): absence comes as a
  per-item failure in a 200 answer (M-31, observed against the real ECR).
- Everything else (any other status or code, ``(400, ImageNotFoundException)`` included, a lost
  response, a failure that does not bind the requested digest, another failure code):
  ``Indeterminate``.
- Not covered: ``ImageNotFound`` is also the answer for an archived image (H-03, M-36). Reading
  it as absence rests on premise P-ARC of CL-13 (no archiving in the V2 repositories).

One registry per environment, like ``EcrImageRegistry``: a destination maps an environment to
``(registry_id, region, repositories, transport)``.
"""
from dataclasses import dataclass
import hashlib
import json

from distroless_factory.adapters.ecr_registry import (
    ACCEPTED_MEDIA_TYPES, INDEX_MEDIA_TYPES, RegistryDestination,
)
from distroless_factory.adapters.s3_receipts import ResponseLost, StorageError
from distroless_factory.adapters.verifier import IndexObservation
from distroless_factory.lifecycle.model import DIGEST, Environment
from distroless_factory.lifecycle.ports import AccessDenied, Indeterminate, PortError, RecordIntegrityError


class _NonJsonConstant(Exception):
    pass


def _reject_constant(name):
    raise _NonJsonConstant(name)


def _unique_keys(pairs):
    keys = [key for key, _ in pairs]
    if len(set(keys)) != len(keys):
        raise _NonJsonConstant('repeated key')
    return dict(pairs)


def _index_object(text):
    """The JSON object of an index manifest, or None: no repeated key, no NaN/Infinity."""
    try:
        document = json.loads(text, object_pairs_hook=_unique_keys, parse_constant=_reject_constant)
    except (ValueError, _NonJsonConstant, RecursionError):
        return None
    return document if type(document) is dict else None


def _platform(entry):
    """``os/architecture[/variant]`` of one index entry, or None when it is not a platform manifest."""
    if type(entry) is not dict:
        return None
    platform = entry.get('platform')
    if type(platform) is not dict:
        return None  # a referrer (signature/attestation) entry carries no platform
    os_name, arch = platform.get('os'), platform.get('architecture')
    if type(os_name) is not str or type(arch) is not str:
        return None
    variant = platform.get('variant')
    if variant is not None and type(variant) is not str:
        return None
    return f'{os_name}/{arch}' + (f'/{variant}' if variant else '')


class _Absent(PortError):
    """Internal: a BatchGetImage failure that means the image is absent; mapped to None."""


@dataclass(frozen=True)
class _ParsedIndex:
    platforms: tuple[str, ...]
    digests: dict               # platform -> manifest digest


class EcrIndexReader:
    """``IndexReader`` over the CL-13 ECR transport (one destination per environment)."""

    def __init__(self, destinations: tuple[RegistryDestination, ...]) -> None:
        if not isinstance(destinations, tuple) or not destinations \
                or not all(isinstance(item, RegistryDestination) for item in destinations):
            raise ValueError('destinations must be a non-empty tuple of RegistryDestination')
        environments = [item.environment for item in destinations]
        if len(set(environments)) != len(environments):
            raise ValueError('two destinations serve the same environment')
        self._destinations = {item.environment: item for item in destinations}

    def _destination(self, environment):
        destination = self._destinations.get(environment)
        if destination is None:
            raise ValueError(f'no index destination for {environment!r}')
        return destination

    def read_index(self, environment: Environment, artifact: str, digest: str) -> IndexObservation | None:
        parsed = self._read(environment, artifact, digest)
        if parsed is None:
            return None
        return IndexObservation(environment, artifact, digest, parsed.platforms)

    def manifest_digests(self, environment: Environment, artifact: str, digest: str) -> dict:
        """``{platform: manifest_digest}`` of the candidate index; empty dict when confirmed absent."""
        parsed = self._read(environment, artifact, digest)
        return {} if parsed is None else dict(parsed.digests)

    def _read(self, environment, artifact, digest) -> _ParsedIndex | None:
        destination = self._destination(environment)
        if not (isinstance(digest, str) and DIGEST.fullmatch(digest)):
            raise ValueError(f'not a sha256 digest: {digest!r}')
        repository = destination.repository_of(artifact)
        if repository is None:
            raise ValueError(f'artifact {artifact!r} is not mapped in {environment.value}')
        where = f'read_index {environment.value}/{artifact} {digest} {destination.registry_id}/{repository}'
        try:
            fetch = destination.transport.get_manifest(destination.registry_id, repository, digest,
                                                       ACCEPTED_MEDIA_TYPES)
        except StorageError as error:
            # 401/403 is a denial (CL-13 §7.2); no error of the call is absence (BGI-04).
            if type(error.status) is int and error.status in (401, 403):
                raise AccessDenied(f'{where}: {type(error).__name__}: {error}')
            raise self._remote(where, error)
        except ResponseLost as error:
            raise self._remote(where, error)
        try:
            return self._parse(where, fetch, digest, destination, repository)
        except _Absent:
            return None

    @staticmethod
    def _remote(where, error):
        return Indeterminate(f'{where}: {type(error).__name__}: {error}')

    @staticmethod
    def _parse(where, fetch, digest, destination, repository) -> _ParsedIndex:
        images = getattr(fetch, 'images', None)
        failures = getattr(fetch, 'failures', None)
        if not (isinstance(images, tuple) and isinstance(failures, tuple)):
            raise Indeterminate(f'{where}: the answer is not a ManifestFetch with images and failures')
        if len(images) + len(failures) != 1:
            raise Indeterminate(f'{where}: expected one item, got {len(images)} images and {len(failures)} failures')
        if failures:
            failure = failures[0]
            if getattr(failure, 'digest', None) != digest:
                # W3 of CL-13 §6.2: a failure that does not bind the requested digest concludes nothing.
                raise Indeterminate(f'{where}: the BatchGetImage failure does not bind the requested digest')
            if getattr(failure, 'code', None) == 'ImageNotFound':
                # A by-digest BatchGetImage that fails with ImageNotFound is absence by failure.
                raise _Absent()
            raise Indeterminate(f'{where}: BatchGetImage failure {getattr(failure, "code", None)!r}')
        fetched = images[0]
        text = getattr(fetched, 'manifest', None)
        if not (isinstance(text, str) and text):
            raise Indeterminate(f'{where}: imageManifest is not non-empty text')
        if getattr(fetched, 'registry_id', None) != destination.registry_id \
                or getattr(fetched, 'repository', None) != repository \
                or getattr(fetched, 'digest', None) != digest:
            raise Indeterminate(f'{where}: the answer binds another registry, repository or digest')
        if getattr(fetched, 'media_type', None) not in INDEX_MEDIA_TYPES:
            raise RecordIntegrityError(f'{where}: the digest designates {getattr(fetched, "media_type", None)}, '
                                       'not a multi-arch index')
        if 'sha256:' + hashlib.sha256(text.encode('utf-8')).hexdigest() != digest:
            raise RecordIntegrityError(f'{where}: the bytes returned do not prove the index digest')
        document = _index_object(text)
        if document is None or document.get('mediaType') not in INDEX_MEDIA_TYPES \
                or type(document.get('manifests')) is not list:
            raise RecordIntegrityError(f'{where}: the index manifest is not a readable OCI/Docker index')
        platforms, digests = [], {}
        for entry in document['manifests']:
            platform = _platform(entry)
            if platform is None:
                continue  # not a platform manifest (a referrer); skip
            manifest_digest = entry.get('digest')
            if not (isinstance(manifest_digest, str) and DIGEST.fullmatch(manifest_digest)):
                raise RecordIntegrityError(f'{where}: an index entry has no sha256 manifest digest')
            if platform in digests:
                raise RecordIntegrityError(f'{where}: the index repeats platform {platform}')
            platforms.append(platform)
            digests[platform] = manifest_digest
        if not platforms:
            raise RecordIntegrityError(f'{where}: the index lists no platform manifest')
        return _ParsedIndex(tuple(platforms), digests)
