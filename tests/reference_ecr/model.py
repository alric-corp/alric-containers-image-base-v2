"""TEST-ONLY reference model of the Amazon ECR API behaviours that matter to the
V2 ``ImageRegistry`` port (KI-07).

This is NOT an adapter, NOT a transport and NOT a production module:

* no boto3/SDK, no endpoint, no credential, no network call ever happens here;
* production code (``src/distroless_factory``) never imports it, and it imports
  nothing from ``src/``;
* it does not know what a release, a unit, a hold, a receipt, an environment or a
  promotion is. ``stable`` is an ordinary tag here.

Surface (brief KI-07, Q-T1 and Q-T3): six ECR API operations, one modelled request
per call and no retry of any kind (Q-R1): ``DescribeRepositories``,
``DescribeImages``, ``BatchGetImage``, ``PutImage``, ``ListImageReferrers`` and
``BatchCheckLayerAvailability``. Parameter names and response keys follow the ECR
API Reference (camelCase), so a request can be compared with the documented shape
and a test bridge can forward it unchanged. SIMPLIFYING (S): an optional key with
no value is omitted, and ``nextToken`` is absent on the last page, so a consumer
must read both with a default. Errors are raised as ``ECRError`` with the
documented error code and HTTP status; mapping them to the port's four outcomes is
the future adapter's job (CL-13) and is absent here.

State (Q-M1, Q-M3): a ``FakeWorld`` holds one ``FakeRegistry`` per (account,
region). A registry holds repositories with their tag mutability and WILDCARD
exclusion filters; a repository holds blobs (presence by digest), manifests by
digest with their exact text and declared media type, tags, and referrers
(manifests whose ``subject`` names another digest). Calls go through ``ECRClient``,
which stands for "requests signed by one account, sent to one region's endpoint".

Every behaviour is traced to one of three origins, recorded next to the code and in
``docs/engineering/modelo-referencia-ecr-premissas.md``:

  (D) DOCUMENTED  -- stated by the ECR API Reference or User Guide, or by the OCI
                     image and distribution specifications v1.1.1;
  (S) SIMPLIFYING -- a deliberate narrowing of the real service;
  (H) HYPOTHESIS  -- no official source fixes it. The model picks one reading and
                     names it (H-01 to H-17 come from the KI-07 preparation, H-18
                     onwards from this modelling). When two readings are plausible
                     the choice is a ``Hypotheses`` field, so a test can run both;
                     hosted conformance (roadmap M3-09) decides later.

Test-only arrangement (not ECR operations): repositories, blobs, cross-account
grants and image status changes are set through ``FakeRegistry``; faults through
``FakeWorld.fail`` and ``FakeWorld.fail_item``. There is no lifecycle engine, no
replication, no pull-through cache, no scanning, no KMS, no repository creation
template and no registry HTTP API (Q-M1). Malformed responses are never produced
here; they belong to a scripted double in the adapter tests (Q-M2).
"""
from __future__ import annotations

import copy
import hashlib
import itertools
import json
import re
from dataclasses import dataclass, field
from threading import RLock
from typing import Callable, Optional

__all__ = [
    "DOCKER_MANIFEST_LIST",
    "DOCKER_MANIFEST_V1",
    "DOCKER_MANIFEST_V1_SIGNED",
    "DOCKER_MANIFEST_V2",
    "DOCUMENTED_ACCEPTED_MEDIA_TYPES",
    "DOCUMENTED_ERROR_STATUS",
    "ECRClient",
    "ECRError",
    "FakeRegistry",
    "FakeWorld",
    "Hypotheses",
    "IMAGE_FAILURE_CODES",
    "IMAGE_STATUSES",
    "LAYER_FAILURE_CODES",
    "MUTABILITIES",
    "NotModelled",
    "OCI_INDEX",
    "OCI_MANIFEST",
    "OPERATIONS",
    "ResponseLost",
    "manifest_digest",
]

# -- media types (D: OCI image spec v1.1.1; Docker image manifest V2) ----------

OCI_INDEX = "application/vnd.oci.image.index.v1+json"
OCI_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
DOCKER_MANIFEST_LIST = "application/vnd.docker.distribution.manifest.list.v2+json"
DOCKER_MANIFEST_V2 = "application/vnd.docker.distribution.manifest.v2+json"
DOCKER_MANIFEST_V1 = "application/vnd.docker.distribution.manifest.v1+json"
DOCKER_MANIFEST_V1_SIGNED = "application/vnd.docker.distribution.manifest.v1+prettyjws"

_INDEX_MEDIA_TYPES = frozenset({OCI_INDEX, DOCKER_MANIFEST_LIST})
_IMAGE_MEDIA_TYPES = frozenset({OCI_MANIFEST, DOCKER_MANIFEST_V2})
# SIMPLIFYING (S): ECR supports schema 1, the model does not (NotModelled).
_SCHEMA1_MEDIA_TYPES = frozenset({DOCKER_MANIFEST_V1, DOCKER_MANIFEST_V1_SIGNED})

# DOCUMENTED (D, API_BatchGetImage): the valid values of ``acceptedMediaTypes``. No
# index media type is listed; whether ECR accepts one is H-05.
DOCUMENTED_ACCEPTED_MEDIA_TYPES = (DOCKER_MANIFEST_V1, DOCKER_MANIFEST_V2, OCI_MANIFEST)

# DOCUMENTED (D, image-manifest-formats): on a read BY TAG, ECR translates between
# these two formats when the client does not understand the stored one; by digest
# it never translates. The table covers no index format. Whether the translation is
# in play for an API caller is H-04 (off by default).
_TAG_READ_TRANSLATIONS = {DOCKER_MANIFEST_V2: OCI_MANIFEST, OCI_MANIFEST: DOCKER_MANIFEST_V2}

# -- enumerations (D: the API Reference data types) ----------------------------

MUTABILITIES = ("MUTABLE", "IMMUTABLE", "IMMUTABLE_WITH_EXCLUSION", "MUTABLE_WITH_EXCLUSION")
_EXCLUSION_MODES = frozenset({"IMMUTABLE_WITH_EXCLUSION", "MUTABLE_WITH_EXCLUSION"})
IMAGE_STATUSES = ("ACTIVE", "ARCHIVED", "ACTIVATING")
_STATUS_FILTERS = IMAGE_STATUSES + ("ANY",)
_TAG_STATUS_FILTERS = ("TAGGED", "UNTAGGED", "ANY")
_BLOB_AVAILABILITIES = ("AVAILABLE", "ARCHIVED")
IMAGE_FAILURE_CODES = (
    "InvalidImageDigest",
    "InvalidImageTag",
    "ImageTagDoesNotMatchDigest",
    "ImageNotFound",
    "MissingDigestAndTag",
    "ImageReferencedByManifestList",
    "KmsError",
    "UpstreamAccessDenied",
    "UpstreamTooManyRequests",
    "UpstreamUnavailable",
    "ImageInaccessible",
)
LAYER_FAILURE_CODES = ("InvalidLayerDigest", "MissingLayerDigest")

# -- documented limits ----------------------------------------------------------

_MAX_MANIFEST_LENGTH = 4_194_304  # PutImage imageManifest
_MAX_TAG_LENGTH = 300  # PutImage imageTag; ImageIdentifier imageTag
_MAX_IMAGE_IDS = 100  # BatchGetImage and DescribeImages imageIds
_MAX_ACCEPTED_MEDIA_TYPES = 100  # BatchGetImage acceptedMediaTypes
_MAX_REPOSITORY_NAMES = 100  # DescribeRepositories repositoryNames
_MAX_LAYER_DIGESTS = 100  # BatchCheckLayerAvailability layerDigests
_MAX_LAYER_DIGEST_LENGTH = 1000
_LISTING_DEFAULT_PAGE = 100  # DescribeImages, DescribeRepositories without maxResults
_LISTING_MAX_PAGE = 1000
_REFERRERS_DEFAULT_PAGE = 20  # ListImageReferrers without maxResults
_REFERRERS_MAX_PAGE = 50
_MAX_ARTIFACT_TYPES = 5
_MAX_ARTIFACT_TYPE_LENGTH = 255
_MAX_EXCLUSION_FILTERS = 5
_MIN_REPOSITORY_NAME = 2
_MAX_REPOSITORY_NAME = 256

_ACCOUNT_ID = re.compile(r"[0-9]{12}")
_REPOSITORY_NAME = re.compile(
    r"[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*(/[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*)*"
)
_EXCLUSION_FILTER = re.compile(r"[0-9a-zA-Z._*-]{1,128}")
# SIMPLIFYING (S): only sha256 digests are modelled.
_SHA256_DIGEST = re.compile(r"sha256:[a-f0-9]{64}")

OPERATIONS = (
    "describe_repositories",
    "describe_images",
    "batch_get_image",
    "put_image",
    "list_image_referrers",
    "batch_check_layer_availability",
)
_MUTATING_OPERATIONS = frozenset({"put_image"})
_BATCH_FAILURE_CODES = {
    "batch_get_image": IMAGE_FAILURE_CODES,
    "batch_check_layer_availability": LAYER_FAILURE_CODES,
}

# DOCUMENTED (D): error codes and HTTP statuses of the six operation pages and of
# "Common Error Types". The model raises nothing outside this table.
DOCUMENTED_ERROR_STATUS = {
    "ImageAlreadyExistsException": 400,
    "ImageDigestDoesNotMatchException": 400,
    "ImageNotFoundException": 400,
    "ImageTagAlreadyExistsException": 400,
    "InvalidParameterException": 400,
    "KmsException": 400,
    "LayersNotFoundException": 400,
    "LimitExceededException": 400,
    "ReferencedImagesNotFoundException": 400,
    "RepositoryNotFoundException": 400,
    "ServerException": 500,
    "UnableToGetUpstreamImageException": 400,
    "UnableToListUpstreamImageReferrersException": 400,
    "ValidationException": 400,
    "AccessDeniedException": 403,
    "ExpiredTokenException": 403,
    "InternalFailure": 500,
    "NotAuthorized": 401,
    "RequestTimeoutException": 408,
    "ServiceUnavailable": 503,
    "ThrottlingException": 400,
    "UnrecognizedClientException": 403,
    "ValidationError": 400,
}


class ECRError(Exception):
    """A service-shaped error: a documented ECR error code and its HTTP status.

    The status comes from ``DOCUMENTED_ERROR_STATUS``, so a test cannot give a code
    a status the documentation does not. Several codes share 400
    (``ThrottlingException``, ``ImageNotFoundException``,
    ``RepositoryNotFoundException``, ...), so a consumer that classifies by status
    alone cannot tell them apart. The message is diagnostic only; nothing may
    parse it.
    """

    def __init__(self, code: str, message: str = "") -> None:
        if code not in DOCUMENTED_ERROR_STATUS:
            raise ValueError(f"{code!r} is not an error code documented for the modelled operations")
        super().__init__(code, message)
        self.code = code
        self.status = DOCUMENTED_ERROR_STATUS[code]
        self.message = message

    def __str__(self) -> str:
        return f"{self.status} {self.code}" + (f": {self.message}" if self.message else "")


class ResponseLost(Exception):
    """The request left the caller and no response came back.

    ``applied`` says whether the effect exists. It is a TEST affordance for the
    arrangement and the oracle; a production caller never has it and learns the
    effect only from a later read.
    """

    def __init__(self, applied: bool, detail: str = "response lost") -> None:
        super().__init__(applied, detail)
        self.applied = applied
        self.detail = detail

    def __str__(self) -> str:
        return self.detail


class NotModelled(Exception):
    """The input is outside the modelled subset.

    This is NOT a statement about how ECR responds; a test that reaches it is
    exercising something the model does not represent.
    """


_HYPOTHESIS_CHOICES = {
    "describe_by_id_applies_status_filter": (True, False),
    "inactive_image_failure": ("ImageNotFound", "ImageInaccessible"),
    "translate_on_tag_read": (True, False),
    "accepted_media_types_include_indexes": (True, False),
    "identical_push_on_immutable_tag": ("ImageAlreadyExistsException", "ImageTagAlreadyExistsException"),
    "referrers_of_absent_subject": ("list", "ImageNotFoundException", "InvalidParameterException"),
    "cross_account_absent_repository": ("AccessDeniedException", "RepositoryNotFoundException"),
    "describe_images_entry_per_tag": (True, False),
    "absent_layer": ("MissingLayerDigest", "UNAVAILABLE"),
    "media_type_conflict": ("reject", "store_declared"),
    "unacceptable_media_type_failure": ("ImageNotFound", "ImageInaccessible"),
}


@dataclass(frozen=True)
class Hypotheses:
    """The readings the model picks where no official source decides.

    Each field is one hypothesis with two or more plausible readings; the default is
    the model's choice and the other values are the alternatives a test can switch
    on. Hypotheses with a single plausible reading are fixed in the code and listed
    in the premises document.
    """

    # H-03: DescribeImages by imageIds applies the image-status filter, whose
    # default is ACTIVE, so an archived image asked for by id is
    # ImageNotFoundException. False: the id lookup returns it with its status.
    describe_by_id_applies_status_filter: bool = True
    # H-03: the per-item failure BatchGetImage reports for an image that is not
    # ACTIVE (archived images "cannot be pulled", but the code is not documented).
    inactive_image_failure: str = "ImageNotFound"
    # H-04: an image manifest read BY TAG is translated when the stored format is
    # not accepted. Off by default: the adapter must never rely on bytes read by tag.
    translate_on_tag_read: bool = False
    # H-05: index media types are valid values of acceptedMediaTypes.
    accepted_media_types_include_indexes: bool = False
    # H-06: the error for an identical push (same digest, tag already on it) when
    # that tag is immutable.
    identical_push_on_immutable_tag: str = "ImageAlreadyExistsException"
    # H-10: ListImageReferrers for a subject absent from the repository: "list"
    # returns whatever referrers name it (possibly none); a code raises that error.
    referrers_of_absent_subject: str = "list"
    # H-11: a cross-account call on a repository that does not exist.
    cross_account_absent_repository: str = "AccessDeniedException"
    # H-13: DescribeImages returns one entry per tag of an image instead of one
    # entry per image.
    describe_images_entry_per_tag: bool = False
    # H-18: BatchCheckLayerAvailability for a well-formed digest absent from the
    # repository: a MissingLayerDigest failure, or a layer entry UNAVAILABLE.
    absent_layer: str = "MissingLayerDigest"
    # H-19: PutImage when imageManifestMediaType differs from the manifest's own
    # mediaType: "reject" raises InvalidParameterException; "store_declared" keeps
    # the declared type.
    media_type_conflict: str = "reject"
    # H-25: the per-item failure when no accepted media type can represent the
    # image (by digest, or by tag without translation).
    unacceptable_media_type_failure: str = "ImageNotFound"

    def __post_init__(self) -> None:
        for name, allowed in _HYPOTHESIS_CHOICES.items():
            value = getattr(self, name)
            if isinstance(allowed[0], bool):
                valid = type(value) is bool
            else:
                valid = type(value) is str and value in allowed
            if not valid:
                raise ValueError(f"{name} must be one of {allowed}, not {value!r}")


def manifest_digest(image_manifest: str) -> str:
    """The digest the model gives a manifest text.

    DOCUMENTED (D, ImageDetail; OCI image spec): the image digest is the sha256 of
    the manifest. HYPOTHESIS (H-20): the bytes hashed are the UTF-8 encoding of the
    exact ``imageManifest`` string sent to PutImage.
    """
    return "sha256:" + hashlib.sha256(image_manifest.encode("utf-8")).hexdigest()


def _invalid(message: str) -> ECRError:
    # HYPOTHESIS (H-26): out-of-range or malformed parameters are
    # InvalidParameterException ("The specified parameter is invalid"), never
    # ValidationException.
    return ECRError("InvalidParameterException", message)


def _wildcard_matches(pattern: str, tag: str) -> bool:
    # HYPOTHESIS (H-27): "*" matches any run of characters, including none; every
    # other character is literal; the whole tag must match; case is significant.
    regex = "".join(".*" if char == "*" else re.escape(char) for char in pattern)
    return re.fullmatch(regex, tag) is not None


def _is_account_id(value: object) -> bool:
    return isinstance(value, str) and _ACCOUNT_ID.fullmatch(value) is not None


def _is_repository_name(value: object) -> bool:
    return (
        isinstance(value, str)
        and _MIN_REPOSITORY_NAME <= len(value) <= _MAX_REPOSITORY_NAME
        and _REPOSITORY_NAME.fullmatch(value) is not None
    )


def _is_sha256_digest(value: object) -> bool:
    return isinstance(value, str) and _SHA256_DIGEST.fullmatch(value) is not None


def _is_tag(value: object) -> bool:
    return isinstance(value, str) and 1 <= len(value) <= _MAX_TAG_LENGTH


def _check_max_results(value: object, maximum: int) -> None:
    if value is not None and (type(value) is not int or not 1 <= value <= maximum):
        raise _invalid(f"maxResults must be an integer between 1 and {maximum}")


def _status_matches(status: str, wanted: str) -> bool:
    return wanted == "ANY" or status == wanted


# -- internal records -------------------------------------------------------------


@dataclass
class _Image:
    digest: str
    manifest: str
    media_type: str
    children: tuple
    blobs: tuple
    subject: Optional[str]
    artifact_type: Optional[str]
    annotations: dict
    status: str
    sequence: int


@dataclass
class _Repository:
    name: str
    mutability: str
    exclusion_filters: tuple
    sequence: int
    blobs: dict = field(default_factory=dict)
    images: dict = field(default_factory=dict)
    tags: dict = field(default_factory=dict)
    granted_accounts: set = field(default_factory=set)

    def tag_is_immutable(self, tag: str) -> bool:
        # DOCUMENTED (D, image-tag-mutability; ImageTagMutabilityExclusionFilter):
        # IMMUTABLE_WITH_EXCLUSION leaves the matching tags mutable;
        # MUTABLE_WITH_EXCLUSION makes the matching tags immutable. The same guide
        # still says "tag immutability affects all tags", text older than the
        # exclusions it documents; the model follows the exclusions.
        excluded = any(_wildcard_matches(item, tag) for item in self.exclusion_filters)
        if self.mutability == "MUTABLE":
            return False
        if self.mutability == "IMMUTABLE":
            return True
        if self.mutability == "IMMUTABLE_WITH_EXCLUSION":
            return not excluded
        return excluded

    def tags_of(self, digest: str) -> list:
        # OBSERVED against hosted ECR (run 42345720092, SC-M50): the order of
        # imageTags is NOT lexicographic. The API Reference (ImageDetail.imageTags,
        # "the list of tags associated with this image") documents no order at all,
        # so the model makes no order guarantee and a consumer must compare tags as
        # a set. The deterministic enumeration below follows the order in which the
        # tags were assigned (``self.tags`` keeps insertion order); it is an
        # arbitrary, non-guaranteed order, not a contract.
        return [tag for tag, target in self.tags.items() if target == digest]

    def ordered_images(self) -> list:
        # SIMPLIFYING (S): listings follow the order of the first push.
        return sorted(self.images.values(), key=lambda image: image.sequence)


@dataclass
class _Parsed:
    media_type: str
    children: tuple
    blobs: tuple
    subject: Optional[str]
    artifact_type: Optional[str]
    annotations: dict


@dataclass
class _Fault:
    error: Optional[BaseException]
    after: bool
    times: int
    when: Optional[Callable[[dict], bool]]
    fired: int = 0

    def ready(self, request: dict) -> bool:
        if self.fired >= self.times:
            return False
        return self.when is None or bool(self.when(request))


@dataclass
class _ItemFault:
    failure_code: str
    reason: str
    times: int
    when: Optional[Callable[[dict, object], bool]]
    fired: int = 0


@dataclass(frozen=True)
class _Cursor:
    operation: str
    query: tuple
    after: tuple


def _descriptor_digest(descriptor: object, where: str) -> str:
    if not isinstance(descriptor, dict) or not _is_sha256_digest(descriptor.get("digest")):
        raise _invalid(f"{where} holds a descriptor without a sha256 digest")
    return descriptor["digest"]


def _descriptor_list(document: dict, key: str) -> list:
    value = document.get(key)
    if not isinstance(value, list):
        raise _invalid(f"the manifest needs a {key!r} list")
    return value


def _parse_manifest(text: str, declared: Optional[str], hypotheses: Hypotheses) -> _Parsed:
    """Read what the model needs from a manifest: kind, references, subject.

    The manifest text itself is stored unchanged; parsing never rewrites it.
    """
    try:
        document = json.loads(text)
    except ValueError:
        raise _invalid("imageManifest is not valid JSON") from None
    if not isinstance(document, dict):
        raise _invalid("imageManifest must be a JSON object")
    content_type = document.get("mediaType")
    if content_type is not None and not isinstance(content_type, str):
        raise _invalid("the manifest mediaType must be a string")
    if declared is None and content_type is None:
        # DOCUMENTED (D, API_PutImage): a manifest without mediaType needs
        # imageManifestMediaType. The error code is H-26.
        raise _invalid("imageManifestMediaType is required when the manifest has no mediaType")
    if declared is not None and content_type is not None and declared != content_type:
        if hypotheses.media_type_conflict == "reject":  # H-19
            raise _invalid("imageManifestMediaType differs from the manifest mediaType")
    media_type = declared if declared is not None else content_type
    if media_type in _SCHEMA1_MEDIA_TYPES:
        raise NotModelled("Docker image manifest V2 schema 1 is outside the modelled subset")
    config_type = None
    if media_type in _INDEX_MEDIA_TYPES:
        children = tuple(_descriptor_digest(item, "manifests") for item in _descriptor_list(document, "manifests"))
        blobs: tuple = ()
    elif media_type in _IMAGE_MEDIA_TYPES:
        config = document.get("config")
        blobs = (_descriptor_digest(config, "config"),) + tuple(
            _descriptor_digest(item, "layers") for item in _descriptor_list(document, "layers")
        )
        children = ()
        if isinstance(config.get("mediaType"), str):
            config_type = config["mediaType"]
    else:
        raise NotModelled(f"media type {media_type!r} is outside the modelled subset")
    subject = None
    if "subject" in document:
        subject = _descriptor_digest(document["subject"], "subject")
    artifact_type = document.get("artifactType")
    if artifact_type is not None and not isinstance(artifact_type, str):
        raise _invalid("artifactType must be a string")
    if artifact_type is None:
        # DOCUMENTED for the OCI referrers API (OCI-DIST): without artifactType the
        # config media type is reported. HYPOTHESIS (H-22): ListImageReferrers does
        # the same.
        artifact_type = config_type
    annotations = document.get("annotations", {})
    if not isinstance(annotations, dict) or not all(
        isinstance(key, str) and isinstance(value, str) for key, value in annotations.items()
    ):
        raise _invalid("annotations must map strings to strings")
    return _Parsed(media_type, children, blobs, subject, artifact_type, dict(annotations))


def _synthetic_translation(manifest: str, target_type: str) -> str:
    # SIMPLIFYING (S): a stand-in for ECR's translation, which the model cannot
    # reproduce. Only its observable property matters to a test: other bytes, of
    # the requested type, so their sha256 is not the stored digest (H-04).
    document = json.loads(manifest)
    document["mediaType"] = target_type
    return json.dumps(document, indent=3)


def _image_id_list(value: object, *, allow_empty_id: bool) -> list:
    if not isinstance(value, (list, tuple)) or not 1 <= len(value) <= _MAX_IMAGE_IDS:
        raise _invalid(f"imageIds must hold 1 to {_MAX_IMAGE_IDS} image ids")
    ids = []
    for item in value:
        if not isinstance(item, dict) or set(item) - {"imageDigest", "imageTag"}:
            raise _invalid("an image id holds only imageDigest and imageTag")
        for key in ("imageDigest", "imageTag"):
            if key in item and not isinstance(item[key], str):
                raise _invalid(f"{key} must be a string")
        if not allow_empty_id and not item:
            raise _invalid("an image id needs imageDigest or imageTag")
        ids.append(dict(item))
    return ids


def _image_failure(image_id: dict, code: str, reason: str) -> dict:
    return {"imageId": dict(image_id), "failureCode": code, "failureReason": reason}


class FakeRegistry:
    """One private registry, identified by (account, region).

    DOCUMENTED (D, Registries): each account has a default private registry,
    ``<account>.dkr.ecr.<region>.amazonaws.com``; a registry in another region is a
    different registry.

    The methods below are TEST-ONLY arrangement. They stand in for what
    infrastructure as code, blob uploads, repository policies and archive or restore
    actions would do, and none of them is an operation of the modelled surface. A
    test reads every result back through ``ECRClient``.
    """

    def __init__(self, world: "FakeWorld", account_id: str, region: str) -> None:
        self._world = world
        self.account_id = account_id
        self.region = region
        self._repositories: dict = {}

    @property
    def uri(self) -> str:
        return f"{self.account_id}.dkr.ecr.{self.region}.amazonaws.com"

    def create_repository(self, name: str, *, mutability: str = "MUTABLE", exclusion_filters=()) -> None:
        """Pre-provision a repository, as the infrastructure code would.

        DOCUMENTED (D): the name pattern and its 2-256 length; the four
        mutability settings; 1 to 5 WILDCARD exclusion filters matching
        ``[0-9a-zA-Z._*-]{1,128}``. HYPOTHESIS (H-26): filters belong only to the
        two ``*_WITH_EXCLUSION`` settings.
        """
        with self._world._lock:
            if not _is_repository_name(name):
                raise ValueError(f"{name!r} is not a valid repository name")
            if name in self._repositories:
                raise ValueError(f"repository {name!r} already exists")
            if mutability not in MUTABILITIES:
                raise ValueError(f"mutability must be one of {MUTABILITIES}")
            filters = tuple(exclusion_filters)
            if mutability in _EXCLUSION_MODES:
                if not 1 <= len(filters) <= _MAX_EXCLUSION_FILTERS:
                    raise ValueError(f"{mutability} needs 1 to {_MAX_EXCLUSION_FILTERS} exclusion filters")
            elif filters:
                raise ValueError(f"{mutability} takes no exclusion filters")
            for item in filters:
                if not isinstance(item, str) or _EXCLUSION_FILTER.fullmatch(item) is None:
                    raise ValueError(f"{item!r} is not a valid WILDCARD exclusion filter")
            self._repositories[name] = _Repository(
                name=name, mutability=mutability, exclusion_filters=filters,
                sequence=next(self._world._sequence),
            )

    def grant_account(self, repository_name: str, account_id: str) -> None:
        """Let ``account_id`` call the modelled operations on this repository.

        DOCUMENTED (D, repository-policies): by default only the owning account has
        access; a repository policy can allow more. SIMPLIFYING (S): the grant
        covers every modelled operation, with no policy document or action list.
        """
        with self._world._lock:
            if not _is_account_id(account_id):
                raise ValueError(f"{account_id!r} is not a 12-digit account id")
            self._repository(repository_name).granted_accounts.add(account_id)

    def seed_blobs(self, repository_name: str, *digests: str) -> None:
        """Make blobs (configs, layers) present in the repository, as uploads would.

        SIMPLIFYING (S): presence by digest only; no content, size or upload API.
        """
        with self._world._lock:
            repository = self._repository(repository_name)
            for digest in digests:
                if not _is_sha256_digest(digest):
                    raise ValueError(f"{digest!r} is not a sha256 digest")
                repository.blobs[digest] = "AVAILABLE"

    def set_blob_availability(self, repository_name: str, digest: str, availability: str) -> None:
        """Mark a present blob AVAILABLE or ARCHIVED (D: Layer layerAvailability)."""
        with self._world._lock:
            repository = self._repository(repository_name)
            if digest not in repository.blobs:
                raise ValueError(f"blob {digest!r} was never seeded")
            if availability not in _BLOB_AVAILABILITIES:
                raise ValueError(f"availability must be one of {_BLOB_AVAILABILITIES}")
            repository.blobs[digest] = availability

    def set_image_status(self, repository_name: str, digest: str, status: str) -> None:
        """Archive, restore or mark an image ACTIVATING, with no lifecycle engine.

        DOCUMENTED (D, archive-image; DescribeImagesFilter): the three statuses.
        SIMPLIFYING (S): the change is immediate and changes no tag.
        """
        with self._world._lock:
            repository = self._repository(repository_name)
            if digest not in repository.images:
                raise ValueError(f"image {digest!r} is not in {repository_name!r}")
            if status not in IMAGE_STATUSES:
                raise ValueError(f"status must be one of {IMAGE_STATUSES}")
            repository.images[digest].status = status

    def _repository(self, name: str) -> _Repository:
        repository = self._repositories.get(name)
        if repository is None:
            raise ValueError(f"repository {name!r} was never created in {self.uri}")
        return repository


class FakeWorld:
    """Every registry a test needs, plus deterministic faults and page tokens.

    DOCUMENTED (D): a registry belongs to one account and one region (Q-M3). The
    world lets a test place repositories with the same name in two registries, so a
    call aimed at the wrong account or region is visible as other content or as
    RepositoryNotFoundException, never as absence of an image.
    """

    def __init__(self, hypotheses: Optional[Hypotheses] = None) -> None:
        self.hypotheses = hypotheses if hypotheses is not None else Hypotheses()
        if not isinstance(self.hypotheses, Hypotheses):
            raise TypeError("hypotheses must be a Hypotheses instance")
        self._lock = RLock()
        self._registries: dict = {}
        self._faults: dict = {}
        self._item_faults: dict = {}
        self._cursors: dict = {}
        self._token_numbers = itertools.count(1)
        self._sequence = itertools.count(1)

    def registry(self, account_id: str, region: str) -> FakeRegistry:
        """The registry of (account, region), created empty on first use.

        DOCUMENTED (D, Registries): every account has a default private registry,
        so an unused one exists and is simply empty.
        """
        if not _is_account_id(account_id):
            raise ValueError(f"{account_id!r} is not a 12-digit account id")
        if not isinstance(region, str) or not region:
            raise ValueError("region must be a non-empty string")
        with self._lock:
            key = (account_id, region)
            if key not in self._registries:
                self._registries[key] = FakeRegistry(self, account_id, region)
            return self._registries[key]

    def client(self, account_id: str, region: str) -> "ECRClient":
        """Requests signed by ``account_id``, sent to the endpoint of ``region``."""
        self.registry(account_id, region)
        return ECRClient(self, account_id, region)

    # -- fault injection (Q-M2) ------------------------------------------------

    def fail(
        self,
        operation: str,
        error: Optional[BaseException] = None,
        *,
        after: bool = False,
        times: int = 1,
        when: Optional[Callable[[dict], bool]] = None,
    ) -> None:
        """Arm a deterministic fault on the next matching call(s) of ``operation``.

        ``after=False`` raises ``error`` before any effect: an ``ECRError``, or a
        ``ResponseLost(applied=False)`` for a request that never reached the
        service. ``after=True`` is valid only for ``put_image``: the write is
        applied, then ``error`` is raised, or ``ResponseLost(applied=True)`` when no
        error is given. A call that ends in an error before any effect leaves an
        ``after`` fault armed for the next effective write. ``when(request)`` sees
        the call's parameters under their API names, plus ``operation``,
        ``callerAccount``, ``region`` and the resolved ``registryId``; it can select
        a later page through ``nextToken``. Faults fire in arming order.
        """
        if operation not in OPERATIONS:
            raise ValueError(f"operation must be one of {OPERATIONS}")
        if type(times) is not int or times < 1:
            raise ValueError("times must be a positive integer")
        if when is not None and not callable(when):
            raise TypeError("when must be callable")
        if after:
            if operation not in _MUTATING_OPERATIONS:
                raise ValueError(f"{operation} has no effect; a read fault is always before the effect")
            if error is not None and not isinstance(error, ECRError):
                raise TypeError("an after-effect fault raises an ECRError, or ResponseLost when error is None")
        else:
            if error is None:
                raise ValueError("a before-effect fault needs an explicit error")
            if isinstance(error, ResponseLost):
                if error.applied:
                    raise ValueError("a before-effect lost response cannot have applied the effect")
            elif not isinstance(error, ECRError):
                raise TypeError("a before-effect fault raises an ECRError or ResponseLost(applied=False)")
        with self._lock:
            self._faults.setdefault(operation, []).append(_Fault(error, after, times, when))

    def fail_item(
        self,
        operation: str,
        failure_code: str,
        *,
        reason: str = "injected failure",
        times: int = 1,
        when: Optional[Callable[[dict, object], bool]] = None,
    ) -> None:
        """Report one item of a batch as a failure with a documented code.

        Valid for ``batch_get_image`` (``ImageFailure`` codes) and
        ``batch_check_layer_availability`` (``LayerFailure`` codes).
        ``when(request, item)`` receives the requested image id or layer digest.
        """
        codes = _BATCH_FAILURE_CODES.get(operation)
        if codes is None:
            raise ValueError(f"{operation} reports no per-item failures")
        if failure_code not in codes:
            raise ValueError(f"{failure_code!r} is not a documented failure code of {operation}")
        if type(times) is not int or times < 1:
            raise ValueError("times must be a positive integer")
        with self._lock:
            self._item_faults.setdefault(operation, []).append(_ItemFault(failure_code, reason, times, when))

    def _take_fault(self, operation: str, request: dict) -> Optional[_Fault]:
        for fault in self._faults.get(operation, []):
            if fault.ready(request):
                if fault.after:
                    return fault
                fault.fired += 1
                raise copy.copy(fault.error)
        return None

    def _take_item_fault(self, operation: str, request: dict, item: object) -> Optional[_ItemFault]:
        for fault in self._item_faults.get(operation, []):
            if fault.fired < fault.times and (fault.when is None or fault.when(request, item)):
                fault.fired += 1
                return fault
        return None

    # -- pagination ------------------------------------------------------------

    def _paginate(self, operation, query, items, max_results, next_token, default, maximum):
        """One page of ``items`` (``(key, payload)`` pairs in ``key`` order).

        DOCUMENTED (D): the page sizes and maxima of each operation, and that the
        token is opaque and absent at the end. HYPOTHESIS (H-02): a token resumes
        strictly after the last item returned, so with no change between pages the
        enumeration neither repeats nor drops an item and does not depend on
        maxResults; an item pushed later appears in a later page. Nothing is a
        snapshot. HYPOTHESIS (H-26): a token that is unknown, or that belongs to
        another operation or query, is InvalidParameterException. Tokens do not
        expire (S).
        """
        _check_max_results(max_results, maximum)
        limit = default if max_results is None else max_results
        after = None
        if next_token is not None:
            cursor = self._cursors.get(next_token) if isinstance(next_token, str) else None
            if cursor is None or cursor.operation != operation or cursor.query != query:
                raise _invalid("nextToken does not belong to this request")
            after = cursor.after
        remaining = [(key, payload) for key, payload in items if after is None or key > after]
        window = remaining[:limit]
        token = None
        if len(remaining) > limit:
            token = hashlib.sha256(f"ecr-model-page-{next(self._token_numbers)}".encode("ascii")).hexdigest()
            self._cursors[token] = _Cursor(operation, query, window[-1][0])
        return [payload for _, payload in window], token


class ECRClient:
    """Requests signed by ``account_id`` and sent to the ECR endpoint of ``region``.

    Each method imitates one ECR API operation, one modelled request per call, and
    the model never retries (Q-R1). ``registryId`` defaults to the caller's own
    registry in this region (H-15). Another account's registry is reachable only
    where a test granted access (D: by default only the owning account has access).

    Order of checks in every operation (H-26): an armed fault, then the request
    parameters (InvalidParameterException), then the repository (access, then
    RepositoryNotFoundException), then the operation itself.
    """

    def __init__(self, world: FakeWorld, account_id: str, region: str) -> None:
        self._world = world
        self.account_id = account_id
        self.region = region

    # -- shared steps ------------------------------------------------------------

    def _begin(self, operation: str, params: dict):
        request = {"operation": operation, "callerAccount": self.account_id, "region": self.region}
        for key, value in params.items():
            if value is not None:
                request[key] = copy.deepcopy(value)
        registry_id = params.get("registryId")
        request["registryId"] = self.account_id if registry_id is None else registry_id
        after_fault = self._world._take_fault(operation, request)
        if registry_id is not None and not _is_account_id(registry_id):
            raise _invalid("registryId must be a 12-digit account id")
        return request, after_fault

    def _resolve(self, request: dict, repository_name: object):
        if not _is_repository_name(repository_name):
            raise _invalid("repositoryName does not match the documented pattern and length")
        registry = self._world.registry(request["registryId"], self.region)
        repository = registry._repositories.get(repository_name)
        if registry.account_id != self.account_id:
            if repository is None:
                raise ECRError(
                    self._world.hypotheses.cross_account_absent_repository,  # H-11
                    f"no access to {repository_name!r} in registry {registry.account_id}",
                )
            if self.account_id not in repository.granted_accounts:
                raise ECRError(
                    "AccessDeniedException",
                    f"account {self.account_id} has no access to {repository_name!r}",
                )
        elif repository is None:
            # DOCUMENTED (D): RepositoryNotFoundException. A push never creates a
            # repository here: create-on-push needs a repository creation template,
            # and the model has none (D, repository-creation-templates).
            raise ECRError(
                "RepositoryNotFoundException",
                f"repository {repository_name!r} not found in {registry.uri}",
            )
        return registry, repository

    @staticmethod
    def _repository_view(registry: FakeRegistry, repository: _Repository) -> dict:
        # DOCUMENTED (D, DescribeRepositories): the Repository fields and the
        # ARN and URI shapes of its example. SIMPLIFYING (S): createdAt, scanning
        # and encryption are not modelled.
        view = {
            "registryId": registry.account_id,
            "repositoryName": repository.name,
            "repositoryArn": f"arn:aws:ecr:{registry.region}:{registry.account_id}:repository/{repository.name}",
            "repositoryUri": f"{registry.uri}/{repository.name}",
            "imageTagMutability": repository.mutability,
        }
        if repository.exclusion_filters:
            view["imageTagMutabilityExclusionFilters"] = [
                {"filter": item, "filterType": "WILDCARD"} for item in repository.exclusion_filters
            ]
        return view

    def _image_entries(self, registry: FakeRegistry, repository: _Repository, image: _Image) -> list:
        # DOCUMENTED (D, ImageDetail): digest, tags, manifest media type, status and
        # subjectManifestDigest. SIMPLIFYING (S): sizes, push and pull times, scan
        # fields and artifactMediaType are not modelled; an untagged image has no
        # imageTags key. HYPOTHESIS (H-13): one entry per image unless
        # describe_images_entry_per_tag.
        base = {
            "registryId": registry.account_id,
            "repositoryName": repository.name,
            "imageDigest": image.digest,
            "imageManifestMediaType": image.media_type,
            "imageStatus": image.status,
        }
        if image.subject is not None:
            base["subjectManifestDigest"] = image.subject
        tags = repository.tags_of(image.digest)
        if not tags:
            return [base]
        if self._world.hypotheses.describe_images_entry_per_tag:
            return [dict(base, imageTags=[tag]) for tag in tags]
        return [dict(base, imageTags=tags)]

    # -- DescribeRepositories ----------------------------------------------------

    def describe_repositories(self, *, registryId=None, repositoryNames=None, maxResults=None, nextToken=None) -> dict:
        """DescribeRepositories.

        DOCUMENTED (D): 1 to 100 repositoryNames; maxResults 1 to 1000, 100 by
        default; maxResults and nextToken cannot be combined with repositoryNames;
        RepositoryNotFoundException. HYPOTHESIS (H-28): one absent name fails the
        whole call. HYPOTHESIS (H-11): listing another account's registry without
        names is AccessDeniedException. SIMPLIFYING (S): listing order is creation
        order, and a repeated name is reported once.
        """
        world = self._world
        with world._lock:
            request, _ = self._begin("describe_repositories", {
                "registryId": registryId, "repositoryNames": repositoryNames,
                "maxResults": maxResults, "nextToken": nextToken,
            })
            if repositoryNames is not None:
                if maxResults is not None or nextToken is not None:
                    raise _invalid("maxResults and nextToken cannot be used with repositoryNames")
                names = repositoryNames
                if not isinstance(names, (list, tuple)) or not 1 <= len(names) <= _MAX_REPOSITORY_NAMES:
                    raise _invalid(f"repositoryNames must hold 1 to {_MAX_REPOSITORY_NAMES} names")
                for name in repositoryNames:
                    if not _is_repository_name(name):
                        raise _invalid("repositoryNames holds a name outside the documented pattern")
                views, seen = [], set()
                for name in repositoryNames:
                    registry, repository = self._resolve(request, name)
                    if name not in seen:
                        seen.add(name)
                        views.append(self._repository_view(registry, repository))
                return {"repositories": views}
            _check_max_results(maxResults, _LISTING_MAX_PAGE)
            registry = world.registry(request["registryId"], self.region)
            if registry.account_id != self.account_id:
                raise ECRError("AccessDeniedException", f"account {self.account_id} cannot list {registry.uri}")
            items = [
                ((repository.sequence,), self._repository_view(registry, repository))
                for repository in sorted(registry._repositories.values(), key=lambda item: item.sequence)
            ]
            page, token = world._paginate(
                "describe_repositories", (registry.account_id, registry.region), items,
                maxResults, nextToken, _LISTING_DEFAULT_PAGE, _LISTING_MAX_PAGE,
            )
            response = {"repositories": page}
            if token is not None:
                response["nextToken"] = token
            return response

    # -- DescribeImages ----------------------------------------------------------

    def describe_images(self, *, repositoryName, registryId=None, imageIds=None, filter=None,
                        maxResults=None, nextToken=None) -> dict:
        """DescribeImages.

        DOCUMENTED (D): 1 to 100 imageIds; maxResults 1 to 1000, 100 by default;
        maxResults and nextToken cannot be combined with imageIds; the imageStatus
        filter (ACTIVE, ARCHIVED, ACTIVATING, ANY) returns only ACTIVE images when
        absent; tagStatus TAGGED, UNTAGGED or ANY; ImageNotFoundException;
        RepositoryNotFoundException. HYPOTHESIS (H-03): the status filter also
        applies to imageIds (switchable). HYPOTHESIS (H-28): one id that matches no
        image fails the whole call, and so does an id whose tag and digest disagree.
        SIMPLIFYING (S): tagStatus defaults to ANY and applies only to listings; an
        image asked for twice is reported once.
        """
        world = self._world
        with world._lock:
            request, _ = self._begin("describe_images", {
                "repositoryName": repositoryName, "registryId": registryId, "imageIds": imageIds,
                "filter": filter, "maxResults": maxResults, "nextToken": nextToken,
            })
            image_status, tag_status = self._describe_filter(filter)
            ids = None
            if imageIds is not None:
                if maxResults is not None or nextToken is not None:
                    raise _invalid("maxResults and nextToken cannot be used with imageIds")
                ids = _image_id_list(imageIds, allow_empty_id=False)
                for image_id in ids:
                    if "imageDigest" in image_id and not _is_sha256_digest(image_id["imageDigest"]):
                        raise _invalid("imageDigest is not a sha256 digest")
                    if "imageTag" in image_id and not _is_tag(image_id["imageTag"]):
                        raise _invalid(f"imageTag must hold 1 to {_MAX_TAG_LENGTH} characters")
            else:
                _check_max_results(maxResults, _LISTING_MAX_PAGE)
            registry, repository = self._resolve(request, repositoryName)
            if ids is None:
                items = []
                for image in repository.ordered_images():
                    if not _status_matches(image.status, image_status):
                        continue
                    tagged = bool(repository.tags_of(image.digest))
                    if (tag_status == "TAGGED" and not tagged) or (tag_status == "UNTAGGED" and tagged):
                        continue
                    for index, entry in enumerate(self._image_entries(registry, repository, image)):
                        items.append(((image.sequence, index), entry))
                page, token = world._paginate(
                    "describe_images",
                    (registry.account_id, registry.region, repository.name, image_status, tag_status),
                    items, maxResults, nextToken, _LISTING_DEFAULT_PAGE, _LISTING_MAX_PAGE,
                )
                response = {"imageDetails": page}
                if token is not None:
                    response["nextToken"] = token
                return response
            details, seen = [], set()
            for image_id in ids:
                image = self._find_described(repository, image_id)
                filtered = world.hypotheses.describe_by_id_applies_status_filter  # H-03
                if filtered and not _status_matches(image.status, image_status):
                    raise ECRError("ImageNotFoundException", f"{image_id} is {image.status}")
                if image.digest not in seen:
                    seen.add(image.digest)
                    details.extend(self._image_entries(registry, repository, image))
            return {"imageDetails": details}

    @staticmethod
    def _describe_filter(value: object):
        if value is None:
            return "ACTIVE", "ANY"
        if not isinstance(value, dict) or set(value) - {"imageStatus", "tagStatus"}:
            raise _invalid("filter holds only imageStatus and tagStatus")
        image_status = value.get("imageStatus", "ACTIVE")
        tag_status = value.get("tagStatus", "ANY")
        if image_status not in _STATUS_FILTERS:
            raise _invalid(f"imageStatus must be one of {_STATUS_FILTERS}")
        if tag_status not in _TAG_STATUS_FILTERS:
            raise _invalid(f"tagStatus must be one of {_TAG_STATUS_FILTERS}")
        return image_status, tag_status

    @staticmethod
    def _find_described(repository: _Repository, image_id: dict) -> _Image:
        digest = image_id.get("imageDigest")
        tag = image_id.get("imageTag")
        if tag is not None:
            target = repository.tags.get(tag)
            if target is None or (digest is not None and digest != target):
                raise ECRError("ImageNotFoundException", f"no image matches {image_id}")
            return repository.images[target]
        image = repository.images.get(digest)
        if image is None:
            raise ECRError("ImageNotFoundException", f"no image matches {image_id}")
        return image

    # -- BatchGetImage -------------------------------------------------------------

    def batch_get_image(self, *, repositoryName, imageIds, registryId=None, acceptedMediaTypes=None) -> dict:
        """BatchGetImage.

        DOCUMENTED (D): 1 to 100 imageIds; acceptedMediaTypes valid values; images
        and failures in one 200 response; the ImageFailure codes; a read by digest is
        never translated; archived images cannot be pulled. HYPOTHESIS (H-05):
        without acceptedMediaTypes the stored manifest of any type is returned, and
        index types are not valid values (switchable). HYPOTHESIS (H-03, H-04,
        H-25): the failure for a non-ACTIVE image, translation by tag, and the
        failure when no accepted type fits are switchable.

        OBSERVED against hosted ECR (run 42345720092, SC-M31/SC-H-12, SC-M32):
          * a malformed imageId (neither digest nor tag, a digest that is not a
            sha256, or a tag outside 1-300 characters) is rejected for the WHOLE
            call with InvalidParameterException, not reported as a per-item
            ImageFailure. So the only per-item failures the model produces are the
            lookup outcomes of WELL-FORMED ids (ImageNotFound,
            ImageTagDoesNotMatchDigest, and the H-03/H-25 readings); the documented
            MissingDigestAndTag/InvalidImageDigest/InvalidImageTag codes stay in the
            error table and remain injectable through ``fail_item`` but are never
            emitted for the request's own malformed input. This matches the
            DescribeImages id path, which already rejects the same shapes.
          * the response is correlated BY IDENTIFIER, not by position: ECR neither
            promises request order nor repeats an answer for a repeated id. The
            model answers each DISTINCT requested id once; the documentation
            ("a list of image objects corresponding to the image references") fixes
            no order, so H-12 (one answer per id, in request order, repeats
            included) is withdrawn and the model treats order and repeats as not
            guaranteed. The adapter sends a single id per call and does not depend
            on either property (CL-13 §6.1).
        """
        world = self._world
        with world._lock:
            request, _ = self._begin("batch_get_image", {
                "repositoryName": repositoryName, "imageIds": imageIds, "registryId": registryId,
                "acceptedMediaTypes": acceptedMediaTypes,
            })
            ids = _image_id_list(imageIds, allow_empty_id=False)
            for image_id in ids:
                # OBSERVED: a malformed id fails the whole call (InvalidParameterException),
                # it is not a per-item failure (SC-M32). Validate the shape up front.
                if "imageDigest" in image_id and not _is_sha256_digest(image_id["imageDigest"]):
                    raise _invalid("imageDigest is not a sha256 digest")
                if "imageTag" in image_id and not _is_tag(image_id["imageTag"]):
                    raise _invalid(f"imageTag must hold 1 to {_MAX_TAG_LENGTH} characters")
            accepted = self._accepted_media_types(acceptedMediaTypes)
            registry, repository = self._resolve(request, repositoryName)
            images, failures, seen = [], [], set()
            for image_id in ids:
                # OBSERVED: correlation by identifier, so a repeated id is answered once.
                key = (image_id.get("imageDigest"), image_id.get("imageTag"))
                if key in seen:
                    continue
                seen.add(key)
                injected = world._take_item_fault("batch_get_image", request, dict(image_id))
                if injected is not None:
                    failures.append(_image_failure(image_id, injected.failure_code, injected.reason))
                    continue
                outcome = self._get_one(registry, repository, image_id, accepted)
                (failures if "failureCode" in outcome else images).append(outcome)
            return {"images": images, "failures": failures}

    def _accepted_media_types(self, value: object):
        if value is None:
            return None
        if not isinstance(value, (list, tuple)) or not 1 <= len(value) <= _MAX_ACCEPTED_MEDIA_TYPES:
            raise _invalid(f"acceptedMediaTypes must hold 1 to {_MAX_ACCEPTED_MEDIA_TYPES} values")
        allowed = set(DOCUMENTED_ACCEPTED_MEDIA_TYPES)
        if self._world.hypotheses.accepted_media_types_include_indexes:  # H-05
            allowed |= _INDEX_MEDIA_TYPES
        for item in value:
            if item not in allowed:
                raise _invalid(f"{item!r} is not a valid acceptedMediaTypes value")
        return tuple(value)

    def _get_one(self, registry: FakeRegistry, repository: _Repository, image_id: dict, accepted) -> dict:
        # The id shape is validated by batch_get_image before this point (a
        # malformed id fails the whole call, OBSERVED SC-M32), so here the id is
        # well-formed and only its lookup can fail, per item.
        hypotheses = self._world.hypotheses
        digest = image_id.get("imageDigest")
        tag = image_id.get("imageTag")
        if tag is not None:
            target = repository.tags.get(tag)
            if target is None:
                return _image_failure(image_id, "ImageNotFound", "no image has this tag")
            if digest is not None and digest != target:
                return _image_failure(image_id, "ImageTagDoesNotMatchDigest", "the tag points to another digest")
            image = repository.images[target]
        else:
            image = repository.images.get(digest)
            if image is None:
                return _image_failure(image_id, "ImageNotFound", "no image has this digest")
        if image.status != "ACTIVE":
            return _image_failure(image_id, hypotheses.inactive_image_failure, f"the image is {image.status}")
        manifest, media_type = image.manifest, image.media_type
        if accepted is not None and media_type not in accepted:
            target_type = _TAG_READ_TRANSLATIONS.get(media_type)
            if hypotheses.translate_on_tag_read and digest is None and target_type in accepted:
                manifest, media_type = _synthetic_translation(manifest, target_type), target_type
            else:
                return _image_failure(
                    image_id, hypotheses.unacceptable_media_type_failure,
                    "no accepted media type represents the stored manifest",
                )
        returned_id = {"imageDigest": image.digest}
        if tag is not None:
            returned_id["imageTag"] = tag
        return {
            "registryId": registry.account_id,
            "repositoryName": repository.name,
            "imageId": returned_id,
            "imageManifest": manifest,
            "imageManifestMediaType": media_type,
        }

    # -- PutImage ----------------------------------------------------------------

    def put_image(self, *, repositoryName, imageManifest, registryId=None, imageManifestMediaType=None,
                  imageTag=None, imageDigest=None) -> dict:
        """PutImage: store one manifest and, optionally, point one tag at it.

        PutImage copies nothing: config and layers must already be blobs of this
        repository, and an index's children images of it (D). There is no
        precondition, version or compare-and-swap parameter (D): the last writer
        wins.

        DOCUMENTED (D): imageManifest of 1 to 4,194,304 characters; imageTag of 1 to
        300; imageManifestMediaType required without a manifest mediaType;
        ImageDigestDoesNotMatchException; LayersNotFoundException (layers "not found,
        or not valid for this repository"); ReferencedImagesNotFoundException;
        ImageTagAlreadyExistsException for an existing tag under immutability;
        ImageAlreadyExistsException when neither the manifest nor the tag changes; a
        mutable tag moves; re-pushing an archived image restores it; retagging is a
        PutImage of an existing manifest with a new tag. DOCUMENTED for OCI (H-21 for
        ECR): a manifest whose subject is absent is accepted.

        HYPOTHESIS: H-06 (identical push on an immutable tag, switchable), H-19
        (media type conflict, switchable), H-23 (any status of a child satisfies an
        index, an ARCHIVED blob does not satisfy a layer), H-24 (a restore is
        ACTIVE at once), H-26 (order of checks: parameters, repository, digest,
        then manifest/references for a NEW image, then tag). A tag moved away
        leaves the old image present, untagged (H-23).

        OBSERVED against hosted ECR (run 42345720092, SC-H-29): re-pushing the
        EXACT first-push bytes (same digest, hence no change to the manifest) with
        a DIFFERENT declared imageManifestMediaType is accepted as "already pushed,
        nothing changed" and raises ImageAlreadyExistsException (the documented
        meaning of that error: "no changes to the manifest or image tag after the
        last push"). ECR decides "no change" by the stored bytes/digest, not by the
        request's declared media-type header, so the H-19 media-type conflict does
        NOT override an identical re-push. The model therefore computes the digest
        and looks up the existing image BEFORE parsing; the H-19 conflict is checked
        only when a NEW image is minted (``existing is None``). H-29 (the re-push
        keeps the stored media type) is subsumed by this: an existing image is never
        reparsed or retyped.
        """
        world = self._world
        with world._lock:
            request, after_fault = self._begin("put_image", {
                "repositoryName": repositoryName, "imageManifest": imageManifest, "registryId": registryId,
                "imageManifestMediaType": imageManifestMediaType, "imageTag": imageTag,
                "imageDigest": imageDigest,
            })
            if not isinstance(imageManifest, str) or not 1 <= len(imageManifest) <= _MAX_MANIFEST_LENGTH:
                raise _invalid(f"imageManifest must hold 1 to {_MAX_MANIFEST_LENGTH} characters")
            if imageTag is not None and not _is_tag(imageTag):
                raise _invalid(f"imageTag must hold 1 to {_MAX_TAG_LENGTH} characters")
            for name, value in (("imageDigest", imageDigest), ("imageManifestMediaType", imageManifestMediaType)):
                if value is not None and not isinstance(value, str):
                    raise _invalid(f"{name} must be a string")
            registry, repository = self._resolve(request, repositoryName)
            # The digest comes from the exact bytes, no parsing needed (H-20). An
            # existing image is looked up BEFORE parsing so an identical re-push is
            # "nothing changed" regardless of the declared media type (SC-H-29); the
            # manifest is parsed (and the H-19 media-type conflict checked) only when
            # a NEW image is minted.
            digest = manifest_digest(imageManifest)
            if imageDigest is not None and imageDigest != digest:
                raise ECRError("ImageDigestDoesNotMatchException", f"computed {digest}")
            existing = repository.images.get(digest)
            parsed = None
            if existing is None:
                parsed = _parse_manifest(imageManifest, imageManifestMediaType, world.hypotheses)
                missing = [child for child in parsed.children if child not in repository.images]
                if missing:
                    raise ECRError("ReferencedImagesNotFoundException", f"missing {missing}")
                missing = [blob for blob in parsed.blobs if repository.blobs.get(blob) != "AVAILABLE"]
                if missing:
                    raise ECRError("LayersNotFoundException", f"missing or not valid {missing}")
            restoring = existing is not None and existing.status != "ACTIVE"
            moves_tag = False
            if imageTag is not None:
                current = repository.tags.get(imageTag)
                if current is not None and current != digest and repository.tag_is_immutable(imageTag):
                    raise ECRError("ImageTagAlreadyExistsException", f"{imageTag!r} already exists")
                moves_tag = current != digest
            if existing is not None and not restoring and not moves_tag:
                if imageTag is not None and repository.tag_is_immutable(imageTag):
                    raise ECRError(world.hypotheses.identical_push_on_immutable_tag, "nothing changed")
                raise ECRError("ImageAlreadyExistsException", "nothing changed")
            # -- every check passed: the effect is applied as one step --
            if existing is None:
                repository.images[digest] = _Image(
                    digest=digest, manifest=imageManifest, media_type=parsed.media_type,
                    children=parsed.children, blobs=parsed.blobs, subject=parsed.subject,
                    artifact_type=parsed.artifact_type, annotations=parsed.annotations,
                    status="ACTIVE", sequence=next(world._sequence),
                )
            elif restoring:
                existing.status = "ACTIVE"
            if imageTag is not None:
                repository.tags[imageTag] = digest
            if after_fault is not None:
                after_fault.fired += 1
                if after_fault.error is not None:
                    raise copy.copy(after_fault.error)
                raise ResponseLost(applied=True, detail=f"put_image {repository.name} response lost")
            stored = repository.images[digest]
            returned_id = {"imageDigest": digest}
            if imageTag is not None:
                returned_id["imageTag"] = imageTag
            return {
                "image": {
                    "registryId": registry.account_id,
                    "repositoryName": repository.name,
                    "imageId": returned_id,
                    "imageManifest": stored.manifest,
                    "imageManifestMediaType": stored.media_type,
                }
            }

    # -- ListImageReferrers ------------------------------------------------------

    def list_image_referrers(self, *, repositoryName, subjectId, registryId=None, filter=None,
                             maxResults=None, nextToken=None) -> dict:
        """ListImageReferrers: the images of this repository whose subject is the digest.

        DOCUMENTED (D): the subject only by digest; maxResults 1 to 50, 20 by
        default; an opaque nextToken, absent at the end; artifactStatus (ACTIVE,
        ARCHIVED, ACTIVATING, ANY) returns only ACTIVE when absent; up to 5
        artifactTypes of 1 to 255 characters; each referrer's digest, mediaType,
        size, annotations, artifactStatus and artifactType. HYPOTHESIS (H-10):
        an absent subject (switchable); H-22: artifactType falls back to the config
        media type. A legacy cosign tag such as ``sha256-<hex>.sig`` is an ordinary
        tag and never a referrer (D, OCI-DIST and the cosign specification).
        SIMPLIFYING (S): order of the first push; an empty annotation map is
        omitted.
        """
        world = self._world
        with world._lock:
            request, _ = self._begin("list_image_referrers", {
                "repositoryName": repositoryName, "subjectId": subjectId, "registryId": registryId,
                "filter": filter, "maxResults": maxResults, "nextToken": nextToken,
            })
            if not isinstance(subjectId, dict) or set(subjectId) != {"imageDigest"} or not _is_sha256_digest(
                subjectId.get("imageDigest")
            ):
                raise _invalid("subjectId holds exactly one sha256 imageDigest")
            status, types = self._referrers_filter(filter)
            _check_max_results(maxResults, _REFERRERS_MAX_PAGE)
            registry, repository = self._resolve(request, repositoryName)
            subject = subjectId["imageDigest"]
            if subject not in repository.images and world.hypotheses.referrers_of_absent_subject != "list":
                raise ECRError(world.hypotheses.referrers_of_absent_subject, f"subject {subject} not found")
            items = []
            for image in repository.ordered_images():
                if image.subject != subject or not _status_matches(image.status, status):
                    continue
                if types and image.artifact_type not in types:
                    continue
                referrer = {
                    "digest": image.digest,
                    "mediaType": image.media_type,
                    "size": len(image.manifest.encode("utf-8")),
                    "artifactStatus": image.status,
                }
                if image.artifact_type is not None:
                    referrer["artifactType"] = image.artifact_type
                if image.annotations:
                    referrer["annotations"] = dict(image.annotations)
                items.append(((image.sequence,), referrer))
            page, token = world._paginate(
                "list_image_referrers",
                (registry.account_id, registry.region, repository.name, subject, status, types),
                items, maxResults, nextToken, _REFERRERS_DEFAULT_PAGE, _REFERRERS_MAX_PAGE,
            )
            response = {"referrers": page}
            if token is not None:
                response["nextToken"] = token
            return response

    @staticmethod
    def _referrers_filter(value: object):
        if value is None:
            return "ACTIVE", ()
        if not isinstance(value, dict) or set(value) - {"artifactStatus", "artifactTypes"}:
            raise _invalid("filter holds only artifactStatus and artifactTypes")
        status = value.get("artifactStatus", "ACTIVE")
        if status not in _STATUS_FILTERS:
            raise _invalid(f"artifactStatus must be one of {_STATUS_FILTERS}")
        types = value.get("artifactTypes", [])
        if not isinstance(types, (list, tuple)) or len(types) > _MAX_ARTIFACT_TYPES:
            raise _invalid(f"artifactTypes holds at most {_MAX_ARTIFACT_TYPES} values")
        for item in types:
            if not isinstance(item, str) or not 1 <= len(item) <= _MAX_ARTIFACT_TYPE_LENGTH:
                raise _invalid(f"each artifactType holds 1 to {_MAX_ARTIFACT_TYPE_LENGTH} characters")
        return status, tuple(types)

    # -- BatchCheckLayerAvailability ---------------------------------------------

    def batch_check_layer_availability(self, *, repositoryName, layerDigests, registryId=None) -> dict:
        """BatchCheckLayerAvailability: which blobs this repository holds.

        DOCUMENTED (D): 1 to 100 layerDigests of up to 1000 characters; layers with
        AVAILABLE, UNAVAILABLE or ARCHIVED; failures with InvalidLayerDigest or
        MissingLayerDigest; RepositoryNotFoundException. HYPOTHESIS (H-18): a
        well-formed digest the repository lacks (switchable); H-26: a malformed one
        is an InvalidLayerDigest failure. SIMPLIFYING (S): no layerSize or
        mediaType.
        """
        world = self._world
        with world._lock:
            request, _ = self._begin("batch_check_layer_availability", {
                "repositoryName": repositoryName, "layerDigests": layerDigests, "registryId": registryId,
            })
            if not isinstance(layerDigests, (list, tuple)) or not 1 <= len(layerDigests) <= _MAX_LAYER_DIGESTS:
                raise _invalid(f"layerDigests must hold 1 to {_MAX_LAYER_DIGESTS} digests")
            for digest in layerDigests:
                if not isinstance(digest, str) or len(digest) > _MAX_LAYER_DIGEST_LENGTH:
                    raise _invalid(f"each layer digest holds up to {_MAX_LAYER_DIGEST_LENGTH} characters")
            _, repository = self._resolve(request, repositoryName)
            layers, failures = [], []
            for digest in layerDigests:
                injected = world._take_item_fault("batch_check_layer_availability", request, digest)
                if injected is not None:
                    failures.append({"layerDigest": digest, "failureCode": injected.failure_code,
                                     "failureReason": injected.reason})
                elif not _is_sha256_digest(digest):
                    failures.append({"layerDigest": digest, "failureCode": "InvalidLayerDigest",
                                     "failureReason": "not a sha256 digest"})
                elif digest in repository.blobs:
                    layers.append({"layerDigest": digest, "layerAvailability": repository.blobs[digest]})
                elif world.hypotheses.absent_layer == "UNAVAILABLE":
                    layers.append({"layerDigest": digest, "layerAvailability": "UNAVAILABLE"})
                else:
                    failures.append({"layerDigest": digest, "failureCode": "MissingLayerDigest",
                                     "failureReason": "the repository holds no such layer"})
            return {"layers": layers, "failures": failures}
