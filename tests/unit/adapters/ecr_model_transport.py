"""Test bridge from KI-07's public ECR operations to the CL-13 RegistryTransport (§10.1).

``EcrModelTransport`` calls exactly one public operation of one ``ECRClient`` per
transport call, with ``registryId`` explicit, and copies the answer into the typed
results the way the boto3 driver does: absent member None, list tuple, dict element of a
list of structures the typed result, everything else as received. ``ECRError`` becomes
``StorageError(status, code, message)`` and the model's ``ResponseLost`` becomes the
CL-06 ``ResponseLost``, both with the cause; nothing else is translated. No state, no
retry, no private model attribute; the model's ``ResponseLost.applied`` is never read.

The second half of this module is TEST ARRANGEMENT, not part of the bridge: it places
repositories and images through the model's public arrangement API and ``put_image``,
and builds the deterministic OCI documents the tests publish. It never observes a
result for a test; tests observe through a separate ``ECRClient`` (R-M8).
"""
import hashlib
import json

from distroless_factory.adapters.ecr_registry import (
    DescribedImage, DescribedRepository, FetchedManifest, FetchFailure, ImageDescription,
    ManifestFetch, PutImageEcho, RepositoryDescription,
)
from distroless_factory.adapters.s3_receipts import ResponseLost, StorageError
from distroless_factory.lifecycle.identity import BuildTag, ReleaseId
from distroless_factory.lifecycle.model import ImageCandidate
from tests.reference_ecr.model import (
    DOCKER_MANIFEST_LIST, DOCKER_MANIFEST_V2, ECRClient, ECRError, FakeWorld, Hypotheses,
    OCI_INDEX, OCI_MANIFEST,
)
from tests.reference_ecr.model import ResponseLost as ModelResponseLost

# --------------------------------------------------------------------------------------
# The bridge
# --------------------------------------------------------------------------------------


def _structures(value, convert):
    if isinstance(value, list):
        return tuple(convert(item) if isinstance(item, dict) else item for item in value)
    return value


def _image_id(item: dict) -> dict:
    image_id = item.get('imageId')
    return image_id if isinstance(image_id, dict) else {}


class EcrModelTransport:
    """RegistryTransport over one KI-07 ``ECRClient`` (CL-13 §10.1)."""

    def __init__(self, client: ECRClient) -> None:
        if not isinstance(client, ECRClient):
            raise TypeError('the bridge needs an ECRClient from FakeWorld.client(account, region)')
        self._client = client
        self.region = client.region

    @staticmethod
    def _call(operation, **params):
        try:
            return operation(**params)
        except ECRError as error:
            raise StorageError(error.status, error.code, error.message) from error
        except ModelResponseLost as error:
            raise ResponseLost('The model request has no confirmed response.') from error

    def describe_tag(self, registry_id: str, repository: str, tag: str) -> ImageDescription:
        answer = self._call(self._client.describe_images, registryId=registry_id,
                            repositoryName=repository, imageIds=[{'imageTag': tag}])
        return ImageDescription(
            entries=_structures(answer.get('imageDetails'), lambda item: DescribedImage(
                registry_id=item.get('registryId'), repository=item.get('repositoryName'),
                digest=item.get('imageDigest'),
                tags=tuple(item['imageTags']) if isinstance(item.get('imageTags'), list)
                else item.get('imageTags'),
                status=item.get('imageStatus'))),
            next_token=answer.get('nextToken'))

    def get_manifest(self, registry_id: str, repository: str, digest: str,
                     accepted_media_types: tuple[str, ...]) -> ManifestFetch:
        answer = self._call(self._client.batch_get_image, registryId=registry_id,
                            repositoryName=repository, imageIds=[{'imageDigest': digest}],
                            acceptedMediaTypes=list(accepted_media_types))
        return ManifestFetch(
            images=_structures(answer.get('images'), lambda item: FetchedManifest(
                registry_id=item.get('registryId'), repository=item.get('repositoryName'),
                digest=_image_id(item).get('imageDigest'),
                media_type=item.get('imageManifestMediaType'), manifest=item.get('imageManifest'))),
            failures=_structures(answer.get('failures'), lambda item: FetchFailure(
                digest=_image_id(item).get('imageDigest'), tag=_image_id(item).get('imageTag'),
                code=item.get('failureCode'), reason=item.get('failureReason'))))

    def put_image(self, registry_id: str, repository: str, manifest: str,
                  media_type: str, tag: str, digest: str) -> PutImageEcho:
        answer = self._call(self._client.put_image, registryId=registry_id, repositoryName=repository,
                            imageManifest=manifest, imageManifestMediaType=media_type,
                            imageTag=tag, imageDigest=digest)
        image = answer.get('image')
        if not isinstance(image, dict):
            return PutImageEcho(None, None, None, None)
        return PutImageEcho(registry_id=image.get('registryId'), repository=image.get('repositoryName'),
                            digest=_image_id(image).get('imageDigest'), tag=_image_id(image).get('imageTag'))

    def describe_repository(self, registry_id: str, repository: str) -> RepositoryDescription:
        answer = self._call(self._client.describe_repositories, registryId=registry_id,
                            repositoryNames=[repository])

        def described(item):
            filters = item.get('imageTagMutabilityExclusionFilters')
            if isinstance(filters, list):
                filters = tuple((entry.get('filterType'), entry.get('filter'))
                                if isinstance(entry, dict) else entry for entry in filters)
            return DescribedRepository(registry_id=item.get('registryId'), name=item.get('repositoryName'),
                                       arn=item.get('repositoryArn'),
                                       tag_mutability=item.get('imageTagMutability'),
                                       exclusion_filters=filters)
        return RepositoryDescription(repositories=_structures(answer.get('repositories'), described),
                                     next_token=answer.get('nextToken'))


# --------------------------------------------------------------------------------------
# Test arrangement through the model's public API (not the bridge)
# --------------------------------------------------------------------------------------

# Example accounts of the AWS documentation: no real account appears in these tests.
ACCOUNT = '111122223333'
OTHER_ACCOUNT = '444455556666'
REGION = 'us-east-1'
OTHER_REGION = 'sa-east-1'
OCI_CONFIG = 'application/vnd.oci.image.config.v1+json'
OCI_LAYER = 'application/vnd.oci.image.layer.v1.tar+gzip'
STAMP = '021126-1200'


def ordinary_world(**hypotheses) -> FakeWorld:
    """The ordinary arrangement of CL-13 §10.1 (F1): index media types accepted (H-05)."""
    return FakeWorld(Hypotheses(accepted_media_types_include_indexes=True, **hypotheses))


def sha256(text: str) -> str:
    return 'sha256:' + hashlib.sha256(text.encode('utf-8')).hexdigest()


def repository_of(artifact: str) -> str:
    return 'image-base-' + artifact


def candidate(artifact: str, digest: str, run: int = 100) -> ImageCandidate:
    return ImageCandidate(artifact, digest, BuildTag(STAMP, ReleaseId.parse(f'r{run}-a1')))


def image_document(label: str, media_type: str = OCI_MANIFEST) -> str:
    """A deterministic image manifest: one config and one layer named by ``label``."""
    document = {
        'schemaVersion': 2,
        'mediaType': media_type,
        'config': {'mediaType': OCI_CONFIG, 'digest': sha256('config:' + label), 'size': 2},
        'layers': [{'mediaType': OCI_LAYER, 'digest': sha256('layer:' + label), 'size': 7}],
    }
    return json.dumps(document, sort_keys=True, separators=(',', ':'))


def index_document(children, label: str, media_type: str = OCI_INDEX) -> str:
    """A deterministic multi-platform index; pretty-printed, so a compact re-serialization differs."""
    platforms = ('amd64', 'arm64')
    child_type = DOCKER_MANIFEST_V2 if media_type == DOCKER_MANIFEST_LIST else OCI_MANIFEST
    document = {
        'schemaVersion': 2,
        'mediaType': media_type,
        'manifests': [{'mediaType': child_type, 'digest': digest, 'size': 100,
                       'platform': {'architecture': platforms[position % 2], 'os': 'linux'}}
                      for position, digest in enumerate(children)],
        'annotations': {'test.label': label},
    }
    return json.dumps(document, indent=2) + '\n'


class Publisher:
    """Places repositories and images in one registry of the model, as IaC and a build would."""

    def __init__(self, world: FakeWorld, account: str = ACCOUNT, region: str = REGION) -> None:
        self.registry = world.registry(account, region)
        self.client = world.client(account, region)

    def repository(self, name: str, mutability: str = 'IMMUTABLE_WITH_EXCLUSION',
                   filters=('stable',)) -> str:
        if mutability not in ('IMMUTABLE_WITH_EXCLUSION', 'MUTABLE_WITH_EXCLUSION'):
            filters = ()
        self.registry.create_repository(name, mutability=mutability, exclusion_filters=filters)
        return name

    def image(self, repository: str, label: str, media_type: str = OCI_MANIFEST, tag=None):
        """One image manifest with its blobs present; returns (text, digest)."""
        text = image_document(label, media_type)
        document = json.loads(text)
        self.registry.seed_blobs(repository, document['config']['digest'],
                                 *[layer['digest'] for layer in document['layers']])
        request = {'repositoryName': repository, 'imageManifest': text, 'imageDigest': sha256(text)}
        if tag is not None:
            request['imageTag'] = tag
        self.client.put_image(**request)
        return text, sha256(text)

    def index(self, repository: str, label: str, media_type: str = OCI_INDEX, tag=None):
        """An index with two platform images, children first (PI-06); returns (text, digest)."""
        child_type = DOCKER_MANIFEST_V2 if media_type == DOCKER_MANIFEST_LIST else OCI_MANIFEST
        children = [self.image(repository, f'{label}/{arch}', child_type)[1] for arch in ('amd64', 'arm64')]
        text = index_document(children, label, media_type)
        request = {'repositoryName': repository, 'imageManifest': text, 'imageDigest': sha256(text)}
        if tag is not None:
            request['imageTag'] = tag
        self.client.put_image(**request)
        return text, sha256(text)

    def point(self, repository: str, tag: str, text: str) -> None:
        """Move ``tag`` to the stored manifest ``text`` (a retag by PutImage)."""
        self.client.put_image(repositoryName=repository, imageManifest=text, imageTag=tag,
                              imageDigest=sha256(text))


def stable_digests(observer: ECRClient, repository: str, *, any_status: bool = False) -> list:
    """What an independent observer reads for ``stable`` (R-M8); [] when no image has the tag."""
    request = {'repositoryName': repository, 'imageIds': [{'imageTag': 'stable'}]}
    if any_status:
        request['filter'] = {'imageStatus': 'ANY'}
    try:
        details = observer.describe_images(**request)['imageDetails']
    except ECRError as error:
        if error.code == 'ImageNotFoundException':
            return []
        raise
    return [detail['imageDigest'] for detail in details]
