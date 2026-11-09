#!/usr/bin/env python3
"""Publish one OCI layout to ECR by digest, through the signed ECR API (boto3).

The owner's care on L-20 (#25) forbids any registry credential on disk, even temporary:
so this never runs `docker login` / `crane auth login` (which writes the ECR token to the
runner's docker config) and never calls `ecr:GetAuthorizationToken`: the signed ECR API needs no
registry token. (IAM grants that action only on `Resource: *`; the role holds it only through
exception X-1 of CL-10 section 4.7, for signing.) It uses the botocore ECR client, which signs
each request with the OIDC session the workflow already assumed; no token touches a file.

The upload mirrors hosted/ecr_conformance/run_conformance.py:1126-1138 (the `upload` method):

  for each blob (every layer and every config of every child manifest):
    BatchCheckLayerAvailability; if not AVAILABLE,
    InitiateLayerUpload, UploadLayerPart, CompleteLayerUpload
  for each child manifest: PutImage with imageDigest and NO imageTag
  then the index manifest: PutImage with imageDigest and NO imageTag
  read-back: BatchGetImage by the index digest, verifying sha256(bytes) == digest; DescribeImages

Publishing by digest only: no imageTag is ever sent, so nothing is written to a mutable tag
(`:latest` or `stable`) in an IMMUTABLE_WITH_EXCLUSION repository. The read-back proves the
index is served by its digest and that the bytes ECR returns hash back to that digest; any
divergence fails closed.

Usage: publish_ecr.py REGISTRY_ID REGION REPOSITORY OCI_LAYOUT EXPECTED_INDEX_DIGEST [EVIDENCE_JSON]

REGISTRY_ID is the 12-digit account; REPOSITORY is e.g. image-base-go1-26. On success it writes
the evidence JSON (default stdout) and exits 0; on any divergence it exits 1 without a tag write.
The boto3 client is built from the ambient session (the workflow's OIDC role); tests inject one.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sys

from oci_artifact import blob, load_index

# The media types ECR must accept on read-back: the index and manifest types the Factory uses
# (same set as src/distroless_factory/adapters/ecr_registry.py ACCEPTED_MEDIA_TYPES).
ACCEPTED_MEDIA_TYPES = (
    'application/vnd.oci.image.index.v1+json',
    'application/vnd.docker.distribution.manifest.list.v2+json',
    'application/vnd.oci.image.manifest.v1+json',
    'application/vnd.docker.distribution.manifest.v2+json',
)
_MANIFEST_MEDIA = 'application/vnd.oci.image.manifest.v1+json'
_INDEX_MEDIA = 'application/vnd.oci.image.index.v1+json'
# ECR layer-part quotas (AWS ECR service quotas): a part is at most 10 MiB and, except for the
# last part of a layer, at least 5 MiB, with at most 4,200 parts per layer. A single UploadLayerPart
# per blob fails with 413 once a layer passes 10 MiB; the layer is sent in sequential fixed-size
# parts of _LAYER_PART_BYTES (the last part may be smaller). 8 MiB sits inside [5 MiB, 10 MiB].
_LAYER_PART_BYTES = 8 * 1024 * 1024


def _digest_of(data: bytes) -> str:
    return 'sha256:' + hashlib.sha256(data).hexdigest()


def _error_code(error) -> str:
    """The ECR error code of a botocore ClientError, or '' for anything else."""
    response = getattr(error, 'response', None)
    if isinstance(response, dict):
        code = response.get('Error', {}).get('Code')
        if isinstance(code, str):
            return code
    return ''


class PublishError(Exception):
    """A divergence that fails the publish closed; its message names no secret."""


def read_layout(layout: Path):
    """The index bytes/digest, each child manifest's bytes/digest/mediaType, and the blob set.

    The blobs to upload as ECR layers are every layer and every config of every child manifest;
    the manifests (children and index) are written with PutImage, never as layers.
    """
    descriptor, index = load_index(layout)
    index_digest = descriptor['digest']
    index_bytes = blob(layout, descriptor).read_bytes()
    if _digest_of(index_bytes) != index_digest:
        raise PublishError('the index bytes do not hash to the index digest')
    children, blobs, seen = [], [], set()

    def add_blob(descriptor):
        if descriptor['digest'] not in seen:
            seen.add(descriptor['digest'])
            data = blob(layout, descriptor).read_bytes()
            if _digest_of(data) != descriptor['digest']:
                raise PublishError(f'blob {descriptor["digest"]} does not hash to its descriptor')
            blobs.append((descriptor['digest'], data))

    for entry in index['manifests']:
        manifest_bytes = blob(layout, entry).read_bytes()
        if _digest_of(manifest_bytes) != entry['digest']:
            raise PublishError(f'child manifest {entry["digest"]} does not hash to its descriptor')
        manifest = json.loads(manifest_bytes)
        add_blob(manifest['config'])
        for layer in manifest['layers']:
            add_blob(layer)
        children.append((entry['digest'], entry.get('mediaType', _MANIFEST_MEDIA), manifest_bytes))
    return index_digest, index_bytes, children, blobs


class EcrPublisher:
    """Publishes one OCI layout to one repository by digest, through the signed ECR API."""

    def __init__(self, client, registry_id: str, repository: str):
        self.client = client
        self.registry_id = registry_id
        self.repository = repository

    def _ids(self):
        return {'registryId': self.registry_id, 'repositoryName': self.repository}

    def _upload_blob(self, digest: str, data: bytes):
        availability = self.client.batch_check_layer_availability(layerDigests=[digest], **self._ids())
        layers = availability.get('layers') or []
        if any(layer.get('layerDigest') == digest and layer.get('layerAvailability') == 'AVAILABLE'
               for layer in layers):
            return  # already in the repository; layers are never deleted by the API
        upload = self.client.initiate_layer_upload(**self._ids())
        upload_id = upload['uploadId']
        # Send the layer in sequential fixed-size parts (ECR caps a part at 10 MiB). Byte ranges
        # are inclusive; the last part may be smaller, and a blob below one part goes in one part.
        # shortcut: one layer stays under 4,200 parts at 8 MiB (33 GiB); revisit if a layer exceeds that.
        total = len(data)
        first = 0
        while first < total:
            last = min(first + _LAYER_PART_BYTES, total) - 1
            answer = self.client.upload_layer_part(uploadId=upload_id, partFirstByte=first,
                                                   partLastByte=last, layerPartBlob=data[first:last + 1],
                                                   **self._ids())
            received = answer.get('lastByteReceived')
            if received != last:
                raise PublishError(f'UploadLayerPart confirmed lastByteReceived {received}, expected {last}')
            first = last + 1
        try:
            done = self.client.complete_layer_upload(uploadId=upload_id, layerDigests=[digest], **self._ids())
        except Exception as error:  # noqa: BLE001 -- a layer already present is not a failure
            if _error_code(error) == 'LayerAlreadyExistsException':
                return
            raise
        if done.get('layerDigest') != digest:
            raise PublishError(f'CompleteLayerUpload did not confirm {digest}')

    def _put_manifest(self, digest: str, media_type: str, manifest_bytes: bytes):
        # By digest only: imageDigest is sent, imageTag is NEVER sent.
        answer = self.client.put_image(imageManifest=manifest_bytes.decode('utf-8'),
                                       imageManifestMediaType=media_type, imageDigest=digest, **self._ids())
        echoed = (answer.get('image') or {}).get('imageId', {}).get('imageDigest')
        if echoed is not None and echoed != digest:
            raise PublishError(f'PutImage echoed {echoed}, not {digest}')

    def publish(self, index_digest, index_bytes, children, blobs):
        for digest, data in blobs:
            self._upload_blob(digest, data)
        for digest, media_type, manifest_bytes in children:
            self._put_manifest(digest, media_type, manifest_bytes)
        try:
            self._put_manifest(index_digest, _INDEX_MEDIA, index_bytes)
        except Exception as error:  # noqa: BLE001 -- already present by digest is success, not a tag write
            if _error_code(error) != 'ImageAlreadyExistsException':
                raise

    def read_back(self, index_digest):
        """BatchGetImage by digest, verifying the returned bytes, then DescribeImages. Fails closed."""
        fetch = self.client.batch_get_image(imageIds=[{'imageDigest': index_digest}],
                                            acceptedMediaTypes=list(ACCEPTED_MEDIA_TYPES), **self._ids())
        images = fetch.get('images') or []
        failures = fetch.get('failures') or []
        if failures or len(images) != 1:
            raise PublishError(f'BatchGetImage by digest returned {len(images)} image(s), {len(failures)} failure(s)')
        image = images[0]
        manifest = image.get('imageManifest')
        if not isinstance(manifest, str) or _digest_of(manifest.encode('utf-8')) != index_digest:
            raise PublishError('the read-back bytes do not hash to the index digest')
        if (image.get('imageId') or {}).get('imageDigest') not in (None, index_digest):
            raise PublishError('BatchGetImage echoed another digest')
        describe = self.client.describe_images(imageIds=[{'imageDigest': index_digest}], **self._ids())
        details = describe.get('imageDetails') or []
        if len(details) != 1 or details[0].get('imageDigest') != index_digest:
            raise PublishError('DescribeImages did not confirm exactly the published digest')
        return index_digest


def publish_layout(client, registry_id, repository, layout, expected_digest):
    layout = Path(layout)
    index_digest, index_bytes, children, blobs = read_layout(layout)
    if index_digest != expected_digest:
        raise PublishError(f'the layout index digest {index_digest} is not the expected {expected_digest}')
    publisher = EcrPublisher(client, registry_id, repository)
    publisher.publish(index_digest, index_bytes, children, blobs)
    read_back = publisher.read_back(index_digest)
    return {
        'repository': repository,
        'expected_index_digest': expected_digest,
        'published_digest': index_digest,
        'read_back_digest': read_back,
        'read_back_matches': read_back == expected_digest,
        'blobs': [digest for digest, _ in blobs],
        'children': [digest for digest, _, _ in children],
        'image_tag_sent': False,
    }


def _client(region):
    import boto3
    return boto3.client('ecr', region_name=region)


def main(argv, client_factory=_client):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('registry_id')
    parser.add_argument('region')
    parser.add_argument('repository')
    parser.add_argument('layout')
    parser.add_argument('expected_digest')
    parser.add_argument('evidence', nargs='?')
    args = parser.parse_args(argv)
    client = client_factory(args.region)
    try:
        evidence = publish_layout(client, args.registry_id, args.repository, args.layout, args.expected_digest)
    except PublishError as error:
        sys.stderr.write(f'publish failed: {error}\n')
        return 1
    text = json.dumps(evidence, indent=2) + '\n'
    if args.evidence:
        Path(args.evidence).write_text(text)
    else:
        sys.stdout.write(text)
    return 0 if evidence['read_back_matches'] else 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
