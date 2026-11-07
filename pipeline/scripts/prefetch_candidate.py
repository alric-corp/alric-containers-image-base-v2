#!/usr/bin/env python3
"""Pre-fetch a candidate's index, manifests and layers by digest into a local OCI layout.

Option B of the E5/E1 confinement (opcoes-e5-e1.md): the verification runs with no network, over
a local layout. This script builds that layout in the same run, before the confined tools start,
by reading the index, the per-platform manifests and every blob BY DIGEST from ECR through the
signed API (BatchGetImage and GetDownloadUrlForLayer), proving each object against its digest.
The build artifact is not the source: it expires. The Trivy database and the Sigstore trusted
root are fetched separately, before the confined process, with their origin and hash recorded by
the caller (this script does not fetch them).

Usage: prefetch_candidate.py REGISTRY_ID REGION REPOSITORY INDEX_DIGEST OUT_LAYOUT

It writes an OCI image layout under OUT_LAYOUT (oci-layout, index.json, blobs/sha256/<hex>),
containing the index, the per-platform image manifests, their configs and layers, verified by
digest. Exit 0 on success; 1 on any divergence (fail closed), writing a short reason to stderr
without a secret. The boto3 ECR client is built from the ambient session (the workflow's OIDC
role); tests inject one.

Mechanism and what it does not cover: every blob and manifest is read by digest and proven
(sha256(bytes) == digest) before it is written to the layout, so a tampered or wrong object
fails closed. It proves the bytes stored for each requested digest, not that ECR stores them
under that digest (KI-10). It reads one registry and says nothing about another writer (G1). It
reaches the registry host here, in the pre-fetch, which is NOT the confined verification process.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sys

INDEX_MEDIA_TYPES = (
    'application/vnd.oci.image.index.v1+json',
    'application/vnd.docker.distribution.manifest.list.v2+json',
)
MANIFEST_MEDIA_TYPES = (
    'application/vnd.oci.image.manifest.v1+json',
    'application/vnd.docker.distribution.manifest.v2+json',
)
ACCEPTED_MEDIA_TYPES = INDEX_MEDIA_TYPES + MANIFEST_MEDIA_TYPES


class PrefetchError(Exception):
    """A divergence that fails the pre-fetch closed; its message names no secret."""


def _digest_of(data: bytes) -> str:
    return 'sha256:' + hashlib.sha256(data).hexdigest()


class Prefetcher:
    def __init__(self, client, registry_id: str, repository: str, layout: Path):
        self.client = client
        self.registry_id = registry_id
        self.repository = repository
        self.layout = layout
        self.blobs = layout / 'blobs' / 'sha256'

    def _ids(self):
        return {'registryId': self.registry_id, 'repositoryName': self.repository}

    def _write_blob(self, digest: str, data: bytes):
        if _digest_of(data) != digest:
            raise PrefetchError(f'object {digest} does not hash to its digest')
        self.blobs.mkdir(parents=True, exist_ok=True)
        (self.blobs / digest.split(':', 1)[1]).write_bytes(data)

    def _manifest_text(self, digest: str) -> str:
        """The exact manifest text ECR returns for ``digest``, proven to hash to it."""
        fetch = self.client.batch_get_image(imageIds=[{'imageDigest': digest}],
                                            acceptedMediaTypes=list(ACCEPTED_MEDIA_TYPES), **self._ids())
        images = fetch.get('images') or []
        if (fetch.get('failures') or []) or len(images) != 1:
            raise PrefetchError(f'BatchGetImage by digest returned no single image for {digest}')
        text = images[0].get('imageManifest')
        if not isinstance(text, str) or _digest_of(text.encode('utf-8')) != digest:
            raise PrefetchError(f'the manifest bytes for {digest} do not prove the digest')
        return text

    def _layer(self, digest: str) -> bytes:
        """The layer/config blob bytes for ``digest`` via GetDownloadUrlForLayer, proven by digest."""
        answer = self.client.get_download_url_for_layer(layerDigest=digest, **self._ids())
        url = answer.get('downloadUrl')
        if not isinstance(url, str) or not url:
            raise PrefetchError(f'no download URL for layer {digest}')
        data = self._download(url)
        if _digest_of(data) != digest:
            raise PrefetchError(f'the layer bytes for {digest} do not prove the digest')
        return data

    def _download(self, url):
        import urllib.request
        with urllib.request.urlopen(url, timeout=120) as response:   # noqa: S310 - presigned ECR/S3 URL
            return response.read()

    def fetch(self, index_digest: str):
        index_text = self._manifest_text(index_digest)
        self._write_blob(index_digest, index_text.encode('utf-8'))
        index = json.loads(index_text)
        if index.get('mediaType') not in INDEX_MEDIA_TYPES or not isinstance(index.get('manifests'), list):
            raise PrefetchError('the index is not a readable multi-arch index')
        for entry in index['manifests']:
            if not isinstance(entry, dict) or 'platform' not in entry:
                continue  # skip referrers (no platform)
            manifest_digest = entry.get('digest')
            if not isinstance(manifest_digest, str):
                raise PrefetchError('an index entry has no manifest digest')
            manifest_text = self._manifest_text(manifest_digest)
            self._write_blob(manifest_digest, manifest_text.encode('utf-8'))
            manifest = json.loads(manifest_text)
            config = manifest.get('config') or {}
            for descriptor in [config, *(manifest.get('layers') or [])]:
                blob_digest = descriptor.get('digest')
                if not isinstance(blob_digest, str):
                    raise PrefetchError('a manifest blob has no digest')
                self._write_blob(blob_digest, self._layer(blob_digest))
        # The OCI image layout: oci-layout and an index.json pointing at the index blob.
        (self.layout / 'oci-layout').write_text('{"imageLayoutVersion":"1.0.0"}')
        (self.layout / 'index.json').write_text(json.dumps({
            'schemaVersion': 2, 'mediaType': index['mediaType'],
            'manifests': [{'mediaType': index['mediaType'], 'digest': index_digest,
                           'size': len(index_text.encode('utf-8'))}]}))
        return index_digest


def _client(region):
    import boto3
    return boto3.client('ecr', region_name=region)


def main(argv, client_factory=_client):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('registry_id', 'region', 'repository', 'index_digest', 'out_layout'):
        parser.add_argument(name)
    args = parser.parse_args(argv)
    layout = Path(args.out_layout)
    layout.mkdir(parents=True, exist_ok=True)
    client = client_factory(args.region)
    try:
        Prefetcher(client, args.registry_id, args.repository, layout).fetch(args.index_digest)
    except PrefetchError as error:
        sys.stderr.write(f'prefetch failed: {error}\n')
        return 1
    sys.stdout.write(f'pre-fetched {args.repository}@{args.index_digest} into {layout}\n')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
