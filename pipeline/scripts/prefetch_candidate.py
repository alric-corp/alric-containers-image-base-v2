#!/usr/bin/env python3
"""Pre-fetch a candidate's index, manifests and layers by digest into a local OCI layout.

Option B of the E5/E1 confinement: the verification runs with no network, over a local layout.
This script builds that layout in the same run, before the confined tools start, by reading the
index, the per-platform manifests, their blobs, and the signature/attestation referrers BY
DIGEST from ECR through the signed API (ListImageReferrers, BatchGetImage and
GetDownloadUrlForLayer), proving each object against its digest. The build artifact is not the
source: it expires. The Trivy database and the Sigstore trusted root are fetched separately,
before the confined process, with their origin and hash recorded by the caller (this script does
not fetch them).

Usage: prefetch_candidate.py REGISTRY_ID REGION REPOSITORY INDEX_DIGEST OUT_LAYOUT

It writes the OCI image layout cosign v3 reads offline under OUT_LAYOUT (oci-layout, index.json,
blobs/sha256/<hex>): the index, the per-platform image manifests, their configs and layers, and
the OCI 1.1 referrer manifests (cosign bundles) of the index and of each per-platform manifest,
every object verified by digest. The index.json entry for the index digest carries the
annotation kind=dev.cosignproject.cosign/image so cosign's offline reader resolves the target
and finds the referrers by subject (pkg/cosign/verify.go getLocalBundleDescriptors, cosign
v3.1.3; --new-bundle-format is the v3 default). Exit 0 on success; 1 on any divergence (fail
closed), writing a short reason to stderr without a secret. The boto3 ECR client is built from
the ambient session (the workflow's OIDC role); tests inject one.

Mechanism and what it does not cover: every blob and manifest is read by digest and proven
(sha256(bytes) == digest) before it is written to the layout, and every referrer manifest is
proven to point back at its subject, so a tampered or wrong object fails closed. ListImageReferrers
returns what ECR lists; an empty list is not an error here — it is the TRUST gate, not the
pre-fetch, that keeps a subject with no signature unverified (cosign finds no bundle and fails
closed), so the pre-fetch brings what exists and never turns an empty list into a signed layout.
It proves the bytes stored for each requested digest, not that ECR stores them under that digest
(KI-10). It reads one registry and says nothing about another writer (G1). It reaches the
registry host here, in the pre-fetch, which is NOT the confined verification process.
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

    def _referrer_digests(self, subject_digest: str):
        """Every referrer manifest digest ECR lists for ``subject_digest`` (all pages).

        ``ListImageReferrers`` is the OCI 1.1 referrers query of the ECR API (authorized by
        ``ecr:BatchGetImage``; botocore 1.43.114 models it). The signatures and the SLSA
        provenance attach to the index digest, the SPDX SBOMs to each per-platform manifest
        digest (cosign v3 default: OCI 1.1 referrers + the new bundle format). The caller
        fetches each referrer manifest and its blobs by digest afterwards.
        """
        digests, token = [], None
        while True:
            params = dict(subjectId={'imageDigest': subject_digest}, **self._ids())
            if token:
                params['nextToken'] = token
            answer = self.client.list_image_referrers(**params)
            for entry in answer.get('referrers') or []:
                if not isinstance(entry, dict):
                    raise PrefetchError('a referrer entry is not an object')
                digest = entry.get('digest')
                if not isinstance(digest, str):
                    raise PrefetchError(f'a referrer of {subject_digest} has no digest')
                digests.append(digest)
            token = answer.get('nextToken')
            if not token:
                return digests

    def _fetch_referrers(self, subject_digest: str):
        """Fetch into the layout every referrer of ``subject_digest`` and its blobs, proven by digest.

        Each referrer is an OCI image manifest carrying a ``subject`` descriptor back at
        ``subject_digest``; its layers are the Sigstore bundle (``application/vnd.dev.sigstore.*``).
        The referrer manifest is written verbatim (so cosign's offline reader finds it by
        ``Subject.Digest == subject_digest``), and its config and layers are fetched by digest.
        An empty referrer list is not an error here: the TRUST gate, not the pre-fetch, decides
        that a subject with no signature stays unverified — the pre-fetch only brings what exists.
        """
        for referrer_digest in self._referrer_digests(subject_digest):
            manifest_text = self._manifest_text(referrer_digest)
            self._write_blob(referrer_digest, manifest_text.encode('utf-8'))
            manifest = json.loads(manifest_text)
            if manifest.get('subject', {}).get('digest') != subject_digest:
                raise PrefetchError(f'referrer {referrer_digest} does not point back at its subject')
            config = manifest.get('config') or {}
            for descriptor in [config, *(manifest.get('layers') or [])]:
                blob_digest = descriptor.get('digest')
                if not isinstance(blob_digest, str):
                    raise PrefetchError('a referrer blob has no digest')
                self._write_blob(blob_digest, self._layer(blob_digest))

    def fetch(self, index_digest: str):
        index_text = self._manifest_text(index_digest)
        self._write_blob(index_digest, index_text.encode('utf-8'))
        index = json.loads(index_text)
        if index.get('mediaType') not in INDEX_MEDIA_TYPES or not isinstance(index.get('manifests'), list):
            raise PrefetchError('the index is not a readable multi-arch index')
        for entry in index['manifests']:
            if not isinstance(entry, dict) or 'platform' not in entry:
                # Fail closed: a multi-arch index of a candidate carries only per-platform image
                # manifests; an entry without a platform is unexpected and is not silently skipped.
                raise PrefetchError('an index entry has no platform')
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
            # The SPDX SBOMs attach to each per-platform manifest digest.
            self._fetch_referrers(manifest_digest)
        # The signatures and the SLSA provenance attach to the top-level index digest.
        self._fetch_referrers(index_digest)
        # The OCI image layout cosign v3 reads offline (pkg/cosign/verify.go,
        # getLocalBundleDescriptors): oci-layout, plus an index.json whose entry for the index
        # digest carries the annotation kind=dev.cosignproject.cosign/image so cosign resolves
        # the target digest, then scans blobs/sha256 for referrer manifests with Subject.Digest
        # == target and Sigstore-bundle layers. With --new-bundle-format (the v3 default) this is
        # the only offline path; the referrer manifests and blobs are already in blobs/sha256.
        (self.layout / 'oci-layout').write_text('{"imageLayoutVersion":"1.0.0"}')
        (self.layout / 'index.json').write_text(json.dumps({
            'schemaVersion': 2, 'mediaType': index['mediaType'],
            'manifests': [{'mediaType': index['mediaType'], 'digest': index_digest,
                           'size': len(index_text.encode('utf-8')),
                           'annotations': {'kind': 'dev.cosignproject.cosign/image'}}]}))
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
