"""Delta test for pipeline/scripts/prefetch_candidate.py (J2 option B), outside CI discovery.

A fake ECR client returns the index, per-platform manifests and referrers by digest and presigned
layer URLs; a fake download returns the blob bytes. The pre-fetch must build the local OCI layout
cosign v3 reads offline — every object proven by digest, the signature/attestation referrers of
the index and of each per-platform manifest fetched, an empty referrer list tolerated — and fail
closed when an object does not prove its digest or a referrer does not point back at its subject.

Run from the repository root:
    <python> -m unittest discover -s build_tests -t build_tests -p 'test_prefetch_candidate.py'
"""
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest

_SCRIPT = Path(__file__).resolve().parents[1] / 'pipeline' / 'scripts' / 'prefetch_candidate.py'


def _load():
    spec = importlib.util.spec_from_file_location('prefetch_candidate', _SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


pf = _load()

ACCOUNT, REGION, REPO = '712107929769', 'us-east-1', 'image-base-go1-26'


def _digest(data):
    return 'sha256:' + hashlib.sha256(data).hexdigest()


class FakeEcrClient:
    def __init__(self, manifests, layers, referrers=None):
        self.manifests = manifests       # digest -> manifest text
        self.layers = layers             # digest -> bytes
        self.referrers = referrers or {}  # subject digest -> list of referrer digests
        self.layer_calls = []
        self.referrer_subjects = []

    def batch_get_image(self, imageIds, acceptedMediaTypes, registryId, repositoryName):
        digest = imageIds[0]['imageDigest']
        if digest not in self.manifests:
            return {'images': [], 'failures': [{'imageId': {'imageDigest': digest}, 'failureCode': 'ImageNotFound'}]}
        return {'images': [{'imageManifest': self.manifests[digest]}], 'failures': []}

    def get_download_url_for_layer(self, layerDigest, registryId, repositoryName):
        self.layer_calls.append(layerDigest)
        return {'downloadUrl': f'https://example.test/{layerDigest}'}

    def list_image_referrers(self, subjectId, registryId, repositoryName, **kwargs):
        subject = subjectId['imageDigest']
        self.referrer_subjects.append(subject)
        return {'referrers': [{'digest': d} for d in self.referrers.get(subject, [])]}


def _referrer(subject_d, bundle_bytes):
    """An OCI 1.1 referrer manifest pointing back at ``subject_d`` with a Sigstore-bundle layer."""
    bundle_d = _digest(bundle_bytes)
    text = json.dumps({'schemaVersion': 2, 'mediaType': 'application/vnd.oci.image.manifest.v1+json',
                       'artifactType': 'application/vnd.dev.sigstore.bundle.v0.3+json',
                       'config': {'digest': _digest(b'{}')},
                       'layers': [{'digest': bundle_d,
                                   'mediaType': 'application/vnd.dev.sigstore.bundle.v0.3+json'}],
                       'subject': {'digest': subject_d}}, sort_keys=True).encode()
    return text, _digest(text), bundle_d


def _build_world(with_referrers=False, tamper_layer=False, tamper_subject=False, drop_referrer_manifest=False):
    config = json.dumps({'architecture': 'amd64', 'os': 'linux'}, sort_keys=True).encode()
    layer = b'layer-amd64-bytes'
    config_d, layer_d = _digest(config), _digest(layer)
    manifest = json.dumps({'schemaVersion': 2, 'mediaType': 'application/vnd.oci.image.manifest.v1+json',
                           'config': {'digest': config_d}, 'layers': [{'digest': layer_d}]}, sort_keys=True).encode()
    manifest_d = _digest(manifest)
    entries = [{'mediaType': 'application/vnd.oci.image.manifest.v1+json', 'digest': manifest_d,
                'platform': {'os': 'linux', 'architecture': 'amd64'}}]
    index = json.dumps({'schemaVersion': 2, 'mediaType': 'application/vnd.oci.image.index.v1+json',
                        'manifests': entries}, sort_keys=True).encode()
    index_d = _digest(index)
    manifests = {index_d: index.decode(), manifest_d: manifest.decode()}
    layers = {config_d: config, layer_d: (b'tampered' if tamper_layer else layer), _digest(b'{}'): b'{}'}
    referrers = {}
    if with_referrers:
        bundle = b'sigstore-bundle-bytes'
        # Signature/provenance referrer on the index; SBOM referrer on the per-platform manifest.
        subject_in_manifest = 'sha256:' + 'e' * 64 if tamper_subject else index_d
        sig_text, sig_d, sig_bundle_d = _referrer(subject_in_manifest, bundle)
        sbom_text, sbom_d, sbom_bundle_d = _referrer(manifest_d, bundle + b'-sbom')
        if not drop_referrer_manifest:
            manifests[sig_d] = sig_text.decode()
        manifests[sbom_d] = sbom_text.decode()
        layers[sig_bundle_d] = bundle
        layers[sbom_bundle_d] = bundle + b'-sbom'
        referrers = {index_d: [sig_d], manifest_d: [sbom_d]}
    return index_d, manifest_d, config_d, layer_d, FakeEcrClient(manifests, layers, referrers)


class PrefetchTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='prefetch-'))
        self.addCleanup(lambda: __import__('shutil').rmtree(self.tmp, ignore_errors=True))

    def _prefetcher(self, client, layout):
        p = pf.Prefetcher(client, ACCOUNT, REPO, layout)
        p._download = lambda url: client.layers[url.rsplit('/', 1)[1]]   # the presigned URL ends with the digest
        return p

    def _layout(self):
        layout = self.tmp / 'go1-26.oci'
        layout.mkdir()
        return layout

    def test_a_clean_candidate_builds_a_local_layout_proven_by_digest(self):
        index_d, manifest_d, config_d, layer_d, client = _build_world()
        layout = self._layout()
        self._prefetcher(client, layout).fetch(index_d)
        for digest in (index_d, manifest_d, config_d, layer_d):
            self.assertTrue((layout / 'blobs' / 'sha256' / digest.split(':')[1]).exists(), digest)
        wrapper = json.loads((layout / 'index.json').read_text())
        self.assertEqual(wrapper['manifests'][0]['digest'], index_d)
        # cosign v3 offline reader resolves the target by this annotation.
        self.assertEqual(wrapper['manifests'][0]['annotations']['kind'], 'dev.cosignproject.cosign/image')
        self.assertTrue((layout / 'oci-layout').exists())

    def test_referrers_of_index_and_manifest_are_fetched_into_the_layout(self):
        index_d, manifest_d, _, _, client = _build_world(with_referrers=True)
        layout = self._layout()
        self._prefetcher(client, layout).fetch(index_d)
        # Referrers were queried for both the index digest and the per-platform manifest digest.
        self.assertIn(index_d, client.referrer_subjects)
        self.assertIn(manifest_d, client.referrer_subjects)
        # Each referrer manifest and its bundle blob landed in blobs/sha256, proven by digest.
        for subject, referrer_digests in client.referrers.items():
            for referrer_digest in referrer_digests:
                self.assertTrue((layout / 'blobs' / 'sha256' / referrer_digest.split(':')[1]).exists())
                manifest = json.loads(client.manifests[referrer_digest])
                for descriptor in [manifest['config'], *manifest['layers']]:
                    blob = descriptor['digest'].split(':')[1]
                    self.assertTrue((layout / 'blobs' / 'sha256' / blob).exists(), descriptor['digest'])

    def test_an_empty_referrer_list_is_not_an_error_and_writes_no_referrer(self):
        index_d, _, _, _, client = _build_world()   # no referrers configured
        layout = self._layout()
        self._prefetcher(client, layout).fetch(index_d)   # must not raise
        self.assertIn(index_d, client.referrer_subjects)
        # Only the index, the one manifest, its config and layer are present: no referrer blob.
        present = {p.name for p in (layout / 'blobs' / 'sha256').iterdir()}
        self.assertEqual(len(present), 4)

    def test_a_missing_referrer_manifest_fails_closed(self):
        # ListImageReferrers names a referrer whose manifest BatchGetImage cannot return.
        index_d, _, _, _, client = _build_world(with_referrers=True, drop_referrer_manifest=True)
        layout = self._layout()
        with self.assertRaises(pf.PrefetchError):
            self._prefetcher(client, layout).fetch(index_d)

    def test_a_referrer_not_pointing_back_at_its_subject_fails_closed(self):
        index_d, _, _, _, client = _build_world(with_referrers=True, tamper_subject=True)
        layout = self._layout()
        with self.assertRaises(pf.PrefetchError):
            self._prefetcher(client, layout).fetch(index_d)

    def test_an_index_entry_without_a_platform_fails_closed(self):
        # Hardening: a candidate's multi-arch index carries only per-platform image manifests; an
        # entry without a platform is unexpected and is not silently skipped.
        config = json.dumps({'architecture': 'amd64', 'os': 'linux'}, sort_keys=True).encode()
        config_d = _digest(config)
        manifest = json.dumps({'schemaVersion': 2, 'mediaType': 'application/vnd.oci.image.manifest.v1+json',
                               'config': {'digest': config_d}, 'layers': []}, sort_keys=True).encode()
        manifest_d = _digest(manifest)
        entries = [{'mediaType': 'application/vnd.oci.image.manifest.v1+json', 'digest': manifest_d,
                    'platform': {'os': 'linux', 'architecture': 'amd64'}},
                   {'mediaType': 'application/vnd.oci.image.manifest.v1+json', 'digest': 'sha256:' + 'e' * 64}]
        index = json.dumps({'schemaVersion': 2, 'mediaType': 'application/vnd.oci.image.index.v1+json',
                            'manifests': entries}, sort_keys=True).encode()
        index_d = _digest(index)
        client = FakeEcrClient({index_d: index.decode(), manifest_d: manifest.decode()}, {config_d: config})
        layout = self._layout()
        with self.assertRaises(pf.PrefetchError):
            self._prefetcher(client, layout).fetch(index_d)

    def test_a_tampered_layer_fails_closed(self):
        index_d, _, _, _, client = _build_world(tamper_layer=True)
        layout = self._layout()
        with self.assertRaises(pf.PrefetchError):
            self._prefetcher(client, layout).fetch(index_d)

    def test_an_absent_index_fails_closed(self):
        _, _, _, _, client = _build_world()
        layout = self._layout()
        with self.assertRaises(pf.PrefetchError):
            self._prefetcher(client, layout).fetch('sha256:' + '0' * 64)   # not in the fake


if __name__ == '__main__':
    unittest.main()
