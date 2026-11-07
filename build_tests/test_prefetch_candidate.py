"""Delta test for pipeline/scripts/prefetch_candidate.py (J2 option B), outside CI discovery.

A fake ECR client returns the index and per-platform manifests by digest and presigned layer
URLs; a fake download returns the blob bytes. The pre-fetch must build a local OCI layout with
every object proven by digest, skip referrer entries, and fail closed when an object does not
prove its digest.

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
    def __init__(self, manifests, layers):
        self.manifests = manifests       # digest -> manifest text
        self.layers = layers             # digest -> bytes
        self.layer_calls = []

    def batch_get_image(self, imageIds, acceptedMediaTypes, registryId, repositoryName):
        digest = imageIds[0]['imageDigest']
        if digest not in self.manifests:
            return {'images': [], 'failures': [{'imageId': {'imageDigest': digest}, 'failureCode': 'ImageNotFound'}]}
        return {'images': [{'imageManifest': self.manifests[digest]}], 'failures': []}

    def get_download_url_for_layer(self, layerDigest, registryId, repositoryName):
        self.layer_calls.append(layerDigest)
        return {'downloadUrl': f'https://example.test/{layerDigest}'}


def _build_world(with_referrer=False, tamper_layer=False):
    config = json.dumps({'architecture': 'amd64', 'os': 'linux'}, sort_keys=True).encode()
    layer = b'layer-amd64-bytes'
    config_d, layer_d = _digest(config), _digest(layer)
    manifest = json.dumps({'schemaVersion': 2, 'mediaType': 'application/vnd.oci.image.manifest.v1+json',
                           'config': {'digest': config_d}, 'layers': [{'digest': layer_d}]}, sort_keys=True).encode()
    manifest_d = _digest(manifest)
    entries = [{'mediaType': 'application/vnd.oci.image.manifest.v1+json', 'digest': manifest_d,
                'platform': {'os': 'linux', 'architecture': 'amd64'}}]
    if with_referrer:
        entries.append({'mediaType': 'application/vnd.oci.image.manifest.v1+json',
                        'digest': 'sha256:' + 'c' * 64, 'subject': {'digest': 'sha256:' + 'd' * 64}})
    index = json.dumps({'schemaVersion': 2, 'mediaType': 'application/vnd.oci.image.index.v1+json',
                        'manifests': entries}, sort_keys=True).encode()
    index_d = _digest(index)
    manifests = {index_d: index.decode(), manifest_d: manifest.decode()}
    layers = {config_d: config, layer_d: (b'tampered' if tamper_layer else layer)}
    return index_d, manifest_d, config_d, layer_d, FakeEcrClient(manifests, layers)


class PrefetchTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='prefetch-'))
        self.addCleanup(lambda: __import__('shutil').rmtree(self.tmp, ignore_errors=True))

    def _prefetcher(self, client, layout):
        p = pf.Prefetcher(client, ACCOUNT, REPO, layout)
        p._download = lambda url: client.layers[url.rsplit('/', 1)[1]]   # the presigned URL ends with the digest
        return p

    def test_a_clean_candidate_builds_a_local_layout_proven_by_digest(self):
        index_d, manifest_d, config_d, layer_d, client = _build_world()
        layout = self.tmp / 'go1-26.oci'
        layout.mkdir()
        self._prefetcher(client, layout).fetch(index_d)
        for digest in (index_d, manifest_d, config_d, layer_d):
            self.assertTrue((layout / 'blobs' / 'sha256' / digest.split(':')[1]).exists(), digest)
        wrapper = json.loads((layout / 'index.json').read_text())
        self.assertEqual(wrapper['manifests'][0]['digest'], index_d)
        self.assertTrue((layout / 'oci-layout').exists())

    def test_a_referrer_entry_is_skipped(self):
        index_d, manifest_d, _, _, client = _build_world(with_referrer=True)
        layout = self.tmp / 'go1-26.oci'
        layout.mkdir()
        self._prefetcher(client, layout).fetch(index_d)
        # The referrer's manifest digest (c*64) is not fetched as a platform manifest.
        self.assertNotIn('sha256:' + 'c' * 64, client.layer_calls)

    def test_a_tampered_layer_fails_closed(self):
        index_d, _, _, _, client = _build_world(tamper_layer=True)
        layout = self.tmp / 'go1-26.oci'
        layout.mkdir()
        with self.assertRaises(pf.PrefetchError):
            self._prefetcher(client, layout).fetch(index_d)

    def test_an_absent_index_fails_closed(self):
        _, _, _, _, client = _build_world()
        layout = self.tmp / 'go1-26.oci'
        layout.mkdir()
        with self.assertRaises(pf.PrefetchError):
            self._prefetcher(client, layout).fetch('sha256:' + '0' * 64)   # not in the fake


if __name__ == '__main__':
    unittest.main()
