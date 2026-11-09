"""Delta test for pipeline/scripts/publish_ecr.py (Janela DEV V2 1), outside the CI discovery.

It drives the real ECR client through botocore's Stubber over a tiny synthetic OCI layout, in
Python 3.12 and 3.15. It checks the call order of the signed-API upload (no docker login, no
GetAuthorizationToken), that no PutImage ever carries an imageTag (publication by digest only),
and that a read-back whose bytes diverge fails closed. The script lives in pipeline/scripts and
is not the installed package, so this test imports it by path and lives in build_tests/.

Run, without network, from the repository root:

    <python> -m unittest discover -s build_tests -t build_tests -p 'test_publish_ecr.py' -v

botocore is required (the package's own [aws] dependency).
"""
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest

from botocore.session import get_session
from botocore.stub import Stubber

_SCRIPTS = Path(__file__).resolve().parents[1] / 'pipeline' / 'scripts'


def _load(name):
    if str(_SCRIPTS) not in sys.path:
        sys.path.insert(0, str(_SCRIPTS))
    spec = importlib.util.spec_from_file_location(name, _SCRIPTS / f'{name}.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


publish_ecr = _load('publish_ecr')

ACCOUNT, REGION, REPO = '712107929769', 'us-east-1', 'image-base-go1-26'
OK = {'HTTPStatusCode': 200, 'RetryAttempts': 0}


def _digest(data: bytes) -> str:
    return 'sha256:' + hashlib.sha256(data).hexdigest()


def _write_blob(layout: Path, data: bytes) -> dict:
    digest = _digest(data)
    (layout / 'blobs' / 'sha256').mkdir(parents=True, exist_ok=True)
    (layout / 'blobs' / 'sha256' / digest.split(':')[1]).write_bytes(data)
    return {'digest': digest, 'size': len(data)}


def build_layout(tmp: Path):
    """A minimal two-platform OCI layout: one config and one layer per arch, one index."""
    layout = tmp / 'go1-26.oci'
    layout.mkdir()
    children = []
    for arch in ('amd64', 'arm64'):
        config = _write_blob(layout, json.dumps({'architecture': arch, 'os': 'linux'}).encode())
        config['mediaType'] = 'application/vnd.oci.image.config.v1+json'
        layer = _write_blob(layout, f'layer-{arch}'.encode())
        layer['mediaType'] = 'application/vnd.oci.image.layer.v1.tar+gzip'
        manifest = json.dumps({'schemaVersion': 2, 'mediaType': publish_ecr._MANIFEST_MEDIA,
                               'config': config, 'layers': [layer]}, sort_keys=True).encode()
        entry = _write_blob(layout, manifest)
        entry['mediaType'] = publish_ecr._MANIFEST_MEDIA
        entry['platform'] = {'os': 'linux', 'architecture': arch}
        children.append(entry)
    index = json.dumps({'schemaVersion': 2, 'mediaType': publish_ecr._INDEX_MEDIA,
                        'manifests': children}, sort_keys=True).encode()
    index_descriptor = _write_blob(layout, index)
    index_descriptor['mediaType'] = publish_ecr._INDEX_MEDIA
    (layout / 'index.json').write_text(json.dumps({'schemaVersion': 2, 'mediaType': publish_ecr._INDEX_MEDIA,
                                                   'manifests': [index_descriptor]}))
    (layout / 'oci-layout').write_text('{"imageLayoutVersion":"1.0.0"}')
    return layout, index_descriptor['digest'], index, children


class PublishEcrTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='publish-ecr-'))
        self.addCleanup(lambda: __import__('shutil').rmtree(self.tmp, ignore_errors=True))
        self.layout, self.index_digest, self.index_bytes, _ = build_layout(self.tmp)
        self.client = get_session().create_client('ecr', region_name=REGION,
                                                  aws_access_key_id='x', aws_secret_access_key='y')
        self.stub = Stubber(self.client)
        # read_layout returns children as (digest, media_type, bytes) and the blob set to upload.
        _, _, self.children, self.blobs = publish_ecr.read_layout(self.layout)

    def _ids(self):
        return {'registryId': ACCOUNT, 'repositoryName': REPO}

    def _expect_upload(self, available=()):
        for digest, data in self.blobs:
            self.stub.add_response('batch_check_layer_availability',
                                   {'layers': [{'layerDigest': digest,
                                                'layerAvailability': 'AVAILABLE' if digest in available else 'UNAVAILABLE'}]},
                                   {'layerDigests': [digest], **self._ids()})
            if digest in available:
                continue
            upload_id = 'u-' + digest[7:15]
            self.stub.add_response('initiate_layer_upload', {'uploadId': upload_id}, self._ids())
            for first, last in self._parts(len(data)):
                self.stub.add_response('upload_layer_part', {'uploadId': upload_id, 'lastByteReceived': last},
                                       {'uploadId': upload_id, 'partFirstByte': first, 'partLastByte': last,
                                        'layerPartBlob': data[first:last + 1], **self._ids()})
            self.stub.add_response('complete_layer_upload', {'layerDigest': digest},
                                   {'uploadId': upload_id, 'layerDigests': [digest], **self._ids()})

    @staticmethod
    def _parts(total):
        """The inclusive (first, last) byte ranges the publisher sends for a blob of ``total`` bytes."""
        ranges, first = [], 0
        while first < total:
            last = min(first + publish_ecr._LAYER_PART_BYTES, total) - 1
            ranges.append((first, last))
            first = last + 1
        return ranges

    def _expect_put(self, digest, media_type, manifest_bytes):
        # No imageTag in expected_params: a stubbed call that sent one would not match and would fail.
        self.stub.add_response('put_image',
                               {'image': {'imageId': {'imageDigest': digest}}},
                               {'imageManifest': manifest_bytes.decode('utf-8'), 'imageManifestMediaType': media_type,
                                'imageDigest': digest, **self._ids()})

    def _expect_readback(self, returned_bytes=None):
        returned_bytes = self.index_bytes if returned_bytes is None else returned_bytes
        self.stub.add_response('batch_get_image',
                               {'images': [{'imageId': {'imageDigest': self.index_digest},
                                            'imageManifest': returned_bytes.decode('utf-8')}], 'failures': []},
                               {'imageIds': [{'imageDigest': self.index_digest}],
                                'acceptedMediaTypes': list(publish_ecr.ACCEPTED_MEDIA_TYPES), **self._ids()})
        self.stub.add_response('describe_images',
                               {'imageDetails': [{'imageDigest': self.index_digest}]},
                               {'imageIds': [{'imageDigest': self.index_digest}], **self._ids()})

    def test_happy_path_uploads_in_order_puts_by_digest_and_reads_back(self):
        self._expect_upload()
        for digest, media_type, manifest_bytes in self.children:
            self._expect_put(digest, media_type, manifest_bytes)
        self._expect_put(self.index_digest, publish_ecr._INDEX_MEDIA, self.index_bytes)
        self._expect_readback()
        with self.stub:
            evidence = publish_ecr.publish_layout(self.client, ACCOUNT, REPO, self.layout, self.index_digest)
            self.stub.assert_no_pending_responses()
        self.assertTrue(evidence['read_back_matches'])
        self.assertFalse(evidence['image_tag_sent'])
        self.assertEqual(evidence['published_digest'], self.index_digest)

    def test_no_put_image_carries_an_image_tag(self):
        # The Stubber matches put_image WITHOUT imageTag; adding a tag in the code would raise
        # StubAssertionError here. This asserts the by-digest-only contract at the wire.
        self._expect_upload()
        for digest, media_type, manifest_bytes in self.children:
            self._expect_put(digest, media_type, manifest_bytes)
        self._expect_put(self.index_digest, publish_ecr._INDEX_MEDIA, self.index_bytes)
        self._expect_readback()
        with self.stub:
            publish_ecr.publish_layout(self.client, ACCOUNT, REPO, self.layout, self.index_digest)
            self.stub.assert_no_pending_responses()

    def test_available_layer_skips_its_upload(self):
        available = {self.blobs[0][0]}
        self._expect_upload(available=available)
        for digest, media_type, manifest_bytes in self.children:
            self._expect_put(digest, media_type, manifest_bytes)
        self._expect_put(self.index_digest, publish_ecr._INDEX_MEDIA, self.index_bytes)
        self._expect_readback()
        with self.stub:
            publish_ecr.publish_layout(self.client, ACCOUNT, REPO, self.layout, self.index_digest)
            self.stub.assert_no_pending_responses()

    def test_read_back_with_divergent_bytes_fails_closed(self):
        self._expect_upload()
        for digest, media_type, manifest_bytes in self.children:
            self._expect_put(digest, media_type, manifest_bytes)
        self._expect_put(self.index_digest, publish_ecr._INDEX_MEDIA, self.index_bytes)
        self._expect_readback(returned_bytes=b'{"tampered":true}')
        with self.stub:
            with self.assertRaises(publish_ecr.PublishError):
                publish_ecr.publish_layout(self.client, ACCOUNT, REPO, self.layout, self.index_digest)

    def test_wrong_expected_digest_fails_before_any_call(self):
        with self.stub:  # no responses queued: any API call would raise
            with self.assertRaises(publish_ecr.PublishError):
                publish_ecr.publish_layout(self.client, ACCOUNT, REPO, self.layout, 'sha256:' + '0' * 64)
            self.stub.assert_no_pending_responses()

    def test_a_layer_over_two_parts_is_sent_in_order_with_exact_ranges(self):
        # A blob larger than two parts: the publisher must send sequential UploadLayerPart with
        # inclusive ranges, in order, each part at most _LAYER_PART_BYTES, the last part smaller.
        part = publish_ecr._LAYER_PART_BYTES
        data = b'x' * (2 * part + 1024)
        digest = publish_ecr._digest_of(data)
        expected = self._parts(len(data))
        self.assertEqual(len(expected), 3)
        self.assertEqual(expected, [(0, part - 1), (part, 2 * part - 1), (2 * part, len(data) - 1)])
        self.stub.add_response('batch_check_layer_availability',
                               {'layers': [{'layerDigest': digest, 'layerAvailability': 'UNAVAILABLE'}]},
                               {'layerDigests': [digest], **self._ids()})
        self.stub.add_response('initiate_layer_upload', {'uploadId': 'u-big'}, self._ids())
        for first, last in expected:
            self.stub.add_response('upload_layer_part', {'uploadId': 'u-big', 'lastByteReceived': last},
                                   {'uploadId': 'u-big', 'partFirstByte': first, 'partLastByte': last,
                                    'layerPartBlob': data[first:last + 1], **self._ids()})
        self.stub.add_response('complete_layer_upload', {'layerDigest': digest},
                               {'uploadId': 'u-big', 'layerDigests': [digest], **self._ids()})
        publisher = publish_ecr.EcrPublisher(self.client, ACCOUNT, REPO)
        with self.stub:
            publisher._upload_blob(digest, data)
            self.stub.assert_no_pending_responses()

    def test_wrong_last_byte_received_fails_closed(self):
        part = publish_ecr._LAYER_PART_BYTES
        data = b'y' * (part + 10)
        digest = publish_ecr._digest_of(data)
        self.stub.add_response('batch_check_layer_availability',
                               {'layers': [{'layerDigest': digest, 'layerAvailability': 'UNAVAILABLE'}]},
                               {'layerDigests': [digest], **self._ids()})
        self.stub.add_response('initiate_layer_upload', {'uploadId': 'u-bad'}, self._ids())
        # First part confirmed with a lastByteReceived off by one: fails closed before the next part.
        self.stub.add_response('upload_layer_part', {'uploadId': 'u-bad', 'lastByteReceived': part - 2},
                               {'uploadId': 'u-bad', 'partFirstByte': 0, 'partLastByte': part - 1,
                                'layerPartBlob': data[:part], **self._ids()})
        publisher = publish_ecr.EcrPublisher(self.client, ACCOUNT, REPO)
        with self.stub:
            with self.assertRaises(publish_ecr.PublishError):
                publisher._upload_blob(digest, data)

    def test_the_layer_part_size_is_within_the_ecr_bounds(self):
        # ECR: a part is at most 10 MiB and, except the last, at least 5 MiB.
        self.assertGreaterEqual(publish_ecr._LAYER_PART_BYTES, 5 * 1024 * 1024)
        self.assertLessEqual(publish_ecr._LAYER_PART_BYTES, 10 * 1024 * 1024)


if __name__ == '__main__':
    unittest.main()
