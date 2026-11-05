"""CL-13 §11.2: the test images, with their digests pinned (fixed bytes, any interpreter)."""
import gzip
import hashlib
import io
import json
import tarfile
import unittest

from hosted.ecr_conformance import images

# The digests every run uploads; a change of one byte of the generator changes them.
PINNED = {
    'A': 'sha256:d26bc067dc30cb022294e93c83432783f87818f402fa33c530efea7968bb30f5',
    'B': 'sha256:e405c1b767e7b9ffe29e274666c455cd823d69ad2f5b3866196ebd9dfed3eb40',
    'S': 'sha256:b1d0b122e7eb67685f78ab041b011e92f9978ebda77c94a83db6da4353c6e4b7',
    'A-nl': 'sha256:20662974a66a00c87c217cee2adf86b0f38bd1a39f4a597a848f0eb1a148547c',
    'L': 'sha256:38d66ccebd9022187959c2acb6d2a98c86dfafe0b7de4206c45810a5172fc07c',
}
PINNED_CHILDREN = {
    'A': ('sha256:812b0ad7d7c6cff2cbe4a64b56acebb046d617396727dd6eda0e9e4eff63f527',
          'sha256:95ab6725a14f92ce915f29fc0dde03298a8a8f955c5b4f948f791cfb774f766a'),
    'B': ('sha256:02b469dd0b94ab9a65558ee0ef7d517699f75bfe290520e6cb8c02a634133cc5',
          'sha256:d6eea096e65157df14e976129caa4a848cb24e7c469760448bebe118f25d306b'),
    'L': ('sha256:2cb743738cf2112b903ecc2b58206aae9c96d736d0fab554da0ec6b489dccc08',
          'sha256:9fc47728d7d588f72fab1d0097f2ffbfdc9738014c180a0cb86b0d7f3b2c8e25'),
}


class PinnedTests(unittest.TestCase):
    def setUp(self):
        self.images = images.build()

    def test_the_names_of_section_11_2(self):
        self.assertEqual(tuple(self.images), images.NAMES)

    def test_the_top_digests_are_pinned(self):
        self.assertEqual({name: image.digest for name, image in self.images.items()}, PINNED)

    def test_the_child_digests_are_pinned(self):
        for name, children in PINNED_CHILDREN.items():
            with self.subTest(image=name):
                self.assertEqual(tuple(child.digest for child in self.images[name].children), children)
        self.assertEqual(self.images['A-nl'].children, self.images['A'].children)
        self.assertEqual(self.images['S'].children, ())

    def test_two_builds_give_the_same_bytes(self):
        again = images.build()
        for name, image in self.images.items():
            with self.subTest(image=name):
                self.assertEqual(again[name], image)

    def test_every_digest_is_the_sha256_of_the_exact_bytes(self):
        for name, image in self.images.items():
            for manifest in (image.top, *image.children):
                self.assertEqual(manifest.digest, 'sha256:' + hashlib.sha256(manifest.text.encode()).hexdigest())
            for blob in image.blobs:
                self.assertEqual(blob.digest, 'sha256:' + hashlib.sha256(blob.data).hexdigest())

    def test_the_absent_digest_is_no_image(self):
        known = {image.digest for image in self.images.values()}
        known |= {child.digest for image in self.images.values() for child in image.children}
        self.assertNotIn(images.absent_digest('ki10-test-window'), known)
        self.assertRegex(images.absent_digest('x'), r'^sha256:[0-9a-f]{64}$')


class StructureTests(unittest.TestCase):
    def setUp(self):
        self.images = images.build()

    def test_a_and_b_are_oci_indexes_of_two_platforms(self):
        for name in ('A', 'B'):
            with self.subTest(image=name):
                image = self.images[name]
                document = json.loads(image.top.text)
                self.assertEqual(image.top.media_type, images.OCI_INDEX)
                self.assertEqual(document['mediaType'], images.OCI_INDEX)
                self.assertEqual([entry['platform'] for entry in document['manifests']],
                                 [{'architecture': 'amd64', 'os': 'linux'}, {'architecture': 'arm64', 'os': 'linux'}])
                self.assertEqual([entry['digest'] for entry in document['manifests']],
                                 [child.digest for child in image.children])
                self.assertEqual([entry['size'] for entry in document['manifests']],
                                 [child.size for child in image.children])

    def test_b_differs_from_a_in_every_layer(self):
        layers = lambda name: {blob.digest for blob in self.images[name].blobs if blob.media_type == images.OCI_LAYER}
        self.assertFalse(layers('A') & layers('B'))
        self.assertNotEqual(self.images['A'].digest, self.images['B'].digest)

    def test_each_manifest_has_a_config_and_one_layer_with_the_right_diff_id(self):
        for name in ('A', 'B', 'S', 'L'):
            image = self.images[name]
            blobs = {blob.digest: blob for blob in image.blobs}
            manifests = image.children or (image.top,)
            for manifest in manifests:
                with self.subTest(image=name, manifest=manifest.digest):
                    document = json.loads(manifest.text)
                    self.assertEqual(len(document['layers']), 1)
                    layer = blobs[document['layers'][0]['digest']]
                    config = json.loads(blobs[document['config']['digest']].data)
                    archive = gzip.decompress(layer.data)
                    self.assertEqual(config['rootfs'], {'type': 'layers', 'diff_ids': [
                        'sha256:' + hashlib.sha256(archive).hexdigest()]})
                    self.assertEqual(document['config']['size'], blobs[document['config']['digest']].size)
                    self.assertEqual(document['layers'][0]['size'], layer.size)

    def test_the_layer_is_a_tar_of_one_file_with_fixed_mtime_uid_and_gid(self):
        layer = next(blob for blob in self.images['A'].blobs if blob.media_type == images.OCI_LAYER)
        with tarfile.open(fileobj=io.BytesIO(gzip.decompress(layer.data))) as archive:
            members = archive.getmembers()
            self.assertEqual(len(members), 1)
            member = members[0]
            self.assertEqual((member.name, member.mtime, member.uid, member.gid, member.uname, member.gname,
                              member.mode), ('ki10/A-amd64.txt', 0, 0, 0, '', '', 0o644))
            self.assertEqual(archive.extractfile(member).read(), b'KI-10 conformance test image A, linux/amd64\n')

    def test_the_gzip_member_is_one_stored_block_with_mtime_zero(self):
        data = b'abc' * 10
        member = images.gzip_stored(data)
        self.assertEqual(member[:10], b'\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff')
        self.assertEqual(gzip.decompress(member), data)
        with self.assertRaises(ValueError):
            images.gzip_stored(b'\0' * 0x10000)
        self.assertEqual(gzip.decompress(images.gzip_stored(b'')), b'')

    def test_s_is_a_single_oci_manifest(self):
        image = self.images['S']
        self.assertEqual(image.top.media_type, images.OCI_MANIFEST)
        self.assertFalse(image.is_index)
        self.assertEqual(len(image.blobs), 2)

    def test_a_nl_is_the_index_of_a_with_a_final_line_feed(self):
        self.assertEqual(self.images['A-nl'].top.text, self.images['A'].top.text + '\n')
        self.assertNotEqual(self.images['A-nl'].digest, self.images['A'].digest)
        self.assertEqual(self.images['A-nl'].top.media_type, images.OCI_INDEX)

    def test_l_is_a_docker_manifest_list_of_docker_v2_manifests(self):
        image = self.images['L']
        self.assertEqual(image.top.media_type, images.DOCKER_LIST)
        self.assertEqual({child.media_type for child in image.children}, {images.DOCKER_MANIFEST})
        self.assertEqual({blob.media_type for blob in image.blobs}, {images.DOCKER_CONFIG, images.DOCKER_LAYER})

    def test_the_images_are_a_few_kilobytes(self):
        for name, image in self.images.items():
            total = image.top.size + sum(child.size for child in image.children) + sum(b.size for b in image.blobs)
            with self.subTest(image=name):
                self.assertLess(total, 16 * 1024)

    def test_the_json_is_compact_and_ascii(self):
        for image in self.images.values():
            for manifest in (image.top, *image.children):
                text = manifest.text.rstrip('\n')
                self.assertEqual(text, json.dumps(json.loads(text), separators=(',', ':'), ensure_ascii=True))


if __name__ == '__main__':
    unittest.main()
