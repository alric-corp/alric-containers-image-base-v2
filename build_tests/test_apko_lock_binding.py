"""The binding of an apko lock to the build that consumed it (#30, #215): ``pipeline/scripts/apko_lock_binding.py``.

The layouts are real OCI layouts of the shape ``oci_artifact.py`` verifies, with SBOMs that carry ``pkg:apk`` purls like
the ones apko v1.4.6 writes, and a lock of the shape ``apko lock`` writes (version, ``contents.packages`` with name,
version, architecture, url, checksums), so the module is exercised over the real ``oci_artifact.verify``."""
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'pipeline/scripts'))
import apko_lock_binding as binding
import oci_artifact

SHA = 'c' * 40
PACKAGES = {'x86_64': [('wolfi-baselayout', '20230201-r31'), ('ca-certificates-bundle', '20261118-r0')],
            'aarch64': [('wolfi-baselayout', '20230201-r31'), ('ca-certificates-bundle', '20261118-r0')]}


def lock_document(packages=PACKAGES):
    return {'version': 'v1', 'config': {'name': 'x', 'checksum': 'sha256-' + '0' * 64},
            'contents': {'keyring': [], 'build_repositories': [], 'runtime_repositories': [],
                         'repositories': [{'name': 'wolfi', 'url': 'https://packages.wolfi.dev/os',
                                           'architecture': 'x86_64'}],
                         'packages': [{'name': name, 'version': version, 'architecture': architecture,
                                       'url': f'https://packages.wolfi.dev/os/{architecture}/{name}-{version}.apk',
                                       'checksum': 'Q1' + 'A' * 27}
                                      for architecture, pairs in packages.items() for name, version in pairs]}}


def make_layout(root, member='go1-26', packages=PACKAGES, sbom_packages=None):
    """A layout that ``oci_artifact.verify`` accepts, with the SBOMs of ``sbom_packages`` (default: the lock's)."""
    layout = Path(root) / (member + '.oci')
    blobs = layout / 'blobs/sha256'
    blobs.mkdir(parents=True)

    def put(value, media):
        raw = json.dumps(value, sort_keys=True).encode()
        digest = 'sha256:' + hashlib.sha256(raw).hexdigest()
        (blobs / digest[7:]).write_bytes(raw)
        return {'digest': digest, 'size': len(raw), 'mediaType': media}

    entries = []
    for arch in ('amd64', 'arm64'):
        config = put({'architecture': arch, 'os': 'linux', 'fixture': member},
                     'application/vnd.oci.image.config.v1+json')
        manifest = put({'config': config, 'layers': []}, oci_artifact.MANIFEST)
        entries.append({**manifest, 'platform': {'os': 'linux', 'architecture': arch}})
    index = put({'schemaVersion': 2, 'mediaType': oci_artifact.INDEX, 'manifests': entries}, oci_artifact.INDEX)
    (layout / 'index.json').write_text(json.dumps({'manifests': [index]}))
    (layout / 'oci-layout').write_text('{"imageLayoutVersion":"1.0.0"}')
    installed = sbom_packages if sbom_packages is not None else packages
    subjects = {'sbom-index.spdx.json': (index['digest'], None), 'sbom-x86_64.spdx.json': (entries[0]['digest'], 'x86_64'),
                'sbom-aarch64.spdx.json': (entries[1]['digest'], 'aarch64')}
    (layout / 'sbom').mkdir()
    for name, (subject, architecture) in subjects.items():
        identity = 'SPDXRef-Package-sha256-' + subject[7:]
        found = [{'SPDXID': identity, 'checksums': [{'algorithm': 'SHA256', 'checksumValue': subject[7:]}]}]
        for package, version in (installed.get(architecture, []) if architecture else []):
            found.append({'SPDXID': f'SPDXRef-Package-{package}', 'name': package, 'versionInfo': version,
                          'externalRefs': [
                              {'referenceType': 'purl',
                               'referenceLocator': f'pkg:apk/wolfi/{package}@{version}?arch={architecture}&distro=wolfi'},
                              {'referenceType': 'purl',
                               'referenceLocator': f'pkg:apk/wolfi/{package}@{version}?arch={architecture}&origin={package}'}]})
        (layout / 'sbom' / name).write_text(json.dumps({'spdxVersion': 'SPDX-2.3', 'documentDescribes': [identity],
                                                        'packages': found}))
    verified = oci_artifact.verify(layout, require_sbom=True)
    (layout / 'validated-index.json').write_text(json.dumps(verified, indent=2) + '\n')
    return layout


def write_lock(layout, document=None):
    path = layout / 'apko.lock.json'
    path.write_text(json.dumps(document if document is not None else lock_document(), indent=2) + '\n')
    return hashlib.sha256(path.read_bytes()).hexdigest()


class BindTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def bind(self, layout, lock_sha256, **change):
        arguments = dict(layout=layout, member='go1-26', lock_sha256=lock_sha256, run='9001', attempt='2', sha=SHA)
        return binding.bind(**{**arguments, **change})

    def refused(self, layout, digest, reason, **change):
        with self.assertRaisesRegex(binding.Refused, reason):
            self.bind(layout, change.pop('lock_sha256', digest), **change)

    def test_the_binding_ties_the_lock_bytes_to_the_run_the_member_and_the_digests_of_the_build(self):
        layout = make_layout(self.root)
        digest = write_lock(layout)
        document = self.bind(layout, digest)
        verified = oci_artifact.verify(layout, require_sbom=True)
        self.assertEqual(document, dict(
            record='apko-lock-binding', schema_version=1, run='9001', attempt='2', sha=SHA, member='go1-26',
            lock=dict(path='apko.lock.json', sha256=digest, bytes=(layout / 'apko.lock.json').stat().st_size,
                      version='v1', packages={'x86_64': 2, 'aarch64': 2}),
            index_digest=verified['digest'], platforms=verified['platforms']))
        self.assertEqual(digest, hashlib.sha256((layout / 'apko.lock.json').read_bytes()).hexdigest())

    def test_a_lock_that_is_not_the_file_the_build_consumed_is_refused(self):
        layout = make_layout(self.root)
        digest = write_lock(layout)
        write_lock(layout, lock_document({**PACKAGES, 'x86_64': PACKAGES['x86_64'][:1]}))    # swapped after the build
        self.refused(layout, digest, 'not the file the build consumed')

    def test_a_missing_empty_or_linked_lock_is_refused(self):
        layout = make_layout(self.root)
        self.refused(layout, 'a' * 64, 'not a regular file')
        (layout / 'apko.lock.json').write_bytes(b'')
        self.refused(layout, hashlib.sha256(b'').hexdigest(), 'empty or too large')
        (layout / 'target').write_text('{}')
        (layout / 'apko.lock.json').unlink()
        (layout / 'apko.lock.json').symlink_to(layout / 'target')
        self.refused(layout, hashlib.sha256(b'{}').hexdigest(), 'not a regular file')

    def test_a_lock_that_is_not_the_shape_apko_writes_is_refused(self):
        for name, mutate, reason in (
                ('not json', None, 'is not JSON'),
                ('no version', lambda d: d.pop('version'), 'no version'),
                ('no packages', lambda d: d['contents'].update(packages=[]), 'no contents.packages'),
                ('a package without a version', lambda d: d['contents']['packages'][0].pop('version'),
                 'no name, version or architecture'),
                ('another architecture', lambda d: d['contents']['packages'][0].update(architecture='ppc64le'),
                 'architecture'),
                ('one architecture only', lambda d: d['contents'].update(
                    packages=[p for p in d['contents']['packages'] if p['architecture'] == 'x86_64']),
                 'both x86_64 and aarch64')):
            with self.subTest(name):
                layout = make_layout(self.root / name.replace(' ', '-'))
                document = lock_document()
                if mutate is None:
                    (layout / 'apko.lock.json').write_text('{nope')
                    digest = hashlib.sha256(b'{nope').hexdigest()
                else:
                    mutate(document)
                    digest = write_lock(layout, document)
                self.refused(layout, digest, reason)

    def test_a_package_the_lock_pins_but_the_sbom_of_that_platform_lacks_is_refused(self):
        installed = {**PACKAGES, 'aarch64': PACKAGES['aarch64'][:1]}
        layout = make_layout(self.root, sbom_packages=installed)
        self.refused(layout, write_lock(layout), r'aarch64: the SBOM of linux/arm64 lacks locked package\(s\): '
                     r'ca-certificates-bundle@20261118-r0')

    def test_a_package_installed_at_another_version_than_the_lock_pins_is_refused(self):
        installed = {**PACKAGES, 'x86_64': [('wolfi-baselayout', '20230201-r31'), ('ca-certificates-bundle', '20261119-r0')]}
        layout = make_layout(self.root, sbom_packages=installed)
        self.refused(layout, write_lock(layout), r'x86_64: .*ca-certificates-bundle@20261118-r0')

    def test_the_sbom_of_the_other_architecture_does_not_satisfy_the_lock(self):
        installed = {'x86_64': PACKAGES['x86_64'], 'aarch64': []}
        layout = make_layout(self.root, sbom_packages=installed)
        self.refused(layout, write_lock(layout), 'aarch64: the SBOM of linux/arm64 lacks')

    def test_a_package_that_is_not_an_apk_purl_does_not_count(self):
        layout = make_layout(self.root, sbom_packages={'x86_64': [], 'aarch64': PACKAGES['aarch64']})
        path = layout / 'sbom/sbom-x86_64.spdx.json'
        document = json.loads(path.read_text())
        for name, version in PACKAGES['x86_64']:
            document['packages'].append({'name': name, 'versionInfo': version, 'externalRefs': [
                {'referenceType': 'purl', 'referenceLocator': f'pkg:generic/{name}@{version}?arch=x86_64'}]})
        path.write_text(json.dumps(document))
        verified = oci_artifact.verify(layout, require_sbom=True)
        (layout / 'validated-index.json').write_text(json.dumps(verified, indent=2) + '\n')
        self.refused(layout, write_lock(layout), 'x86_64: the SBOM of linux/amd64 lacks')

    def test_a_purl_of_the_other_architecture_in_the_sbom_of_a_platform_does_not_count(self):
        layout = make_layout(self.root)
        path = layout / 'sbom/sbom-x86_64.spdx.json'
        text = path.read_text().replace('arch=x86_64', 'arch=aarch64')
        path.write_text(text)
        verified = oci_artifact.verify(layout, require_sbom=True)
        (layout / 'validated-index.json').write_text(json.dumps(verified, indent=2) + '\n')
        self.refused(layout, write_lock(layout), 'x86_64: the SBOM of linux/amd64 lacks')

    def test_a_layout_that_is_a_link_is_refused(self):
        layout = make_layout(self.root / 'real')
        digest = write_lock(layout)
        link = self.root / 'link.oci'
        link.symlink_to(layout, target_is_directory=True)
        self.refused(link, digest, 'the layout is not a directory')

    def test_a_layout_that_does_not_verify_or_whose_validated_index_differs_is_refused(self):
        layout = make_layout(self.root / 'a')
        digest = write_lock(layout)
        (layout / 'sbom/sbom-index.spdx.json').write_text('{}')
        self.refused(layout, digest, 'the layout does not verify')
        layout = make_layout(self.root / 'b')
        digest = write_lock(layout)
        recorded = json.loads((layout / 'validated-index.json').read_text())
        recorded['platforms']['linux/arm64'] = 'sha256:' + '9' * 64
        (layout / 'validated-index.json').write_text(json.dumps(recorded))
        self.refused(layout, digest, 'validated-index.json is not the verified evidence')

    def test_every_argument_is_checked_before_anything_is_read(self):
        layout = make_layout(self.root)
        digest = write_lock(layout)
        for change, reason in (({'member': 'Go1'}, 'member'), ({'lock_sha256': 'f' * 63}, 'SHA-256 of the lock'),
                               ({'run': '0'}, 'run or the attempt'), ({'attempt': 'x'}, 'run or the attempt'),
                               ({'sha': 'c' * 39}, 'commit')):
            with self.subTest(change):
                self.refused(layout, digest, reason, **change)

    def test_the_binding_reads_the_digests_from_the_verified_layout_not_from_the_lock(self):
        layout = make_layout(self.root)
        document = lock_document()
        document['contents']['packages'][0]['digest'] = 'sha256:' + '1' * 64      # a field the binding never reads
        result = self.bind(layout, write_lock(layout, document))
        self.assertEqual(result['index_digest'], oci_artifact.verify(layout, require_sbom=True)['digest'])


class CommandTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def run_main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        return binding.main(list(argv), out, err), out.getvalue(), err.getvalue()

    def arguments(self, layout, digest):
        return ('bind', '--layout', str(layout), '--member', 'go1-26', '--lock-sha256', digest, '--run', '9001',
                '--attempt', '1', '--sha', SHA)

    def test_bind_writes_the_binding_beside_the_lock_and_prints_one_line(self):
        layout = make_layout(self.root)
        digest = write_lock(layout)
        code, out, err = self.run_main(*self.arguments(layout, digest))
        self.assertEqual((code, err), (0, ''))
        written = json.loads((layout / 'apko-lock-binding.json').read_text())
        self.assertEqual((written['member'], written['lock']['sha256'], written['attempt']), ('go1-26', digest, '1'))
        self.assertEqual(out, f'go1-26 lock {digest} index {written["index_digest"]}\n')

    def test_a_refusal_exits_1_writes_nothing_and_says_why(self):
        layout = make_layout(self.root)
        write_lock(layout)
        code, out, err = self.run_main(*self.arguments(layout, 'e' * 64))
        self.assertEqual((code, out), (1, ''))
        self.assertIn('not the file the build consumed', err)
        self.assertFalse((layout / 'apko-lock-binding.json').exists())

    def test_sha256_prints_the_hash_of_a_file_and_refuses_anything_else(self):
        path = self.root / 'f'
        path.write_bytes(b'lock bytes')
        self.assertEqual(self.run_main('sha256', str(path)), (0, hashlib.sha256(b'lock bytes').hexdigest() + '\n', ''))
        self.assertEqual(self.run_main('sha256', str(self.root / 'absent'))[0], 2)
        self.assertEqual(self.run_main('sha256')[0], 2)


if __name__ == '__main__':
    unittest.main()
