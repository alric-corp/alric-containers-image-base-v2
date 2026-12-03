"""The authentication and the safe unpacking of the single capture of the class coverage_evidence (#218): offline, with doubles for the API and for ``gh``."""
import hashlib
import io
import json
import stat
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'pipeline' / 'scripts'))

import mechanical_update_capture as cap  # noqa: E402
from mechanical_update_eligibility import Hold  # noqa: E402

REPO, RUN, ATTEMPT, TRUSTED = 'alric-corp/alric-containers-image-base-v2', 4711, 2, 'a' * 40
UNIT, VERSION = 'nodejs22', '22.99.1'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build_zip(files, *, manifest=None, extra=()):
    """A zip of the layout of the producer; ``files`` maps a relative path to bytes."""
    document = {'schema': cap.SCHEMA, 'unit': UNIT, 'version': VERSION, 'trusted_sha': TRUSTED, 'cvelist': {'tag': 'cve_x', 'sha256': sha(BULK), 'commit': '2' * 40},
                'files': {path: sha(data) for path, data in sorted(files.items())}, 'shared': dict(cap.SHARED)}
    document.update(manifest or {})
    out = io.BytesIO()
    with zipfile.ZipFile(out, 'w') as archive:
        archive.writestr(cap.MANIFEST, json.dumps(document))
        for path, data in files.items():
            archive.writestr(path, data)
        for info, data in extra:
            archive.writestr(info, data)
    return out.getvalue()


BULK = b'bulk-bytes'
FILES = {'bulk/cvelist-bulk': BULK, 'release/files/tarball-amd64': b'a', 'release/files/tarball-arm64': b'b', 'd46/coleta.json': b'{}', 'c1/MANIFEST': b'm1', 'c3/MANIFEST': b'm3'}


def run_facts(**over):
    run = {'id': RUN, 'run_attempt': ATTEMPT, 'repository': {'full_name': REPO}, 'head_repository': {'full_name': REPO}, 'event': 'workflow_dispatch',
           'head_branch': 'develop', 'head_sha': TRUSTED, 'status': 'completed', 'conclusion': 'success', 'path': cap.WORKFLOW_PATH}
    run.update(over)
    return run


def artifact(digest, **over):
    item = {'id': 99, 'name': f'coverage-capture-r{RUN}-a{ATTEMPT}', 'digest': digest, 'expired': False, 'size_in_bytes': 1000,
            'workflow_run': {'id': RUN, 'head_sha': TRUSTED}}
    item.update(over)
    return item


class AuthenticationTests(unittest.TestCase):
    DIGEST = 'sha256:' + '9' * 64

    def auth(self, run=None, artifacts=None, **over):
        args = dict(repository=REPO, run_id=RUN, attempt=ATTEMPT, digest=self.DIGEST, trusted_sha=TRUSTED)
        args.update(over)
        return cap.authenticate(run_facts() if run is None else run, [artifact(self.DIGEST)] if artifacts is None else artifacts, **args)

    def refused(self, code, **kwargs):
        with self.assertRaises(Hold) as caught:
            self.auth(**kwargs)
        self.assertEqual(caught.exception.code, code, caught.exception.detail)

    def test_the_run_and_the_artifact_of_the_producer_are_authentic(self):
        self.assertEqual(self.auth(), 99)

    def test_every_deviation_of_the_run_is_refused_with_its_code(self):
        self.refused('CAPTURE_RUN_MIXED', run=run_facts(id=RUN + 1))
        self.refused('CAPTURE_RUN_MIXED', run=run_facts(run_attempt=ATTEMPT + 1))
        self.refused('CAPTURE_RUN_OTHER_REPOSITORY', run=run_facts(repository={'full_name': 'x/y'}))
        self.refused('CAPTURE_RUN_OTHER_REPOSITORY', run=run_facts(head_repository={'full_name': 'x/y'}))  # a fork
        for key, value in (('event', 'push'), ('event', 'pull_request'), ('head_branch', 'feature'), ('head_sha', 'b' * 40), ('status', 'in_progress'),
                           ('conclusion', 'failure'), ('conclusion', None)):
            with self.subTest(key=key, value=value):
                self.refused('CAPTURE_RUN_NOT_THE_EXPECTED', run=run_facts(**{key: value}))
        self.refused('CAPTURE_RUN_NOT_THE_EXPECTED', run=run_facts(path='.github/workflows/other.yml'))
        self.refused('CAPTURE_RUN_NOT_THE_EXPECTED', run=run_facts(path=None))
        self.assertEqual(self.auth(run=run_facts(path=cap.WORKFLOW_PATH + '@refs/heads/develop')), 99)

    def test_the_artifact_must_be_the_only_one_with_the_name_the_run_gives_and_the_named_digest(self):
        self.refused('CAPTURE_ARTIFACT_NOT_UNIQUE', artifacts=[])
        self.refused('CAPTURE_ARTIFACT_NOT_UNIQUE', artifacts=[artifact(self.DIGEST), artifact(self.DIGEST, id=100)])
        self.refused('CAPTURE_ARTIFACT_NOT_UNIQUE', artifacts=[artifact(self.DIGEST), artifact(self.DIGEST, id=100, name='other')])
        self.refused('CAPTURE_ARTIFACT_NOT_UNIQUE', artifacts=[artifact(self.DIGEST, name=f'coverage-capture-r{RUN}-a{ATTEMPT + 1}')])
        self.refused('CAPTURE_ARTIFACT_NOT_FOUND', artifacts='x')  # an unread listing is not an empty one
        self.refused('CAPTURE_DIGEST_MISMATCH', artifacts=[artifact('sha256:' + '8' * 64)])
        self.refused('CAPTURE_ARTIFACT_NOT_THE_EXPECTED', artifacts=[artifact(self.DIGEST, expired=True)])
        self.refused('CAPTURE_ARTIFACT_NOT_THE_EXPECTED', artifacts=[artifact(self.DIGEST, expired=None)])
        self.refused('CAPTURE_ARTIFACT_NOT_THE_EXPECTED', artifacts=[artifact(self.DIGEST, workflow_run={'id': RUN + 1, 'head_sha': TRUSTED})])
        self.refused('CAPTURE_ARTIFACT_NOT_THE_EXPECTED', artifacts=[artifact(self.DIGEST, workflow_run={'id': RUN, 'head_sha': 'c' * 40})])
        self.refused('CAPTURE_ARTIFACT_TOO_LARGE', artifacts=[artifact(self.DIGEST, size_in_bytes=cap.MAX_ZIP_BYTES + 1)])

    def test_the_inputs_must_be_in_the_contract(self):
        for over in ({'run_id': 0}, {'run_id': True}, {'attempt': '2'}, {'digest': '9' * 64}, {'digest': 'sha256:' + 'G' * 64}, {'trusted_sha': 'a' * 39}):
            with self.subTest(over=over):
                self.refused('CAPTURE_INPUT_INVALID', **over)


class FetchTests(unittest.TestCase):
    def fetch(self, data, **over):
        calls = []

        def runner(argv, stdout, stderr, timeout, check, env):
            calls.append((argv, env))
            if over.get('fail'):
                return subprocess.CompletedProcess(argv, 1, None, b'HTTP 404')
            stdout.write(data)
            return subprocess.CompletedProcess(argv, 0, None, b'')
        with tempfile.TemporaryDirectory() as name:
            target = Path(name) / 'capture.zip'
            cap.fetch(99, target, over.get('digest', 'sha256:' + sha(data)), repository=REPO, token='TOKEN', runner=runner)
            return calls, target.read_bytes()

    def test_the_zip_with_the_named_digest_is_taken_with_the_read_token_only(self):
        calls, got = self.fetch(b'zipbytes')
        self.assertEqual(got, b'zipbytes')
        argv, env = calls[0]
        self.assertIn(f'repos/{REPO}/actions/artifacts/99/zip', argv)
        self.assertEqual(env['GH_TOKEN'], 'TOKEN')
        self.assertNotIn('GITHUB_TOKEN', env)

    def test_another_digest_a_failed_download_and_an_existing_target_are_refused(self):
        for kwargs, code in (({'digest': 'sha256:' + '0' * 64}, 'CAPTURE_DIGEST_MISMATCH'), ({'fail': True}, 'CAPTURE_DOWNLOAD_FAILED')):
            with self.subTest(code=code), self.assertRaises(Hold) as caught:
                self.fetch(b'zipbytes', **kwargs)
            self.assertEqual(caught.exception.code, code)
        with tempfile.TemporaryDirectory() as name:
            target = Path(name) / 'capture.zip'
            target.write_bytes(b'x')
            with self.assertRaises(Hold) as caught:
                cap.fetch(99, target, 'sha256:' + sha(b'x'), repository=REPO, token='T', runner=lambda *a, **k: None)
            self.assertEqual(caught.exception.code, 'CAPTURE_WORKDIR_NOT_EMPTY')


class UnpackTests(unittest.TestCase):
    def unpack(self, data, **check):
        with tempfile.TemporaryDirectory() as name:
            archive = Path(name) / 'c.zip'
            archive.write_bytes(data)
            dest = Path(name) / 'out'
            sizes = cap.unpack(archive, dest)
            manifest = cap.check_manifest(dest, sizes, unit=check.get('unit', UNIT), version=check.get('version', VERSION), trusted_sha=check.get('trusted', TRUSTED))
            return sizes, manifest, {p.relative_to(dest).as_posix(): p.read_bytes() for p in dest.rglob('*') if p.is_file()}

    def refused(self, code, data, **check):
        with self.assertRaises(Hold) as caught:
            self.unpack(data, **check)
        self.assertEqual(caught.exception.code, code, caught.exception.detail)

    def test_the_capture_of_the_producer_is_unpacked_byte_for_byte(self):
        sizes, manifest, tree = self.unpack(build_zip(FILES))
        self.assertEqual({k: v for k, v in tree.items() if k != cap.MANIFEST}, FILES)
        self.assertEqual(manifest['files'], {p: sha(d) for p, d in FILES.items()})
        self.assertEqual(sizes['d46/coleta.json'], 2)

    def test_the_single_bulk_is_bound_to_the_declared_digest_and_to_the_three_shared_places(self):
        self.refused('CAPTURE_BULK_DIGEST', build_zip(FILES, manifest={'cvelist': {'tag': 'x', 'sha256': '3' * 64, 'commit': '2' * 40}}))
        self.refused('CAPTURE_MANIFEST_SHARED', build_zip(FILES, manifest={'shared': {k: v for k, v in cap.SHARED.items() if k != 'c3/files/cvelist-bulk'}}))
        self.refused('CAPTURE_MANIFEST_SHARED', build_zip(FILES, manifest={'shared': {**cap.SHARED, 'c3/files/cvelist-bulk': 'c1/x'}}))
        self.refused('CAPTURE_MANIFEST_SHARED', build_zip(FILES, manifest={'shared': {**cap.SHARED, 'release/files/x': cap.BULK}}))
        no_bulk = {k: v for k, v in FILES.items() if k != cap.BULK}
        self.refused('CAPTURE_MANIFEST_FILES', build_zip(no_bulk))
        listed = dict(FILES, **{'c1/files/cvelist-bulk': BULK})  # a shared path must NOT be in the artifact
        self.refused('CAPTURE_MANIFEST_FILES', build_zip(listed, manifest={'files': {p: sha(d) for p, d in FILES.items()}}))
        with tempfile.TemporaryDirectory() as name:
            archive = Path(name) / 'c.zip'
            archive.write_bytes(build_zip(FILES))
            dest = Path(name) / 'out'
            manifest = cap.check_manifest(dest, cap.unpack(archive, dest), unit=UNIT, version=VERSION, trusted_sha=TRUSTED)
            cap.link_shared(dest, manifest)
            for target in cap.SHARED:
                self.assertEqual((dest / target).read_bytes(), BULK)
            with self.assertRaises(Hold) as caught:
                cap.link_shared(dest, manifest)
            self.assertEqual(caught.exception.code, 'CAPTURE_SHARED_PRESENT')

    def test_unsafe_names_links_repeats_and_layout_are_refused(self):
        for name in ('/etc/x', '../x', 'release/../../x', 'release//x', 'release\\x', 'release/ x', 'release/.', ''):
            with self.subTest(name=name):
                self.refused('CAPTURE_UNSAFE_NAME', build_zip(FILES, extra=[(name or ' ', b'x')]) if name else build_zip(FILES, extra=[(' ', b'x')]))
        link = zipfile.ZipInfo('release/link')
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        self.refused('CAPTURE_NOT_A_REGULAR_FILE', build_zip(FILES, extra=[(link, b'/etc/passwd')]))
        self.refused('CAPTURE_LAYOUT', build_zip(FILES, extra=[('other/x', b'x')]))
        self.refused('CAPTURE_LAYOUT', build_zip(FILES, extra=[('stray', b'x')]))
        self.refused('CAPTURE_REPEATED_NAME', build_zip(FILES, extra=[('d46/coleta.json', b'{}')]))
        self.refused('CAPTURE_NOT_A_ZIP', b'not a zip')

    def test_the_manifest_must_match_the_files_the_unit_the_version_and_the_commit(self):
        extra = dict(FILES, **{'c1/extra': b'x'})
        self.refused('CAPTURE_MANIFEST_FILES', build_zip(FILES, manifest={'files': {p: sha(d) for p, d in extra.items()}}))  # a listed file that is not there
        self.refused('CAPTURE_MANIFEST_FILES', build_zip(FILES, manifest={'files': {p: sha(d) for p, d in list(FILES.items())[1:]}}))  # a file not listed
        self.refused('CAPTURE_FILE_DIGEST', build_zip(FILES, manifest={'files': {**{p: sha(d) for p, d in FILES.items()}, 'd46/coleta.json': '0' * 64}}))
        self.refused('CAPTURE_MANIFEST_NOT_THE_EXPECTED', build_zip(FILES), unit='nodejs24')
        self.refused('CAPTURE_MANIFEST_NOT_THE_EXPECTED', build_zip(FILES), version='22.99.2')
        self.refused('CAPTURE_MANIFEST_NOT_THE_EXPECTED', build_zip(FILES), trusted='b' * 40)
        self.refused('CAPTURE_MANIFEST_INVALID', build_zip(FILES, manifest={'schema': 'coverage-capture-v2'}))
        self.refused('CAPTURE_MANIFEST_INVALID', build_zip(FILES, manifest={'cvelist': {'tag': 'x'}}))
        self.refused('CAPTURE_MANIFEST_INVALID', build_zip(FILES, manifest={'extra': 1}))

    def test_a_manifest_with_a_repeated_key_and_an_archive_without_release_are_refused(self):
        out = io.BytesIO()
        with zipfile.ZipFile(out, 'w') as archive:
            archive.writestr(cap.MANIFEST, '{"schema": "coverage-capture-v1", "schema": "coverage-capture-v1"}')
            archive.writestr('release/x', b'x')
        self.refused('CAPTURE_MANIFEST_INVALID', out.getvalue())
        out = io.BytesIO()
        with zipfile.ZipFile(out, 'w') as archive:
            archive.writestr(cap.MANIFEST, '{}')
            archive.writestr('d46/x', b'x')
        self.refused('CAPTURE_LAYOUT', out.getvalue())

    def test_the_ceilings_and_an_existing_destination(self):
        old = cap.MAX_UNPACKED_BYTES
        try:
            cap.MAX_UNPACKED_BYTES = 3
            self.refused('CAPTURE_UNPACKED_TOO_LARGE', build_zip(FILES))
        finally:
            cap.MAX_UNPACKED_BYTES = old
        with tempfile.TemporaryDirectory() as name:
            archive = Path(name) / 'c.zip'
            archive.write_bytes(build_zip(FILES))
            (Path(name) / 'out').mkdir()
            with self.assertRaises(Hold) as caught:
                cap.unpack(archive, Path(name) / 'out')
            self.assertEqual(caught.exception.code, 'CAPTURE_WORKDIR_NOT_EMPTY')


def coleta(tag='cve_x', sha256=None, complete=True, bulk=True, meta_tag='cve_x', extra=()):
    records = [{'label': 'cvelist-bulk', 'sha256': sha256 or sha(BULK), 'file': 'files/cvelist-bulk', 'meta': {'tag': meta_tag}}] if bulk else []
    return json.dumps({'records': [*records, *extra], 'complete': complete, 'cvelist_tag': tag}).encode()


def good_files(**colet):
    files = dict(FILES)
    for tool in ('c1', 'c3', 'd46'):
        files[f'{tool}/coleta.json'] = colet.get(tool, coleta())
    return files


class LoadTests(unittest.TestCase):
    """The whole path of the consumer: the run, the artifact, the digest, the unpacking, the manifest, the shared bulk and the records of the three captures."""

    class Api:
        def __init__(self, data, **over):
            self.data, self.over = data, over

        def workflow_run(self, run_id, attempt):
            return run_facts(**self.over.get('run', {}))

        def run_artifacts(self, run_id):
            return [artifact('sha256:' + sha(self.data), **self.over.get('artifact', {}))]

    def load(self, files=None, manifest=None, work=None, **over):
        data = build_zip(good_files() if files is None else files, manifest=manifest)

        def runner(argv, stdout, stderr, timeout, check, env):
            stdout.write(over.get('served', data))
            return subprocess.CompletedProcess(argv, 0, None, b'')
        with tempfile.TemporaryDirectory() as name:
            root, doc = cap.load(self.Api(data, **over), repository=REPO, token='T', run_id=RUN, attempt=ATTEMPT, digest=over.get('digest', 'sha256:' + sha(data)),
                                 unit=UNIT, version=VERSION, trusted_sha=TRUSTED, work_dir=Path(name) / 'w', runner=runner)
            return {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob('*') if p.is_file()}, doc, (Path(name) / 'w' / 'capture.zip').exists()

    def refused(self, code, **kwargs):
        with self.assertRaises(Hold) as caught:
            self.load(**kwargs)
        self.assertEqual(caught.exception.code, code, caught.exception.detail)

    def test_the_authentic_capture_is_unpacked_with_the_bulk_at_the_three_places_and_the_zip_is_gone(self):
        tree, doc, zip_left = self.load()
        self.assertFalse(zip_left)
        for tool in ('c1', 'c3', 'd46'):
            self.assertEqual(tree[f'{tool}/files/cvelist-bulk'], BULK)
        self.assertEqual(doc['cvelist']['sha256'], sha(BULK))

    def test_every_deviation_of_the_run_the_artifact_or_the_bytes_is_refused_with_its_own_code(self):
        self.refused('CAPTURE_RUN_NOT_THE_EXPECTED', run={'head_sha': 'b' * 40})
        self.refused('CAPTURE_RUN_MIXED', run={'run_attempt': ATTEMPT + 1})
        self.refused('CAPTURE_RUN_NOT_THE_EXPECTED', run={'conclusion': 'failure'})
        self.refused('CAPTURE_DIGEST_MISMATCH', digest='sha256:' + '0' * 64)  # not the digest the API shows for the artifact
        self.refused('CAPTURE_DIGEST_MISMATCH', served=b'other zip bytes')  # the bytes served are not the digest named
        self.refused('CAPTURE_MANIFEST_NOT_THE_EXPECTED', manifest={'unit': 'nodejs24'})
        self.refused('CAPTURE_MANIFEST_NOT_THE_EXPECTED', manifest={'version': '22.99.2'})
        self.refused('CAPTURE_MANIFEST_NOT_THE_EXPECTED', manifest={'trusted_sha': 'b' * 40})

    def test_a_member_altered_after_the_manifest_or_a_manifest_that_does_not_fit_is_refused(self):
        files = good_files()
        manifest_for = {path: sha(data) for path, data in files.items()}
        self.refused('CAPTURE_FILE_DIGEST', files={**files, 'release/files/tarball-amd64': b'changed'}, manifest={'files': manifest_for})
        self.refused('CAPTURE_MANIFEST_FILES', files={k: v for k, v in files.items() if k != 'c3/MANIFEST'}, manifest={'files': manifest_for})  # a listed member is gone
        self.refused('CAPTURE_MANIFEST_FILES', files={**files, 'c3/extra': b'x'}, manifest={'files': manifest_for})  # a member the manifest does not list

    def test_the_records_of_the_three_captures_must_name_the_package_of_the_manifest(self):
        self.refused('CAPTURE_BULK_NOT_THE_MANIFESTS', files=good_files(c1=coleta(sha256='4' * 64)))  # the c1 read another package
        self.refused('CAPTURE_BULK_NOT_THE_MANIFESTS', files=good_files(c3=coleta(bulk=False)))  # no record of the package
        self.refused('CAPTURE_BULK_NOT_THE_MANIFESTS', files=good_files(d46=coleta(meta_tag='other')))  # the D46 on another tag of the package
        dup = {'label': 'cvelist-bulk', 'sha256': sha(BULK), 'file': 'files/cvelist-bulk'}
        self.refused('CAPTURE_BULK_NOT_THE_MANIFESTS', files=good_files(c3=coleta(extra=[dup])))  # two records of the package
        self.refused('CAPTURE_D46_NOT_COMPLETE', files=good_files(d46=coleta(complete=False)))
        self.refused('CAPTURE_D46_NOT_COMPLETE', files=good_files(d46=coleta(tag='other')))
        self.refused('CAPTURE_RECORD_MISSING', files={k: v for k, v in good_files().items() if k != 'c1/coleta.json'})
        broken = good_files()
        broken['c3/coleta.json'] = b'{not json'
        self.refused('CAPTURE_RECORD_INVALID', files=broken)
        self.load(files=good_files(c1=coleta(meta_tag='anything')))  # the c1 states no tag on the record of the package: only its bytes are bound


if __name__ == '__main__':
    unittest.main()
