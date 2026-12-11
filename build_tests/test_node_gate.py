"""Contraprovas do gate, sem Docker/rede e sem resultados alterados de scanner real."""
from datetime import datetime, timezone
import contextlib
import copy
import base64
import struct
import gzip
import hashlib
import importlib.util
import io
import re
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('node_gate', ROOT / 'pipeline/scripts/node_gate.py')
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


class GateTests(unittest.TestCase):
    def setUp(self):
        self.binary = b'fixture bytes, never a real scanner report'
        self.digest = gate.sha(self.binary)
        self.root = {'usr/bin/node': {'kind': 'file', 'data': self.binary},
                     'usr/lib/apk/db/installed': {'kind': 'file', 'data': b'P:image-base-nodejs-22\nV:22.23.5-r0\no:image-base-nodejs-22\np:nodejs=22.23.5-r0\nF:usr/bin\nR:node\n\n'}}
        self.syft = {'source': {'type': 'directory', 'metadata': {'path': '/fixture/binary'}}, 'descriptor': {'version': '1.57.2'}, 'artifacts': [
            {'name': 'node', 'type': 'binary', 'version': '22.23.5'}], 'files': [
            {'location': {'path': '/usr/bin/node'}, 'digests': [{'algorithm': 'sha256', 'value': self.digest}]}]}
        self.grype = {'source': {'type': 'directory', 'target': '/fixture/binary'}, 'descriptor': {'version': '0.122.0', 'db': {'status': {
            'valid': True, 'built': '2026-11-17T06:00:00Z', 'from': 'https://toolbox-data.anchore.io/grype/databases/'}}}, 'matches': []}
        self.now = datetime(2026, 11, 17, 9, tzinfo=timezone.utc)

    def test_single_identity_and_duplicate_node(self):
        self.assertEqual(gate.identity(self.root, '22.23.5', self.digest, 'nodejs22'), self.binary)
        self.root['usr/local/bin/node'] = {'kind': 'file', 'data': self.binary}
        with self.assertRaises(ValueError):
            gate.identity(self.root, '22.23.5', self.digest, 'nodejs22')

    def test_renamed_link_alias_is_not_a_second_executable_path(self):
        for target, hardlink in (('/usr/bin/node', False), ('usr/bin/node', True), ('../../usr/bin/node', False)):
            with self.subTest(target=target):
                root = copy.deepcopy(self.root)
                root['opt/hidden/runtime22'] = {'kind': 'link', 'target': target, 'hardlink': hardlink}
                with self.assertRaises(ValueError): gate.identity(root, '22.23.5', self.digest, 'nodejs22')

    def test_hash_origin_provider_and_runtime_tooling_are_required(self):
        for change in ('hash', 'owner', 'version', 'provider', 'tool'):
            with self.subTest(change=change):
                root = copy.deepcopy(self.root)
                expected = self.digest
                if change == 'hash': expected = '0' * 64
                if change == 'owner': root['usr/lib/apk/db/installed']['data'] = b'P:unknown\nF:usr/bin\nR:node\n'
                if change == 'version': root['usr/lib/apk/db/installed']['data'] = root['usr/lib/apk/db/installed']['data'].replace(b'22.23.5', b'22.23.2')
                if change == 'provider': root['usr/lib/apk/db/installed']['data'] += b'P:nodejs-24\np:nodejs=24.1.0\n\n'
                if change == 'tool': root['usr/bin/npm'] = {'kind': 'link', 'target': '../lib/node_modules/npm/bin/npm-cli.js'}
                with self.assertRaises(ValueError): gate.identity(root, '22.23.5', expected, 'nodejs22')

    def test_no_matches_is_not_proof_and_any_match_blocks(self):
        result = gate.analysis(self.syft, self.grype, self.digest, '22.23.5', self.now)
        self.assertEqual(result['result'], 'NO_MATCHES')
        self.grype['matches'] = [{'vulnerability': {'id': 'CVE-FIXTURE', 'severity': 'Low'}}]
        result = gate.analysis(self.syft, self.grype, self.digest, '22.23.5', self.now)
        self.assertEqual(result['result'], 'REJECT')
        self.assertEqual(result['cves'][0]['id'], 'CVE-FIXTURE')

    def test_inconclusive_scanner_or_database_is_never_clean(self):
        for change in ('missing', 'invalid', 'stale', 'future', 'origin', 'syft', 'hash', 'version', 'ignored', 'source'):
            with self.subTest(change=change):
                syft, grype = copy.deepcopy(self.syft), copy.deepcopy(self.grype)
                status = grype['descriptor']['db']['status']
                if change == 'source': grype['source']['target'] = '/other-binary'
                if change == 'ignored': grype['ignoredMatches'] = [{'vulnerability': {'id': 'CVE-FIXTURE'}}]
                if change == 'missing': del grype['matches']
                if change == 'invalid': status['valid'] = False
                if change == 'stale': status['built'] = '2026-01-01T00:00:00Z'
                if change == 'future': status['built'] = '2027-01-01T00:00:00Z'
                if change == 'origin': status['from'] = ''
                if change == 'syft': syft['artifacts'] = []
                if change == 'hash': syft['files'] = []
                if change == 'version': grype['descriptor']['version'] = 'unknown'
                with self.assertRaises(ValueError): gate.analysis(syft, grype, self.digest, '22.23.5', self.now)

    def test_ambiguous_layers_fail_closed(self):
        oci = gate.module('oci_artifact')
        for names in (['usr/bin/node', 'usr/bin/node'], ['usr/bin/.wh.node'], ['../node'], ['/usr/bin/node']):
            with self.subTest(names=names), tempfile.TemporaryDirectory() as tmp:
                layout = Path(tmp)
                data = io.BytesIO()
                with tarfile.open(fileobj=data, mode='w') as archive:
                    for name in names:
                        info = tarfile.TarInfo(name)
                        info.size = 1
                        archive.addfile(info, io.BytesIO(b'x'))
                plain = data.getvalue()
                compressed = gzip.compress(plain)
                h = hashlib.sha256(compressed).hexdigest()
                folder = layout / 'blobs/sha256'
                folder.mkdir(parents=True)
                (folder / h).write_bytes(compressed)
                manifest = {'layers': [{'digest': 'sha256:' + h, 'size': len(compressed)}]}
                config = {'rootfs': {'diff_ids': ['sha256:' + hashlib.sha256(plain).hexdigest()]}}
                with self.assertRaises(ValueError): gate.root_files(layout, manifest, config, oci)

    def test_final_gate_requires_both_analysis_and_freshness(self):
        self.assertEqual(gate.verdict({'m': [{'result': 'PASS_ANALYSIS'}]}, {'result': 'CURRENT'},
                                      {'result': 'COMPLETE', 'policy': {'result': 'PASS'}}), 'PASS')
        for state in ('NEWER_SECURITY_RELEASE', 'NEWER_RELEASE', 'INDETERMINATE'):
            self.assertEqual(gate.verdict({'m': [{'result': 'PASS_ANALYSIS'}]}, {'result': state}), 'REJECT')
        for rows in ([], [{'result': 'REJECT'}], [{'result': 'INDETERMINATE'}]):
            self.assertEqual(gate.verdict({'m': rows}, {'result': 'CURRENT'}), 'REJECT')


    def scan_fixture(self, root, environment, coverage=None, versions=None):
        """Drive the scan orchestration with explicit OCI, process and scanner fixtures.

        Real identity, ELF path mapping, analysis and verdict code run; Docker and OCI
        transport are replaced. These documents are fixtures, never scanner evidence.
        """
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            binary_hash = gate.sha(root['usr/bin/node']['data'])
            manifest_path, config_path = folder / 'manifest.json', folder / 'config.json'
            manifest_path.write_text(json.dumps({'config': {'digest': 'sha256:' + '2' * 64}}))
            config_path.write_text(json.dumps({'config': {'Env': environment}}))
            entry = {'digest': 'sha256:' + '1' * 64, 'platform': {'architecture': 'arm64'}}
            oci = SimpleNamespace(
                verify=lambda layout: {'digest': 'sha256:' + '0' * 64},
                load_index=lambda layout: (None, {'manifests': [entry]}),
                blob=lambda layout, descriptor: manifest_path if descriptor is entry else config_path)
            calls = []

            def scanner_fixture(arguments, destination, name, **kwargs):
                calls.append(name)
                if name == 'identity-syft':
                    # Syft identifies one content hash; the real map must expand it to all
                    # original image paths, including identical renamed executable copies.
                    gate.write(destination / 'identity-syft.json', {'artifacts': [
                        {'name': 'node', 'type': 'binary', 'version': '22.23.5',
                         'locations': [{'path': '/' + binary_hash + '/node'}]}]})
                elif name == 'syft':
                    document = copy.deepcopy(self.syft)
                    document['files'][0]['digests'][0]['value'] = binary_hash
                    gate.write(destination / 'syft.json', document)
                elif name == 'grype':
                    gate.write(destination / 'grype.json', self.grype)
                else:
                    self.fail('unexpected tool invocation: ' + name)
                return b''

            database = folder / 'database'
            database.mkdir()
            (database / 'vulnerability.db').write_bytes(b'fixture database; not a real vulnerability DB')
            original_analysis = gate.analysis
            with patch.object(gate, 'module', return_value=oci), \
                    patch.object(gate, 'pins', return_value=('22.23.5', {'aarch64': binary_hash})), \
                    patch.object(gate, 'root_files', return_value=root) as read_root, \
                    patch.object(gate, 'load_process', return_value={
                        'version': '22.23.5', 'arch': 'arm64', 'path': '/usr/bin/node',
                        'sha256': binary_hash, **({'versions': versions or {'node': '22.23.5', 'zlib': '1.3.1'}} if coverage else {})}) as process, \
                    patch.object(gate, 'run', side_effect=scanner_fixture), \
                    patch.object(gate, 'analysis', side_effect=lambda *args: original_analysis(*args, now=self.now)):
                rows = gate.scan_image(folder, 'nodejs22', folder, folder / 'reports', database=database, coverage=coverage)
            paths = folder / 'reports/arm64/identity-paths.json'
            mapping = json.loads(paths.read_text()) if paths.exists() else None
            return rows, calls, mapping, read_root.call_count, process.call_count

    def test_renamed_identical_node_elf_is_rejected_by_the_scan(self):
        root = copy.deepcopy(self.root)
        root['usr/bin/node']['data'] = b'\x7fELFfixture Node executable bytes'
        root['usr/lib/other-library.so'] = {'kind': 'file', 'data': b'\x7fELFfixture unrelated library'}
        rows, calls, mapping, _, _ = self.scan_fixture(root, ['NODE_OPTIONS=--use-openssl-ca'])
        self.assertEqual(rows[0]['result'], 'PASS_ANALYSIS', rows)
        self.assertEqual(gate.verdict({'nodejs22': rows}, {'result': 'CURRENT'},
                                      {'result': 'COMPLETE', 'policy': {'result': 'PASS'}}), 'PASS')
        renamed = copy.deepcopy(root)
        renamed['opt/hidden/runtime22'] = copy.deepcopy(root['usr/bin/node'])
        rows, calls, mapping, _, _ = self.scan_fixture(renamed, ['NODE_OPTIONS=--use-openssl-ca'])
        self.assertEqual(rows[0]['result'], 'INDETERMINATE', rows)
        self.assertIn('arquivos renomeados', rows[0]['reason'])
        self.assertEqual(gate.verdict({'nodejs22': rows}, {'result': 'CURRENT'}), 'REJECT')
        self.assertEqual(mapping[gate.sha(root['usr/bin/node']['data'])],
                         ['usr/bin/node', 'opt/hidden/runtime22'])
        self.assertEqual(calls, ['identity-syft'])

    def test_the_scan_gives_the_measured_version_to_the_coverage_subject(self):
        root = copy.deepcopy(self.root)
        root['usr/bin/node']['data'] = b'\x7fELFfixture Node executable bytes'
        with patch.object(gate, 'coverage_subject', return_value={'result': 'COMPLETE'}) as chosen:
            rows, *_ = self.scan_fixture(root, ['NODE_OPTIONS=--use-openssl-ca'], coverage={'fixture': True})
        self.assertEqual(rows[0]['result'], 'PASS_ANALYSIS', rows)
        self.assertEqual(chosen.call_count, 1)
        self.assertEqual(chosen.call_args.kwargs, {'version': '22.23.5'})

    def test_missing_node_options_is_indeterminate_before_tools_or_process(self):
        root = copy.deepcopy(self.root)
        root['usr/bin/node']['data'] = b'\x7fELFfixture Node executable bytes'
        rows, _, _, _, _ = self.scan_fixture(root, ['NODE_OPTIONS=--use-openssl-ca'])
        self.assertEqual(rows[0]['result'], 'PASS_ANALYSIS', rows)
        self.assertEqual(gate.verdict({'nodejs22': rows}, {'result': 'CURRENT'},
                                      {'result': 'COMPLETE', 'policy': {'result': 'PASS'}}), 'PASS')
        for environment in ([], ['NODE_OPTIONS='], ['NODE_OPTIONS=--trace-warnings'],
                            ['NODE_EXTRA_CA_CERTS=/etc/ssl/certs/ca-certificates.crt']):
            with self.subTest(environment=environment):
                rows, calls, _, root_reads, process_calls = self.scan_fixture(root, environment)
                self.assertEqual(rows[0]['result'], 'INDETERMINATE', rows)
                self.assertIn('NODE_OPTIONS', rows[0]['reason'])
                self.assertEqual(gate.verdict({'nodejs22': rows}, {'result': 'CURRENT'}), 'REJECT')
                self.assertEqual((calls, root_reads, process_calls), ([], 0, 0))

    def test_other_languages_skip_without_tools_or_network(self):
        with tempfile.TemporaryDirectory() as tmp:
            members, out = Path(tmp) / 'members', Path(tmp) / 'reports'
            members.write_text('python3-14\npython3-14-dev\n')
            p = subprocess.run([sys.executable, '-B', str(ROOT / 'pipeline/scripts/node_gate.py'), 'scan',
                                '--members', str(members), '--reports', str(out)], capture_output=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertFalse(out.exists())


def coverage_elf(architecture, functions=None):
    """Tiny non-executable test ELF with real ELF64 sections/dynamic symbol records."""
    machine = {'amd64': 62, 'arm64': 183}[architecture]
    functions = functions or {'fixture_safe': b'\xc3' if architecture == 'amd64' else b'\xc0\x03\x5f\xd6'}
    binary = bytearray(256)
    text_offset = len(binary)
    offsets = {}
    for name, body in functions.items():
        offsets[name] = len(binary) - text_offset
        binary.extend(body)
    text_size = len(binary) - text_offset
    strings = bytearray(b'\0')
    string_offsets = {}
    for name in functions:
        string_offsets[name] = len(strings)
        strings.extend(name.encode() + b'\0')
    strings_offset = len(binary)
    binary.extend(strings)
    while len(binary) % 8: binary.append(0)
    symbols_offset = len(binary)
    binary.extend(b'\0' * 24)
    for name, body in functions.items():
        binary.extend(struct.pack('<IBBHQQ', string_offsets[name], 0x12, 0, 3,
                                  0x400000 + text_offset + offsets[name], len(body)))
    symbols_size = len(binary) - symbols_offset
    sections_offset = len(binary)
    sections = [(0,) * 10,
                (0, 3, 0, 0, strings_offset, len(strings), 0, 0, 1, 0),
                (0, 11, 0, 0, symbols_offset, symbols_size, 1, 1, 8, 24),
                (0, 1, 6, 0x400000 + text_offset, text_offset, text_size, 0, 0, 16, 0)]
    for section in sections: binary.extend(struct.pack('<IIQQQQIIQQ', *section))
    identity = b'\x7fELF\x02\x01\x01' + b'\0' * 9
    binary[:64] = struct.pack('<16sHHIQQQIHHHHHH', identity, 2, machine, 1, 0, 0,
                              sections_offset, 0, 64, 0, 0, 64, len(sections), 0)
    return bytes(binary)


def coverage_fixture():
    """Synthetic ada/CNA data, authenticated only by the HTTP transport double in tests."""
    advisory_id = 'CVE-2099-10001'
    record = {'dataType': 'CVE_RECORD', 'dataVersion': '5.1',
              'cveMetadata': {'cveId': advisory_id, 'state': 'PUBLISHED'},
              'containers': {'cna': {'affected': [
                  {'vendor': 'ada', 'product': 'ada', 'defaultStatus': 'unaffected',
                   'versions': [{'version': '0.0.0', 'lessThan': '2.9.0',
                                 'versionType': 'semver', 'status': 'affected'}]}]}}}
    raw = json.dumps(record, sort_keys=True).encode()
    url = 'https://raw.githubusercontent.com/CVEProject/cvelistV5/' + 'a' * 40 + '/cves/2099/10xxx/' + advisory_id + '.json'
    source = {'id': 'src', 'url': url, 'bytes': len(raw), 'sha256': gate.sha(raw),
              'git_blob_sha': hashlib.sha1(b'blob %d\0' % len(raw) + raw).hexdigest(),
              'content_b64': base64.b64encode(raw).decode()}
    proof = {'kind': 'primary_json_version_ranges_v1', 'source_id': 'src', 'advisory_id': advisory_id}
    binaries = {arch: coverage_elf(arch) for arch in ('amd64', 'arm64')}
    document = {'schema_version': 1, 'scope': 'official-node-embedded',
                'review_basis': [{'id': 'fixture-only', 'url': url, 'sha256': gate.sha(raw),
                                  'bytes': len(raw), 'scope_note': 'Synthetic test input, not a production assessment or approval'}],
                'sources': [source], 'subjects': []}
    for arch in binaries:
        document['subjects'].append({'architecture': arch, 'elf_machine': {'amd64': 62, 'arm64': 183}[arch],
                                     'node_sha256': gate.sha(binaries[arch]), 'inventory': {'ada': '2.9.2'},
                                     'components': [{'name': 'ada', 'version': '2.9.2', 'proof': copy.deepcopy(proof),
                                                     'advisories': [{'id': advisory_id, 'proof': copy.deepcopy(proof)}],
                                                     'unresolved_source_ids': []}]})
    return document, binaries, record


def coverage_reencode(document, record):
    raw = json.dumps(record, sort_keys=True).encode()
    source = document['sources'][0]
    source.update(bytes=len(raw), sha256=gate.sha(raw),
                  git_blob_sha=hashlib.sha1(b'blob %d\0' % len(raw) + raw).hexdigest(),
                  content_b64=base64.b64encode(raw).decode())
    return raw


class CoverageRetentionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.folder = Path(self.temporary.name)
        self.document, self.binaries, self.record = coverage_fixture()
        self.path = self.folder / 'assessment.json'

    def load(self, document=None, fetched=None):
        document = self.document if document is None else document
        self.path.write_text(json.dumps(document))
        bodies = {source['url']: base64.b64decode(source['content_b64'])
                  for source in document['sources'] if source['content_b64'] is not None}
        with patch.object(gate, 'fetch_coverage_source', side_effect=fetched or (lambda url: bodies[url])):
            return gate.load_coverage(self.path)

    def binding(self, arch, marker='a'):
        return {'platform': 'linux/' + arch, 'index_digest': 'sha256:' + marker * 64,
                'manifest_digest': 'sha256:' + 'b' * 64, 'config_digest': 'sha256:' + 'c' * 64}

    def subject(self, context, arch='arm64', binary=None, inventory=None, binding=None):
        return gate.coverage_subject(context, self.binaries[arch] if binary is None else binary, arch,
                                     {'ada': '2.9.2'} if inventory is None else inventory,
                                     self.binding(arch) if binding is None else binding)

    def candidate_subjects(self, version='1.2.4'):
        """The evidence of a candidate version enters before its PINS: one more subject per architecture, for other bytes."""
        document = copy.deepcopy(self.document)
        other = {arch: coverage_elf(arch, {'candidate_only_function': b'\x90\x90\x90\x90'}) for arch in ('amd64', 'arm64')}
        for arch in ('amd64', 'arm64'):
            subject = copy.deepcopy(next(x for x in document['subjects'] if x['architecture'] == arch))
            subject.update(node_sha256=gate.sha(other[arch]), version=version)
            document['subjects'].append(subject)
        return document, other

    def test_the_subject_is_chosen_by_the_exact_hash_of_the_executable_it_measures(self):
        document, other = self.candidate_subjects()
        context = self.load(document)
        self.assertEqual(len(context['subjects']), 4)
        for arch in ('amd64', 'arm64'):
            for binary in (self.binaries[arch], other[arch]):
                with self.subTest(architecture=arch, node_sha256=gate.sha(binary)):
                    assessment = self.subject(context, arch, binary=binary)
                    self.assertEqual(assessment['node_sha256'], gate.sha(binary))
                    self.assertEqual(assessment['architecture'], arch)

    def test_an_executable_no_subject_names_is_refused_whatever_else_matches(self):
        document, other = self.candidate_subjects()
        context = self.load(document)
        for arch in ('amd64', 'arm64'):
            stranger = coverage_elf(arch, {'another_function': b'\x90\x90\x90\x90\x90'})
            with self.subTest(architecture=arch):
                with self.assertRaisesRegex(ValueError, 'nenhum sujeito'):
                    self.subject(context, arch, binary=stranger)
        # the subject of the other architecture, or of the other version, is never a substitute
        with self.assertRaisesRegex(ValueError, 'nenhum sujeito'):
            self.subject(context, 'amd64', binary=self.binaries['arm64'])
        with self.assertRaisesRegex(ValueError, 'nenhum sujeito'):
            gate.coverage_subject({'subjects': {}}, self.binaries['arm64'], 'arm64', {'ada': '2.9.2'}, self.binding('arm64'))

    def test_the_inventory_of_the_chosen_subject_is_still_checked(self):
        document, other = self.candidate_subjects()
        context = self.load(document)
        with self.assertRaisesRegex(ValueError, 'inventário'):
            self.subject(context, 'arm64', binary=other['arm64'], inventory={'ada': '9.9.9'})

    def test_an_assessment_needs_a_subject_for_each_architecture_and_a_bounded_list(self):
        document, _ = self.candidate_subjects()
        only_amd64 = copy.deepcopy(document)
        only_amd64['subjects'] = [x for x in document['subjects'] if x['architecture'] == 'amd64']
        too_few = copy.deepcopy(document)
        too_few['subjects'] = too_few['subjects'][:1]
        too_many = copy.deepcopy(document)
        extra = copy.deepcopy(document['subjects'][0])
        too_many['subjects'] = document['subjects'] + [dict(copy.deepcopy(extra), node_sha256=gate.sha(bytes([i]))) for i in range(gate.MAX_SUBJECTS)]
        for name, doc in (('one architecture only', only_amd64), ('one subject', too_few), ('over the limit', too_many)):
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    self.load(doc)
        for bad in (None, {}, 'x'):
            with self.subTest(subjects=bad):
                doc = copy.deepcopy(document)
                doc['subjects'] = bad
                with self.assertRaises(ValueError):
                    self.load(doc)

    def test_the_limit_of_subjects_is_exact(self):
        document, _ = self.candidate_subjects()
        base = document['subjects']
        def with_total(total):
            doc = copy.deepcopy(document)
            doc['subjects'] = copy.deepcopy(base)
            while len(doc['subjects']) < total:
                extra = copy.deepcopy(base[len(doc['subjects']) % 2])
                extra['node_sha256'] = gate.sha(b'extra %d' % len(doc['subjects']))
                doc['subjects'].append(extra)
            return doc
        self.assertEqual(len(self.load(with_total(gate.MAX_SUBJECTS))['subjects']), gate.MAX_SUBJECTS)
        with self.assertRaisesRegex(ValueError, 'sujeitos demais'):
            self.load(with_total(gate.MAX_SUBJECTS + 1))
        self.assertEqual(gate.MAX_SUBJECTS, 8)

    def test_an_architecture_that_cannot_be_a_key_is_a_value_error_not_a_type_error(self):
        for arch in ([], {}, None, 7, ['amd64'], {'amd64': 1}):
            with self.subTest(architecture=arch):
                document, _ = self.candidate_subjects()
                document['subjects'][-1]['architecture'] = arch
                with self.assertRaises(ValueError):
                    self.load(document)

    def test_a_subject_with_a_repeated_architecture_and_executable_is_refused(self):
        document, _ = self.candidate_subjects()
        document['subjects'].append(copy.deepcopy(document['subjects'][0]))
        with self.assertRaisesRegex(ValueError, 'duplicado'):
            self.load(document)

    def test_a_subject_without_an_exact_hash_or_with_a_malformed_version_is_refused(self):
        for key, value in (('node_sha256', None), ('node_sha256', 'abc'), ('node_sha256', 'A' * 64), ('node_sha256', 7),
                           ('version', '1.2'), ('version', 'v1.2.4'), ('version', 124), ('version', '1.2.4-rc1'), ('version', ''),
                           ('architecture', 'riscv64'), ('elf_machine', 3), ('unknown_key', 1)):
            with self.subTest(key=key, value=value):
                document, _ = self.candidate_subjects()
                document['subjects'][-1][key] = value
                with self.assertRaises(ValueError):
                    self.load(document)

    def test_a_subject_without_a_version_is_still_accepted_for_the_current_assessment(self):
        context = self.load()
        self.assertEqual(sorted(a for a, _ in context['subjects']), ['amd64', 'arm64'])

    def test_the_assessment_the_gate_used_is_the_one_the_binding_names(self):
        """Selecting by hash must not detach the verdict from the assessment bytes and the OCI binding it reports."""
        document, other = self.candidate_subjects()
        context = self.load(document)
        assessment = self.subject(context, 'amd64', binary=other['amd64'], binding=self.binding('amd64', marker='e'))
        self.assertEqual((assessment['assessment_sha256'], assessment['binding']['index_digest']), (context['sha256'], 'sha256:' + 'e' * 64))

    def test_primary_source_facts_close_small_fixture_and_bind_four_new_images(self):
        context = self.load()
        images = {}
        for member in ('nodejs22', 'nodejs22-dev'):
            images[member] = []
            for arch in ('amd64', 'arm64'):
                assessment = self.subject(context, arch)
                self.assertEqual(assessment['result'], 'COMPLETE', assessment)
                self.assertEqual(assessment['policy']['result'], 'PASS')
                self.assertEqual(assessment['manual_findings'], [])
                self.assertEqual(assessment['binding'], self.binding(arch))
                images[member].append({'result': 'PASS_ANALYSIS', 'coverage': assessment})
        decision = gate.coverage_decision(images)
        self.assertEqual(gate.verdict(images, {'result': 'CURRENT'}, decision), 'PASS')
        changed_binding = self.binding('arm64', marker='d')
        self.assertEqual(self.subject(context, binding=changed_binding)['binding'], changed_binding)
        self.assertEqual(context['subjects'][('arm64', gate.sha(self.binaries['arm64']))]['node_sha256'], gate.sha(self.binaries['arm64']))

    def test_absent_or_unresolved_coverage_cannot_pass_even_with_zero_matches_current(self):
        images = {'nodejs22': [{'result': 'PASS_ANALYSIS'}]}
        self.assertNotEqual(gate.verdict(images, {'result': 'CURRENT'}), 'PASS')
        for subject in self.document['subjects']:
            subject['components'][0]['proof'] = {'kind': 'unresolved_v1', 'reason': 'Material coverage not established', 'source_ids': ['src']}
            subject['components'][0]['advisories'] = []
        assessment = self.subject(self.load())
        self.assertEqual(assessment['result'], 'INCONCLUSIVE')
        self.assertEqual(assessment['policy']['result'], 'INDETERMINATE')
        images['nodejs22'][0]['coverage'] = assessment
        self.assertNotEqual(gate.verdict(images, {'result': 'CURRENT'}, gate.coverage_decision(images)), 'PASS')

    def test_claimed_approval_unknown_schema_and_ambiguous_json_are_rejected(self):
        for field in ('approved', 'result', 'policy_result', 'allowlist'):
            with self.subTest(field=field):
                document = copy.deepcopy(self.document)
                document[field] = 'SATISFIED'
                with self.assertRaises(ValueError): self.load(document)
        for raw in ('{"schema_version":1,"schema_version":1}', '{"schema_version":NaN}'):
            with self.subTest(raw=raw):
                self.path.write_text(raw)
                with self.assertRaises(ValueError): gate.load_coverage(self.path)
        document = copy.deepcopy(self.document)
        document['schema_version'] = True
        with self.assertRaises(ValueError): self.load(document)

    def test_missing_symlink_and_oversized_assessment_fail_closed(self):
        with self.assertRaises(ValueError): gate.load_coverage(self.path)
        original = self.folder / 'original.json'
        original.write_text(json.dumps(self.document))
        self.path.symlink_to(original)
        with self.assertRaises(ValueError): gate.load_coverage(self.path)
        self.path.unlink()
        self.path.write_bytes(b' ' * (gate.COVERAGE_LIMIT + 1))
        with self.assertRaises(ValueError): gate.load_coverage(self.path)

    def test_source_self_hashes_do_not_replace_primary_authentication(self):
        for field, value in (('bytes', 0), ('sha256', '0' * 64), ('git_blob_sha', '0' * 40), ('content_b64', '!not-base64!')):
            with self.subTest(field=field):
                document = copy.deepcopy(self.document)
                document['sources'][0][field] = value
                with self.assertRaises((ValueError, TypeError)): self.load(document)
        # Attacker changes source bytes AND every self-hash; the primary transport
        # still serves the original source, so the forged body must not authenticate.
        document = copy.deepcopy(self.document)
        record = copy.deepcopy(self.record)
        record['containers']['cna']['affected'][0]['defaultStatus'] = 'affected'
        coverage_reencode(document, record)
        original = base64.b64decode(self.document['sources'][0]['content_b64'])
        with self.assertRaises(ValueError): self.load(document, fetched=lambda _: original)
        with self.assertRaises(OSError): self.load(fetched=lambda _: (_ for _ in ()).throw(OSError('transport offline')))

    def test_reference_only_source_and_unsupported_proof_never_close(self):
        document = copy.deepcopy(self.document)
        document['sources'][0]['content_b64'] = None
        assessment = self.subject(self.load(document))
        self.assertEqual(assessment['result'], 'INCONCLUSIVE')
        for subject in self.document['subjects']:
            subject['components'][0]['proof'] = {'kind': 'unimplemented-proof'}
            subject['components'][0]['advisories'] = []
        assessment = self.subject(self.load())
        self.assertEqual(assessment['policy']['result'], 'INDETERMINATE')

    def test_subject_architecture_hash_inventory_and_dynamic_bindings_are_required(self):
        context = self.load()
        invalid = [('different bytes', {'binary': self.binaries['arm64'] + b'changed'}),
                   ('another architecture', {'binary': self.binaries['amd64']}),
                   ('missing inventory', {'inventory': {}}),
                   ('changed version', {'inventory': {'ada': '2.9.1'}}),
                   ('extra component', {'inventory': {'ada': '2.9.2', 'zlib': '1.3.1'}}),
                   ('wrong platform', {'binding': self.binding('amd64')}),
                   ('missing OCI digest', {'binding': {'platform': 'linux/arm64'}})]
        for name, kwargs in invalid:
            with self.subTest(change=name):
                with self.assertRaises(ValueError): self.subject(context, **kwargs)

    def test_inventory_and_proofs_cannot_be_deleted_or_duplicated(self):
        for change in ('subject', 'component', 'source', 'proof', 'inventory'):
            with self.subTest(change=change):
                document = copy.deepcopy(self.document)
                if change == 'subject': document['subjects'][1] = copy.deepcopy(document['subjects'][0])
                if change == 'component': document['subjects'][0]['components'] *= 2
                if change == 'source': document['sources'] *= 2
                if change == 'proof': del document['subjects'][0]['components'][0]['proof']
                if change == 'inventory': document['subjects'][0]['inventory']['new-component'] = '1.0.0'
                with self.assertRaises(ValueError): self.load(document)

    def test_primary_ranges_derive_affected_finding_without_modifying_scanner_data(self):
        record = copy.deepcopy(self.record)
        record['containers']['cna']['affected'][0]['versions'][0]['lessThan'] = '2.9.3'
        coverage_reencode(self.document, record)
        assessment = self.subject(self.load())
        self.assertEqual(assessment['policy']['result'], 'REJECT')
        self.assertEqual(assessment['manual_findings'][0]['id'], 'CVE-2099-10001')
        scanner = {'result': 'PASS_ANALYSIS', 'analysis': {'cves': []}, 'coverage': assessment}
        before = copy.deepcopy(scanner['analysis'])
        images = {'nodejs22': [scanner]}
        self.assertEqual(gate.verdict(images, {'result': 'CURRENT'}, gate.coverage_decision(images)), 'REJECT')
        self.assertEqual(scanner['analysis'], before)

    def test_primary_range_gaps_conditions_and_unrecognized_grammar_retain(self):
        for change in ('no-default', 'conditional', 'wildcard', 'changes', 'conflicting', 'prerelease', 'empty-interval', 'leading-zero', 'unknown-schema'):
            with self.subTest(change=change):
                document, _, record = coverage_fixture()
                affected = record['containers']['cna']['affected'][0]
                rule = affected['versions'][0]
                if change == 'no-default': del affected['defaultStatus']
                if change == 'conditional': affected['platforms'] = ['specific build not proved']
                if change == 'wildcard': rule['lessThan'] = '*'
                if change == 'changes': rule['changes'] = [{'at': '2.9.2', 'status': 'unaffected'}]
                if change == 'conflicting':
                    rule['lessThan'] = '2.9.3'
                    affected['versions'].append({'version': '2.9.2', 'versionType': 'semver', 'status': 'unaffected'})
                if change == 'prerelease': rule['lessThan'] = '2.9.3-rc.1'
                if change == 'empty-interval': rule.update(version='2.9.0', lessThan='2.9.0')
                if change == 'leading-zero': rule['lessThan'] = '02.9.0'
                if change == 'unknown-schema': record['dataVersion'] = '5.unsupported'
                coverage_reencode(document, record)
                try: assessment = self.subject(self.load(document))
                except ValueError: continue
                self.assertEqual(assessment['result'], 'INCONCLUSIVE', assessment)
                self.assertEqual(assessment['policy']['result'], 'INDETERMINATE')

    def test_source_record_identity_cannot_be_replaced_by_an_unrelated_cve_or_package(self):
        for change in ('id', 'product', 'state'):
            with self.subTest(change=change):
                document, _, record = coverage_fixture()
                if change == 'id': record['cveMetadata']['cveId'] = 'CVE-2099-10002'
                if change == 'product': record['containers']['cna']['affected'][0]['product'] = 'different-package'
                if change == 'state': record['cveMetadata']['state'] = 'REJECTED'
                coverage_reencode(document, record)
                try: assessment = self.subject(self.load(document))
                except ValueError: continue
                self.assertEqual(assessment['result'], 'INCONCLUSIVE', assessment)

    def test_fetch_restricts_origin_ref_redirect_status_and_response_size(self):
        valid = self.document['sources'][0]['url']
        for url in (valid.replace('/' + 'a' * 40 + '/', '/main/'), valid.replace('CVEProject/cvelistV5', 'attacker/fork'),
                    valid.replace('https://', 'http://'), valid + '?query=1', valid.replace('/cves/', '/../')):
            with self.subTest(url=url), patch.object(gate.urllib.request, 'build_opener') as opener:
                with self.assertRaises(ValueError): gate.fetch_coverage_source(url)
                opener.assert_not_called()
        for status, final, body in ((503, valid, b'x'), (200, valid.replace('CVEProject', 'attacker'), b'x'),
                                    (200, valid, b'x' * (gate.SOURCE_LIMIT + 1))):
            response = SimpleNamespace(status=status, geturl=lambda: final, read=lambda limit: body[:limit])
            manager = unittest.mock.MagicMock()
            manager.__enter__.return_value = response
            opener = SimpleNamespace(open=lambda *args, **kwargs: manager)
            with self.subTest(status=status, final=final), patch.object(gate.urllib.request, 'build_opener', return_value=opener):
                with self.assertRaises(ValueError): gate.fetch_coverage_source(valid)

    def test_revision_binds_real_head_tracked_blob_and_preserved_bytes(self):
        repository = self.folder / 'git'
        repository.mkdir()
        def git(*args):
            return subprocess.check_output(['git', '-C', str(repository), '-c', 'user.name=coverage-fixture',
                                            '-c', 'user.email=fixture@invalid', '-c', 'commit.gpgsign=false', '-c', 'core.hooksPath=/dev/null', *args], text=True).strip()
        git('init', '-q')
        path = repository / 'pipeline/release/nodejs22/coverage/assessment.json'
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps(self.document))
        git('add', 'pipeline/release/nodejs22/coverage/assessment.json')
        git('commit', '-q', '-m', 'test: explicit fixture assessment')
        earlier = git('rev-parse', 'HEAD')
        (repository / 'README.fixture').write_text('Different commit with the same assessment blob.\n')
        git('add', 'README.fixture')
        git('commit', '-q', '-m', 'test: preserve assessment in another commit')
        revision = git('rev-parse', 'HEAD')
        with patch.object(gate, 'HERE', repository / 'pipeline/scripts'):
            gate.verify_coverage_revision(path, revision)
            for bad in (None, '', earlier):
                with self.subTest(revision=bad):
                    with self.assertRaises(ValueError): gate.verify_coverage_revision(path, bad)
            path.write_text(json.dumps({**self.document, 'approved': True}))
            with self.assertRaises(ValueError): gate.verify_coverage_revision(path, revision)
            path.write_text(json.dumps(self.document))
            other = repository / 'untracked.json'
            other.write_bytes(path.read_bytes())
            with self.assertRaises(ValueError): gate.verify_coverage_revision(other, revision)

    def material_zlib_fixture(self):
        """Known function bytes from the versioned input, placed in a tiny test ELF.

        This is not a rebuilt Node or a scanner report. It exercises the production
        symbol lookup and narrow affected-function predicate without Docker.
        """
        original = json.loads((ROOT / 'pipeline/release/nodejs22/coverage/assessment.json').read_text())
        document = copy.deepcopy(original)
        binaries = {}
        for index, subject in enumerate(document['subjects']):
            component = next(c for c in subject['components'] if c['name'] == 'zlib')
            proof = next(a['proof'] for a in component['advisories'] if a['id'] == 'CVE-2026-27171')
            bodies = {f['symbol']: base64.b64decode(f['body_b64']) for f in proof['functions']}
            # one distinct executable per subject, so an assessment with the subjects of two versions has no repeated hash
            bodies[f'subject_marker_{index}'] = b'\x90' * (4 + index)
            elf = coverage_elf(subject['architecture'], bodies)
            subject['node_sha256'] = gate.sha(elf)
            binaries.setdefault(subject['architecture'], elf)  # the first subject of each architecture
        return document, binaries

    def test_verified_material_finding_rejects_despite_inconclusive_other_components(self):
        document, binaries = self.material_zlib_fixture()
        context = self.load(document)
        for arch in ('amd64', 'arm64'):
            with self.subTest(architecture=arch):
                assessment = gate.coverage_subject(context, binaries[arch], arch,
                                                    context['subjects'][(arch, gate.sha(binaries[arch]))]['inventory'], self.binding(arch))
                self.assertEqual(assessment['result'], 'INCONCLUSIVE', assessment)
                self.assertEqual(assessment['policy']['result'], 'REJECT')
                findings = assessment['manual_findings']
                self.assertEqual([f['id'] for f in findings], ['CVE-2026-27171'])
                self.assertEqual(findings[0]['node_api_exposure'], 'NOT_DEMONSTRATED')
                self.assertIsNone(findings[0]['fixed_node_release'])
                images = {'nodejs22': [{'result': 'PASS_ANALYSIS', 'analysis': {'cves': []}, 'coverage': assessment}]}
                self.assertEqual(gate.verdict(images, {'result': 'CURRENT'}, gate.coverage_decision(images)), 'REJECT')
                self.assertEqual(images['nodejs22'][0]['analysis']['cves'], [])

    def test_a_legitimate_update_of_nodejs22_adds_subjects_and_the_gate_still_picks_each_by_its_hash(self):
        """P2-1 of 7163335327: the assessment of the updated unit carries the subjects of two versions per architecture."""
        document, binaries = self.material_zlib_fixture()
        first = {}
        for subject in document['subjects']:
            first.setdefault(subject['architecture'], subject)
        document['subjects'] = list(first.values())
        current = copy.deepcopy(document['subjects'])
        updated, update_binaries = [], {}
        for index, subject in enumerate(current):
            arch = subject['architecture']
            component = next(c for c in subject['components'] if c['name'] == 'zlib')
            proof = next(a['proof'] for a in component['advisories'] if a['id'] == 'CVE-2026-27171')
            bodies = {f['symbol']: base64.b64decode(f['body_b64']) for f in proof['functions']}
            bodies['update_marker'] = b'\x90' * 9
            elf = coverage_elf(arch, bodies)
            candidate = copy.deepcopy(subject)
            candidate.update(node_sha256=gate.sha(elf), version='22.23.6')
            updated.append(candidate)
            update_binaries[arch] = elf
        for subject in document['subjects']:
            subject['version'] = '22.23.5'
        document['subjects'] = document['subjects'] + updated
        self.assertEqual(len({(s['architecture'], s['node_sha256']) for s in document['subjects']}), 2 * len(current))
        context = self.load(document)
        for arch in ('amd64', 'arm64'):
            for label, binary in (('22.23.5', binaries[arch]), ('22.23.6', update_binaries[arch])):
                with self.subTest(architecture=arch, version=label):
                    subject = context['subjects'][(arch, gate.sha(binary))]
                    self.assertEqual(subject['version'], label)
                    assessment = gate.coverage_subject(context, binary, arch, subject['inventory'], self.binding(arch))
                    self.assertEqual(assessment['node_sha256'], gate.sha(binary))

    def test_the_label_of_the_subject_must_be_the_version_that_was_measured(self):
        """P3 of #287 (reservation 7182661425): a label naming another version is evidence of another release."""
        document, binaries = self.material_zlib_fixture()
        for subject in document['subjects']:
            subject['version'] = '22.23.5'
        context = self.load(document)
        for arch in ('amd64', 'arm64'):
            binary = binaries[arch]
            inventory = context['subjects'][(arch, gate.sha(binary))]['inventory']
            with self.subTest(architecture=arch):
                gate.coverage_subject(context, binary, arch, inventory, self.binding(arch), version='22.23.5')
                for measured in ('22.23.6', '22.23.4', '23.23.5'):
                    with self.assertRaises(ValueError) as caught:
                        gate.coverage_subject(context, binary, arch, inventory, self.binding(arch), version=measured)
                    self.assertIn('rótulo', str(caught.exception))
                gate.coverage_subject(context, binary, arch, inventory, self.binding(arch))  # no version given: as before

    def test_a_subject_without_a_label_is_not_judged_by_it(self):
        document, binaries = self.material_zlib_fixture()
        for subject in document['subjects']:
            subject.pop('version', None)
        context = self.load(document)
        binary = binaries['amd64']
        inventory = context['subjects'][('amd64', gate.sha(binary))]['inventory']
        gate.coverage_subject(context, binary, 'amd64', inventory, self.binding('amd64'), version='22.23.6')

    def test_the_fixture_gives_every_subject_its_own_executable_hash(self):
        document, binaries = self.material_zlib_fixture()
        hashes = [(s['architecture'], s['node_sha256']) for s in document['subjects']]
        self.assertEqual(len(hashes), len(set(hashes)))
        self.assertEqual(set(binaries), {'amd64', 'arm64'})

    def test_a_closure_finding_never_stands_for_the_zlib_function_proof(self):
        """Codex A, 7355063084, P2 (Kiro, 7355139749, P3 (1)): the executable has the known uncorrected zlib functions and
        the D41 closure says zlib AFFECTED by CVE-2026-27171. The closure's finding has the same id, but it is not the
        proof bound to these function bodies: without the function proof the subject is refused; with it, REJECT."""
        for case in ('the closure finding only', 'the closure and the function proof'):
            with self.subTest(case=case):
                document, binaries = self.material_zlib_fixture()
                firsts = {(a, gate.sha(b)) for a, b in binaries.items()}
                rows = {}
                for subject in document['subjects']:
                    if (subject['architecture'], subject['node_sha256']) in firsts:
                        zlib = next(c for c in subject['components'] if c['name'] == 'zlib')
                        rows[zlib['version']] = closure_row('zlib', zlib['version'], 'AFFECTED', [('CVE-2026-27171', 'AFFECTED')])
                self.assertEqual(len(rows), 1)
                digest = put_closure(self.folder, json.dumps(closure_proposal('nodejs22', '22.23.5', list(rows.values()))).encode())
                for subject in document['subjects']:
                    if (subject['architecture'], subject['node_sha256']) in firsts:
                        subject['version'] = '22.23.5'
                        zlib = next(c for c in subject['components'] if c['name'] == 'zlib')
                        zlib['proof'] = {'kind': 'd41_closure_v1', 'evidence_sha256': digest, 'unit': 'nodejs22'}
                        if case == 'the closure finding only':
                            zlib['advisories'] = []
                context = self.load(document)
                for arch in ('amd64', 'arm64'):
                    run = lambda: gate.coverage_subject(context, binaries[arch], arch,
                                                        context['subjects'][(arch, gate.sha(binaries[arch]))]['inventory'], self.binding(arch))
                    if case == 'the closure finding only':
                        with self.assertRaisesRegex(ValueError, 'omitiu a prova por função'):
                            run()
                    else:
                        outcome = run()
                        self.assertEqual(outcome['policy']['result'], 'REJECT')
                        self.assertEqual([f['id'] for f in outcome['manual_findings']].count('CVE-2026-27171'), 1)

    def test_omitting_advisory_or_replacing_zlib_proof_cannot_hide_known_affected_functions(self):
        for change in ('omit-advisory', 'replace-proof', 'alter-function-body'):
            with self.subTest(fraud=change):
                document, binaries = self.material_zlib_fixture()
                for subject in document['subjects']:
                    component = next(c for c in subject['components'] if c['name'] == 'zlib')
                    if change == 'omit-advisory': component['advisories'] = []
                    elif change == 'replace-proof':
                        component['advisories'] = []
                        component['proof'] = {'kind': 'unimplemented-clearance-claim', 'approved': True}
                    else:
                        fact = next(a['proof'] for a in component['advisories'] if a['id'] == 'CVE-2026-27171')['functions'][0]
                        forged = b'forged function body'
                        fact.update(body_b64=base64.b64encode(forged).decode(), body_sha256=gate.sha(forged), size=len(forged))
                context = self.load(document)
                for arch in ('amd64', 'arm64'):
                    with self.assertRaises(ValueError):
                        gate.coverage_subject(context, binaries[arch], arch, context['subjects'][(arch, gate.sha(binaries[arch]))]['inventory'], self.binding(arch))

    def test_revision_verification_and_parser_use_the_same_captured_bytes(self):
        repository = self.folder / 'snapshot-git'
        repository.mkdir()
        def git(*args):
            return subprocess.check_output(['git', '-C', str(repository), '-c', 'user.name=coverage-fixture',
                                            '-c', 'user.email=fixture@invalid', '-c', 'commit.gpgsign=false',
                                            '-c', 'core.hooksPath=/dev/null', *args], text=True).strip()
        git('init', '-q')
        path = repository / 'pipeline/release/nodejs22/coverage/assessment.json'
        path.parent.mkdir(parents=True)
        original = json.dumps(self.document).encode()
        path.write_bytes(original)
        git('add', 'pipeline/release/nodejs22/coverage/assessment.json')
        git('commit', '-q', '-m', 'test: capture immutable fixture bytes')
        revision = git('rev-parse', 'HEAD')
        verifier = gate.verify_coverage_revision
        forged = json.dumps({**self.document, 'approved': True, 'result': 'SATISFIED'}).encode()
        def verified_then_replaced(input_path, input_revision, content=None):
            self.assertEqual(content, original)
            verifier(input_path, input_revision, content)
            input_path.write_bytes(forged)
        bodies = {s['url']: base64.b64decode(s['content_b64']) for s in self.document['sources']}
        with patch.object(gate, 'HERE', repository / 'pipeline/scripts'), \
                patch.object(gate, 'verify_coverage_revision', side_effect=verified_then_replaced), \
                patch.object(gate, 'fetch_coverage_source', side_effect=lambda url: bodies[url]):
            context = gate.load_coverage(path, revision)
        self.assertEqual(path.read_bytes(), forged)
        self.assertEqual(context['raw'], original)
        self.assertEqual(context['sha256'], gate.sha(original))
        self.assertEqual(context['document'], self.document)
        self.assertNotIn('approved', context['document'])


class ReleaseFromTheRecipeTests(unittest.TestCase):
    """Reservation 7182661425: the release the gate checks is the one the recipe names, never a literal version."""
    RECIPE = ROOT / 'pipeline/melange/image-base-nodejs-22.yaml'
    # The live version comes from the recipe of the checkout, so a legitimate update of the version does not break
    # these tests; the version after it is the one a simulated update moves to.
    LIVE = re.search(r'^  version: "([0-9.]+)"', RECIPE.read_text(encoding='utf-8'), re.M).group(1)
    NEXT = '.'.join(LIVE.split('.')[:2] + [str(int(LIVE.split('.')[2]) + 1)])

    def tree(self, tmp, version=None, folders=None, pins_version=None, recipe=None):
        """A copy of the layout: ``melange/`` recipe, ``release/nodejs22/v<version>/PINS`` for each folder."""
        tmp = Path(tmp)
        (tmp / 'scripts').mkdir(exist_ok=True)
        (tmp / 'melange').mkdir(exist_ok=True)
        version = version or self.NEXT
        folders = folders if folders is not None else (self.LIVE, self.NEXT)
        text = self.RECIPE.read_text(encoding='utf-8')
        if recipe is None:
            recipe = text.replace(f'  version: "{self.LIVE}"', f'  version: "{version}"', 1)
        (tmp / 'melange/image-base-nodejs-22.yaml').write_text(recipe, encoding='utf-8')
        real_pins = (gate.RELEASE / f'v{self.LIVE}/PINS').read_text(encoding='utf-8')
        for folder in folders:
            target = tmp / 'release/nodejs22' / f'v{folder}'
            target.mkdir(parents=True)
            (target / 'PINS').write_text(real_pins.replace(self.LIVE, pins_version or folder), encoding='utf-8')
        return tmp

    def select(self, root):
        return gate.selected_release(root / 'melange/image-base-nodejs-22.yaml', root / 'release/nodejs22')

    def test_the_real_recipe_selects_its_real_release(self):
        selected, version = gate.selected_release(self.RECIPE, gate.RELEASE)
        self.assertEqual((selected, version), (gate.RELEASE / f'v{self.LIVE}', self.LIVE))

    def test_a_legitimate_update_selects_the_folder_of_the_new_version(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.tree(tmp)
            selected, version = self.select(root)
            self.assertEqual((selected, version), (root / f'release/nodejs22/v{self.NEXT}', self.NEXT))
            self.assertEqual(gate.pins(selected)[0], self.NEXT)
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(self.select(self.tree(tmp, version=self.LIVE))[1], self.LIVE)

    def test_an_absent_or_linked_folder_fails_closed_with_the_reason(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.tree(tmp, folders=(self.LIVE,))
            with self.assertRaises(ValueError) as caught:
                self.select(root)
            self.assertIn(f'v{self.NEXT}', str(caught.exception))
            self.assertIn('não existe', str(caught.exception))
            elsewhere = root / 'elsewhere'
            elsewhere.mkdir()
            (elsewhere / 'PINS').write_text((root / f'release/nodejs22/v{self.LIVE}/PINS').read_text().replace(self.LIVE, self.NEXT))
            (root / f'release/nodejs22/v{self.NEXT}').symlink_to(elsewhere)
            with self.assertRaises(ValueError) as linked:
                self.select(root)
            self.assertIn('link', str(linked.exception))

    def test_a_folder_whose_pins_name_another_version_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.tree(tmp, folders=(self.NEXT,), pins_version=self.LIVE)
            with self.assertRaises(ValueError) as caught:
                self.select(root)
            self.assertIn('PINS', str(caught.exception))

    def test_a_recipe_without_one_plain_package_version_fails_closed(self):
        text = self.RECIPE.read_text(encoding='utf-8')
        plain = f'  version: "{self.LIVE}"\n'
        cases = {
            'no version': text.replace(plain, '', 1),
            'two versions': text.replace(plain, plain + f'  version: "{self.NEXT}"\n', 1),
            'version in a nested key only': text.replace(plain, '', 1).replace('pipeline:', f'pipeline:\n    version: "{self.LIVE}"', 1),
            'a version that is not a version': text.replace(f'"{self.LIVE}"', '"latest"', 1),
            'a path in the version': text.replace(f'"{self.LIVE}"', f'"../{self.LIVE}"', 1),
        }
        for label, recipe in cases.items():
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                with self.assertRaises(ValueError):
                    self.select(self.tree(tmp, recipe=recipe))

    def test_the_reader_of_the_recipe_version(self):
        text = self.RECIPE.read_text(encoding='utf-8')
        plain = f'  version: "{self.LIVE}"\n'
        accepted = {
            'unquoted': plain.replace('"', ''),
            'a trailing comment': plain.rstrip('\n') + '  # the version\n',
        }
        for label, line in accepted.items():
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                root = self.tree(tmp, recipe=text.replace(plain, line, 1))
                self.assertEqual(self.select(root)[1], self.LIVE)
        refused = {
            'a version of another top-level key only': text.replace(plain, '', 1).replace('package:', 'other:\n  version: "1.2.3"\npackage:', 1),
            'a version of a key after the package': text.replace(plain, '', 1).rstrip('\n') + '\nother:\n  version: "' + self.LIVE + '"\n',
            'a tab before the key': text.replace(plain, plain.replace('  ', '\t', 1), 1),
            'a version under the package indented deeper': text.replace(plain, '  x:\n    version: "' + self.LIVE + '"\n', 1),
            'a four-part version': text.replace(f'"{self.LIVE}"', f'"{self.LIVE}.1"', 1),
        }
        for label, recipe in refused.items():
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                with self.assertRaises(ValueError):
                    self.select(self.tree(tmp, recipe=recipe))

    def test_the_whole_update_recipe_folder_pins_and_a_subject_labelled_with_the_old_version(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.tree(tmp)
            code, calls, decision = self.run_main(root)
            self.assertEqual((code, decision['result']), (0, 'PASS_BUILD'), decision)
            selected, version = self.select(root)
            self.assertEqual((selected.name, version), (f'v{self.NEXT}', self.NEXT))
        binary = b'fixture executable'
        subject = {'version': self.LIVE, 'inventory': {}, 'components': []}
        context = {'subjects': {('arm64', gate.sha(binary)): subject}}
        with self.assertRaises(ValueError) as caught:
            gate.coverage_subject(context, binary, 'arm64', {}, {}, version=self.NEXT)
        self.assertIn('rótulo', str(caught.exception))

    def run_main(self, root, operation='build'):
        calls = []
        members, out = root / 'members', root / 'reports'
        members.write_text('nodejs22\nnodejs22-dev\n')
        with patch.object(gate, 'HERE', root / 'scripts'), patch.object(gate, 'RELEASE', root / 'release/nodejs22'), \
                patch.object(gate, 'run', side_effect=lambda args, *_a, **_k: calls.append([str(x) for x in args]) or b''), \
                patch.dict('os.environ', {'MELANGE_IMAGE': 'melange:test'}), \
                patch.object(sys, 'argv', ['node_gate.py', operation, '--members', str(members), '--reports', str(out)]), \
                patch('sys.stdout', new=io.StringIO()):
            code = gate.main()
        return code, calls, json.loads((out / 'decision.json').read_text())

    def test_the_build_checks_the_signature_and_the_pins_of_the_version_of_the_recipe(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.tree(tmp)
            code, calls, decision = self.run_main(root)
            self.assertEqual((code, decision['result']), (0, 'PASS_BUILD'), decision)
            release = str(root / 'release/nodejs22')
            self.assertEqual(calls[0][1:3], [release + '/verify-release.sh', release + f'/v{self.NEXT}'])
            self.assertEqual(calls[1][1:4], [release + '/check-recipe-pins.sh', str(root / 'melange/image-base-nodejs-22.yaml'),
                                             release + f'/v{self.NEXT}'])
            self.assertFalse(any(f'v{self.LIVE}' in part for call in calls for part in call))

    def test_the_build_fails_closed_before_any_check_when_the_folder_is_absent(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.tree(tmp, folders=(self.LIVE,))
            code, calls, decision = self.run_main(root)
            self.assertEqual((code, decision['result'], calls), (1, 'INDETERMINATE', []))
            self.assertIn('não existe', decision['reason'])



# --- D41 inventory of a new candidate (#217, slice (b)): medir and inventario, no Docker, no network -------------

def raw_elf(machine, tag):
    return b'\x7fELF' + bytes([2, 1, 1, 0]) + bytes(8) + struct.pack('<HHI', 2, machine, 1) + bytes(40) + tag


def xz_tar(members):
    """(path, kind, data, mode) members: file, dir or symlink."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w:xz') as archive:
        for name, kind, data, mode in members:
            info = tarfile.TarInfo(name)
            info.mtime, info.mode = 1_700_000_000, mode
            if kind == 'file':
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
            else:
                info.type = tarfile.DIRTYPE if kind == 'dir' else tarfile.SYMTYPE
                info.linkname = data.decode() if kind == 'symlink' else ''
                archive.addfile(info)
    return buf.getvalue()


def node_tarball(version, arch, binary):
    top = f'node-v{version}-linux-{gate.PLATFORMS[arch]}'
    return xz_tar([(top, 'dir', b'', 0o755), (f'{top}/bin', 'dir', b'', 0o755), (f'{top}/bin/node', 'file', binary, 0o755)])


def source_tarball(version, deps):
    """deps: component -> {relative path: content}."""
    top = f'node-v{version}'
    members = [(top, 'dir', b'', 0o755), (f'{top}/deps', 'dir', b'', 0o755)]
    for component, files in deps.items():
        members.append((f'{top}/deps/{component}', 'dir', b'', 0o755))
        members += [(f'{top}/deps/{component}/{path}', 'file', data, 0o644) for path, data in files.items()]
    return xz_tar(members)


def pins_text(version, tarballs, binaries):
    lines = [f'version {version}', 'signer 0000000000000000000000000000000000000000']
    lines += [f'tarball {name} {gate.sha(data)}' for name, data in tarballs.items()]
    lines += [f'binary {gate.ARCHES[arch]} {gate.sha(data)}' for arch, data in binaries.items()]
    return '\n'.join(lines) + '\n'


DEPS = {'zlib': {'zlib.h': b'#define ZLIB_VERSION "1.3.2"\n'}, 'uv': {'uv.h': b'#define UV 1\n'},
        'v8': {'v8.h': b'// v8\n', 'third_party/simdutf/simdutf.h': b'// simdutf\n'}}
INVENTORY = {'uv': '1.52.1', 'v8': '13.6.233.17-node.63', 'zlib': '1.3.2', 'simdutf': '6.4.0'}
VERSIONS = {**INVENTORY, 'node': None, 'modules': '137', 'napi': '10', 'nghttp3': '', 'ngtcp2': ''}


class RawMeasurementTests(unittest.TestCase):
    """medir: every tarball and bin/node checked against the PINS before any container; the container without network,
    read-only, without capabilities; empty values of process.versions kept as empty_keys."""

    VERSION = '24.90.2'

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.binaries = {a: raw_elf(gate.ELF_MACHINES[a], a.encode()) for a in gate.ARCHES}
        self.tarballs = {a: node_tarball(self.VERSION, a, self.binaries[a]) for a in gate.ARCHES}
        names = {a: f'node-v{self.VERSION}-linux-{gate.PLATFORMS[a]}.tar.xz' for a in gate.ARCHES}
        self.pins = self.dir / 'PINS'
        self.pins.write_text(pins_text(self.VERSION, {names[a]: self.tarballs[a] for a in gate.ARCHES}, self.binaries))
        self.paths = {}
        for arch, data in self.tarballs.items():
            self.paths[arch] = self.dir / f'{arch}.tar.xz'
            self.paths[arch].write_bytes(data)
        self.calls = []

    def index(self, **entries):
        """The answer of `docker manifest inspect RAW_RUNTIME`: the linux entries of the pinned index (or others)."""
        digests = {arch: gate.RAW_RUNTIME_PLATFORMS[arch].split('@', 1)[1] for arch in gate.ARCHES}
        digests.update(entries)
        manifests = [{'digest': d, 'platform': {'os': 'linux', 'architecture': arch, **({'variant': 'v8'} if arch == 'arm64' else {})}}
                     for arch, digest in digests.items() for d in ([digest] if isinstance(digest, str) else digest)]
        manifests.append({'digest': 'sha256:' + 'e' * 64, 'platform': {'os': 'unknown', 'architecture': 'unknown'}})
        return json.dumps({'schemaVersion': 2, 'manifests': manifests}).encode()

    def fake_run(self, versions=None, machines=None, failing=None, index=None, transient=(), **change):
        """The docker of a host: ``manifest inspect`` answers the index, ``pull`` nothing, ``uname -m`` the machine of
        the platform (or ``machines``), the measurement the process; ``failing`` names the call that always exits
        non-zero, ``transient`` the calls whose first try exits non-zero."""
        tried = set()
        def fails(kind, name):
            if failing == kind or (kind in transient and kind not in tried):
                tried.add(kind)
                raise ValueError(f'{name}: exit 1; veja stdout/stderr')
        def run(argv, out, name, env=None, timeout=600):
            argv = [str(a) for a in argv]
            self.calls.append(argv)
            if argv[1] == 'manifest':
                fails('index', name)
                return self.index() if index is None else index
            arch = argv[argv.index('--platform') + 1].split('/')[1]
            if argv[1] == 'pull':
                fails('pull', name)
                return b''
            if argv[argv.index('--entrypoint') + 1] == '/usr/bin/uname':
                fails('platform', name)
                return ((machines or {}).get(arch, gate.ARCHES[arch]) + '\n').encode()
            mount = argv[argv.index('-v') + 1].split(':')[0]
            node = Path(mount) / 'node'
            measured = {'version': self.VERSION, 'arch': gate.PROCESS_ARCH[arch], 'path': gate.RAW_MOUNT + '/node',
                        'sha256': gate.sha(node.read_bytes()),
                        'versions': {**{k: v for k, v in VERSIONS.items() if v is not None}, 'node': self.VERSION}
                        if versions is None else versions}
            measured.update(change)
            return json.dumps(measured).encode()
        return patch.object(gate, 'run', side_effect=run)

    def medir(self, out_name='out', **kwargs):
        return gate.medir('nodejs24', self.pins, self.paths, self.dir / out_name, **kwargs)

    def measurements(self):
        return [argv for argv in self.calls if argv[1] == 'run' and argv[argv.index('--entrypoint') + 1] != '/usr/bin/uname']

    def test_the_container_has_no_network_no_writes_and_no_capabilities(self):
        with self.fake_run():
            doc = self.medir()
        self.assertEqual(len(self.measurements()), 2)
        for arch, argv in zip(sorted(gate.ARCHES), self.measurements()):
            for flags in (['--network', 'none'], ['--read-only'], ['--cap-drop', 'ALL'],
                          ['--security-opt', 'no-new-privileges'], ['--pull=never'],
                          ['--entrypoint', gate.RAW_MOUNT + '/node']):
                self.assertTrue(any(argv[i:i + len(flags)] == flags for i in range(len(argv))), (flags, argv))
            self.assertTrue(argv[argv.index('-v') + 1].endswith(':' + gate.RAW_MOUNT + ':ro'))
            self.assertEqual(argv[-3:], [gate.RAW_RUNTIME_PLATFORMS[arch], '-e', gate.PROCESS_PROBE])
        self.assertEqual([s['node_sha256'] for s in doc['subjects']], [gate.sha(self.binaries[a]) for a in sorted(gate.ARCHES)])
        self.assertEqual(doc['subjects'][0]['inventory'], dict(sorted(INVENTORY.items())))
        self.assertEqual(doc['subjects'][0]['empty_keys'], ['nghttp3', 'ngtcp2'])  # kept, never dropped in silence
        self.assertEqual(doc['pins_sha256'], gate.sha(self.pins.read_bytes()))
        self.assertEqual(doc['runtime_image'], gate.RAW_RUNTIME)  # the measurement names the index, as before
        self.assertEqual(json.loads((self.dir / 'out' / 'medicao.json').read_text()), doc)
        self.assertFalse(any((self.dir / 'out').rglob('node')))  # the measured copies are not kept

    def test_every_check_runs_before_any_container(self):
        other = node_tarball(self.VERSION, 'arm64', raw_elf(183, b'other'))
        self.paths['arm64'].write_bytes(other)
        with self.fake_run(), self.assertRaisesRegex(ValueError, 'o tarball não é o do PINS'):
            self.medir()
        self.assertEqual(self.calls, [])
        # The tarball the PINS names, but a PINS whose arm64 binary is another: refused before any container too.
        pins = self.pins.read_text().replace(gate.sha(self.binaries['arm64']), gate.sha(b'another binary'))
        self.pins.write_text(pins.replace(gate.sha(self.tarballs['arm64']), gate.sha(other)))
        with self.fake_run(), self.assertRaisesRegex(ValueError, 'arm64: bin/node não é o do PINS'):
            self.medir('out-binary')
        self.assertEqual(self.calls, [])
        self.pins.write_text(pins_text(self.VERSION, {f'node-v{self.VERSION}-linux-{gate.PLATFORMS[a]}.tar.xz': self.tarballs[a]
                                                       for a in gate.ARCHES}, self.binaries))
        self.paths['arm64'].write_bytes(self.tarballs['arm64'])
        link = self.dir / 'link.tar.xz'
        link.symlink_to(self.paths['amd64'])
        with self.fake_run(), self.assertRaises(OSError):
            gate.medir('nodejs24', self.pins, {**self.paths, 'amd64': link}, self.dir / 'out-link')
        self.assertEqual(self.calls, [])
        with self.fake_run(), self.assertRaisesRegex(ValueError, 'não é da linha 22'):
            gate.medir('nodejs22', self.pins, self.paths, self.dir / 'out-line')
        self.assertEqual(self.calls, [])

    def test_each_platform_is_bound_to_the_index_pulled_by_its_digest_and_proven_before_its_measurement(self):
        """#218/7402381068: on a fresh runner the image was absent and --pull=never ended the capture (exit 125). The
        classic store of the hosted runner refuses a second platform under one index reference, so each platform is
        pulled and run by its own manifest digest, the index's entry for it."""
        with self.fake_run():
            self.medir()
        expected = []
        for arch in sorted(gate.ARCHES):
            platform = gate.RAW_RUNTIME_PLATFORMS[arch]
            expected += [['docker', 'manifest', 'inspect', gate.RAW_RUNTIME],
                         ['docker', 'pull', '--platform', 'linux/' + arch, platform],
                         ['docker', 'run', '--rm', '--pull=never', '--platform', 'linux/' + arch, '--network', 'none',
                          '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
                          '--entrypoint', '/usr/bin/uname', platform, '-m'],
                         'measurement linux/' + arch]
        seen = [argv if argv[1] in ('manifest', 'pull') or '/usr/bin/uname' in argv
                else 'measurement ' + argv[argv.index('--platform') + 1] for argv in self.calls]
        self.assertEqual(seen, expected)

    def test_the_pinned_digests_are_the_platform_manifests_of_the_pinned_index(self):
        """Read with `docker buildx imagetools inspect --raw` on 04/12 (the raw bytes hash to the index digest)."""
        self.assertEqual(gate.RAW_RUNTIME, 'docker.io/library/python@sha256:cc8e02af50fcaf0944fd02158cd77abce78eb4b41ac0217a8434bbc475225e09')
        self.assertEqual(gate.RAW_RUNTIME_PLATFORMS, {
            'amd64': 'docker.io/library/python@sha256:407a8b2eb662a33acd1b0fc0363920e8446d8e647393177f137e0d5b6980565f',
            'arm64': 'docker.io/library/python@sha256:24415ce15cd18c745db52243a58af81f7d03637dbe35804d74699f7e65b77fdc'})

    def test_a_digest_that_is_not_the_index_entry_of_its_platform_is_refused_before_any_pull(self):
        other = 'sha256:' + 'b' * 64
        for label, answer in (('another arm64', self.index(arm64=other)),
                              ('two arm64', self.index(arm64=[gate.RAW_RUNTIME_PLATFORMS['arm64'].split('@')[1], other])),
                              ('no arm64', self.index(arm64=[])),
                              ('the amd64 digest as arm64', self.index(arm64=gate.RAW_RUNTIME_PLATFORMS['amd64'].split('@')[1]))):
            self.calls.clear()
            with self.subTest(label), self.fake_run(index=answer), \
                    self.assertRaisesRegex(ValueError, 'arm64: o digest da plataforma não é a entrada linux/arm64 do índice fixado'):
                self.medir('out-' + label.replace(' ', '-'))
            self.assertEqual([a[a.index('--platform') + 1] for a in self.calls if a[1] == 'pull'], ['linux/amd64'])
            self.assertEqual([a[a.index('--platform') + 1] for a in self.measurements()], ['linux/amd64'])
        for number, answer in enumerate((b'not json', b'{"manifests": [{"digest": "x"}]}', b'[]')):
            self.calls.clear()
            with self.subTest(answer=answer), self.fake_run(index=answer), \
                    self.assertRaisesRegex(ValueError, 'o índice da imagem de execução não é legível'):
                self.medir(f'out-illegible-{number}')
            self.assertEqual(self.measurements(), [])

    def test_a_runtime_of_another_platform_is_refused_before_the_binary_is_mounted(self):
        with self.fake_run(machines={'arm64': 'x86_64'}), \
                self.assertRaisesRegex(ValueError, 'arm64: a imagem de execução não é da plataforma linux/arm64'):
            self.medir()
        self.assertEqual([a[a.index('--platform') + 1] for a in self.measurements()], ['linux/amd64'])
        self.assertFalse((self.dir / 'out' / 'arm64' / 'bin').exists())
        # a read of the registry is tried twice, then refused; the container that proves the platform, once
        for failing, verb, tries in (('index', 'manifest', 2), ('pull', 'pull', 2), ('platform', 'run', 1)):
            self.calls.clear()
            with self.subTest(failing=failing), self.fake_run(failing=failing), \
                    self.assertRaisesRegex(ValueError, 'runtime-' + failing + ('-retry' if tries == 2 else '') + ': exit'):
                self.medir('out-' + failing)
            self.assertEqual(self.measurements(), [])
            self.assertEqual(len([a for a in self.calls if a[1] == verb]), tries)

    def test_a_transient_failure_of_a_registry_read_is_tried_once_more_and_never_a_container(self):
        for kind, verb in (('index', 'manifest'), ('pull', 'pull')):
            self.calls.clear()
            with self.subTest(kind=kind), self.fake_run(transient={kind}):
                doc = self.medir('out-transient-' + kind)
            self.assertEqual(len(doc['subjects']), 2)
            self.assertEqual(len([a for a in self.calls if a[1] == verb]), 3)  # one retry, then one call for arm64
        self.calls.clear()
        with self.fake_run(transient={'platform'}), self.assertRaisesRegex(ValueError, 'runtime-platform: exit'):
            self.medir('out-transient-platform')
        self.assertEqual(len([a for a in self.calls if '/usr/bin/uname' in a]), 1)

    def test_a_runtime_named_by_tag_is_refused_before_any_container(self):
        cases = [('RAW_RUNTIME', 'docker.io/library/python:3.15-trixie'), ('RAW_RUNTIME', 'python@sha256:' + 'a' * 64),
                 ('RAW_RUNTIME', 'docker.io/library/python@sha256:' + 'A' * 64),
                 ('RAW_RUNTIME_PLATFORMS', {**gate.RAW_RUNTIME_PLATFORMS, 'amd64': 'docker.io/library/python:3.15-trixie'}),
                 ('RAW_RUNTIME_PLATFORMS', {'arm64': gate.RAW_RUNTIME_PLATFORMS['arm64']})]
        for number, (name, value) in enumerate(cases):
            self.calls.clear()
            with self.subTest(name=name, value=value), patch.object(gate, name, value), self.fake_run(), \
                    self.assertRaisesRegex(ValueError, 'não está fixada por digest'):
                self.medir(f'out-tag-{number}')
            self.assertEqual(self.calls, [])

    def test_a_process_that_is_not_the_pinned_binary_is_refused(self):
        with self.fake_run(sha256='0' * 64), self.assertRaisesRegex(ValueError, 'diverge do executável fixado'):
            self.medir()
        with self.fake_run(versions={'node': '24.90.1'}), self.assertRaisesRegex(ValueError, 'process.versions'):
            self.medir('out-2')


class InventoryProposalTests(unittest.TestCase):
    """inventario: the candidate against the approved assessment of the checkout the script runs from, component by
    component, with the digests of deps/<component> of the two signed source tarballs; a proposal, never approval."""

    APPROVED, CANDIDATE = '24.90.1', '24.90.2'

    def setUp(self):
        tmp, out = tempfile.TemporaryDirectory(), tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(out.cleanup)
        self.root, self.outside = Path(tmp.name), Path(out.name)
        self.release = self.root / 'pipeline/release/nodejs24'
        (self.root / 'pipeline/scripts').mkdir(parents=True)
        self.producer = importlib.util.module_from_spec(importlib.util.spec_from_file_location(
            'release_evidence_for_tests', ROOT / 'pipeline/recipe_generator/release_evidence.py'))
        self.producer.__spec__.loader.exec_module(self.producer)
        patches = [patch.object(gate, 'HERE', self.root / 'pipeline/scripts'),
                   patch.object(gate, 'producer', return_value=self.producer)]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.approved_binaries = {a: raw_elf(gate.ELF_MACHINES[a], b'approved ' + a.encode()) for a in gate.ARCHES}
        self.approved_source = source_tarball(self.APPROVED, DEPS)
        self.write_release(self.APPROVED, self.approved_binaries, self.approved_source, self.release)
        self.assessment = {'schema_version': 1, 'scope': 'official-node-embedded', 'review_basis': [], 'sources': [
            {'id': 's1', 'url': 'https://example.invalid/s1', 'bytes': 0, 'sha256': '0' * 64, 'git_blob_sha': None,
             'content_b64': None}], 'subjects': [self.subject(a, gate.sha(self.approved_binaries[a])) for a in sorted(gate.ARCHES)]}
        (self.release / 'coverage').mkdir()
        (self.release / 'coverage/assessment.json').write_text(json.dumps(self.assessment, indent=2))

    def subject(self, arch, node_sha, inventory=INVENTORY, kind='unresolved_v1'):
        def proof(name):
            if kind == 'unresolved_v1' or name != 'zlib':
                return {'kind': 'unresolved_v1', 'reason': 'fixture', 'source_ids': ['s1']}
            return {'kind': kind, 'source_ids': [], 'functions': []}
        return {'architecture': arch, 'elf_machine': gate.ELF_MACHINES[arch], 'node_sha256': node_sha,
                'inventory': dict(inventory),
                'components': [{'name': n, 'version': v, 'proof': proof(n), 'advisories': [], 'unresolved_source_ids': []}
                               for n, v in sorted(inventory.items())]}

    def write_release(self, version, binaries, source, directory):
        target = directory / f'v{version}'
        target.mkdir(parents=True)
        tarballs = {f'node-v{version}-linux-{gate.PLATFORMS[a]}.tar.xz': node_tarball(version, a, binaries[a]) for a in gate.ARCHES}
        (target / 'PINS').write_text(pins_text(version, tarballs, binaries))
        manifest = {**{n: gate.sha(d) for n, d in tarballs.items()}, f'node-v{version}.tar.xz': gate.sha(source)}
        (target / 'SHASUMS256.txt').write_text(''.join(f'{h}  {n}\n' for n, h in sorted(manifest.items())))
        return tarballs

    def candidate(self, version=None, inventory=INVENTORY, deps=DEPS, empty=('nghttp3', 'ngtcp2'), binaries=None, same=False):
        """The candidate's producer output, measurement and source tarball, written outside the checkout."""
        version = version or self.CANDIDATE
        binaries = binaries or ({a: self.approved_binaries[a] for a in gate.ARCHES} if same else
                                {a: raw_elf(gate.ELF_MACHINES[a], b'candidate ' + a.encode()) for a in gate.ARCHES})
        source = source_tarball(version, deps)
        produced = self.outside / f'produced-{len(list(self.outside.iterdir()))}'
        tarballs = self.write_release(version, binaries, source, produced)
        (produced / 'coverage').mkdir()
        (produced / 'coverage/assessment.json').write_text('{"forged": "never read"}')
        pins = (produced / f'v{version}' / 'PINS').read_bytes()
        measurement = {'schema': gate.MEASUREMENT_SCHEMA, 'unit': 'nodejs24', 'version': version,
                       'pins_sha256': gate.sha(pins), 'runtime_image': gate.RAW_RUNTIME, 'subjects': [
                           {'architecture': a, 'elf_machine': gate.ELF_MACHINES[a], 'node_sha256': gate.sha(binaries[a]),
                            'tarball': f'node-v{version}-linux-{gate.PLATFORMS[a]}.tar.xz',
                            'tarball_sha256': gate.sha(tarballs[f'node-v{version}-linux-{gate.PLATFORMS[a]}.tar.xz']),
                            'versions': {}, 'inventory': dict(sorted(inventory.items())), 'empty_keys': list(empty)}
                           for a in sorted(gate.ARCHES)]}
        (produced / 'medicao.json').write_text(json.dumps(measurement))
        (produced / 'source.tar.xz').write_bytes(source)
        approved_source = self.outside / 'approved-source.tar.xz'
        approved_source.write_bytes(self.approved_source)
        return produced

    def run_inventory(self, produced, out='proposal', **paths):
        args = {'medicao_path': produced / 'medicao.json', 'produced': produced, 'fonte': produced / 'source.tar.xz',
                'fonte_aprovada': self.outside / 'approved-source.tar.xz', 'out': self.outside / out, **paths}
        return gate.inventario('nodejs24', args['medicao_path'], args['produced'], args['fonte'], args['fonte_aprovada'], args['out'])

    def states(self, proposal):
        return {c['name']: c['state'] for c in proposal['components']}

    def test_an_inheritable_candidate_gets_rebound_subjects_and_no_approval(self):
        produced = self.candidate()
        proposal = self.run_inventory(produced)
        self.assertEqual(proposal['result'], 'INHERITABLE')
        self.assertEqual(set(self.states(proposal).values()), {'INHERITED'})
        self.assertEqual(proposal['approval'], 'none')  # a constant, never free text a consumer could write
        self.assertEqual(proposal['approved']['assessment_sha256'],
                         gate.sha((self.release / 'coverage/assessment.json').read_bytes()))  # never the candidate's
        self.assertEqual(proposal['candidate']['empty_keys'], ['nghttp3', 'ngtcp2'])
        proposed = json.loads((self.outside / 'proposal/assessment.proposto.json').read_bytes())
        self.assertEqual(proposal['proposed_assessment_sha256'],
                         gate.sha((self.outside / 'proposal/assessment.proposto.json').read_bytes()))
        self.assertEqual(proposed['subjects'][:2], self.assessment['subjects'])  # the approved subjects stay
        rebound = proposed['subjects'][2:]
        self.assertEqual([(s['architecture'], s['version']) for s in rebound], [('amd64', self.CANDIDATE), ('arm64', self.CANDIDATE)])
        self.assertEqual([s['node_sha256'] for s in rebound], [s['node_sha256'] for s in proposal['candidate']['subjects']])
        self.assertEqual([s['components'] for s in rebound], [s['components'] for s in self.assessment['subjects']])
        self.assertEqual(proposal['reproven_by_the_gate'], [])
        # The proposal is never in the repository: nothing new under the checkout.
        self.assertEqual(sorted(p.name for p in (self.release / 'coverage').iterdir()), ['assessment.json'])

    def test_the_rebound_subjects_carry_the_empty_keys_the_candidate_measured(self):
        # The gate cut of #31: the empty keys are the candidate's own, as measured, so the scan of its executable can
        # bind them (condition 1 of #31/7608638693); none measured, none listed.
        proposal = self.run_inventory(self.candidate(), out='with-empty')
        self.assertEqual(proposal['result'], 'INHERITABLE')
        rebound = json.loads((self.outside / 'with-empty/assessment.proposto.json').read_bytes())['subjects'][2:]
        self.assertEqual([s['empty_keys'] for s in rebound], [['nghttp3', 'ngtcp2'], ['nghttp3', 'ngtcp2']])
        proposal = self.run_inventory(self.candidate(empty=()), out='without-empty')
        rebound = json.loads((self.outside / 'without-empty/assessment.proposto.json').read_bytes())['subjects'][2:]
        self.assertEqual([('empty_keys' in s) for s in rebound], [False, False])

    def test_each_kind_of_difference_has_its_state(self):
        cases = {
            'VERSION_CHANGED': ({**INVENTORY, 'zlib': '1.3.3'}, DEPS, 'zlib'),
            'TREE_CHANGED': (INVENTORY, {**DEPS, 'uv': {'uv.h': b'#define UV 2\n'}}, 'uv'),
            'NEW': ({**INVENTORY, 'zstd': '1.5.7'}, DEPS, 'zstd'),
            'REMOVED': ({k: v for k, v in INVENTORY.items() if k != 'uv'}, DEPS, 'uv'),
            'NO_TREE': ({**INVENTORY, 'merve': '1.2.2'}, DEPS, 'merve'),
        }
        for state, (inventory, deps, name) in cases.items():
            with self.subTest(state=state):
                if state == 'NO_TREE':  # the same component on both sides, without a deps tree on either
                    approved = {**INVENTORY, 'merve': '1.2.2'}
                    self.assessment['subjects'] = [self.subject(a, gate.sha(self.approved_binaries[a]), approved) for a in sorted(gate.ARCHES)]
                    (self.release / 'coverage/assessment.json').write_text(json.dumps(self.assessment))
                proposal = self.run_inventory(self.candidate(inventory=inventory, deps=deps), out=f'p-{state}')
                self.assertEqual(self.states(proposal)[name], state)
                self.assertEqual(proposal['result'], 'DIFFERS')
                self.assertIsNone(proposal['proposed_assessment_sha256'])
                self.assertFalse((self.outside / f'p-{state}' / 'assessment.proposto.json').exists())

    def test_a_proposal_never_shares_a_directory_with_an_earlier_one(self):
        produced = self.candidate()
        first = self.run_inventory(produced, out='same')
        self.assertEqual(first['result'], 'INHERITABLE')
        before = {p.name: p.read_bytes() for p in (self.outside / 'same').iterdir()}
        self.assertEqual(set(before), {'proposta.json', 'assessment.proposto.json'})
        differs = self.candidate(inventory={**INVENTORY, 'uv': '1.53.0'})
        with self.assertRaisesRegex(ValueError, 'já existe'):
            self.run_inventory(differs, out='same')
        self.assertEqual({p.name: p.read_bytes() for p in (self.outside / 'same').iterdir()}, before)  # untouched
        fresh = self.run_inventory(differs, out='fresh')
        self.assertEqual(fresh['result'], 'DIFFERS')
        self.assertEqual({p.name for p in (self.outside / 'fresh').iterdir()}, {'proposta.json'})  # the whole set
        (self.outside / 'dangling').symlink_to(self.outside / 'nowhere')
        with self.assertRaisesRegex(ValueError, 'já existe'):
            self.run_inventory(differs, out='dangling')

    def test_a_destination_created_while_the_proposal_is_computed_is_refused(self):
        differs = self.candidate(inventory={**INVENTORY, 'uv': '1.53.0'})
        target = self.outside / 'raced'
        original = gate.coverage_json

        def plant_then_read(raw):  # runs after the first check: another writer creates the destination meanwhile
            if not target.exists():
                target.mkdir()
                (target / 'assessment.proposto.json').write_text('stale\n')
            return original(raw)

        with patch.object(gate, 'coverage_json', side_effect=plant_then_read):
            with self.assertRaises(FileExistsError):
                self.run_inventory(differs, out='raced')
        self.assertEqual({p.name for p in target.iterdir()}, {'assessment.proposto.json'})  # nothing joined it

    def test_a_tree_moved_to_another_directory_is_a_change(self):
        moved = {**{k: v for k, v in DEPS.items()}, 'simdutf': {'simdutf.h': b'// simdutf\n'}}
        proposal = self.run_inventory(self.candidate(deps=moved))
        self.assertEqual(self.states(proposal)['simdutf'], 'TREE_CHANGED')  # deps/simdutf here, deps/v8 approved
        self.assertEqual(self.states(proposal)['v8'], 'INHERITED')

    def test_the_same_release_is_recognised(self):
        proposal = self.run_inventory(self.candidate(version=self.APPROVED, same=True))
        self.assertEqual(proposal['result'], 'SAME_RELEASE')
        self.assertEqual(set(self.states(proposal).values()), {'INHERITED'})
        self.assertIsNone(proposal['proposed_assessment_sha256'])

    def test_every_input_is_bound_to_signed_or_trusted_bytes(self):
        produced = self.candidate()
        doc = json.loads((produced / 'medicao.json').read_text())
        doc['pins_sha256'] = '0' * 64
        (produced / 'medicao.json').write_text(json.dumps(doc))
        with self.assertRaisesRegex(ValueError, 'não é a do PINS produzido'):
            self.run_inventory(produced)
        produced = self.candidate()
        (produced / 'source.tar.xz').write_bytes(source_tarball(self.CANDIDATE, {**DEPS, 'uv': {'uv.h': b'x'}}))
        with self.assertRaisesRegex(ValueError, 'manifesto assinado produzido'):
            self.run_inventory(produced)
        produced = self.candidate()
        (self.outside / 'approved-source.tar.xz').write_bytes(source_tarball(self.APPROVED, {'zlib': {}}))
        with self.assertRaisesRegex(ValueError, 'manifesto assinado do checkout'):
            self.run_inventory(produced)
        produced = self.candidate()
        with self.assertRaisesRegex(ValueError, 'nunca é escrita no checkout'):
            self.run_inventory(produced, out=str(self.root / 'pipeline/release/nodejs24/coverage/proposal'))
        produced = self.candidate()
        doc = json.loads((produced / 'medicao.json').read_text())
        doc['subjects'][1]['inventory'] = {**INVENTORY, 'zlib': '1.3.3'}
        (produced / 'medicao.json').write_text(json.dumps(doc))
        with self.assertRaisesRegex(ValueError, 'difere entre as arquiteturas'):
            self.run_inventory(produced)

    def test_the_proposal_is_deterministic_for_the_same_inputs(self):
        produced = self.candidate()
        first, second = self.run_inventory(produced, out='first'), self.run_inventory(produced, out='second')
        self.assertEqual(first, second)
        for name in ('proposta.json', 'assessment.proposto.json'):
            self.assertEqual((self.outside / 'first' / name).read_bytes(), (self.outside / 'second' / name).read_bytes(), name)

    def test_names_and_values_outside_the_assessment_schema_are_refused(self):
        for inventory, empty in (({**INVENTORY, '../escape': '1'}, []), ({**INVENTORY, 'zlib': '1.3.2 /etc'}, []),
                                 (INVENTORY, ['Not_A_Key'])):
            with self.subTest(inventory=sorted(set(inventory) - set(INVENTORY)), empty=empty):
                produced = self.candidate(inventory=inventory, empty=empty)
                with self.assertRaisesRegex(ValueError, 'fora do esquema do assessment'):
                    self.run_inventory(produced)

    def test_a_proof_bound_to_one_executable_is_left_for_the_gate(self):
        self.assessment['subjects'] = [self.subject(a, gate.sha(self.approved_binaries[a]), kind='zlib_negative_length_signed_shift_v1')
                                       for a in sorted(gate.ARCHES)]
        (self.release / 'coverage/assessment.json').write_text(json.dumps(self.assessment))
        proposal = self.run_inventory(self.candidate())
        self.assertEqual(proposal['result'], 'INHERITABLE')
        self.assertEqual(proposal['reproven_by_the_gate'], ['zlib'])

    def test_the_proposed_assessment_never_passes_the_subject_limit(self):
        extra = [self.subject(a, f'{n:064x}') for n in range(3) for a in sorted(gate.ARCHES)]
        self.assessment['subjects'] += extra  # 8 subjects: two more would pass MAX_SUBJECTS
        (self.release / 'coverage/assessment.json').write_text(json.dumps(self.assessment))
        with self.assertRaisesRegex(ValueError, 'passaria de 8 sujeitos'):
            self.run_inventory(self.candidate())

    def test_the_cli_prints_one_line_and_exits_by_result(self):
        produced = self.candidate()
        argv = ['inventario', '--unit', 'nodejs24', '--medicao', str(produced / 'medicao.json'), '--produzido', str(produced),
                '--fonte', str(produced / 'source.tar.xz'), '--fonte-aprovada', str(self.outside / 'approved-source.tar.xz')]
        out = io.StringIO()
        with patch('sys.stdout', out):
            code = gate.raw_main(argv + ['--out', str(self.outside / 'cli')])
        self.assertEqual(code, 0)
        self.assertEqual(out.getvalue(), f'RESULT INHERITABLE candidate={self.CANDIDATE} approved={self.APPROVED} INHERITED=4 approval=none\n')
        changed = self.candidate(inventory={**INVENTORY, 'zlib': '1.3.3'})
        argv[argv.index('--medicao') + 1] = str(changed / 'medicao.json')
        argv[argv.index('--produzido') + 1] = str(changed)
        argv[argv.index('--fonte') + 1] = str(changed / 'source.tar.xz')
        out = io.StringIO()
        with patch('sys.stdout', out):
            code = gate.raw_main(argv + ['--out', str(self.outside / 'cli-2')])
        self.assertEqual((code, out.getvalue().split()[1]), (2, 'DIFFERS'))



def closure_row(name, version, state, advisories=()):
    return {'name': name, 'version': version, 'class': 'A', 'state': state, 'basis': 'fixture', 'advisories': [
        {'id': ident, 'decision': decision, 'basis': 'fixture ' + ident, 'identity': 'UPSTREAM'} for ident, decision in advisories]}


def put_closure(folder, raw):
    """The closure evidence as the gate reads it: <folder>/d41-closure/<sha256>.json; its digest."""
    digest = gate.sha(raw)
    (folder / gate.CLOSURE_DIR).mkdir(parents=True, exist_ok=True)
    (folder / gate.CLOSURE_DIR / f'{digest}.json').write_bytes(raw)
    return digest


def closure_proposal(unit, version, components):
    """A D41 closure proposal (d41_closure.py decidir --json) of one unit, in its schema."""
    return {'schema': gate.CLOSURE_SCHEMA, 'approval': 'none', 'algorithm': {'name': 'd41_closure', 'version': '1'},
            'policy': 'NODE_BUILD_ANY_VULNERABILITY', 'sources_manifest_sha256': 'c' * 64,
            'cvelist': {'tag': 'cve_fixture', 'ref_object': 'a' * 40, 'sha256': 'b' * 64, 'usable': True},
            'units': {unit: {'node_version': version, 'result': 'fixture', 'counts': {}, 'components': components}}}


class ClosureProofTests(unittest.TestCase):
    """d41_closure_v1: the state of a component comes from the D41 closure evidence next to the assessment, bound by its
    SHA-256 to the proof and to the unit, the release and the component of the subject; never from the assessment."""

    LABEL = '22.99.1'

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.folder = Path(self.temporary.name)
        self.document, self.binaries, _ = coverage_fixture()

    def prepare(self, rows=None, unit='nodejs22', version=None, label=LABEL, proof_unit=None, evidence=None, extra=None):
        closure = closure_proposal(unit, version or self.LABEL,
                                   [closure_row('ada', '2.9.2', 'COMPLETE')] if rows is None else rows)
        raw = json.dumps(closure).encode() if evidence is None else evidence
        put_closure(self.folder, raw)
        document = copy.deepcopy(self.document)
        for subject in document['subjects']:
            if label is None:
                subject.pop('version', None)
            else:
                subject['version'] = label
            component = subject['components'][0]
            component['proof'] = {'kind': 'd41_closure_v1', 'evidence_sha256': gate.sha(raw), 'unit': proof_unit or 'nodejs22',
                                  **(extra or {})}
            component['advisories'] = []
        return document

    def load(self, document, revision=None):
        path = self.folder / 'assessment.json'
        path.write_text(json.dumps(document))
        bodies = {source['url']: base64.b64decode(source['content_b64']) for source in document['sources']}
        with patch.object(gate, 'fetch_coverage_source', side_effect=lambda url: bodies[url]):
            return gate.load_coverage(path, revision)

    def evaluate(self, document, arch='amd64', unit=None):
        binding = {'platform': 'linux/' + arch, 'index_digest': 'sha256:' + 'a' * 64,
                   'manifest_digest': 'sha256:' + 'b' * 64, 'config_digest': 'sha256:' + 'c' * 64}
        path = self.folder / 'assessment.json'
        path.write_text(json.dumps(document))
        bodies = {source['url']: base64.b64decode(source['content_b64']) for source in document['sources']}
        with patch.object(gate, 'fetch_coverage_source', side_effect=lambda url: bodies[url]):
            context = gate.load_coverage(path, None, unit)
        return gate.coverage_subject(context, self.binaries[arch], arch, {'ada': '2.9.2'}, binding)

    def test_the_state_of_a_component_comes_from_the_evidence(self):
        cases = {  # rows, result, policy, findings (and the state of the component, below)
            'COMPLETE': ([closure_row('ada', '2.9.2', 'COMPLETE')], 'COMPLETE', 'PASS', []),
            'AFFECTED': ([closure_row('ada', '2.9.2', 'AFFECTED', [('CVE-2099-10001', 'AFFECTED'), ('CVE-2099-10002', 'UNAFFECTED'),
                                                                   ('GHSA-2hcf-vh97-g9vq', 'AFFECTED')])],
                         'COMPLETE', 'REJECT', ['CVE-2099-10001', 'GHSA-2hcf-vh97-g9vq']),
            'INCONCLUSIVE': ([closure_row('ada', '2.9.2', 'INCONCLUSIVE', [('CVE-2099-10001', 'UNDECIDED')])],
                             'INCONCLUSIVE', 'INDETERMINATE', []),
            'INCONCLUSIVE by a missing source': ([closure_row('ada', '2.9.2', 'INCONCLUSIVE', [('CVE-2099-10001', 'UNAFFECTED')])],
                                                 'INCONCLUSIVE', 'INDETERMINATE', []),
            'COMPLETE with an excluded record': ([closure_row('ada', '2.9.2', 'COMPLETE', [('CVE-2099-10001', 'EXCLUDED')])],
                                                 'COMPLETE', 'PASS', []),
        }
        for case, (rows, result, policy, findings) in cases.items():
            with self.subTest(case=case):
                outcome = self.evaluate(self.prepare(rows))
                self.assertEqual((outcome['result'], outcome['policy']['result']), (result, policy))
                self.assertEqual(sorted(f['id'] for f in outcome['manual_findings']), findings)
                state = {'COMPLETE': 'COMPLETE', 'COMPLETE with an excluded record': 'COMPLETE', 'AFFECTED': 'AFFECTED_COMPONENT'}.get(case, 'INCONCLUSIVE')
                self.assertEqual(outcome['components'][0]['states'], [state])

    def closure_file(self, document):
        return self.folder / gate.CLOSURE_DIR / (document['subjects'][0]['components'][0]['proof']['evidence_sha256'] + '.json')

    def test_the_evidence_is_the_one_the_proof_names(self):
        document = self.prepare()
        for subject in document['subjects']:
            subject['components'][0]['proof']['evidence_sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'ausente, não regular ou excessivo'):
            self.load(document)
        for bad in ('0' * 63, 'G' * 64, None):
            with self.subTest(digest=bad):
                document = self.prepare()
                for subject in document['subjects']:
                    subject['components'][0]['proof']['evidence_sha256'] = bad
                with self.assertRaisesRegex(ValueError, 'sem o SHA-256 do fechamento'):
                    self.load(document)
        document = self.prepare()
        path = self.closure_file(document)
        path.write_bytes(path.read_bytes() + b' ')  # bytes that are not the ones the name gives
        with self.assertRaisesRegex(ValueError, 'não tem os bytes do SHA-256 que o nomeia'):
            self.load(document)
        document = self.prepare()
        path = self.closure_file(document)
        path.unlink()
        with self.assertRaisesRegex(ValueError, 'ausente, não regular ou excessivo'):
            self.load(document)
        target = self.folder / 'elsewhere.json'
        target.write_bytes(json.dumps(closure_proposal('nodejs22', self.LABEL, [closure_row('ada', '2.9.2', 'COMPLETE')])).encode())
        path.symlink_to(target)
        with self.assertRaisesRegex(ValueError, 'ausente, não regular ou excessivo'):
            self.load(document)
        path.unlink()
        shutil.rmtree(self.folder / gate.CLOSURE_DIR)
        real = self.folder / 'real-closures'
        put_closure(real, target.read_bytes())
        (self.folder / gate.CLOSURE_DIR).symlink_to(real / gate.CLOSURE_DIR)
        with self.assertRaisesRegex(ValueError, 'ausente, não regular ou excessivo'):
            self.load(self.prepare_without_writing(target.read_bytes()))
        (self.folder / gate.CLOSURE_DIR).unlink()
        document = self.prepare()
        with patch.object(gate, 'CLOSURE_LIMIT', 16), self.assertRaisesRegex(ValueError, 'ausente, não regular ou excessivo'):
            self.load(document)
        for field, value in (('schema', 'node-d41-closure-proposal-v0'), ('approval', 'approved'), ('algorithm', {'name': 'other'})):
            with self.subTest(field=field):
                closure = closure_proposal('nodejs22', self.LABEL, [closure_row('ada', '2.9.2', 'COMPLETE')])
                closure[field] = value
                with self.assertRaisesRegex(ValueError, 'não é uma proposta do fechamento'):
                    self.load(self.prepare(evidence=json.dumps(closure).encode()))

    def prepare_without_writing(self, raw):
        document = copy.deepcopy(self.document)
        for subject in document['subjects']:
            subject['version'] = self.LABEL
            subject['components'][0]['proof'] = {'kind': 'd41_closure_v1', 'evidence_sha256': gate.sha(raw), 'unit': 'nodejs22'}
            subject['components'][0]['advisories'] = []
        return document

    def test_the_evidence_is_of_the_unit_the_release_and_the_component_of_the_subject(self):
        cases = {
            'another unit': ({'proof_unit': 'nodejs24'}, 'não tem a unidade nodejs24'),
            'another release': ({'version': '22.99.2'}, 'não é da release do sujeito'),
            'a subject without a label': ({'label': None}, 'não é da release do sujeito'),
            'a release of another line': ({'unit': 'nodejs24', 'proof_unit': 'nodejs24'}, 'não é da release do sujeito'),
            'another version of the component': ({'rows': [closure_row('ada', '2.9.3', 'COMPLETE')]}, 'não avalia ada 2.9.2'),
            'the component absent': ({'rows': [closure_row('uv', '1.0.0', 'COMPLETE')]}, 'não avalia ada 2.9.2'),
            'the component twice': ({'rows': [closure_row('ada', '2.9.2', 'COMPLETE')] * 2}, 'não avalia ada 2.9.2'),
        }
        for case, (kwargs, message) in cases.items():
            with self.subTest(case=case), self.assertRaisesRegex(ValueError, message):
                self.evaluate(self.prepare(**kwargs))

    def test_a_proof_of_another_unit_than_the_gate_s_is_refused(self):
        """Kiro, 7355139749, P3 (2): the unit of the proof is the unit the gate evaluates, not only one of the same line."""
        document = self.prepare(unit='nodejs22', proof_unit='nodejs22')
        self.assertEqual(self.evaluate(document, unit='nodejs22')['policy']['result'], 'PASS')
        with self.assertRaisesRegex(ValueError, 'é da unidade nodejs22, e o gate avalia nodejs24'):
            self.evaluate(document, unit='nodejs24')
        with self.assertRaisesRegex(ValueError, 'unidade do gate desconhecida'):
            self.evaluate(document, unit='nodejs99')

    def test_the_scan_gives_its_unit_to_the_coverage_reader(self):
        """The scan gates the nodejs22 members: the reader gets that unit, so a proof of another unit is refused."""
        with tempfile.TemporaryDirectory() as tmp:
            members = Path(tmp) / 'members'
            members.write_text('nodejs22\n')
            seen = []
            def reader(*args, **kwargs):
                seen.append((args, kwargs))
                raise ValueError('fixture: stop after the reader')
            argv = ['node_gate.py', 'scan', '--members', str(members), '--reports', str(Path(tmp) / 'out'), '--source-revision', 'f' * 40]
            with patch.object(sys, 'argv', argv), patch.object(gate, 'selected_release', return_value=(Path(tmp), None)), \
                    patch.object(gate, 'origin'), patch.object(gate, 'load_coverage', side_effect=reader), patch('sys.stdout', io.StringIO()):
                gate.main()
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0][1].get('unit', seen[0][0][2] if len(seen[0][0]) > 2 else None), 'nodejs22')

    def test_the_closures_an_assessment_names_are_bounded(self):
        document = self.prepare()
        other = json.dumps(closure_proposal('nodejs22', self.LABEL, [closure_row('ada', '2.9.2', 'INCONCLUSIVE')])).encode()
        document['subjects'][1]['components'][0]['proof']['evidence_sha256'] = put_closure(self.folder, other)
        self.assertEqual(len(self.load(document)['closures']), 2)
        with patch.object(gate, 'MAX_CLOSURES', 1), self.assertRaisesRegex(ValueError, 'fechamentos demais'):
            self.load(document)

    def test_contradictory_or_malformed_evidence_is_refused_before_any_state_is_mapped(self):
        """Codex A, 7355063084, and Kiro, 7355139749, P2: a component whose state contradicts its own advisories, or
        with an advisory malformed, repeated or of a decision outside the closure's, is refused: never a PASS, never a
        REJECT with part of its advisories."""
        contradictory, malformed = 'contradiz os advisories dela', 'advisory malformado ou repetido'
        cases = {
            'COMPLETE with an affected advisory': (closure_row('ada', '2.9.2', 'COMPLETE', [('CVE-2099-10001', 'AFFECTED')]), contradictory),
            'COMPLETE with an undecided advisory': (closure_row('ada', '2.9.2', 'COMPLETE', [('CVE-2099-10001', 'UNDECIDED')]), contradictory),
            'AFFECTED without advisories': (closure_row('ada', '2.9.2', 'AFFECTED'), contradictory),
            'AFFECTED with no affected advisory': (closure_row('ada', '2.9.2', 'AFFECTED', [('CVE-2099-10001', 'UNAFFECTED')]), contradictory),
            'INCONCLUSIVE with an affected advisory': (closure_row('ada', '2.9.2', 'INCONCLUSIVE', [('CVE-2099-10001', 'AFFECTED')]), contradictory),
            'a state the closure does not have': (closure_row('ada', '2.9.2', 'NOT_AFFECTED'), contradictory),
            'no state': ({**closure_row('ada', '2.9.2', 'COMPLETE'), 'state': None}, contradictory),
            'an affected advisory with an invalid id beside a valid one': (
                closure_row('ada', '2.9.2', 'AFFECTED', [('CVE-2099-10001', 'AFFECTED'), ('CVE-2099-1', 'AFFECTED')]), malformed),
            'an advisory with no id': (closure_row('ada', '2.9.2', 'AFFECTED', [('not an id', 'AFFECTED')]), malformed),
            'a decision outside the closure': (closure_row('ada', '2.9.2', 'COMPLETE', [('CVE-2099-10001', 'NOT_AFFECTED')]), malformed),
            'the same advisory twice': (closure_row('ada', '2.9.2', 'AFFECTED', [('CVE-2099-10001', 'AFFECTED')] * 2), malformed),
            'an advisory that is not an object': ({**closure_row('ada', '2.9.2', 'COMPLETE'), 'advisories': ['CVE-2099-10001']}, malformed),
            'advisories that are not a list': ({**closure_row('ada', '2.9.2', 'COMPLETE'), 'advisories': None}, malformed),
        }
        for case, (row, message) in cases.items():
            with self.subTest(case=case), self.assertRaisesRegex(ValueError, message):
                self.evaluate(self.prepare([row]))

    def test_the_proof_is_closed(self):
        with self.assertRaisesRegex(ValueError, 'schema de cobertura inválido'):
            self.evaluate(self.prepare(extra={'state': 'COMPLETE'}))

    def test_the_evidence_is_read_at_the_authorized_revision_of_the_assessment(self):
        calls = []
        with patch.object(gate, 'verify_coverage_revision', side_effect=lambda path, revision, raw=None: calls.append((path.name, revision))):
            context = self.load(self.prepare(), revision='f' * 40)
        digest = next(iter(context['closures']))
        self.assertEqual(calls, [('assessment.json', 'f' * 40), (f'{digest}.json', 'f' * 40)])
        self.assertEqual(digest, gate.sha((self.folder / gate.CLOSURE_DIR / f'{digest}.json').read_bytes()))

    def test_an_assessment_without_a_closure_proof_never_reads_one(self):
        context = self.load(copy.deepcopy(self.document))
        self.assertEqual(context['closures'], {})


class AssessmentProposalTests(unittest.TestCase):
    """avaliar: the assessment the producer proposes for a measured release, each subject bound to the unit, the version,
    the bin/node and the inventory measured and to the D41 closure evidence; a proposal (approval none), never written to
    the checkout; the gate's own evaluation of it agrees with its preview."""

    APPROVED, CANDIDATE = InventoryProposalTests.APPROVED, InventoryProposalTests.CANDIDATE
    subject = InventoryProposalTests.subject
    write_release = InventoryProposalTests.write_release

    def setUp(self):
        InventoryProposalTests.setUp(self)
        # executables with sections, as the gate reads them (elf_functions): the approved release written again with them
        shutil.rmtree(self.release / f'v{self.APPROVED}')
        self.approved_binaries = {a: coverage_elf(a, {'approved_' + a: b'\x90' * 4}) for a in gate.ARCHES}
        self.write_release(self.APPROVED, self.approved_binaries, self.approved_source, self.release)
        self.assessment['subjects'] = [self.subject(a, gate.sha(self.approved_binaries[a])) for a in sorted(gate.ARCHES)]
        (self.release / 'coverage/assessment.json').write_text(json.dumps(self.assessment, indent=2))

    ROWS = [closure_row('simdutf', '6.4.0', 'AFFECTED', [('GHSA-2hcf-vh97-g9vq', 'AFFECTED')]),
            closure_row('uv', '1.52.1', 'COMPLETE'), closure_row('v8', '13.6.233.17-node.63', 'INCONCLUSIVE'),
            closure_row('zlib', '1.3.2', 'COMPLETE')]

    def candidate(self, version=None, binaries=None, same=False):
        version = version or self.CANDIDATE
        binaries = binaries or ({a: self.approved_binaries[a] for a in gate.ARCHES} if same else
                                {a: coverage_elf(a, {'candidate_' + a: b'\x90' * 8}) for a in gate.ARCHES})
        produced = self.outside / f'produced-{len(list(self.outside.iterdir()))}'
        tarballs = self.write_release(version, binaries, source_tarball(version, DEPS), produced)
        paths = {}
        for arch in gate.ARCHES:
            name = f'node-v{version}-linux-{gate.PLATFORMS[arch]}.tar.xz'
            (produced / name).write_bytes(tarballs[name])
            paths[arch] = produced / name
        pins = (produced / f'v{version}' / 'PINS').read_bytes()
        measurement = {'schema': gate.MEASUREMENT_SCHEMA, 'unit': 'nodejs24', 'version': version, 'pins_sha256': gate.sha(pins),
                       'runtime_image': gate.RAW_RUNTIME, 'subjects': [
                           {'architecture': a, 'elf_machine': gate.ELF_MACHINES[a], 'node_sha256': gate.sha(binaries[a]),
                            'tarball': f'node-v{version}-linux-{gate.PLATFORMS[a]}.tar.xz',
                            'tarball_sha256': gate.sha(tarballs[f'node-v{version}-linux-{gate.PLATFORMS[a]}.tar.xz']),
                            'versions': {}, 'inventory': dict(sorted(INVENTORY.items())), 'empty_keys': []}
                           for a in sorted(gate.ARCHES)]}
        (produced / 'medicao.json').write_text(json.dumps(measurement))
        return produced, paths, binaries

    def run_avaliar(self, produced, paths, closure=None, out='avaliacao', version=None):
        closure_path = produced / 'fechamento.json'
        closure_path.write_bytes(closure if isinstance(closure, bytes) else json.dumps(
            closure or closure_proposal('nodejs24', version or self.CANDIDATE, self.ROWS)).encode())
        return gate.avaliar('nodejs24', produced / 'medicao.json', closure_path, produced, paths, self.outside / out)

    def test_each_subject_is_bound_to_the_measured_release_and_the_closure(self):
        produced, paths, binaries = self.candidate()
        proposal = self.run_avaliar(produced, paths)
        folder = self.outside / 'avaliacao'
        self.assertEqual(sorted(p.name for p in folder.iterdir()), ['assessment.proposto.json', 'd41-closure', 'proposta-avaliacao.json'])
        closure_sha = gate.sha((produced / 'fechamento.json').read_bytes())
        self.assertEqual([p.name for p in (folder / 'd41-closure').iterdir()], [f'{closure_sha}.json'])
        self.assertEqual((folder / 'd41-closure' / f'{closure_sha}.json').read_bytes(), (produced / 'fechamento.json').read_bytes())
        self.assertEqual(proposal['carried_closures'], [])
        self.assertEqual((proposal['approval'], proposal['unit'], proposal['version']), ('none', 'nodejs24', self.CANDIDATE))
        self.assertEqual(proposal['closure']['sha256'], closure_sha)
        assessment = json.loads((folder / 'assessment.proposto.json').read_text())
        self.assertEqual(gate.sha((folder / 'assessment.proposto.json').read_bytes()), proposal['proposed_assessment_sha256'])
        new = [s for s in assessment['subjects'] if s.get('version') == self.CANDIDATE]
        self.assertEqual({(s['architecture'], s['node_sha256']) for s in new}, {(a, gate.sha(binaries[a])) for a in gate.ARCHES})
        for subject in new:
            self.assertEqual(subject['inventory'], INVENTORY)
            self.assertEqual({c['name']: c['proof'] for c in subject['components']},
                             {n: {'kind': 'd41_closure_v1', 'evidence_sha256': closure_sha, 'unit': 'nodejs24'} for n in INVENTORY})
        self.assertEqual(len(assessment['subjects']), 4)  # the approved subjects stay; none is replaced
        self.assertEqual(proposal['replaced_subjects'], [])
        for arch in gate.ARCHES:
            self.assertEqual(proposal['gate_preview'][arch]['policy'], 'REJECT')
            self.assertEqual(proposal['gate_preview'][arch]['findings'], ['GHSA-2hcf-vh97-g9vq'])

    def test_the_gate_accepts_the_proposed_assessment_and_agrees_with_its_preview(self):
        rows = {'REJECT': self.ROWS, 'INDETERMINATE': [dict(r, state='COMPLETE', advisories=[]) if r['name'] == 'simdutf' else r for r in self.ROWS],
                'PASS': [dict(r, state='COMPLETE', advisories=[]) for r in self.ROWS]}
        for expected, closure_rows in rows.items():
            with self.subTest(policy=expected):
                produced, paths, binaries = self.candidate()
                out = 'gate-' + expected
                proposal = self.run_avaliar(produced, paths, closure_proposal('nodejs24', self.CANDIDATE, closure_rows), out=out)
                folder = self.outside / out
                checked = self.outside / ('checked-' + expected)
                checked.mkdir()
                (checked / 'assessment.json').write_bytes((folder / 'assessment.proposto.json').read_bytes())
                shutil.copytree(folder / gate.CLOSURE_DIR, checked / gate.CLOSURE_DIR)
                context = gate.load_coverage(checked / 'assessment.json', None, 'nodejs24')
                for arch in gate.ARCHES:
                    binding = {'platform': 'linux/' + arch, 'index_digest': 'sha256:' + 'a' * 64,
                               'manifest_digest': 'sha256:' + 'b' * 64, 'config_digest': 'sha256:' + 'c' * 64}
                    outcome = gate.coverage_subject(context, binaries[arch], arch, INVENTORY, binding, version=self.CANDIDATE)
                    self.assertEqual(outcome['policy']['result'], expected)
                    self.assertEqual(proposal['gate_preview'][arch]['policy'], expected)
                    self.assertEqual(sorted(f['id'] for f in outcome['manual_findings']), proposal['gate_preview'][arch]['findings'])

    def test_a_closure_of_another_release_or_inventory_is_refused(self):
        def changed(change):
            closure = closure_proposal('nodejs24', self.CANDIDATE, copy.deepcopy(self.ROWS))
            change(closure)
            return closure
        cases = {
            'another release': (changed(lambda c: c['units']['nodejs24'].update(node_version=self.APPROVED)), 'não é da release medida'),
            'another unit': (changed(lambda c: c['units'].update(nodejs22=c['units'].pop('nodejs24'))), 'não é da release medida'),
            'a component missing': (changed(lambda c: c['units']['nodejs24']['components'].pop()), 'não avalia exatamente o inventário'),
            'another version of a component': (changed(lambda c: c['units']['nodejs24']['components'][1].update(version='1.52.2')),
                                               'não avalia exatamente o inventário'),
            'a component more': (changed(lambda c: c['units']['nodejs24']['components'].append(closure_row('ada', '1', 'COMPLETE'))),
                                 'não avalia exatamente o inventário'),
            'another schema': (changed(lambda c: c.update(schema='other')), 'não é uma proposta do fechamento'),
        }
        for case, (closure, message) in cases.items():
            with self.subTest(case=case):
                produced, paths, _ = self.candidate()
                with self.assertRaisesRegex(ValueError, message):
                    self.run_avaliar(produced, paths, closure)
                self.assertFalse((self.outside / 'avaliacao').exists())

    def test_every_executable_is_the_one_of_the_pins(self):
        produced, paths, _ = self.candidate()
        other = node_tarball(self.CANDIDATE, 'amd64', coverage_elf('amd64', {'other': b'\x90'}))
        paths['amd64'].write_bytes(other)
        with self.assertRaisesRegex(ValueError, 'o tarball não é o do PINS'):
            self.run_avaliar(produced, paths)

    def test_the_proposal_is_never_written_in_the_checkout_nor_over_another(self):
        produced, paths, _ = self.candidate()
        with self.assertRaisesRegex(ValueError, 'nunca é escrita no checkout'):
            gate.avaliar('nodejs24', produced / 'medicao.json', produced / 'medicao.json', produced, paths, self.root / 'inside')
        (self.outside / 'taken').mkdir()
        with self.assertRaisesRegex(ValueError, 'já existe'):
            self.run_avaliar(produced, paths, out='taken')
        real = gate.closure_document
        def create_then_read(raw):
            (self.outside / 'raced').mkdir()
            return real(raw)
        with patch.object(gate, 'closure_document', side_effect=create_then_read), self.assertRaises(FileExistsError):
            self.run_avaliar(produced, paths, out='raced')

    def test_the_same_executables_replace_their_approved_subjects(self):
        produced, paths, binaries = self.candidate(version=self.APPROVED, same=True)
        proposal = self.run_avaliar(produced, paths, version=self.APPROVED)
        assessment = json.loads((self.outside / 'avaliacao' / 'assessment.proposto.json').read_text())
        self.assertEqual(len(assessment['subjects']), 2)
        self.assertEqual(proposal['replaced_subjects'], sorted(f'{a}:{gate.sha(binaries[a])}' for a in gate.ARCHES))

    def test_known_uncorrected_zlib_functions_keep_their_binary_proof(self):
        body = {'amd64': b'\x90\xc3', 'arm64': b'\x1f\x20\x03\xd5\xc0\x03\x5f\xd6'}
        known = {a: {'zfun': gate.sha(body[a])} for a in gate.ARCHES}
        binaries = {a: coverage_elf(a, {'zfun': body[a]}) for a in gate.ARCHES}
        advisory = {a: {'id': 'CVE-2026-27171', 'proof': {'kind': 'zlib_negative_length_signed_shift_v1', 'source_ids': [],
                                                         'functions': [{'symbol': 'zfun', 'size': len(body[a]), 'body_sha256': gate.sha(body[a]),
                                                                        'body_b64': base64.b64encode(body[a]).decode(), 'loop_spans': []}]}}
                    for a in gate.ARCHES}
        with patch.object(gate, 'ZLIB_UNCORRECTED', known):
            produced, paths, _ = self.candidate(binaries=binaries)
            with self.assertRaisesRegex(ValueError, 'não tem os fatos delas'):
                self.run_avaliar(produced, paths)
            other = {a: copy.deepcopy(advisory[a]) for a in gate.ARCHES}  # the facts of another body are not these
            for a in gate.ARCHES:
                other[a]['proof']['functions'][0]['body_sha256'] = '0' * 64
            for subject in self.assessment['subjects']:
                next(c for c in subject['components'] if c['name'] == 'zlib')['advisories'] = [other[subject['architecture']]]
            (self.release / 'coverage/assessment.json').write_text(json.dumps(self.assessment))
            with self.assertRaisesRegex(ValueError, 'não tem os fatos delas'):
                self.run_avaliar(produced, paths, out='other-facts')
            for subject in self.assessment['subjects']:
                next(c for c in subject['components'] if c['name'] == 'zlib')['advisories'] = [advisory[subject['architecture']]]
            (self.release / 'coverage/assessment.json').write_text(json.dumps(self.assessment))
            proposal = self.run_avaliar(produced, paths, out='with-facts')
            assessment = json.loads((self.outside / 'with-facts' / 'assessment.proposto.json').read_text())
            for subject in (s for s in assessment['subjects'] if s.get('version') == self.CANDIDATE):
                zlib = next(c for c in subject['components'] if c['name'] == 'zlib')
                self.assertEqual(zlib['advisories'], [advisory[subject['architecture']]])
            self.assertIn('CVE-2026-27171', proposal['gate_preview']['amd64']['findings'])
            plain, plain_paths, _ = self.candidate()
            proposal = self.run_avaliar(plain, plain_paths, out='without-functions')
            self.assertNotIn('CVE-2026-27171', proposal['gate_preview']['amd64']['findings'])

    def test_an_inherited_closure_proof_is_not_the_candidates_and_the_gate_refuses_it(self):
        # The approved release proved by its closure (avaliar of the approved executables), then a candidate whose
        # components and trees are the same: inventario proposes INHERITABLE and rebinds the approved proofs; the closure
        # evidence is the approved release's, so the gate refuses the rebound subject. A new version needs its own
        # closure, recomputed and judged by avaliar: the inheritance is a proposal, never the consumer's acceptance.
        produced, paths, _ = self.candidate(version=self.APPROVED, same=True)
        self.run_avaliar(produced, paths, version=self.APPROVED, out='approved')
        approved = self.outside / 'approved'
        (self.release / 'coverage/assessment.json').write_bytes((approved / 'assessment.proposto.json').read_bytes())
        shutil.copytree(approved / gate.CLOSURE_DIR, self.release / 'coverage' / gate.CLOSURE_DIR)
        candidate = InventoryProposalTests.candidate(self, binaries={a: coverage_elf(a, {'next_' + a: b'\x90' * 6}) for a in gate.ARCHES})
        proposal = gate.inventario('nodejs24', candidate / 'medicao.json', candidate, candidate / 'source.tar.xz',
                                   self.outside / 'approved-source.tar.xz', self.outside / 'inherited')
        self.assertEqual(proposal['result'], 'INHERITABLE')
        checked = self.outside / 'checked-inherited'
        checked.mkdir()
        (checked / 'assessment.json').write_bytes((self.outside / 'inherited' / 'assessment.proposto.json').read_bytes())
        shutil.copytree(approved / gate.CLOSURE_DIR, checked / gate.CLOSURE_DIR)
        context = gate.load_coverage(checked / 'assessment.json')
        rebound = next(s for (a, h), s in context['subjects'].items() if a == 'amd64' and s.get('version') == self.CANDIDATE)
        binary = next(b for b in [coverage_elf('amd64', {'next_amd64': b'\x90' * 6})] if gate.sha(b) == rebound['node_sha256'])
        binding = {'platform': 'linux/amd64', 'index_digest': 'sha256:' + 'a' * 64, 'manifest_digest': 'sha256:' + 'b' * 64,
                   'config_digest': 'sha256:' + 'c' * 64}
        with self.assertRaisesRegex(ValueError, 'não é da release do sujeito'):
            gate.coverage_subject(context, binary, 'amd64', INVENTORY, binding, version=self.CANDIDATE)

    def test_the_subjects_of_a_release_without_quic_list_their_empty_keys_and_the_gate_reads_them(self):
        # The gate cut of #31: avaliar writes the empty keys measured into each new subject (24.x: nghttp3 and ngtcp2),
        # and only when there is one, so a release without any keeps the subjects of before.
        produced, paths, binaries = self.candidate()
        measurement = json.loads((produced / 'medicao.json').read_text())
        for subject in measurement['subjects']:
            subject['empty_keys'] = ['nghttp3', 'ngtcp2']
        (produced / 'medicao.json').write_text(json.dumps(measurement))
        self.run_avaliar(produced, paths, out='without-quic')
        assessment = json.loads((self.outside / 'without-quic/assessment.proposto.json').read_text())
        new = [s for s in assessment['subjects'] if s.get('version') == self.CANDIDATE]
        self.assertEqual([s['empty_keys'] for s in new], [['nghttp3', 'ngtcp2'], ['nghttp3', 'ngtcp2']])
        self.assertEqual([('empty_keys' in s) for s in assessment['subjects'] if s.get('version') != self.CANDIDATE], [False, False])
        checked = self.outside / 'checked-without-quic'
        checked.mkdir()
        (checked / 'assessment.json').write_bytes((self.outside / 'without-quic/assessment.proposto.json').read_bytes())
        shutil.copytree(self.outside / 'without-quic' / gate.CLOSURE_DIR, checked / gate.CLOSURE_DIR)
        context = gate.load_coverage(checked / 'assessment.json', None, 'nodejs24')
        self.assertEqual({tuple(context['subjects'][(a, gate.sha(binaries[a]))]['empty_keys']) for a in gate.ARCHES},
                         {('nghttp3', 'ngtcp2')})
        produced, paths, _ = self.candidate()
        self.run_avaliar(produced, paths, out='with-quic')
        assessment = json.loads((self.outside / 'with-quic/assessment.proposto.json').read_text())
        self.assertFalse(any('empty_keys' in s for s in assessment['subjects']))

    def test_the_proposal_is_deterministic(self):
        produced, paths, _ = self.candidate()
        first, second = self.run_avaliar(produced, paths, out='first'), self.run_avaliar(produced, paths, out='second')
        self.assertEqual(first, second)
        closure = f"{gate.CLOSURE_DIR}/{first['closure']['sha256']}.json"
        for name in ('assessment.proposto.json', 'proposta-avaliacao.json', closure):
            self.assertEqual((self.outside / 'first' / name).read_bytes(), (self.outside / 'second' / name).read_bytes(), name)

    def gate_of(self, folder, binaries, version):
        """The gate's evaluation of each architecture over the assessment and closures of a proposal folder."""
        checked = self.outside / f'checked-{folder.name}-{version}'
        checked.mkdir()
        (checked / 'assessment.json').write_bytes((folder / 'assessment.proposto.json').read_bytes())
        if (folder / gate.CLOSURE_DIR).exists():
            shutil.copytree(folder / gate.CLOSURE_DIR, checked / gate.CLOSURE_DIR)
        context = gate.load_coverage(checked / 'assessment.json', None, 'nodejs24')
        binding = {'index_digest': 'sha256:' + 'a' * 64, 'manifest_digest': 'sha256:' + 'b' * 64, 'config_digest': 'sha256:' + 'c' * 64}
        return {arch: gate.coverage_subject(context, binaries[arch], arch, INVENTORY, {**binding, 'platform': 'linux/' + arch},
                                            version=version)['policy']['result'] for arch in sorted(gate.ARCHES)}

    def test_a_second_evaluation_keeps_the_evidence_of_the_subjects_it_keeps(self):
        """Codex A, 7355063084, and Kiro, 7355139749, P2: release A evaluated and adopted (its assessment and closure in the
        checkout), then release B. The proposal keeps A's subjects and carries A's closure by its digest beside B's: the
        gate evaluates A and B over it. Without A's closure in the checkout, avaliar refuses instead of leaving A unproved."""
        complete = [dict(r, state='COMPLETE', advisories=[]) for r in self.ROWS]
        produced_a, paths_a, binaries_a = self.candidate(version=self.APPROVED, same=True)
        proposal_a = self.run_avaliar(produced_a, paths_a, closure_proposal('nodejs24', self.APPROVED, complete), out='release-a',
                                      version=self.APPROVED)
        adopted = self.outside / 'release-a'
        (self.release / 'coverage/assessment.json').write_bytes((adopted / 'assessment.proposto.json').read_bytes())
        shutil.copytree(adopted / gate.CLOSURE_DIR, self.release / 'coverage' / gate.CLOSURE_DIR)
        produced_b, paths_b, binaries_b = self.candidate()
        proposal_b = self.run_avaliar(produced_b, paths_b, closure_proposal('nodejs24', self.CANDIDATE, complete), out='release-b')
        folder = self.outside / 'release-b'
        self.assertEqual(proposal_b['carried_closures'], [proposal_a['closure']['sha256']])
        self.assertEqual(sorted(p.name for p in (folder / gate.CLOSURE_DIR).iterdir()),
                         sorted(f"{d}.json" for d in (proposal_a['closure']['sha256'], proposal_b['closure']['sha256'])))
        self.assertEqual(self.gate_of(folder, binaries_a, self.APPROVED), {'amd64': 'PASS', 'arm64': 'PASS'})
        self.assertEqual(self.gate_of(folder, binaries_b, self.CANDIDATE), {'amd64': 'PASS', 'arm64': 'PASS'})
        # the defect: only B's closure next to the proposed assessment leaves A's subjects without their evidence
        only_b = self.outside / 'only-b'
        only_b.mkdir()
        (only_b / 'assessment.proposto.json').write_bytes((folder / 'assessment.proposto.json').read_bytes())
        put_closure(only_b, (folder / gate.CLOSURE_DIR / f"{proposal_b['closure']['sha256']}.json").read_bytes())
        with self.assertRaisesRegex(ValueError, 'ausente, não regular ou excessivo'):
            self.gate_of(only_b, binaries_a, self.APPROVED)
        # an approved closure missing from the checkout, or of other bytes, is refused by avaliar
        carried = self.release / 'coverage' / gate.CLOSURE_DIR / f"{proposal_a['closure']['sha256']}.json"
        raw = carried.read_bytes()
        for change, message in ((lambda: carried.unlink(), 'ausente, não regular ou excessivo'),
                                (lambda: carried.write_bytes(raw + b' '), 'não tem os bytes do SHA-256')):
            with self.subTest(change=message):
                change()
                with self.assertRaisesRegex(ValueError, message):
                    self.run_avaliar(produced_b, paths_b, closure_proposal('nodejs24', self.CANDIDATE, complete), out='refused-' + message[:5])
                carried.write_bytes(raw)

    def test_the_cli_prints_one_line(self):
        produced, paths, _ = self.candidate()
        (produced / 'fechamento.json').write_text(json.dumps(closure_proposal('nodejs24', self.CANDIDATE, self.ROWS)))
        argv = ['avaliar', '--unit', 'nodejs24', '--medicao', str(produced / 'medicao.json'), '--fechamento', str(produced / 'fechamento.json'),
                '--produzido', str(produced), '--tarball', f"amd64={paths['amd64']}", '--tarball', f"arm64={paths['arm64']}",
                '--out', str(self.outside / 'cli')]
        out = io.StringIO()
        with patch('sys.stdout', out):
            code = gate.raw_main(argv)
        self.assertEqual(code, 0)
        self.assertRegex(out.getvalue(), r'^RESULT PROPOSED nodejs24=24\.90\.2 amd64=REJECT arm64=REJECT assessment=[0-9a-f]{12} approval=none\n$')
        out = io.StringIO()
        with patch('sys.stdout', out):
            code = gate.raw_main(argv[:-1] + [str(self.outside / 'cli')])
        self.assertEqual((code, out.getvalue().split()[:2]), (1, ['RESULT', 'FAIL']))


# --- The gate cut of #31 (#31/7608358918, conditions #31/7608638693): which Node units the gate judges, with what ---------

class EmptyKeysCoverageTests(unittest.TestCase):
    """Condition 1: an empty key of process.versions binds only when the subject of that very executable (by its hash)
    lists it in empty_keys; any other empty value is refused."""

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.path = Path(self.temporary.name) / 'assessment.json'
        self.document, self.binaries, _ = coverage_fixture()

    def load(self, document):
        self.path.write_text(json.dumps(document))
        bodies = {source['url']: base64.b64decode(source['content_b64']) for source in document['sources']}
        with patch.object(gate, 'fetch_coverage_source', side_effect=lambda url: bodies[url]):
            return gate.load_coverage(self.path)

    def with_empty(self, keys, arch=None):
        document = copy.deepcopy(self.document)
        for subject in document['subjects']:
            if arch is None or subject['architecture'] == arch:
                subject['empty_keys'] = keys
        return document

    def bind(self, context, arch='arm64', **kwargs):
        binding = {'platform': 'linux/' + arch, 'index_digest': 'sha256:' + 'a' * 64,
                   'manifest_digest': 'sha256:' + 'b' * 64, 'config_digest': 'sha256:' + 'c' * 64}
        return gate.coverage_subject(context, self.binaries[arch], arch, {'ada': '2.9.2'}, binding, **kwargs)

    def test_the_subject_may_list_its_empty_keys_in_one_exact_form(self):
        context = self.load(self.with_empty(['nghttp3', 'ngtcp2']))
        self.assertEqual({tuple(s['empty_keys']) for s in context['subjects'].values()}, {('nghttp3', 'ngtcp2')})
        for bad in ([], ['ngtcp2', 'nghttp3'], ['nghttp3', 'nghttp3'], ['ada'], ['modules'], ['node'], ['Bad'],
                    'nghttp3', [1], None, ['n' * 65]):
            with self.subTest(empty_keys=bad), self.assertRaisesRegex(ValueError, 'chaves vazias do sujeito inválidas'):
                self.load(self.with_empty(bad))

    def test_an_empty_key_binds_only_to_the_subject_of_its_executable_that_lists_exactly_it(self):
        context = self.load(self.with_empty(['nghttp3', 'ngtcp2']))
        self.assertEqual(self.bind(context, empty_keys=['nghttp3', 'ngtcp2'])['node_sha256'], gate.sha(self.binaries['arm64']))
        for keys in ([], ['nghttp3'], ['nghttp3', 'ngtcp2', 'quic']):
            with self.subTest(keys=keys), self.assertRaisesRegex(ValueError, 'chaves vazias do processo'):
                self.bind(context, empty_keys=keys)
        plain = self.load(self.document)                       # a subject that lists none: no empty key binds
        with self.assertRaisesRegex(ValueError, 'chaves vazias do processo'):
            self.bind(plain, empty_keys=['nghttp3'])
        self.assertEqual(self.bind(plain)['result'], 'COMPLETE')   # and without empty keys, as before
        other = self.load(self.with_empty(['nghttp3', 'ngtcp2'], arch='amd64'))   # the other architecture's list is not this one's
        with self.assertRaisesRegex(ValueError, 'chaves vazias do processo'):
            self.bind(other, empty_keys=['nghttp3', 'ngtcp2'])


class ScanEmptyKeysTests(unittest.TestCase):
    """The scan keeps the empty keys apart, as medir does, and hands them to the binding; nothing else changes."""
    setUp = GateTests.setUp
    scan_fixture = GateTests.scan_fixture

    def scan(self, versions):
        root = copy.deepcopy(self.root)
        root['usr/bin/node']['data'] = b'\x7fELFfixture Node executable bytes'
        with patch.object(gate, 'coverage_subject', return_value={'result': 'COMPLETE'}) as chosen:
            rows, *_ = self.scan_fixture(root, ['NODE_OPTIONS=--use-openssl-ca'], coverage={'fixture': True}, versions=versions)
        return rows[0], chosen

    def test_empty_keys_are_kept_apart_and_handed_to_the_binding(self):
        row, chosen = self.scan({'node': '22.23.5', 'zlib': '1.3.1', 'nghttp3': '', 'ngtcp2': ''})
        self.assertEqual(row['result'], 'PASS_ANALYSIS', row)
        self.assertEqual((row['inventory'], row['empty_keys']), ({'zlib': '1.3.1'}, ['nghttp3', 'ngtcp2']))
        self.assertEqual(chosen.call_args.kwargs, {'version': '22.23.5', 'empty_keys': ['nghttp3', 'ngtcp2']})

    def test_without_an_empty_key_the_row_and_the_call_are_those_of_before(self):
        row, chosen = self.scan({'node': '22.23.5', 'zlib': '1.3.1'})
        self.assertNotIn('empty_keys', row)
        self.assertEqual((row['inventory'], chosen.call_args.kwargs), ({'zlib': '1.3.1'}, {'version': '22.23.5'}))

    def test_an_empty_metadata_key_or_a_value_that_is_not_text_is_refused_before_the_binding(self):
        for versions in ({'node': '22.23.5', 'zlib': '1.3.1', 'modules': ''}, {'node': '', 'zlib': '1.3.1'},
                         {'node': '22.23.5', 'zlib': None}):
            with self.subTest(versions=versions):
                row, chosen = self.scan(versions)
                self.assertEqual(row['result'], 'INDETERMINATE', row)
                self.assertIn('inventário do processo', row['reason'])
                chosen.assert_not_called()


class NodeUnitSelectionTests(unittest.TestCase):
    """The units the gate judges come from the canonical declaration (route_select, D42), each with its own release
    folder, recipe, APK owner, members, assessment and freshness line. A unit on Wolfi stays out (condition 3); one
    unit keeps the decision of always (condition 4)."""
    RECIPES = {unit: ROOT / f'pipeline/melange/image-base-nodejs-{line}.yaml' for unit, line in gate.UNIT_LINES.items()}
    SINGLE_SCAN_KEYS = {'result', 'hardening', 'coverage_input', 'images', 'freshness', 'coverage'}

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.tmp = Path(self.temporary.name)

    @staticmethod
    def live(unit):
        return re.search(r'^  version: "([0-9.]+)"', NodeUnitSelectionTests.RECIPES[unit].read_text(encoding='utf-8'), re.M).group(1)

    def selector(self, on_route=(), declare=None, install=None):
        """A copy of the canonical selector over copies of the checkout's frameworks, recipes and declaration. A unit
        of on_route is declared on the route and its two frameworks install the official package; declare and install
        set each side alone, to make them diverge."""
        pipeline = Path(tempfile.mkdtemp(prefix='selector-', dir=self.tmp)) / 'pipeline'
        shutil.copytree(ROOT / 'pipeline/frameworks', pipeline / 'frameworks')
        shutil.copytree(ROOT / 'pipeline/melange', pipeline / 'melange', ignore=shutil.ignore_patterns('packages', '*.rsa*'))
        (pipeline / 'scripts').mkdir()
        shutil.copy2(gate.SELECTOR, pipeline / 'scripts/route_select.py')
        declaration = json.loads((ROOT / 'pipeline/route-origins.json').read_text(encoding='utf-8'))
        for unit in (on_route if declare is None else declare):
            declaration['units'][unit] = {'origin': 'rota-alternativa', 'packages': [f'image-base-nodejs-{gate.UNIT_LINES[unit]}']}
        (pipeline / 'route-origins.json').write_text(json.dumps(declaration), encoding='utf-8')
        for unit in (on_route if install is None else install):
            line = gate.UNIT_LINES[unit]
            for member in (unit, unit + '-dev'):
                path = pipeline / 'frameworks' / f'{member}.yaml'
                text = path.read_text(encoding='utf-8')
                self.assertEqual(text.count(f'    - nodejs-{line}\n'), 1)
                path.write_text(text.replace(f'    - nodejs-{line}\n', f'    - image-base-nodejs-{line}\n'), encoding='utf-8')
        return pipeline / 'scripts/route_select.py'

    def tree(self):
        """The layout the gate reads: melange/ with each official recipe, release/<unit>/v<version>/PINS of each unit."""
        root = Path(tempfile.mkdtemp(prefix='tree-', dir=self.tmp))
        (root / 'scripts').mkdir()
        (root / 'melange').mkdir()
        for unit, recipe in self.RECIPES.items():
            shutil.copy2(recipe, root / 'melange' / recipe.name)
            version = self.live(unit)
            (root / 'release' / unit / f'v{version}').mkdir(parents=True)
            shutil.copy2(ROOT / 'pipeline/release' / unit / f'v{version}/PINS', root / 'release' / unit / f'v{version}/PINS')
        return root

    def run_main(self, members, operation='build', selector=None, root=None, extra=(), patches=()):
        root = root or self.tree()
        calls = []
        call = Path(tempfile.mkdtemp(prefix='run-', dir=self.tmp))
        members_file, out = call / 'members', call / 'reports'
        members_file.write_text(''.join(m + '\n' for m in members))
        argv = ['node_gate.py', operation, '--members', str(members_file), '--reports', str(out), *extra]
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.object(gate, 'HERE', root / 'scripts'))
            stack.enter_context(patch.object(gate, 'RELEASE', root / 'release/nodejs22'))
            stack.enter_context(patch.object(gate, 'SELECTOR', selector or gate.SELECTOR))
            stack.enter_context(patch.object(gate, 'run', side_effect=lambda args, *_a, **_k: calls.append([str(x) for x in args]) or b''))
            stack.enter_context(patch.dict('os.environ', {'MELANGE_IMAGE': 'melange:test'}))
            stack.enter_context(patch.object(sys, 'argv', argv))
            stack.enter_context(patch('sys.stdout', new=io.StringIO()))
            for target in patches:
                stack.enter_context(target)
            code = gate.main()
        decision = json.loads((out / 'decision.json').read_text()) if (out / 'decision.json').exists() else None
        return code, calls, decision, out, root

    def test_a_unit_on_wolfi_is_left_out_with_no_call_and_no_report(self):
        # nodejs24 of the checkout: declared nowhere (Wolfi), its frameworks install nodejs-24
        for operation in ('build', 'scan'):
            with self.subTest(operation=operation):
                code, calls, decision, out, _ = self.run_main(['nodejs24', 'nodejs24-dev'], operation)
                self.assertEqual((code, calls, decision, out.exists()), (0, [], None, False))

    def test_in_a_batch_the_wolfi_unit_stays_out_and_nodejs22_keeps_its_decision_of_always(self):
        code, calls, decision, out, root = self.run_main(['nodejs22', 'nodejs22-dev', 'nodejs24', 'nodejs24-dev'])
        self.assertEqual((code, decision), (0, {'result': 'PASS_BUILD', 'hardening': gate.HARDENING}))
        self.assertFalse(any('nodejs24' in part or 'nodejs-24' in part for call in calls for part in call))
        release = str(root / 'release/nodejs22')
        self.assertEqual(calls[0][1:3], [release + '/verify-release.sh', release + f'/v{self.live("nodejs22")}'])
        self.assertEqual([p.name for p in out.iterdir()], ['decision.json'])

    def test_nodejs24_on_the_route_is_judged_with_its_own_release_recipe_and_keys(self):
        code, calls, decision, _, root = self.run_main(['nodejs24', 'nodejs24-dev'], selector=self.selector(['nodejs24']))
        self.assertEqual((code, decision['result']), (0, 'PASS_BUILD'), decision)
        release, version = str(root / 'release/nodejs24'), self.live('nodejs24')
        self.assertEqual(calls[0][1:], [release + '/verify-release.sh', release + f'/v{version}', release + '/keys'])
        self.assertEqual(calls[1][1:4], [release + '/check-recipe-pins.sh', str(root / 'melange/image-base-nodejs-24.yaml'),
                                         release + f'/v{version}'])
        self.assertEqual([call[call.index('build') + 1:call.index('build') + 4] for call in calls[2:]],
                         [['image-base-nodejs-24.yaml', '--arch', 'x86_64'], ['image-base-nodejs-24.yaml', '--arch', 'aarch64']])
        self.assertFalse(any('nodejs22' in part or 'nodejs-22' in part for call in calls for part in call))

    def test_two_units_on_the_route_are_judged_each_in_its_folder_and_the_result_is_the_conjunction(self):
        members = ['nodejs22', 'nodejs22-dev', 'nodejs24', 'nodejs24-dev']
        code, _, decision, out, root = self.run_main(members, selector=self.selector(['nodejs24']))
        self.assertEqual((code, decision['result'], sorted(decision['units'])), (0, 'PASS_BUILD', ['nodejs22', 'nodejs24']))
        for unit in ('nodejs22', 'nodejs24'):
            self.assertEqual(json.loads((out / unit / 'decision.json').read_text()), decision['units'][unit])
        broken = self.tree()
        shutil.rmtree(broken / 'release/nodejs24' / f'v{self.live("nodejs24")}')
        code, _, decision, _, _ = self.run_main(members, selector=self.selector(['nodejs24']), root=broken)
        self.assertEqual((code, decision['result']), (1, 'INDETERMINATE'))
        self.assertEqual(decision['units']['nodejs22']['result'], 'PASS_BUILD')
        self.assertIn('não existe', decision['units']['nodejs24']['reason'])

    def test_a_declaration_that_diverges_from_the_recipes_fails_closed_before_any_call(self):
        for declare, install, reason in (((), ('nodejs24',), 'declarada wolfi'), (('nodejs24',), (), 'declara a rota')):
            with self.subTest(declare=declare, install=install):
                code, calls, decision, _, _ = self.run_main(['nodejs24', 'nodejs24-dev'],
                                                            selector=self.selector(declare=declare, install=install))
                self.assertEqual((code, calls, decision['result']), (1, [], 'INDETERMINATE'))
                self.assertIn('seleção da rota', decision['reason'])
                self.assertIn(reason, decision['reason'])

    def test_one_assessment_argument_with_two_units_on_the_route_is_refused(self):
        code, calls, decision, _, _ = self.run_main(['nodejs22', 'nodejs22-dev', 'nodejs24', 'nodejs24-dev'], 'scan',
                                                    selector=self.selector(['nodejs24']),
                                                    extra=['--coverage-assessment', str(self.tmp / 'a.json'), '--source-revision', 'f' * 40])
        self.assertEqual((code, calls, decision['result']), (1, [], 'INDETERMINATE'))
        self.assertIn('--coverage-assessment', decision['reason'])

    def scan_stubs(self, read):
        """The scan of one unit with every outside tool stubbed; ``read`` records the reads that name the unit's line."""
        coverage = {'raw': b'{}', 'sha256': 'e' * 64, 'source_revision': 'f' * 40, 'sources': {}}
        tree = self.tree_of_scan
        freshness = SimpleNamespace(
            capture=lambda out, release, major: read.append(('capture', Path(out).name, Path(release).name, major)) or {'result': 'CAPTURED'},
            evaluate_capture=lambda capture, version, major: read.append(('evaluate', version, major)) or {'result': 'CURRENT'})
        return [patch.object(gate, 'load_coverage', side_effect=lambda path, revision, unit: read.append(('coverage', Path(path).relative_to(tree).as_posix(), unit)) or coverage),
                patch.object(gate, 'module', side_effect=lambda name: freshness if name == 'node_freshness' else self.fail(name)),
                patch.object(gate, 'scan_image', side_effect=lambda layout, member, selected, out, database, coverage: read.append(('image', member, selected.name)) or [{'result': 'PASS_ANALYSIS'}]),
                patch.object(gate, 'coverage_decision', return_value={'result': 'COMPLETE', 'policy': {'result': 'PASS'}})]

    def test_the_scan_of_each_unit_reads_its_own_assessment_members_and_line(self):
        for unit, selector in (('nodejs22', None), ('nodejs24', 'route')):
            with self.subTest(unit=unit):
                read, line, version = [], int(gate.UNIT_LINES[unit]), self.live(unit)
                self.tree_of_scan = self.tree()
                code, _, decision, _, _ = self.run_main(
                    [unit, unit + '-dev'], 'scan', selector=self.selector([unit]) if selector else None, root=self.tree_of_scan,
                    extra=['--source-revision', 'f' * 40], patches=self.scan_stubs(read))
                self.assertEqual((code, decision['result']), (0, 'PASS'), decision)
                self.assertEqual(set(decision), self.SINGLE_SCAN_KEYS)
                self.assertEqual(read, [('coverage', f'release/{unit}/coverage/assessment.json', unit),
                                        ('capture', 'upstream', unit, line),
                                        ('image', unit, f'v{version}'), ('image', unit + '-dev', f'v{version}'),
                                        ('evaluate', version, line)])



class Nodejs24IdentityTests(unittest.TestCase):
    """The identity of a nodejs24 image: the APK owner is image-base-nodejs-24 (never the 22 package or Wolfi's
    nodejs-24), the runtime member has no tooling and the dev member has npm; the pins read are those of the 24 line."""

    def root(self, owner='image-base-nodejs-24', version='24.22.3', extra=()):
        binary = b'fixture bytes of a nodejs24 executable'
        db = f'P:{owner}\nV:{version}-r0\no:{owner}\np:nodejs={version}-r0\nF:usr/bin\nR:node\n\n'.encode()
        root = {'usr/bin/node': {'kind': 'file', 'data': binary}, 'usr/lib/apk/db/installed': {'kind': 'file', 'data': db}}
        for path in extra:
            root[path] = {'kind': 'file', 'data': b'tool'}
        return root, gate.sha(binary)

    def test_the_owner_is_the_official_package_of_the_line_of_the_member(self):
        root, digest = self.root()
        self.assertEqual(gate.identity(root, '24.22.3', digest, 'nodejs24'), root['usr/bin/node']['data'])
        for owner in ('image-base-nodejs-22', 'nodejs-24'):
            with self.subTest(owner=owner), self.assertRaisesRegex(ValueError, 'ownership APK'):
                other, digest = self.root(owner=owner)
                gate.identity(other, '24.22.3', digest, 'nodejs24')
        with self.assertRaisesRegex(ValueError, 'ownership APK'):     # the 22 member never accepts the 24 package
            gate.identity(root, '24.22.3', digest, 'nodejs22')
        with self.assertRaisesRegex(ValueError, 'não conhece'):
            gate.identity(root, '24.22.3', digest, 'nodejs26')

    def test_the_runtime_member_has_no_tooling_and_the_dev_member_has_npm(self):
        root, digest = self.root(extra=('usr/bin/npm',))
        with self.assertRaisesRegex(ValueError, 'tooling presente no runtime'):
            gate.identity(root, '24.22.3', digest, 'nodejs24')
        self.assertEqual(gate.identity(root, '24.22.3', digest, 'nodejs24-dev'), root['usr/bin/node']['data'])
        bare, digest = self.root()
        with self.assertRaisesRegex(ValueError, 'npm ausente no dev'):
            gate.identity(bare, '24.22.3', digest, 'nodejs24-dev')

    def test_the_scan_reads_the_pins_of_the_line_of_its_member(self):
        for member, line in (('nodejs24', '24'), ('nodejs24-dev', '24'), ('nodejs22', '22'), ('nodejs22-dev', '22')):
            with self.subTest(member=member), tempfile.TemporaryDirectory() as tmp, \
                    patch.object(gate, 'module', return_value=SimpleNamespace(verify=lambda layout: {'digest': 'sha256:' + '0' * 64},
                                                                              load_index=lambda layout: (None, {'manifests': []}))), \
                    patch.object(gate, 'pins', return_value=('x', {})) as pins:
                self.assertEqual(gate.scan_image(Path(tmp), member, Path(tmp), Path(tmp) / 'out'), [])
                self.assertEqual(pins.call_args.args, (Path(tmp), line))
        with self.assertRaisesRegex(ValueError, 'não conhece'):
            gate.scan_image(Path('.'), 'nodejs26', Path('.'), Path('out'))

    def test_the_pins_of_one_line_never_name_the_other(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            pins = (gate.RELEASE.parent / 'nodejs24/v24.22.3/PINS').read_text()
            (folder / 'PINS').write_text(pins)
            self.assertEqual(gate.pins(folder, '24')[0], '24.22.3')
            with self.assertRaisesRegex(ValueError, 'versão Node22 pinada'):
                gate.pins(folder)
            with self.assertRaisesRegex(ValueError, 'linha Node desconhecida'):
                gate.pins(folder, '26')


class RouteUnitsDefenceTests(unittest.TestCase):
    """route_units takes only a plan row whose route is the official package of the unit's line with the node gate,
    whatever the selector answers."""

    def test_a_route_row_that_is_not_the_official_package_of_the_line_is_refused(self):
        rows = ({'unit': 'nodejs24', 'origin': 'rota-alternativa', 'packages': ['image-base-nodejs-22'], 'gates': ['node']},
                {'unit': 'nodejs24', 'origin': 'rota-alternativa', 'packages': ['image-base-nodejs-24'], 'gates': []},
                {'unit': 'nodejs24', 'origin': 'rota-alternativa', 'packages': ['image-base-nodejs-24', 'x'], 'gates': ['node']})
        for row in rows:
            fake = SimpleNamespace(ROTA='rota-alternativa', PIPELINE=Path('.'), load_declaration=lambda path: {},
                                   classify=lambda members, declaration: [row])
            with self.subTest(row=row), patch.object(gate, 'route_select', return_value=fake), \
                    self.assertRaisesRegex(ValueError, 'não é o pacote oficial'):
                gate.route_units(['nodejs24', 'nodejs24-dev'])
        good = {'unit': 'nodejs24', 'origin': 'rota-alternativa', 'packages': ['image-base-nodejs-24'], 'gates': ['node']}
        seen = []
        fake = SimpleNamespace(ROTA='rota-alternativa', PIPELINE=Path('.'), load_declaration=lambda path: {},
                               classify=lambda members, declaration: seen.append(members) or [good])
        with patch.object(gate, 'route_select', return_value=fake):
            self.assertEqual(gate.route_units(['nodejs24']), ['nodejs24'])
        self.assertEqual(seen, [['nodejs24', 'nodejs24-dev']])     # each unit present is classified whole


if __name__ == '__main__': unittest.main()
