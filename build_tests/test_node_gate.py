"""Contraprovas do gate, sem Docker/rede e sem resultados alterados de scanner real."""
from datetime import datetime, timezone
import copy
import gzip
import hashlib
import importlib.util
import io
import json
from pathlib import Path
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
        self.assertEqual(gate.verdict({'m': [{'result': 'PASS_ANALYSIS'}]}, {'result': 'CURRENT'}), 'PASS')
        for state in ('NEWER_SECURITY_RELEASE', 'NEWER_RELEASE', 'INDETERMINATE'):
            self.assertEqual(gate.verdict({'m': [{'result': 'PASS_ANALYSIS'}]}, {'result': state}), 'REJECT')
        for rows in ([], [{'result': 'REJECT'}], [{'result': 'INDETERMINATE'}]):
            self.assertEqual(gate.verdict({'m': rows}, {'result': 'CURRENT'}), 'REJECT')


    def scan_fixture(self, root, environment):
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
                        'sha256': binary_hash}) as process, \
                    patch.object(gate, 'run', side_effect=scanner_fixture), \
                    patch.object(gate, 'analysis', side_effect=lambda *args: original_analysis(*args, now=self.now)):
                rows = gate.scan_image(folder, 'nodejs22', folder, folder / 'reports', database=database)
            paths = folder / 'reports/arm64/identity-paths.json'
            mapping = json.loads(paths.read_text()) if paths.exists() else None
            return rows, calls, mapping, read_root.call_count, process.call_count

    def test_renamed_identical_node_elf_is_rejected_by_the_scan(self):
        root = copy.deepcopy(self.root)
        root['usr/bin/node']['data'] = b'\x7fELFfixture Node executable bytes'
        root['usr/lib/other-library.so'] = {'kind': 'file', 'data': b'\x7fELFfixture unrelated library'}
        rows, calls, mapping, _, _ = self.scan_fixture(root, ['NODE_OPTIONS=--use-openssl-ca'])
        self.assertEqual(rows[0]['result'], 'PASS_ANALYSIS', rows)
        self.assertEqual(gate.verdict({'nodejs22': rows}, {'result': 'CURRENT'}), 'PASS')
        renamed = copy.deepcopy(root)
        renamed['opt/hidden/runtime22'] = copy.deepcopy(root['usr/bin/node'])
        rows, calls, mapping, _, _ = self.scan_fixture(renamed, ['NODE_OPTIONS=--use-openssl-ca'])
        self.assertEqual(rows[0]['result'], 'INDETERMINATE', rows)
        self.assertIn('arquivos renomeados', rows[0]['reason'])
        self.assertEqual(gate.verdict({'nodejs22': rows}, {'result': 'CURRENT'}), 'REJECT')
        self.assertEqual(mapping[gate.sha(root['usr/bin/node']['data'])],
                         ['usr/bin/node', 'opt/hidden/runtime22'])
        self.assertEqual(calls, ['identity-syft'])

    def test_missing_node_options_is_indeterminate_before_tools_or_process(self):
        root = copy.deepcopy(self.root)
        root['usr/bin/node']['data'] = b'\x7fELFfixture Node executable bytes'
        rows, _, _, _, _ = self.scan_fixture(root, ['NODE_OPTIONS=--use-openssl-ca'])
        self.assertEqual(rows[0]['result'], 'PASS_ANALYSIS', rows)
        self.assertEqual(gate.verdict({'nodejs22': rows}, {'result': 'CURRENT'}), 'PASS')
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


if __name__ == '__main__': unittest.main()
