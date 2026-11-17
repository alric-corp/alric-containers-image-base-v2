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

    def test_other_languages_skip_without_tools_or_network(self):
        with tempfile.TemporaryDirectory() as tmp:
            members, out = Path(tmp) / 'members', Path(tmp) / 'reports'
            members.write_text('python3-14\npython3-14-dev\n')
            p = subprocess.run([sys.executable, '-B', str(ROOT / 'pipeline/scripts/node_gate.py'), 'scan',
                                '--members', str(members), '--reports', str(out)], capture_output=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertFalse(out.exists())


if __name__ == '__main__': unittest.main()
