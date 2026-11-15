"""Delta test for pipeline/scripts/scan_counts.py (Janela DEV V2 1), outside the CI discovery.

The scan script lives in pipeline/scripts and is not part of the installed distroless_factory
package, so this test imports it by path and lives in build_tests/ (the same place as the other
build-only tests), never under tests/. It exercises the one piece of non-trivial new logic:
count_by_severity, which maps a Trivy JSON report to counts per severity. The build, scan and
publish themselves need apko, melange, Trivy and a registry and are proven by the workflow run,
not here.

Run, without network, from the repository root:

    <python> -I -B -m unittest discover -s build_tests -t build_tests -v
"""
import importlib.util
import hashlib
import json
import os
from pathlib import Path
import runpy
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

_SCRIPT = Path(__file__).resolve().parents[1] / 'pipeline' / 'scripts' / 'scan_counts.py'


def _load():
    # oci_artifact sits next to scan_counts; put that directory on the path for the import.
    import sys
    directory = str(_SCRIPT.parent)
    if directory not in sys.path:
        sys.path.insert(0, directory)
    spec = importlib.util.spec_from_file_location('scan_counts', _SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


scan_counts = _load()


class CountBySeverityTests(unittest.TestCase):
    def test_empty_report_counts_zero_everywhere(self):
        self.assertEqual(
            scan_counts.count_by_severity({}),
            {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'UNKNOWN': 0})

    def test_results_without_vulnerabilities_count_zero(self):
        report = {'Results': [{'Target': 'go', 'Vulnerabilities': None},
                              {'Target': 'os'}]}
        self.assertEqual(sum(scan_counts.count_by_severity(report).values()), 0)

    def test_each_severity_is_counted_in_its_own_bucket(self):
        report = {'Results': [
            {'Vulnerabilities': [
                {'Severity': 'CRITICAL'}, {'Severity': 'CRITICAL'}, {'Severity': 'HIGH'},
                {'Severity': 'MEDIUM'}, {'Severity': 'LOW'}]},
            {'Vulnerabilities': [{'Severity': 'HIGH'}]}]}
        self.assertEqual(
            scan_counts.count_by_severity(report),
            {'CRITICAL': 2, 'HIGH': 2, 'MEDIUM': 1, 'LOW': 1, 'UNKNOWN': 0})

    def test_absent_or_unexpected_severity_falls_into_unknown(self):
        report = {'Results': [{'Vulnerabilities': [
            {'Severity': 'NEGLIGIBLE'}, {'VulnerabilityID': 'CVE-0', 'PkgName': 'p'}]}]}
        counts = scan_counts.count_by_severity(report)
        self.assertEqual(counts['UNKNOWN'], 2)
        self.assertEqual(counts['CRITICAL'] + counts['HIGH'] + counts['MEDIUM'] + counts['LOW'], 0)


RUN_ENV = {'GITHUB_RUN_ID': '17', 'GITHUB_RUN_ATTEMPT': '2'}
INDEX_TYPE = 'application/vnd.oci.image.index.v1+json'
MANIFEST_TYPE = 'application/vnd.oci.image.manifest.v1+json'


def fixture_layout(root, name='member'):
    """Independent OCI bytes/digests, not a copy of the classifier's oracle."""
    layout = Path(root) / (name + '.oci')
    blobs = layout / 'blobs' / 'sha256'
    blobs.mkdir(parents=True)

    def put(document, media):
        raw = json.dumps(document, sort_keys=True, separators=(',', ':')).encode()
        digest = 'sha256:' + hashlib.sha256(raw).hexdigest()
        (blobs / digest[7:]).write_bytes(raw)
        return {'mediaType': media, 'digest': digest, 'size': len(raw)}

    manifests, config_digests, manifest_digests = [], {}, {}
    for arch in ('amd64', 'arm64'):
        config = put({'architecture': arch, 'os': 'linux',
                      'rootfs': {'type': 'layers', 'diff_ids': []}},
                     'application/vnd.oci.image.config.v1+json')
        manifest = put({'schemaVersion': 2, 'mediaType': MANIFEST_TYPE,
                        'config': config, 'layers': []}, MANIFEST_TYPE)
        config_digests[arch] = config['digest']
        manifest_digests[arch] = manifest['digest']
        manifests.append({**manifest, 'platform': {'os': 'linux', 'architecture': arch}})
    index = put({'schemaVersion': 2, 'mediaType': INDEX_TYPE, 'manifests': manifests}, INDEX_TYPE)
    (layout / 'index.json').write_text(json.dumps({'schemaVersion': 2, 'mediaType': INDEX_TYPE,
                                                  'manifests': [index]}))
    (layout / 'oci-layout').write_text('{"imageLayoutVersion":"1.0.0"}')
    (layout / 'validated-index.json').write_text(json.dumps({
        'digest': index['digest'],
        'platforms': {'linux/' + a: manifest_digests[a] for a in ('amd64', 'arm64')}}))
    return {'layout': layout, 'index': index['digest'],
            'configs': config_digests, 'manifests': manifest_digests}


def fixture_report(fixture, arch, kind='clean'):
    result = {'Target': 'synthetic image', 'Class': 'os-pkgs', 'Type': 'wolfi'}
    if kind == 'vulnerability':
        result['Vulnerabilities'] = [{'VulnerabilityID': 'CVE-SYNTHETIC',
                                     'PkgName': 'fixture', 'InstalledVersion': '1',
                                     'FixedVersion': '2', 'Severity': 'HIGH'}]
    elif kind == 'secret':
        result = {'Target': 'synthetic file', 'Class': 'secret',
                  'Secrets': [{'RuleID': 'synthetic-rule', 'Severity': 'HIGH',
                               'Match': 'synthetic-only-private'}]}
    return {'SchemaVersion': 2, 'Trivy': {'Version': '0.76.2'},
            'ArtifactType': 'container_image',
            'Metadata': {'ImageID': fixture['configs'][arch],
                         'ImageConfig': {'architecture': arch, 'os': 'linux'}},
            'Results': [result]}


def fake_trivy(fixture, cases=None, calls=None):
    cases = cases or {}

    def run(command, **kwargs):
        arch = command[command.index('--platform') + 1].split('/')[1]
        case = cases.get(arch, cases.get('*', {}))
        if calls is not None:
            calls.append((command, kwargs))
        if 'raise' in case:
            raise case['raise']
        report = fixture_report(fixture, arch, case.get('kind', 'clean'))
        if case.get('modify'):
            case['modify'](report)
        path = Path(command[command.index('--output') + 1])
        raw = case.get('raw', json.dumps(report).encode())
        if raw is not None:
            path.write_bytes(raw)
        found = any(r.get('Vulnerabilities') or r.get('Secrets') for r in report.get('Results', []))
        code = int(command[command.index('--exit-code') + 1]) if found else 0
        if 'exit' in case:
            code = case['exit']
        if case.get('after'):
            case['after'](path)
        return SimpleNamespace(returncode=code)

    return run


class LegacyScanBytesTests(unittest.TestCase):
    """Expected field order/bytes fixed from the base, independent of batch helpers."""

    def check_vector(self, kind='clean', wrong_arch=False, invalid=False):
        with tempfile.TemporaryDirectory() as tmp:
            fixture = fixture_layout(tmp)
            reports = Path(tmp) / 'reports'
            calls = []
            case = {'kind': kind}
            if wrong_arch:
                case['modify'] = lambda r: r['Metadata']['ImageConfig'].update(
                    architecture='arm64' if r['Metadata']['ImageConfig']['architecture'] == 'amd64' else 'amd64')
            patches = [mock.patch.object(scan_counts.subprocess, 'run',
                                         side_effect=fake_trivy(fixture, {'*': case}, calls))]
            if invalid:
                patches.append(mock.patch.object(scan_counts, 'verify',
                                                 side_effect=ValueError('fixture invalid')))
            with patches[0]:
                if invalid:
                    with patches[1]:
                        code = scan_counts.scan_layout(fixture['layout'], reports)
                else:
                    code = scan_counts.scan_layout(fixture['layout'], reports)
            self.assertEqual(code, int(invalid or wrong_arch or kind != 'clean'))
            for arch in ('amd64', 'arm64'):
                expected = {'platform': 'linux/' + arch, 'layout': str(fixture['layout'])}
                if invalid:
                    expected['error'] = 'OCI validation failed: fixture invalid'
                else:
                    expected.update(index_digest=fixture['index'],
                                    manifest_digest=fixture['manifests'][arch],
                                    exit_code=0 if kind == 'clean' else 1,
                                    scanned_architecture=(
                                        ('arm64' if arch == 'amd64' else 'amd64') if wrong_arch else arch))
                    if wrong_arch:
                        expected['error'] = 'scanner read ' + expected['scanned_architecture'] + ', expected ' + arch
                    else:
                        expected['counts'] = {'CRITICAL': 0, 'HIGH': int(kind == 'vulnerability'),
                                              'MEDIUM': 0, 'LOW': 0, 'UNKNOWN': 0}
                self.assertEqual((reports / ('evidence-' + arch + '.json')).read_bytes(),
                                 (json.dumps(expected, indent=2) + '\n').encode())
            for command, kwargs in calls:
                self.assertEqual(command[command.index('--exit-code') + 1], '1')
                self.assertNotIn('--exit-on-eol', command)
                self.assertNotIn('env', kwargs)

    def test_legacy_clean_bytes(self):
        self.check_vector()

    def test_legacy_vulnerability_bytes_and_failure(self):
        self.check_vector('vulnerability')

    def test_legacy_secret_only_bytes_and_failure(self):
        self.check_vector('secret')

    def test_legacy_validation_error_bytes(self):
        self.check_vector(invalid=True)

    def test_legacy_wrong_architecture_bytes(self):
        self.check_vector(wrong_arch=True)


class BatchScanTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.fixture = fixture_layout(self.tmp.name)
        self.reports = Path(self.tmp.name) / 'reports' / 'member'
        self.env = mock.patch.dict(os.environ, {**RUN_ENV, 'TRIVY_RUN_AS_PLUGIN': 'unwanted'})
        self.env.start()
        self.addCleanup(self.env.stop)

    def scan(self, cases=None):
        self.calls = []
        with mock.patch.object(scan_counts.subprocess, 'run',
                               side_effect=fake_trivy(self.fixture, cases, self.calls)):
            return scan_counts.scan_layout(self.fixture['layout'], self.reports, batch=True)

    def evidence(self, arch):
        return json.loads((self.reports / ('evidence-' + arch + '.json')).read_text())

    def assert_error(self):
        self.assertEqual(self.evidence('amd64')['classification'], 'ERROR')
        self.assertIn('error', self.evidence('amd64'))

    def test_clean_binds_both_platforms_and_raw_reports(self):
        self.assertEqual(self.scan(), 0)
        executions = set()
        for arch in ('amd64', 'arm64'):
            evidence = self.evidence(arch)
            self.assertEqual(evidence['classification'], 'CLEAN')
            self.assertEqual(evidence['release_id'], 'r17-a2')
            self.assertEqual(evidence['index_digest'], self.fixture['index'])
            self.assertEqual(evidence['manifest_digest'], self.fixture['manifests'][arch])
            self.assertEqual(evidence['config_digest'], self.fixture['configs'][arch])
            self.assertEqual(evidence['scanned_os'], 'linux')
            raw = (self.reports / ('trivy-' + arch + '.json')).read_bytes()
            self.assertEqual(evidence['report_sha256'], hashlib.sha256(raw).hexdigest())
            self.assertEqual(evidence['finding_counts'], {'vulnerabilities': 0, 'secrets': 0})
            executions.add(evidence['execution_id'])
        self.assertEqual(len(executions), 1)
        for command, kwargs in self.calls:
            self.assertEqual(command[command.index('--exit-code') + 1], '10')
            self.assertEqual(command[command.index('--exit-on-eol') + 1], '0')
            self.assertEqual(command[command.index('--scanners') + 1], 'vuln,secret')
            self.assertEqual(command[command.index('--severity') + 1], 'CRITICAL,HIGH,MEDIUM,LOW')
            self.assertIn('--ignore-unfixed', command)
            self.assertNotIn('TRIVY_RUN_AS_PLUGIN', kwargs['env'])

    def test_vulnerability_is_complete_findings(self):
        self.assertEqual(self.scan({'*': {'kind': 'vulnerability'}}), 0)
        evidence = self.evidence('amd64')
        self.assertEqual(evidence['exit_code'], 10)
        self.assertEqual(evidence['classification'], 'FINDINGS')
        self.assertEqual(evidence['finding_counts'], {'vulnerabilities': 1, 'secrets': 0})

    def test_secret_without_vulnerability_is_complete_findings(self):
        self.assertEqual(self.scan({'*': {'kind': 'secret'}}), 0)
        evidence = self.evidence('amd64')
        self.assertEqual(evidence['classification'], 'FINDINGS')
        self.assertEqual(evidence['finding_counts'], {'vulnerabilities': 0, 'secrets': 1})
        self.assertEqual(sum(evidence['counts'].values()), 0)
        self.assertNotIn('synthetic-only-private', json.dumps(evidence))

    def test_clean_and_finding_platforms_are_both_preserved(self):
        self.assertEqual(self.scan({'arm64': {'kind': 'secret'}}), 0)
        self.assertEqual(self.evidence('amd64')['classification'], 'CLEAN')
        self.assertEqual(self.evidence('arm64')['classification'], 'FINDINGS')

    def test_unreadable_or_absent_report_is_error(self):
        for raw in (None, b'', b'{', b'[]', b'null', b'\xff'):
            with self.subTest(raw=raw):
                self.assertEqual(self.scan({'*': {'raw': raw}}), 3)
                self.assert_error()

    def test_execution_exception_is_error(self):
        for error in (OSError('synthetic execution error'), FileNotFoundError('no scanner')):
            with self.subTest(error=type(error).__name__):
                self.assertEqual(self.scan({'*': {'raise': error}}), 3)
                self.assert_error()

    def test_fatal_after_valid_findings_report_is_error(self):
        self.assertEqual(self.scan({'*': {'kind': 'vulnerability', 'exit': 1}}), 3)
        self.assert_error()
        self.assertEqual(self.evidence('amd64')['exit_code'], 1)

    def test_unexpected_process_status_is_error(self):
        for code in (2, 3, 20, -9, None, True):
            with self.subTest(code=code):
                self.assertEqual(self.scan({'*': {'kind': 'vulnerability', 'exit': code}}), 3)
                self.assert_error()

    def test_inconsistent_process_and_report_is_error(self):
        for case in ({'kind': 'vulnerability', 'exit': 0},
                     {'kind': 'secret', 'exit': 0}, {'exit': 10}):
            with self.subTest(case=case):
                self.assertEqual(self.scan({'*': case}), 3)
                self.assert_error()

    def test_wrong_architecture_is_error(self):
        self.assertEqual(self.scan({'*': {'modify': lambda r: r['Metadata']['ImageConfig'].update(
            architecture='s390x')}}), 3)
        self.assert_error()

    def test_wrong_os_is_error(self):
        self.assertEqual(self.scan({'*': {'modify': lambda r: r['Metadata']['ImageConfig'].update(
            os='windows')}}), 3)
        self.assert_error()

    def test_foreign_image_config_digest_is_error(self):
        self.assertEqual(self.scan({'*': {'modify': lambda r: r['Metadata'].update(
            ImageID='sha256:' + 'f' * 64)}}), 3)
        self.assert_error()

    def test_report_version_must_be_pinned(self):
        for value in ({'Version': '0.74.0'}, {}, [], None, '0.76.2'):
            with self.subTest(version=value):
                self.assertEqual(self.scan({'*': {'modify': lambda r: r.update(Trivy=value)}}), 3)
                self.assert_error()

    def test_malformed_findings_are_not_normalized_to_zero(self):
        for value in (None, {}, 'not an array', [None], [{'Severity': 'HIGH'}]):
            with self.subTest(value=value):
                self.assertEqual(self.scan({'*': {'modify': lambda r: r['Results'][0].update(
                    Vulnerabilities=value)}}), 3)
                self.assert_error()

    def test_omitted_empty_results_is_valid_per_pinned_json_schema(self):
        self.assertEqual(self.scan({'*': {'modify': lambda r: r.pop('Results')}}), 0)
        self.assertEqual(self.evidence('amd64')['classification'], 'CLEAN')

    def test_documented_unfixed_filter_changes_report_not_policy(self):
        # Two supplied reports, not a claimed execution of Trivy's filter:
        # --ignore-unfixed removes this unfixed vulnerability upstream.
        expected = scan_counts.expected_image(self.fixture['layout'])
        filtered = fixture_report(self.fixture, 'amd64', 'clean')
        unfiltered = fixture_report(self.fixture, 'amd64', 'vulnerability')
        unfiltered['Results'][0]['Vulnerabilities'][0]['FixedVersion'] = ''
        clean = scan_counts.report_facts(json.dumps(filtered).encode(), expected, 'linux/amd64')
        finding = scan_counts.report_facts(json.dumps(unfiltered).encode(), expected, 'linux/amd64')
        self.assertEqual(scan_counts.finding_classification(0, clean['finding_counts']), 'CLEAN')
        self.assertEqual(scan_counts.finding_classification(10, finding['finding_counts']), 'FINDINGS')
        self.assertEqual(finding['finding_counts']['vulnerabilities'], 1)

    def test_duplicate_json_keys_are_invalid(self):
        raw = json.dumps(fixture_report(self.fixture, 'amd64')).encode()
        raw = raw[:-1] + b', "Results": []}'
        self.assertEqual(self.scan({'*': {'raw': raw}}), 3)
        self.assert_error()

    def test_prepared_digest_mismatch_is_error(self):
        path = self.fixture['layout'] / 'validated-index.json'
        data = json.loads(path.read_text())
        data['digest'] = 'sha256:' + 'f' * 64
        path.write_text(json.dumps(data))
        self.assertEqual(self.scan(), 3)
        self.assertEqual(self.calls, [])
        self.assert_error()

    def test_oci_change_during_scan_invalidates_both_receipts(self):
        def change(_):
            p = self.fixture['layout'] / 'validated-index.json'
            d = json.loads(p.read_text())
            d['digest'] = 'sha256:' + 'f' * 64
            p.write_text(json.dumps(d))
        self.assertEqual(self.scan({'amd64': {'after': change}}), 3)
        for arch in ('amd64', 'arm64'):
            self.assertEqual(self.evidence(arch)['classification'], 'ERROR')

    def test_interruption_cannot_leave_old_successful_second_platform(self):
        self.assertEqual(self.scan(), 0)
        old = self.evidence('arm64')['execution_id']
        def interrupt(command, **kwargs):
            arm = self.evidence('arm64')
            self.assertEqual(arm['classification'], 'ERROR')
            self.assertNotEqual(arm['execution_id'], old)
            raise KeyboardInterrupt()
        with mock.patch.object(scan_counts.subprocess, 'run', side_effect=interrupt):
            with self.assertRaises(KeyboardInterrupt):
                scan_counts.scan_layout(self.fixture['layout'], self.reports, batch=True)
        self.assertEqual(self.evidence('arm64')['classification'], 'ERROR')

    def test_cli_dispatches_batch_and_preserves_argument_errors(self):
        with mock.patch.object(sys, 'argv', [str(_SCRIPT), str(self.fixture['layout']),
                                            str(self.reports), '--batch']), \
             mock.patch('subprocess.run', side_effect=fake_trivy(self.fixture)):
            with self.assertRaises(SystemExit) as got:
                runpy.run_path(str(_SCRIPT), run_name='__main__')
            self.assertEqual(got.exception.code, 0)
        with mock.patch.object(sys, 'argv', [str(_SCRIPT), '--unknown']):
            with self.assertRaises(SystemExit) as got:
                runpy.run_path(str(_SCRIPT), run_name='__main__')
            self.assertEqual(got.exception.code, 2)


if __name__ == '__main__':
    unittest.main()
