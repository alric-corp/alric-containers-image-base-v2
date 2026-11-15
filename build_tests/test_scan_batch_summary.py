"""Offline producer/consumer controls for F-2A, with synthetic OCI/report bytes."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from test_scan_counts import (RUN_ENV, fake_trivy, fixture_layout, scan_counts)


_SCRIPT = Path(__file__).resolve().parents[1] / 'pipeline/scripts/scan_batch_summary.py'
spec = importlib.util.spec_from_file_location('scan_batch_summary', _SCRIPT)
summary = importlib.util.module_from_spec(spec)
spec.loader.exec_module(summary)


class BatchSummaryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.reports = self.root / 'reports'
        self.reports.mkdir()
        self.members = self.root / 'members'
        self.members.write_text('first\nmiddle\nlast\n')
        self.out = self.reports / 'batch-summary.json'
        self.inputs = {'release_id': 'r17-a2', 'sha': 'a' * 40,
                       'window': 'synthetic-window', 'publish': False,
                       'units': 'synthetic-unit-a synthetic-unit-b'}
        self.fixtures = {}
        self.seed()

    def seed(self, kind='clean', middle_error=False):
        for name in ('first', 'middle', 'last'):
            fixture = self.fixtures.get(name) or fixture_layout(self.root, name)
            self.fixtures[name] = fixture
            case = {'kind': kind}
            if name == 'middle' and middle_error:
                case['exit'] = 1
            with mock.patch.dict(os.environ, RUN_ENV), \
                 mock.patch.object(scan_counts.subprocess, 'run',
                                   side_effect=fake_trivy(fixture, {'*': case})):
                code = scan_counts.scan_layout(fixture['layout'], self.reports / name, batch=True)
            self.assertEqual(code, 3 if name == 'middle' and middle_error else 0)

    def run_summary(self, **kwargs):
        with mock.patch('subprocess.run', side_effect=AssertionError('reader must not run tools')):
            return summary.summarize(self.reports, self.members, self.out,
                                     **{**self.inputs, **kwargs})

    def result(self):
        return json.loads(self.out.read_text())

    def receipt_path(self, member='middle', arch='amd64'):
        return self.reports / member / ('evidence-' + arch + '.json')

    def alter(self, change, member='middle', arch='amd64'):
        path = self.receipt_path(member, arch)
        data = json.loads(path.read_text())
        change(data)
        path.write_text(json.dumps(data))

    def alter_report(self, change, member='middle', arch='amd64'):
        path = self.reports / member / ('trivy-' + arch + '.json')
        data = json.loads(path.read_text())
        change(data)
        raw = json.dumps(data).encode()
        path.write_bytes(raw)
        self.alter(lambda e: e.update(report_sha256=hashlib.sha256(raw).hexdigest()), member, arch)

    def assert_bad(self):
        self.assertEqual(self.run_summary(), 3)
        self.assertFalse(self.result()['complete'])
        self.assertTrue(self.result()['errors'])

    def test_complete_clean_batch_has_real_bindings_and_boolean_input(self):
        self.assertEqual(self.run_summary(publish=True), 0)
        got = self.result()
        self.assertEqual(got['schema_version'], 1)
        self.assertIs(got['dispatch_inputs']['publish'], True)
        self.assertEqual(got['dispatch_inputs']['sha'], 'a' * 40)
        self.assertEqual(got['totals']['CLEAN'], 6)
        self.assertEqual(got['totals']['validated_platforms'], 6)
        self.assertTrue(got['complete'])
        self.assertEqual(list(got['members']), ['first', 'middle', 'last'])
        for name, fixture in self.fixtures.items():
            member = got['members'][name]
            self.assertEqual(member['index_digest'], fixture['index'])
            for arch in ('amd64', 'arm64'):
                value = member['platforms']['linux/' + arch]
                self.assertEqual(value['manifest_digest'], fixture['manifests'][arch])
                self.assertEqual(value['config_digest'], fixture['configs'][arch])

    def test_all_members_with_findings_are_complete_not_policy_approved(self):
        self.seed('secret')
        self.assertEqual(self.run_summary(), 0)
        got = self.result()
        self.assertEqual(got['totals']['FINDINGS'], 6)
        self.assertEqual(got['totals']['finding_counts'], {'vulnerabilities': 0, 'secrets': 6})
        self.assertTrue(got['complete'])
        self.assertNotIn('approved', json.dumps(got))
        self.assertNotIn('synthetic-only-private', json.dumps(got))

    def test_middle_error_preserves_first_and_last_findings(self):
        self.seed('vulnerability', middle_error=True)
        self.assertEqual(self.run_summary(), 3)
        got = self.result()
        self.assertEqual(list(got['members']), ['first', 'middle', 'last'])
        self.assertEqual(got['totals']['FINDINGS'], 4)
        self.assertEqual(got['totals']['ERROR'], 2)
        self.assertEqual(got['totals']['finding_counts']['vulnerabilities'], 4)
        self.assertTrue(any(e.get('member') == 'middle' for e in got['errors']))

    def test_missing_expected_member_is_error_not_silently_omitted(self):
        # Rename only the synthetic reports dir; the expected members file stays fixed.
        hidden = self.root / 'middle-hidden'
        (self.reports / 'middle').rename(hidden)
        self.assert_bad()
        self.assertIn('middle', self.result()['members'])
        self.assertEqual(self.result()['members']['middle']['platforms']['linux/amd64']['classification'], 'ERROR')

    def test_missing_platform_evidence_is_error(self):
        self.receipt_path().unlink()
        self.assert_bad()

    def test_missing_raw_report_is_error(self):
        (self.reports / 'middle' / 'trivy-arm64.json').unlink()
        self.assert_bad()

    def test_unreadable_raw_report_is_error(self):
        (self.reports / 'middle' / 'trivy-amd64.json').write_text('{')
        self.assert_bad()

    def test_raw_report_hash_must_match(self):
        self.alter(lambda e: e.update(report_sha256='f' * 64))
        self.assert_bad()

    def test_both_receipts_with_same_foreign_index_still_fail_expected_layout(self):
        for arch in ('amd64', 'arm64'):
            self.alter(lambda e: e.update(index_digest='sha256:' + 'f' * 64), arch=arch)
        self.assert_bad()

    def test_manifest_must_match_expected_layout(self):
        self.alter(lambda e: e.update(manifest_digest='sha256:' + 'f' * 64))
        self.assert_bad()

    def test_report_config_must_match_oci_even_with_updated_report_hash(self):
        self.alter_report(lambda r: r['Metadata'].update(ImageID='sha256:' + 'f' * 64))
        self.assert_bad()

    def test_wrong_report_architecture_is_error_even_with_updated_hash(self):
        self.alter_report(lambda r: r['Metadata']['ImageConfig'].update(architecture='s390x'))
        self.assert_bad()

    def test_false_clean_claim_is_recomputed(self):
        self.seed('vulnerability')
        self.alter(lambda e: e.update(classification='CLEAN'))
        self.assert_bad()

    def test_malformed_or_inconsistent_counts_are_error(self):
        original = self.receipt_path().read_bytes()
        for value in (None, {}, {'vulnerabilities': True, 'secrets': 0},
                      {'vulnerabilities': -1, 'secrets': 0},
                      {'vulnerabilities': 9, 'secrets': 0}):
            with self.subTest(value=value):
                self.receipt_path().write_bytes(original)
                self.alter(lambda e: e.update(finding_counts=value))
                self.assert_bad()

    def test_error_key_presence_is_error_even_null_or_empty(self):
        original = self.receipt_path().read_bytes()
        for value in (None, '', False):
            with self.subTest(value=value):
                self.receipt_path().write_bytes(original)
                self.alter(lambda e: e.update(error=value))
                self.assert_bad()

    def test_process_report_combination_is_rechecked(self):
        self.alter(lambda e: e.update(exit_code=10))
        self.assert_bad()

    def test_unexpected_native_exit_two_is_error(self):
        self.alter(lambda e: e.update(exit_code=2))
        self.assert_bad()

    def test_different_platform_execution_ids_are_error(self):
        self.alter(lambda e: e.update(execution_id='f' * 32))
        self.assert_bad()
        for value in self.result()['members']['middle']['platforms'].values():
            self.assertEqual(value['classification'], 'ERROR')

    def test_old_run_or_attempt_is_error(self):
        for arch in ('amd64', 'arm64'):
            self.alter(lambda e: e.update(release_id='r17-a1'), arch=arch)
        self.assert_bad()

    def test_legacy_receipts_are_not_silently_upgraded(self):
        self.alter(lambda e: e.pop('execution_id'))
        self.assert_bad()

    def test_unexpected_member_directory_is_error(self):
        (self.reports / 'foreign').mkdir()
        self.assert_bad()

    def test_foreign_layout_path_is_error(self):
        self.alter(lambda e: e.update(layout=str(self.fixtures['first']['layout'])))
        self.assert_bad()

    def test_expected_oci_is_read_and_rechecked(self):
        real = summary.expected_image
        calls = {}
        def changed(path):
            value = real(path)
            calls[str(path)] = calls.get(str(path), 0) + 1
            if path.name == 'middle.oci' and calls[str(path)] > 1:
                value['index_digest'] = 'sha256:' + 'f' * 64
            return value
        with mock.patch.object(summary, 'expected_image', side_effect=changed):
            self.assert_bad()

    def test_symlink_report_is_refused(self):
        path = self.reports / 'middle' / 'trivy-amd64.json'
        target = self.root / 'other-report'
        target.write_bytes(path.read_bytes())
        path.unlink()
        path.symlink_to(target)
        self.assert_bad()

    def test_bad_member_files_write_error_summary(self):
        for content in ('', 'first\nfirst\n', '../escape\n', 'first\n\nmiddle\n', ' first\n'):
            with self.subTest(content=content):
                self.members.write_text(content)
                self.assert_bad()

    def test_input_validation_writes_error_summary(self):
        for bad in ({'release_id': 'bad'}, {'sha': 'short'}, {'window': ''},
                    {'units': 'only-one'}, {'units': 'a a'}, {'publish': 'false'}):
            with self.subTest(bad=bad):
                self.assertEqual(self.run_summary(**bad), 3)
                self.assertFalse(self.result()['complete'])

    def test_no_publication_fields_are_generated_or_copied(self):
        self.alter(lambda e: e.update(published_digest='not-real', read_back_matches=True,
                                     image_tag_sent='stable', signature={'fake': True}))
        self.assertEqual(self.run_summary(publish=True), 0)
        forbidden = {'published_digest', 'read_back_matches', 'image_tag_sent', 'signature'}
        def check(value):
            if isinstance(value, dict):
                self.assertFalse(forbidden.intersection(value))
                for child in value.values():
                    check(child)
            elif isinstance(value, list):
                for child in value:
                    check(child)
        check(self.result())

    def test_summary_writes_only_out_json(self):
        before = {p.relative_to(self.root): p.read_bytes() for p in self.root.rglob('*') if p.is_file()}
        self.assertEqual(self.run_summary(), 0)
        after = {p.relative_to(self.root): p.read_bytes() for p in self.root.rglob('*') if p.is_file()}
        after.pop(self.out.relative_to(self.root))
        self.assertEqual(before, after)

    def test_output_must_not_overwrite_input_or_follow_symlink(self):
        targets = [self.members, self.receipt_path(),
                   self.fixtures['middle']['layout'] / 'index.json']
        for target in targets:
            with self.subTest(target=target.name):
                before = target.read_bytes()
                self.assertEqual(summary.summarize(self.reports, self.members, target,
                                                    **self.inputs), 3)
                self.assertEqual(target.read_bytes(), before)
        target = self.root / 'existing'
        target.write_text('unchanged')
        self.out.symlink_to(target)
        self.assertEqual(self.run_summary(), 3)
        self.assertEqual(target.read_text(), 'unchanged')

    def test_cli_preserves_publish_boolean_and_usage_errors(self):
        args = [str(self.reports), str(self.members), str(self.out),
                '--release-id', 'r17-a2', '--sha', 'a' * 40, '--window', 'synthetic-window',
                '--publish', 'false', '--units', 'synthetic-unit-a synthetic-unit-b']
        self.assertEqual(summary.main(args), 0)
        self.assertIs(self.result()['dispatch_inputs']['publish'], False)
        bad = args.copy()
        bad[bad.index('--publish') + 1] = 'False'
        with self.assertRaises(SystemExit) as got:
            summary.main(bad)
        self.assertEqual(got.exception.code, 2)


if __name__ == '__main__':
    unittest.main()
