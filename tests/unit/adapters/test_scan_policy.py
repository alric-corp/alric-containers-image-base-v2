"""DecScanJudge of DEC-23: the DEV scan policy over the Trivy report (CL-14 increment 3).

Real fixtures: the clean J1 Trivy reports (run 42346308351), provenance in
tests/fixtures/scan_policy/PROCEDENCIA.md. They carry no vulnerabilities and no secrets, so
they exercise the PASSED path on a real report. The J1 reports were produced with
--ignore-unfixed and so do not prove the unfixed-recording path; that path is exercised with
synthetic PlatformScan objects, labelled as such.

Edge cases are synthetic PlatformScan objects, each labelled synthetic: a fixable CRITICAL/HIGH
fails; a confirmed secret fails; MEDIUM/LOW and unfixed are recorded, not failed; the detail
never claims an absence of CVEs.
"""
import json
import pathlib
import unittest

from distroless_factory.adapters.scan_policy import DecScanJudge
from distroless_factory.adapters.verifier import PlatformScan, ScanFinding, SecretFinding
from distroless_factory.lifecycle.identity import BuildTag
from distroless_factory.lifecycle.model import Environment, ImageCandidate

FIXTURES = pathlib.Path(__file__).resolve().parents[2] / 'fixtures' / 'scan_policy'


def _image():
    # BuildTag is DDMMAA-HHMM-r<run>-a<attempt>; its release_id must match the candidate's.
    return ImageCandidate('go1-26', 'sha256:' + '1' * 64, BuildTag.parse('071126-0100-r1-a1'))


def _vuln(severity, fixed_version, vid='CVE-2026-0001', status='fixed', pkg='libx'):
    return ScanFinding('app', vid, pkg, '1.0', fixed_version, status, severity)


def _scan(findings=(), secrets=(), platform='linux/amd64'):
    return PlatformScan(platform, 'wolfi', '20230201', tuple(findings), tuple(secrets))


class DecScanJudgeTests(unittest.TestCase):
    def setUp(self):
        self.judge = DecScanJudge()
        self.image = _image()

    def judge_scans(self, scans):
        return self.judge.judge(Environment.DEV, self.image, tuple(scans))

    # --- real fixture: a clean J1 report passes --------------------------------------------------

    def test_a_clean_real_j1_report_passes(self):
        # The J1 reports are genuinely empty; confirm that before building the PlatformScan.
        for name in ('j1-go1-26-amd64.json', 'j1-go1-26-dev-amd64.json'):
            document = json.loads((FIXTURES / name).read_text())
            for result in document.get('Results') or []:
                self.assertEqual(result.get('Vulnerabilities', []), [])
                self.assertEqual(result.get('Secrets', []), [])
        conclusion = self.judge_scans([_scan(), _scan(platform='linux/arm64')])
        self.assertTrue(conclusion.satisfied)
        # A clean scan reports what this scan found, not a guarantee about CVEs in general.
        self.assertIn('no vulnerabilities reported by this scan', conclusion.detail)

    # --- DEC-23: fixable CRITICAL/HIGH -> FAILED (synthetic) -------------------------------------

    def test_a_fixable_critical_fails(self):
        conclusion = self.judge_scans([_scan(findings=[_vuln('CRITICAL', '1.1')])])
        self.assertFalse(conclusion.satisfied)
        self.assertIn('fixable CRITICAL/HIGH', conclusion.detail)
        self.assertIn('CVE-2026-0001', conclusion.detail)

    def test_a_fixable_high_fails(self):
        conclusion = self.judge_scans([_scan(findings=[_vuln('HIGH', '2.0')])])
        self.assertFalse(conclusion.satisfied)
        self.assertIn('fixable CRITICAL/HIGH', conclusion.detail)

    def test_an_unfixed_critical_is_recorded_not_failed(self):
        # No FixedVersion: not fixable, so no failure by severity; recorded explicitly.
        conclusion = self.judge_scans([_scan(findings=[_vuln('CRITICAL', '')])])
        self.assertTrue(conclusion.satisfied)
        self.assertIn('without an available fix: 1', conclusion.detail)
        # With findings present, the detail must not claim the scan found none.
        self.assertNotIn('no vulnerabilities reported by this scan', conclusion.detail)

    # --- DEC-23: confirmed secret -> FAILED (synthetic) -----------------------------------------

    def test_a_confirmed_secret_fails(self):
        secret = SecretFinding('app/config', 'aws-access-key-id', 'AWS', 'CRITICAL', 'AWS Access Key')
        conclusion = self.judge_scans([_scan(secrets=[secret])])
        self.assertFalse(conclusion.satisfied)
        self.assertIn('confirmed secrets', conclusion.detail)
        self.assertIn('aws-access-key-id', conclusion.detail)

    # --- DEC-23: MEDIUM/LOW recorded, not failed (synthetic) ------------------------------------

    def test_medium_and_low_are_recorded_not_failed(self):
        conclusion = self.judge_scans([_scan(findings=[_vuln('MEDIUM', '1.1'), _vuln('LOW', '1.1')])])
        self.assertTrue(conclusion.satisfied)
        self.assertIn('MEDIUM=1', conclusion.detail)
        self.assertIn('LOW=1', conclusion.detail)

    def test_counts_and_unfixed_appear_in_the_detail(self):
        scans = [_scan(findings=[_vuln('CRITICAL', ''), _vuln('MEDIUM', '1.1'), _vuln('LOW', '')])]
        conclusion = self.judge_scans(scans)
        self.assertTrue(conclusion.satisfied)  # the CRITICAL is unfixed, so no failure
        self.assertIn('CRITICAL=1', conclusion.detail)
        self.assertIn('without an available fix: 2', conclusion.detail)

    # --- defensive: no readable scan is never satisfied -----------------------------------------

    def test_empty_scan_tuple_is_not_satisfied(self):
        conclusion = self.judge_scans([])
        self.assertFalse(conclusion.satisfied)
        self.assertTrue(conclusion.detail.strip())

    def test_a_fixable_high_on_one_platform_fails_even_if_the_other_is_clean(self):
        scans = [_scan(platform='linux/amd64'),
                 _scan(findings=[_vuln('HIGH', '3.0')], platform='linux/arm64')]
        conclusion = self.judge_scans(scans)
        self.assertFalse(conclusion.satisfied)
        self.assertIn('linux/arm64', conclusion.detail)


if __name__ == '__main__':
    unittest.main()
