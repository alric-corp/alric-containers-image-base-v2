"""The four real J1 Trivy reports through the verifier's own parser and then DecScanJudge.

The existing test_scan_policy only checks that the J1 reports are empty and judges synthetic
scans. This passes the reports through ``_platform_scan`` (the same parser the verifier uses to
turn a Trivy report into a PlatformScan), then through DecScanJudge, proving the real reports
parse and the judge concludes over the parsed objects. The reports are clean, so the judge
passes; the FAILED and unfixed-recording paths stay in the synthetic test (those reports used
--ignore-unfixed). Provenance of the fixtures: tests/fixtures/scan_policy/PROCEDENCIA.md.
"""
import json
import pathlib
import unittest

from distroless_factory.adapters import verifier as vmod
from distroless_factory.adapters.scan_policy import DecScanJudge
from distroless_factory.adapters.verifier import PlatformScan
from distroless_factory.lifecycle.identity import BuildTag
from distroless_factory.lifecycle.model import Environment, ImageCandidate

FIXTURES = pathlib.Path(__file__).resolve().parents[2] / 'fixtures' / 'scan_policy'
# Each fixture, with the reference (its own ArtifactName) and platform the report was made for.
REPORTS = {
    'go1-26': [('j1-go1-26-amd64.json', 'linux/amd64'), ('j1-go1-26-arm64.json', 'linux/arm64')],
    'go1-26-dev': [('j1-go1-26-dev-amd64.json', 'linux/amd64'), ('j1-go1-26-dev-arm64.json', 'linux/arm64')],
}


class _FakeCall:
    """The minimum ``_platform_scan`` needs of a verifier call: an ``indeterminate`` builder."""

    class _Stop(Exception):
        pass

    def indeterminate(self, why):
        return _FakeCall._Stop(why)


class _FakeCompletion:
    """Only ``stdout`` is read by ``_platform_scan``."""

    def __init__(self, stdout):
        self.stdout = stdout


def _image(artifact):
    return ImageCandidate(artifact, 'sha256:' + '1' * 64, BuildTag.parse('071126-0100-r1-a1'))


class RealReportsThroughParserAndJudgeTests(unittest.TestCase):
    def _platform_scan(self, name, platform):
        raw = (FIXTURES / name).read_bytes()
        document = json.loads(raw)
        reference = document['ArtifactName']   # the report's own ArtifactName is the reference it carries
        scan = vmod._platform_scan(_FakeCall(), _FakeCompletion(raw), reference, platform)
        self.assertIsInstance(scan, PlatformScan)
        return scan

    def test_each_real_report_parses_to_a_platform_scan(self):
        for name, platform in [item for items in REPORTS.values() for item in items]:
            with self.subTest(report=name):
                scan = self._platform_scan(name, platform)
                self.assertEqual(scan.platform, platform)
                # The J1 reports are clean (no Vulnerabilities, no Secrets).
                self.assertEqual(scan.findings, ())
                self.assertEqual(scan.secrets, ())

    def test_the_judge_passes_each_clean_unit_over_the_parsed_reports(self):
        judge = DecScanJudge()
        for unit, reports in REPORTS.items():
            with self.subTest(unit=unit):
                scans = tuple(self._platform_scan(name, platform) for name, platform in reports)
                conclusion = judge.judge(Environment.DEV, _image(unit), scans)
                self.assertTrue(conclusion.satisfied, conclusion.detail)
                self.assertIn('no vulnerabilities reported by this scan', conclusion.detail)


if __name__ == '__main__':
    unittest.main()
