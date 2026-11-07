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
from pathlib import Path
import unittest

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


if __name__ == '__main__':
    unittest.main()
