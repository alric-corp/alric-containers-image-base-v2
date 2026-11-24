"""The verifier keeps the Trivy ``Class`` and ``Type`` of each finding (CL-14 §9.3, #111).

Through ``_platform_scan``, the parser the verifier uses, over the synthetic report of
tests/fixtures/verifier/trivy-report.json (``os-pkgs``/``wolfi``). Absent or not text, both are
'' and the call does not end: the change adds no ``Indeterminate`` path.
"""
import json
import unittest

from distroless_factory.adapters import verifier as vmod
from distroless_factory.adapters.verifier import PlatformScan, ScanFinding
from tests.unit.adapters.verifier_doubles import trivy_report

REFERENCE = 'registry.invalid/image-base-go1-26@sha256:' + '1' * 64


class _Call:
    """What ``_platform_scan`` needs of a call: an ``indeterminate`` builder, which must not be used."""

    class Stop(Exception):
        pass

    def indeterminate(self, why, cause):
        return _Call.Stop(why, cause)


class _Completion:
    def __init__(self, stdout):
        self.stdout = stdout


def parse(document):
    return vmod._platform_scan(_Call(), _Completion(json.dumps(document).encode()), REFERENCE, 'linux/amd64')


class ResultClassTests(unittest.TestCase):
    def setUp(self):
        self.document = json.loads(trivy_report(REFERENCE, 'linux/amd64'))

    def test_class_and_type_of_the_result_reach_the_finding(self):
        scan = parse(self.document)
        self.assertIsInstance(scan, PlatformScan)
        (finding,) = scan.findings
        self.assertEqual((finding.result_class, finding.result_type), ('os-pkgs', 'wolfi'))
        self.assertEqual(finding, ScanFinding(f'{REFERENCE} (wolfi 20230201)', 'CVE-2099-0001', 'synthetic-lib',
                                              '1.0.0-r0', '1.0.0-r1', 'fixed', 'LOW', 'os-pkgs', 'wolfi'))

    def test_absent_or_not_text_is_empty_and_the_call_goes_on(self):
        for name, value in (('absent', None), ('null', 'null'), ('number', 7), ('list', ['os-pkgs'])):
            for key in ('Class', 'Type'):
                document = json.loads(json.dumps(self.document))
                if value is None:
                    del document['Results'][0][key]
                else:
                    document['Results'][0][key] = None if value == 'null' else value
                with self.subTest(case=name, key=key):
                    (finding,) = parse(document).findings
                    self.assertEqual(getattr(finding, 'result_class' if key == 'Class' else 'result_type'), '')

    def test_a_finding_built_with_seven_fields_keeps_working(self):
        finding = ScanFinding('t', 'CVE-1', 'p', '1', '2', 'fixed', 'HIGH')
        self.assertEqual((finding.result_class, finding.result_type), ('', ''))


if __name__ == '__main__':
    unittest.main()
