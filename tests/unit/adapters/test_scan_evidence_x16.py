"""X-16 (CL-14 §9.5): the scan counts by severity and by class reach the ``verifier`` section of the report.

Offline only: the real ``DecScanJudge`` and the real ``ToolsArtifactVerifier`` over the doubles of
``verifier_doubles``, inside the CL-09 ``VerifierCallLog``. It proves the form and the barrier, not a
hosted run: no scan of a real image happens here, and nothing here is conformance on a runner.

Negative proofs: a call that ends before the scan policy answers carries no counts; a policy that
gives no counts, or counts of another form, never gives a number; the barrier refuses counts of
another form (C-5) and counts on a call with no SCAN gate (C-6); the section holds integers only.
"""
from dataclasses import replace
import json
import unittest

from distroless_factory.adapters.scan_policy import DecScanJudge, FindingClass
from distroless_factory.adapters.verifier import (
    Conclusion, PlatformScan, ScanFinding, SecretFinding, ToolsArtifactVerifier,
)
from distroless_factory.adapters.verifier_evidence import evidence, project
from distroless_factory.adapters.verifier_report import (
    Channel, SCAN_CLASSES, SCAN_SEVERITIES, ScanEvidence, VerifierCallLog, VerifierEvidenceError,
)
from distroless_factory.lifecycle.model import Environment, Gate, GateStatus
from distroless_factory.lifecycle.ports import Indeterminate
from tests.unit.adapters.verifier_doubles import (
    DERIVED, Index, Judge, PRODUCER, ScriptedTools, Trust, candidate, completion, contains_derivative, trivy_report,
    verifier,
)
from tests.unit.lifecycle.usecase_fakes import DEV, OP
from types import SimpleNamespace

IMAGE = candidate()
PLAN = SimpleNamespace(op_id=OP, release=SimpleNamespace(images=(IMAGE,)))
ZERO = ScanEvidence(tuple((name, 0) for name in SCAN_SEVERITIES), tuple((name, 0) for name in SCAN_CLASSES), 0)


def counts(**changes):
    """``ZERO`` with the severities and classes ``changes`` names (a class name or a severity name)."""
    severities = {name: value for name, value in ZERO.severities}
    classes = {name: value for name, value in ZERO.classes}
    secrets = changes.pop('secrets', 0)
    for name, value in changes.items():
        (severities if name in severities else classes)[name] = value
    return ScanEvidence(tuple(severities.items()), tuple(classes.items()), secrets)


def logged(built):
    log = VerifierCallLog(built, environment=DEV, op_id=OP, evidence=lambda: project(built.records()))
    log.deliver_plan(PLAN)
    return log


def call_document(log):
    return log.report()['calls'][0]


def finding(severity, fixed, vid='CVE-2026-0001'):
    return ScanFinding('app', vid, 'libx', '1.0', fixed, 'fixed', severity)


def scan(findings=(), secrets=()):
    return PlatformScan('linux/amd64', 'wolfi', '20230201', tuple(findings), tuple(secrets))


class JudgeCountsTests(unittest.TestCase):
    def judge(self, scans):
        return DecScanJudge().judge(Environment.DEV, IMAGE, tuple(scans))

    def test_the_names_of_the_report_are_the_closed_classes_of_the_policy(self):
        self.assertEqual(SCAN_CLASSES, tuple(item.value for item in FindingClass))

    def test_a_clean_scan_has_every_name_with_zero(self):
        conclusion = self.judge([scan()])
        self.assertTrue(conclusion.satisfied)
        self.assertEqual(conclusion.scan, ZERO)

    def test_counts_by_severity_class_and_secret_on_a_passed_scan(self):
        findings = [finding('CRITICAL', ''), finding('MEDIUM', '2.0', 'CVE-2026-0002'),
                    finding('LOW', '', 'CVE-2026-0003'), finding('NEGLIGIBLE', '', 'CVE-2026-0004')]
        conclusion = self.judge([scan(findings)])
        self.assertTrue(conclusion.satisfied)
        self.assertEqual(conclusion.scan, counts(CRITICAL=1, MEDIUM=1, LOW=1, OTHER=1, SEM_CORRECAO=3,
                                                ANUNCIADA_SEM_PROVA=1))

    def test_a_failed_scan_carries_the_counts_too(self):
        conclusion = self.judge([scan([finding('HIGH', '2.0')], [SecretFinding('t', 'rule-1', 'cat', 'HIGH', 'title')])])
        self.assertFalse(conclusion.satisfied)
        self.assertEqual(conclusion.scan, counts(HIGH=1, ANUNCIADA_SEM_PROVA=1, secrets=1))

    def test_the_counts_add_over_the_platforms(self):
        other = PlatformScan('linux/arm64', 'wolfi', '20230201', (finding('HIGH', '2.0'),), ())
        conclusion = self.judge([scan([finding('HIGH', '2.0')]), other])
        self.assertEqual(conclusion.scan, counts(HIGH=2, ANUNCIADA_SEM_PROVA=2))

    def test_an_unreadable_shape_gives_no_counts(self):
        conclusion = DecScanJudge().judge(Environment.DEV, IMAGE, ())
        self.assertEqual((conclusion.satisfied, conclusion.scan), (False, None))


class ReportTests(unittest.TestCase):
    def run_call(self, built):
        log = logged(built)
        log.verify(DEV, PRODUCER, IMAGE)
        return log

    def test_a_passed_call_reports_the_counts_with_the_five_classes(self):
        judge = Judge(Conclusion(True, '', counts(MEDIUM=1, SEM_CORRECAO=1, secrets=0)))
        log = self.run_call(verifier(judge=judge)[0])
        document = call_document(log)
        self.assertEqual(log.channel, Channel.PROVIDED)
        self.assertEqual(document['evidence']['scan']['classes'],
                         {'ANUNCIADA_INSTALAVEL': 0, 'ANUNCIADA_NAO_INSTALAVEL': 0, 'ANUNCIADA_SEM_PROVA': 0,
                          'SEM_CORRECAO': 1, 'EXCECAO_VIGENTE': 0})
        self.assertEqual(document['evidence']['scan']['severities']['MEDIUM'], 1)
        self.assertEqual(document['evidence']['scan']['secrets'], 0)

    def test_a_failed_scan_reports_the_counts_and_the_gate_keeps_its_fixed_text(self):
        built = verifier(judge=Judge(Conclusion(False, 'any reason of the policy', counts(HIGH=1))))[0]
        document = call_document(self.run_call(built))
        gates = {item['gate']: item for item in document['gates']}
        self.assertEqual(document['result'], 'FAILED')
        self.assertEqual(document['evidence']['scan']['severities']['HIGH'], 1)
        self.assertNotIn('any reason', json.dumps(document), 'the policy text is never reproduced (CL-14 §5.1)')
        self.assertIn('did not accept the scans', gates['SCAN']['detail'])

    def test_trust_failed_and_scan_passed_still_report_the_counts(self):
        built = verifier(trust=Trust(conclusion=Conclusion(False, 'not signed')),
                         judge=Judge(Conclusion(True, '', counts(LOW=2))))[0]
        document = call_document(self.run_call(built))
        self.assertEqual(document['evidence']['scan']['severities']['LOW'], 2)

    def test_a_judge_without_counts_reports_null(self):
        document = call_document(self.run_call(verifier()[0]))
        self.assertIn('scan', document['evidence'])
        self.assertIsNone(document['evidence']['scan'])

    def test_an_absent_image_reports_null_and_the_scan_never_ran(self):
        judge = Judge(Conclusion(True, '', counts(LOW=9)))
        built = verifier(judge=judge, index=Index(absent=True))[0]
        document = call_document(self.run_call(built))
        self.assertEqual((document['result'], document['evidence']['scan'], judge.calls), ('FAILED', None, []))

    def test_an_indeterminate_call_reports_null(self):
        built = verifier(judge=Judge(error=Indeterminate('lost')))[0]
        log = logged(built)
        with self.assertRaises(Indeterminate):
            log.verify(DEV, PRODUCER, IMAGE)
        self.assertEqual((call_document(log)['result'], call_document(log)['evidence']['scan']),
                         ('INDETERMINATE', None))

    def test_the_section_holds_integers_only(self):
        built = verifier(judge=Judge(Conclusion(True, '', counts(HIGH=3, secrets=2))))[0]
        section = call_document(self.run_call(built))['evidence']['scan']
        values = [*section['classes'].values(), *section['severities'].values(), section['secrets']]
        self.assertTrue(all(type(value) is int for value in values))
        self.assertEqual(set(section), {'classes', 'secrets', 'severities'})

    def test_a_policy_answering_counts_of_another_form_ends_indeterminate(self):
        bad = {'a tuple of texts': ('CRITICAL', 'HIGH'), 'a dict': {'HIGH': 1},
               'a negative count': counts(HIGH=-1), 'a boolean count': counts(HIGH=True),
               'a name missing': replace(ZERO, severities=ZERO.severities[:-1]),
               'names out of order': replace(ZERO, classes=tuple(reversed(ZERO.classes))),
               'secrets as text': replace(ZERO, secrets='1')}
        for name, scan_ in bad.items():
            with self.subTest(name):
                built = verifier(judge=Judge(Conclusion(True, '', scan_)))[0]
                log = logged(built)
                with self.assertRaises(Indeterminate):
                    log.verify(DEV, PRODUCER, IMAGE)
                self.assertEqual(built.records()[0].scan, None)


class BarrierTests(unittest.TestCase):
    """A forged channel: the barrier refuses counts of another form (C-5) and counts without a SCAN gate (C-6)."""

    def refused_by(self, change, built=None):
        built = built or verifier(judge=Judge(Conclusion(True, '', counts(LOW=1))))[0]
        log = VerifierCallLog(built, environment=DEV, op_id=OP,
                              evidence=lambda: tuple(change(item) for item in project(built.records())))
        log.deliver_plan(PLAN)
        with self.assertRaises(VerifierEvidenceError) as caught:
            log.verify(DEV, PRODUCER, IMAGE)
        return caught.exception.rule

    def test_c5_refuses_counts_of_another_form(self):
        forged = {'negative': counts(LOW=-1), 'bool': counts(LOW=True), 'float': counts(LOW=1.0),
                  'short severities': replace(ZERO, severities=ZERO.severities[1:]),
                  'renamed class': replace(ZERO, classes=(('X', 0),) + ZERO.classes[1:]),
                  'secrets bool': replace(ZERO, secrets=False), 'secrets negative': replace(ZERO, secrets=-1),
                  'a dict': {'LOW': 1}, 'a list of pairs': [('LOW', 1)]}
        for name, value in forged.items():
            with self.subTest(name):
                self.assertEqual(self.refused_by(lambda item, value=value: replace(item, scan=value)), 'C-5')

    def test_c6_refuses_counts_on_a_call_with_no_scan_gate(self):
        built = verifier(judge=Judge(error=Indeterminate('lost')))[0]
        log = VerifierCallLog(built, environment=DEV, op_id=OP,
                              evidence=lambda: tuple(replace(item, scan=ZERO) for item in project(built.records())))
        log.deliver_plan(PLAN)
        with self.assertRaises(VerifierEvidenceError) as caught:
            log.verify(DEV, PRODUCER, IMAGE)
        self.assertEqual(caught.exception.rule, 'C-6')

    def test_the_accepted_evidence_is_a_copy_and_stays_equal_on_the_next_read(self):
        built = verifier(judge=Judge(Conclusion(True, '', counts(LOW=1))))[0]
        log = logged(built)
        log.verify(DEV, PRODUCER, IMAGE)
        self.assertEqual(evidence(built.records()[0]).scan, counts(LOW=1))
        self.assertEqual(log.report()['calls'][0]['evidence']['scan']['severities']['LOW'], 1)


class SentinelInTheReportTests(unittest.TestCase):
    """The sentinel secrets of the credentials double never reach the serialized ``verifier`` section.

    Offline proof of the document only (CL-14 M3-11, offline half): it does not prove that a hosted runner,
    its argv, its temporary files or its log are free of a secret; that is the hosted window.
    """

    def serialized(self, built):
        log = logged(built)
        try:
            log.verify(DEV, PRODUCER, IMAGE)
        except Exception:  # noqa: BLE001 -- the report of a refused or indeterminate call is read too
            pass
        return log.report()

    def test_no_derivative_of_the_secrets_reaches_the_report_whatever_the_policy_and_the_tools_say(self):
        marker = 'k20-marker-secret-access-key'
        hostile_report = ScriptedTools({('trivy', 'image', 'linux/amd64'): completion(trivy_report(
            'x', 'linux/amd64', vulnerabilities=[{'VulnerabilityID': marker, 'PkgName': marker}]))})
        scenarios = {
            'passed with counts': dict(judge=Judge(Conclusion(True, marker, counts(LOW=1)))),
            'failed with counts': dict(judge=Judge(Conclusion(False, marker, counts(HIGH=1)))),
            'trust failed': dict(trust=Trust(conclusion=Conclusion(False, marker))),
            'indeterminate policy': dict(judge=Judge(error=Indeterminate(marker))),
            'hostile report': dict(tools=hostile_report, judge=Judge(Conclusion(False, marker, counts(HIGH=1)))),
        }
        for name, options in scenarios.items():
            with self.subTest(name):
                document = self.serialized(verifier(**options)[0])
                self.assertFalse(contains_derivative(document), name)
                for form in DERIVED:
                    self.assertNotIn(form, json.dumps(document), name)


class ThroughTheRealPolicyTests(unittest.TestCase):
    def test_the_real_judge_inside_the_real_verifier_reports_the_counts(self):
        # The trivy double returns a clean report: the counts are all zero, with the five classes present.
        built = verifier(judge=DecScanJudge())[0]
        log = logged(built)
        results = log.verify(DEV, PRODUCER, IMAGE)
        self.assertEqual({item.gate: item.status for item in results},
                         {Gate.TRUST: GateStatus.PASSED, Gate.SCAN: GateStatus.PASSED})
        section = call_document(log)['evidence']['scan']
        self.assertEqual(sorted(section['classes']), sorted(SCAN_CLASSES))
        self.assertEqual(sum(section['classes'].values()), sum(section['severities'].values()))


if __name__ == '__main__':
    unittest.main()
