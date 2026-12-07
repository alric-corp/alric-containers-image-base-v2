"""A8 (owner decision of 2026-12-07, option (a)): CL-09 schema 2 admits one more key in the evidence, ``scan``.

The exception is closed: only ``scan``, only in version 2. Writer, health reader and barrier must agree on
it, the reports written before it must still read, and the text of CL-09 §9.8 to §9.10 must say what the
code does. Offline only; nothing here reads a hosted run.
"""
import json
from pathlib import Path
import unittest

from distroless_factory.adapters import health_classification as reader
from distroless_factory.adapters.health_classification import render
from distroless_factory.adapters.verifier import Conclusion
from distroless_factory.adapters.verifier_report import SCAN_CLASSES, SCAN_SEVERITIES
from tests.unit.adapters.test_health_classification import OP, call, invoked, read, sh04, verified, with_writes
from tests.unit.adapters.test_health_fixtures import FIXTURES, observation
from tests.unit.adapters.test_scan_evidence_x16 import IMAGE, Judge, call_document, counts, logged, verifier
from tests.unit.adapters.verifier_doubles import PRODUCER
from tests.unit.lifecycle.usecase_fakes import DEV

CL09 = Path(__file__).resolve().parents[3] / 'docs' / 'engineering' / 'contrato-composicao-cli-cl-09.md'
BEFORE = {'cause', 'cosign', 'trivy', 'vulnerability_db'}
EVERY_KEY = {
    'severities': dict.fromkeys(SCAN_SEVERITIES, 0), 'classes': dict.fromkeys(SCAN_CLASSES, 0), 'secrets': 0,
}


def section(heading):
    """The text of the CL-09 section whose heading starts with ``heading``, up to the next ``###``/``##``."""
    text = CL09.read_text(encoding='utf-8')
    start = text.index(heading)
    stops = [text.find(mark, start + len(heading)) for mark in ('\n### ', '\n## ')]
    return text[start:min(stop for stop in stops if stop != -1)]


class ReaderTests(unittest.TestCase):
    """The health reader on the evidence of a version 2 report."""

    def promote(self):
        return json.loads((FIXTURES / 'reports' / 'H-1.promote.json').read_bytes())

    def classified(self, document):
        return read(with_writes(observation('H-1'), {OP: invoked(document)}))

    def assert_read(self, document):
        self.assertNotIn(f'write-report:{OP}', sh04(self.classified(document)))

    def assert_refused(self, document):
        self.assertEqual(sh04(self.classified(document))[f'write-report:{OP}'], 'INDETERMINATE')

    def test_a_report_written_before_the_exception_reads_as_the_same_report_with_or_without_the_key(self):
        # Regression with the historical form: the four keys of the version 2 original, no ``scan``.
        historical = verified(self.promote())
        self.assertEqual(set(call(historical)['evidence']), BEFORE)
        with_null, with_counts = verified(self.promote()), verified(self.promote())
        for item in with_null['verifier']['calls']:
            item['evidence']['scan'] = None
        for item in with_counts['verifier']['calls']:
            item['evidence']['scan'] = json.loads(json.dumps(EVERY_KEY))
        for document in (historical, with_null, with_counts):
            self.assert_read(document)
        self.assertEqual(render(self.classified(historical)), render(self.classified(with_null)))
        self.assertEqual(render(self.classified(historical)), render(self.classified(with_counts)))

    def test_the_only_key_admitted_beside_the_four_is_scan_spelled_exactly(self):
        for key in ('Scan', 'SCAN', 'scan ', 'scans', 'scan_counts', 'sbom', 'findings'):
            for scan in (None, EVERY_KEY, 'absent'):
                with self.subTest(key=key, scan=scan if scan in (None, 'absent') else 'counts'):
                    document = verified(self.promote())
                    if scan != 'absent':
                        call(document)['evidence']['scan'] = scan
                    call(document)['evidence'][key] = None
                    self.assert_refused(document)

    def test_scan_does_not_open_the_other_objects_of_the_report(self):
        for place in ('call', 'cosign', 'vulnerability_db'):
            with self.subTest(place=place):
                document = verified(self.promote())
                target = call(document) if place == 'call' else call(document)['evidence'][place]
                target['scan'] = None
                self.assert_refused(document)

    def test_scan_is_read_only_in_schema_two(self):
        for version in (1, 3):
            with self.subTest(schema_version=version):
                document = verified(self.promote())
                for item in document['verifier']['calls']:
                    item['evidence']['scan'] = json.loads(json.dumps(EVERY_KEY))
                document['schema_version'] = version
                self.assert_refused(document)

    def test_a_malformed_scan_is_refused_and_never_read_as_absent(self):
        for name, scan in {'an empty object': {}, 'a text': 'null', 'a number': 0, 'a boolean': False,
                           'only the secrets': {'secrets': 0}}.items():
            with self.subTest(scan=name):
                document = verified(self.promote())
                call(document)['evidence']['scan'] = scan
                self.assert_refused(document)


class ReaderTableTests(unittest.TestCase):
    """The key tables of the KI-34 reader are the writer's set and the set before the exception."""

    def test_the_reader_table_lists_scan_and_keeps_the_historical_set(self):
        log = logged(verifier()[0])
        log.verify(DEV, PRODUCER, IMAGE)
        self.assertEqual(set(call_document(log)['evidence']), reader._EVIDENCE)
        self.assertEqual(reader._EVIDENCE_BEFORE, BEFORE)
        self.assertEqual(reader._EVIDENCE, BEFORE | {'scan'})


class WriterTests(unittest.TestCase):
    """What the writer emits is exactly what the reader admits."""

    def test_the_writer_emits_the_four_keys_and_scan_in_every_evidence(self):
        for name, judge in (('counts', Judge(Conclusion(True, '', counts(LOW=1)))), ('none', Judge())):
            with self.subTest(judge=name):
                log = logged(verifier(judge=judge)[0])
                log.verify(DEV, PRODUCER, IMAGE)
                self.assertEqual(set(call_document(log)['evidence']), BEFORE | {'scan'})

    def test_the_scan_section_the_writer_emits_is_read_by_the_reader(self):
        for name, judge in (('counts', Judge(Conclusion(True, '', counts(HIGH=1, SEM_CORRECAO=2, secrets=1)))),
                            ('none', Judge())):
            with self.subTest(judge=name):
                log = logged(verifier(judge=judge)[0])
                log.verify(DEV, PRODUCER, IMAGE)
                written = call_document(log)['evidence']['scan']
                document = verified(json.loads((FIXTURES / 'reports' / 'H-1.promote.json').read_bytes()))
                call(document)['evidence']['scan'] = written
                report = read(with_writes(observation('H-1'), {OP: invoked(document)}))
                self.assertNotIn(f'write-report:{OP}', sh04(report))
                if written is not None:
                    self.assertEqual(set(written), {'classes', 'secrets', 'severities'})
                    self.assertEqual(set(written['severities']), set(SCAN_SEVERITIES))
                    self.assertEqual(set(written['classes']), set(SCAN_CLASSES))


class ContractTextTests(unittest.TestCase):
    """CL-09 §9.8 to §9.10 say what the code does; §10 is not part of this amendment."""

    def test_section_9_8_names_the_key_and_every_closed_name(self):
        text = section('### 9.8 ')
        self.assertIn('{"cause", "cosign", "scan", "trivy", "vulnerability_db"}', text)
        for name in SCAN_SEVERITIES + SCAN_CLASSES:
            self.assertIn(f'`{name}`', text)

    def test_section_9_9_has_the_form_of_scan_in_c5_and_the_rule_c6_f(self):
        text = section('### 9.9 ')
        self.assertIn('inclusive o de `scan`', text)
        self.assertIn('(f) `scan` não nulo só numa chamada que devolveu um gate `SCAN`', text)

    def test_section_9_10_limits_the_exception_to_scan_and_to_version_two(self):
        text = section('### 9.10 ')
        self.assertIn('Exceção A8', text)
        self.assertIn('`schema_version` continua 2', text)
        self.assertIn('Nenhuma outra chave', text)
        self.assertIn('nem para a 3', text)
        self.assertIn('exige nova versão do esquema, salvo a única exceção', text)


if __name__ == '__main__':
    unittest.main()
