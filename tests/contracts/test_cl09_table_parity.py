"""Parity of the CL-09 tables written in more than one place (KI-43, #115, slice F2).

The review of 79872ae2 (#115, 7006899168, section 3) found the closed values of the operation report written
in up to five places: the CLI that writes the report (``cli.py``), the barrier of its verifier section
(``adapters/verifier_report.py``), the ``check_report.py`` embedded in promote-dev.yml, the KI-34 reader
(``adapters/health_classification.py``) and the contract test of the workflow. No test compared the copies.

The copies stay independent at run time: check_report.py runs with ``python3 -I`` outside the package and judges
the CLI without sharing its code, and this module changes none of them. It binds each copy, here, to one source:
the enums of src/, the CLI's ``OUTCOMES`` and ``SECTIONS``, the keys the barrier writes, and the patterns
``DIGEST``, ``VERSION_TEXT`` and ``INSTANT_TEXT``. check_report.py is the text the workflow test extracts
(``CHECK_SOURCE``), executed under another name as that test does; the barrier's keys are read by AST.

Not covered:
- the ``schema_version`` values each reader accepts (CL-09 §9.10). They are fixed only after a Kiro reading
  confirms that reports made with ``--receipts`` reach neither check_report nor the KI-34 reader (D16, P2);
- the error kinds and their codes (§8.5, ``ERROR_CODES``), which the CLI writes as literals, with no enum;
- what each reader does with the values (coherence rules); only the closed sets and the key sets are bound.

Known difference, named: the form of ``vulnerability_db.digest``. The barrier accepts null or ``DIGEST``; the
KI-34 reader accepts null or any non-empty text. The CLI never renders anything else, since the report renders
only what the barrier accepted. ``test_digest_form_differs_only_as_named`` holds the difference exactly as it
is, so a change on either side fails here and the exception is reviewed.
"""
import ast
import unittest

from distroless_factory import cli, composition
from distroless_factory.adapters import destination, health_classification as reader, verifier_report as barrier
from distroless_factory.lifecycle import model, usecases
from tests.architecture.test_boundaries import SOURCE
from tests.contracts.test_promote_dev_workflow import CHECK_SOURCE, CLASS_CODES as CONTRACT_CLASS_CODES, _module

CHECK = _module(CHECK_SOURCE, 'check_report')
# CL-09 §9.2: the keys of every report outside its sections; the sections are the CLI's SECTIONS.
HEADER = frozenset({'record', 'schema_version', 'command', 'environment', 'op_id', 'window', 'exit_code',
                    'outcome', 'provenance'})


def values(enum):
    return {item.value for item in enum}


def written_keys(function, inside=None):
    """The keys of the dict that ``function`` of verifier_report.py returns, or of the first dict written
    under the key ``inside`` of it (a nested document)."""
    tree = ast.parse((SOURCE / 'adapters' / 'verifier_report.py').read_text())
    found = [node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef) and node.name == function]
    if len(found) != 1:
        raise AssertionError(f'expected one function {function!r} in verifier_report.py')
    returned = [node.value for node in ast.walk(found[0]) if isinstance(node, ast.Return)]
    document = returned[-1]
    if inside is not None:
        value = next(item for key, item in zip(document.keys, document.values) if key.value == inside)
        document = next(node for node in ast.walk(value) if isinstance(node, ast.Dict))
    if not isinstance(document, ast.Dict):
        raise AssertionError(f'{function} does not return a dict literal')
    return {key.value for key in document.keys}


class ExitCodeTests(unittest.TestCase):
    def test_exit_codes_and_outcomes(self):
        """§8.1: the outcome of each exit code, in the writer and in both readers."""
        self.assertEqual(CHECK['CODES'], cli.OUTCOMES)
        self.assertEqual(reader._OUTCOMES, cli.OUTCOMES)
        self.assertEqual(set(CHECK['OUTCOMES']), set(cli.OUTCOMES.values()))

    def test_reconciliation_classes_and_their_codes(self):
        """§8.4: every class of ReconcileClass has a code, in check_report and in the workflow test, and the
        classes that ask for 3 are the ones the CLI and the KI-34 reader treat as not concluded."""
        self.assertEqual(set(CHECK['CLASS_CODES']), values(usecases.ReconcileClass))
        self.assertEqual(CONTRACT_CLASS_CODES, CHECK['CLASS_CODES'])
        three = {name for name, code in CHECK['CLASS_CODES'].items() if code == 3}
        self.assertEqual(values(cli._UNCONCLUDED), three)
        self.assertEqual(values(reader._INSPECT_THREE), three)

    def test_unit_outcomes_and_end_causes(self):
        """§8.3: the unit outcomes and the end causes."""
        self.assertEqual(set(CHECK['UNIT_OUTCOMES']), values(usecases.UnitOutcome))
        self.assertEqual(set(CHECK['END_CAUSES']), values(usecases.EndCause))

    def test_check_results_preflight_and_plan_status(self):
        """§6.2, §6.3, §8.2 and §5.2: destination checks, preflight and plan status."""
        self.assertEqual(set(CHECK['CHECK_RESULTS']), values(destination.CheckResult))
        self.assertEqual(set(reader._CHECK_RESULTS), values(destination.CheckResult))
        self.assertEqual(set(CHECK['PREFLIGHT']), values(composition.PreflightResult))
        self.assertEqual(set(CHECK['PLAN_STATUS']), values(usecases.PlanStatus))


class ReportKeyTests(unittest.TestCase):
    def test_top_level_keys(self):
        """§9.2: the keys of a report are the header and the CLI's sections, in both readers."""
        self.assertIn('verifier', cli.SECTIONS)
        self.assertEqual(set(CHECK['TOP_KEYS']) | {'verifier'}, HEADER | set(cli.SECTIONS))
        self.assertEqual(set(reader._REPORT), set(CHECK['TOP_KEYS']))

    def test_verifier_section_keys(self):
        """§9.8: the keys the barrier writes, in both readers."""
        self.assertEqual(written_keys('report'), CHECK['VERIFIER_KEYS'])
        self.assertEqual(written_keys('report'), reader._VERIFIER)
        self.assertEqual(written_keys('_call_document'), CHECK['CALL_KEYS'])
        self.assertEqual(written_keys('_call_document'), reader._CALL)
        self.assertEqual(written_keys('_call_document', 'image'), CHECK['IMAGE_KEYS'])
        self.assertEqual(written_keys('_call_document', 'image'), reader._IMAGE)
        self.assertEqual(written_keys('_call_document', 'gates'), CHECK['GATE_KEYS'])
        self.assertEqual(written_keys('_call_document', 'gates'), reader._GATE)
        self.assertEqual(written_keys('_evidence_document'), reader._EVIDENCE)
        self.assertEqual(written_keys('_tool_document'), reader._TOOL)
        self.assertEqual(written_keys('_evidence_document', 'vulnerability_db'), reader._DATABASE)


class VerifierValueTests(unittest.TestCase):
    def test_closed_values(self):
        """§9.8: channel, call result, cause, source, gate and gate status."""
        self.assertEqual(set(CHECK['CHANNELS']), values(barrier.Channel))
        self.assertEqual(set(reader._CHANNELS), values(barrier.Channel))
        self.assertEqual(set(CHECK['CALL_RESULTS']), values(barrier.CallResult))
        self.assertEqual(set(reader._CALL_RESULTS), values(barrier.CallResult))
        self.assertEqual(set(reader._CAUSES), values(barrier.Cause))
        self.assertEqual(set(reader._SOURCES), values(barrier.Source))
        self.assertEqual(set(CHECK['GATE_NAMES']), values(model.Gate))
        self.assertEqual(set(CHECK['GATE_STATUSES']), values(model.GateStatus))

    def test_version_and_instant_patterns(self):
        """§9.8 and §9.4: the version text and the instant, in the barrier and the KI-34 reader."""
        self.assertEqual(reader._VERSION.pattern, barrier.VERSION_TEXT.pattern)
        self.assertEqual(reader._INSTANT.pattern, barrier.INSTANT_TEXT.pattern)
        self.assertIs(barrier.DIGEST, model.DIGEST)

    def test_digest_form_differs_only_as_named(self):
        """The named exception: on the same samples, the barrier follows DIGEST and the reader follows
        "null or non-empty text", and they differ exactly on non-empty text outside DIGEST."""
        def read(digest):
            tool = {'executed': '1.0', 'pinned': '1.0', 'source': 'RUNNING_TOOL'}
            evidence = {'cause': None, 'cosign': dict(tool), 'trivy': dict(tool),
                        'vulnerability_db': {'digest': digest, 'downloaded_at': None, 'source': 'RUNNING_TOOL',
                                             'updated_at': None, 'version': '2'}}
            try:
                reader._evidence(evidence, 'PASSED')
            except reader._Malformed:
                return False
            return True

        samples = (None, 'sha256:' + 'a' * 64, 'sha256:' + 'A' * 64, 'sha256:abc', 'x', '', 1, ['sha256:'])
        differ = set()
        for sample in samples:
            with self.subTest(digest=sample):
                self.assertIs(barrier._digest(sample), sample is None or (
                    type(sample) is str and model.DIGEST.fullmatch(sample) is not None))
                self.assertIs(read(sample), sample is None or (isinstance(sample, str) and sample != ''))
                if read(sample) != barrier._digest(sample):
                    differ.add(sample)
        self.assertEqual(differ, {'sha256:' + 'A' * 64, 'sha256:abc', 'x'})


if __name__ == '__main__':
    unittest.main()
