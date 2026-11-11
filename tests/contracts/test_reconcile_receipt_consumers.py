"""No consumer of the operation report adopts schema 3 (CL-09 §9.10; #141, slice 1 of #135).

``reconcile --receipts`` asks for the schema 3 report: schema 2 plus the receipt evidence of each
reconciled unit. This module reads the consumers of today and alters none of them:

- the health reader (``adapters/health_classification.py``) reads an inspect report of schema 3 as
  INDETERMINATE, by the version alone and by the new key alone;
- the checker of ``promote-dev.yml`` (``check_report.py``), extracted from the YAML and run as the
  workflow runs it, with ``python3 -I``, answers NO_GO in ``inspect-go`` and an inconsistent report in
  ``close``;
- no workflow calls ``reconcile`` with the argument, in any spelling the parser takes for it.

Each refusal has its control: the same consumer takes the schema 2 report of the same invocation, so
the refusal comes from what schema 3 adds and from nothing else. No network and no AWS.
"""
import copy
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from distroless_factory import cli
from distroless_factory.adapters.health_classification import Read, Result, classify
from distroless_factory.composition import PolicyDigest
from tests.contracts.test_promote_dev_workflow import CHECK_SOURCE
from tests.unit.adapters.test_health_classification import body, report_of, sh04
from tests.unit.adapters.test_health_fixtures import contract, observation
from tests.unit.composition_fakes import CONFIG_SHA256, FIXTURES, SESSION_NAME, stand_in, wall_clock
from tests.unit.lifecycle.test_reconcile_receipt_evidence import failed, promoted
from tests.unit.lifecycle.usecase_fakes import OP
from tests.unit.test_cli_operations import SELF, WINDOW, as_schema_2, document, reconcile_args

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / '.github' / 'workflows'
POLICIES = ROOT / 'policies'
RECEIPTS_FIXTURE = FIXTURES / 'reconcile-inspect-receipts.json'

# Every spelling argparse takes for the argument: a unique prefix of a long option selects it.
SPELLINGS = tuple('--receipts'[:end] for end in range(len('--r'), len('--receipts') + 1))
OPTION = re.compile(r'(?<![A-Za-z0-9-])--[a-z][a-z-]*')
REFUSED = 'schema_version is 1 or 2'

# A HEALTHY scenario of the health reader whose inspect report lists one operation with three units.
SCENARIO = 'I-3.com-status'
READ_RECEIPT, ABSENT_RECEIPT = (unit['receipt'] for unit in json.loads(RECEIPTS_FIXTURE.read_bytes())[
    'reconciliation']['operations'][0]['units'])

# The pinned build a report of a real run carries (CL-17): outside a pinned wheel the CLI has no revision.
SHA = 'c' * 40
VERSION = f'0.1.0.dev0+g{SHA}'
DIGESTS = tuple(PolicyDigest(path.relative_to(POLICIES).as_posix(), hashlib.sha256(path.read_bytes()).hexdigest())
                for path in sorted(POLICIES.rglob('*')) if path.is_file())


def with_receipts(report):
    """A copy of ``report`` whose reconciled units carry ``receipt`` as the CLI writes it in schema 3."""
    report = copy.deepcopy(report)
    for group in report['reconciliation']['operations']:
        for unit in group['units']:
            unit['receipt'] = copy.deepcopy(READ_RECEIPT if unit['classification'] == 'COMPLETE' else ABSENT_RECEIPT)
    return report


class HealthReaderTests(unittest.TestCase):
    """The reader knows schema 1 and 2 and the exact keys of each reconciled unit."""

    def setUp(self):
        self.schema_1 = report_of(SCENARIO, 'inspect')
        self.schema_2 = dict(self.schema_1, schema_version=2, verifier=None)

    def read(self, inspect):
        report = classify(contract(), replace(observation(SCENARIO), inspect=Read.of(inspect)))
        return report.result, sh04(report)

    def test_control_the_reader_takes_the_reports_of_today(self):
        units = [unit for group in self.schema_1['reconciliation']['operations'] for unit in group['units']]
        self.assertEqual((self.schema_1['schema_version'], len(units)), (1, 3))
        for report in (self.schema_1, self.schema_2):
            self.assertEqual(self.read(body(report)), (Result.HEALTHY, {}))

    def test_a_schema_3_report_is_indeterminate(self):
        report = with_receipts(dict(self.schema_2, schema_version=3))
        states = [unit['receipt']['state'] for unit in report['reconciliation']['operations'][0]['units']]
        self.assertEqual(states, ['READ', 'ABSENT', 'ABSENT'])
        self.assertEqual(self.read(body(report)), (Result.INCONCLUSIVE, {'inspect': 'INDETERMINATE'}))

    def test_the_version_alone_and_the_key_alone_are_refused(self):
        emptied = with_receipts(self.schema_2)
        for unit in emptied['reconciliation']['operations'][0]['units']:
            unit['receipt'] = None
        cases = {'version 3 without the key': dict(self.schema_2, schema_version=3),
                 'the key under version 2': with_receipts(self.schema_2),
                 'the key under version 1': with_receipts(self.schema_1),
                 'a null key under version 2': emptied}
        for name, report in cases.items():
            with self.subTest(case=name):
                self.assertEqual(self.read(body(report)), (Result.INCONCLUSIVE, {'inspect': 'INDETERMINATE'}))

    def test_the_report_the_command_line_writes_is_indeterminate(self):
        # The bytes of the schema 3 fixture, as the CLI wrote them. No control here: the scenario around
        # them is of another run, so only the refusal of the inspect reading is claimed.
        self.assertEqual(json.loads(RECEIPTS_FIXTURE.read_bytes())['schema_version'], 3)
        result, readings = self.read(RECEIPTS_FIXTURE.read_bytes())
        self.assertEqual(readings.get('inspect'), 'INDETERMINATE')
        self.assertIsNot(result, Result.HEALTHY)


class PromoteCheckerTests(unittest.TestCase):
    """``check_report.py`` as promote-dev.yml embeds it, on reports the real CLI wrote over the doubles."""

    def setUp(self):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.base = Path(holder.name)
        self.checker = self.base / 'check_report.py'
        self.checker.write_text(CHECK_SOURCE, encoding='utf-8')

    def reports(self, arrange, *extra):
        """(exit code, schema 2 report, schema 3 report) of one reconcile, without and with --receipts."""
        found = []
        for receipts in ((), ('--receipts',)):
            out = io.StringIO()
            with mock.patch.object(cli, 'REVISION', SHA), mock.patch.object(cli, '__version__', VERSION), \
                    redirect_stdout(out), redirect_stderr(io.StringIO()):
                code = cli.main(reconcile_args('--window', WINDOW, *extra, *receipts), wall_clock=wall_clock(),
                                compose=stand_in(arrange().ports, policies=DIGESTS))
            found.append((code, out.getvalue()))
        (plain_code, plain), (code, with_them) = found
        self.assertEqual((code, document(plain)['schema_version'], document(with_them)['schema_version']),
                         (plain_code, 2, 3))
        self.assertEqual(as_schema_2(with_them), plain)
        return code, plain, with_them

    def check(self, mode, report, code):
        """The checker as the workflow calls it: ``python3 -I check_report.py MODE REPORT EXIT RECORD key=value...``."""
        path, record = self.base / 'report.json', self.base / 'checks.jsonl'
        path.write_text(report, encoding='utf-8')
        keys = {'command': 'reconcile', 'op_id': SELF, 'window': WINDOW, 'session': SESSION_NAME,
                'config_sha256': CONFIG_SHA256, 'sha': SHA, 'version': VERSION, 'policies': str(POLICIES)}
        done = subprocess.run([sys.executable, '-I', str(self.checker), mode, str(path), str(code), str(record),
                               *(f'{key}={value}' for key, value in keys.items())],
                              capture_output=True, text=True, timeout=120, check=False)
        last = json.loads(record.read_text(encoding='utf-8').splitlines()[-1])
        self.assertEqual(last['report_sha256'], hashlib.sha256(report.encode('utf-8')).hexdigest())
        return done.returncode, last['failed'], done.stdout

    def test_inspect_go_takes_schema_2_and_refuses_schema_3(self):
        code, plain, with_them = self.reports(promoted, '--operation', str(OP))
        states = [unit['receipt']['state'] for unit in document(with_them)['reconciliation']['operations'][0]['units']]
        self.assertEqual((code, states), (0, ['READ', 'READ']))
        self.assertEqual(self.check('inspect-go', plain, code)[:2], (0, []))
        status, failed_checks, log = self.check('inspect-go', with_them, code)
        self.assertEqual((status, failed_checks), (1, [REFUSED]))
        self.assertIn(f'::error::NO_GO: {REFUSED}', log)

    def test_close_takes_schema_2_and_refuses_schema_3(self):
        code, plain, with_them = self.reports(failed)
        self.assertEqual(code, 1)
        self.assertEqual(self.check('close', plain, code)[:2], (0, []))
        status, failed_checks, log = self.check('close', with_them, code)
        self.assertEqual((status, failed_checks), (1, [REFUSED]))
        self.assertIn(f'::error::inconsistent report: {REFUSED}', log)

    def test_a_failed_unit_stays_a_no_go_with_or_without_the_receipts(self):
        # D-KI21-6 (a) stands: an inspect that ends with 1 is NO_GO, and schema 3 opens no other way in.
        code, plain, with_them = self.reports(failed)
        ended = 'reconcile --mode inspect ended with 0'
        self.assertEqual(self.check('inspect-go', plain, code)[:2], (1, [ended]))
        self.assertEqual(self.check('inspect-go', with_them, code)[:2], (1, [REFUSED, ended]))


def spellings(text):
    """The spellings of the argument that ``text`` names as a command-line option."""
    return sorted(set(OPTION.findall(text)) & set(SPELLINGS))


def reconcile_calls(text):
    """Each ``reconcile`` call of the CLI in a workflow, with the continuation lines of its command."""
    lines, calls = text.splitlines(), []
    for index, line in enumerate(lines):
        if re.search(r'distroless-factory"? reconcile\b', line):
            end = index
            while lines[end].rstrip().endswith('\\'):
                end += 1
            calls.append('\n'.join(lines[index:end + 1]))
    return calls


class WorkflowTextTests(unittest.TestCase):
    """By text: no workflow asks for schema 3."""

    def test_no_workflow_names_the_argument_in_any_spelling(self):
        files = sorted(WORKFLOWS.glob('*.yml'))
        self.assertIn(WORKFLOWS / 'promote-dev.yml', files)
        for path in files:
            with self.subTest(workflow=path.name):
                self.assertEqual(spellings(path.read_text(encoding='utf-8')), [])

    def test_the_reconcile_calls_exist_and_none_has_the_argument(self):
        calls = [call for path in sorted(WORKFLOWS.glob('*.yml'))
                 for call in reconcile_calls(path.read_text(encoding='utf-8'))]
        self.assertGreaterEqual(len(calls), 2)       # GO/NO_GO 1 and the closing read of promote-dev.yml
        for call in calls:
            with self.subTest(call=call.splitlines()[0].strip()):
                self.assertIn('--mode inspect', call)
                self.assertEqual(spellings(call), [])

    def test_the_text_check_finds_each_spelling_and_nothing_else(self):
        text = (WORKFLOWS / 'promote-dev.yml').read_text(encoding='utf-8')
        call = reconcile_calls(text)[0]
        for spelling in SPELLINGS:
            with self.subTest(spelling=spelling):
                changed = call.replace('--mode inspect', f'--mode inspect {spelling}')
                self.assertEqual((spellings(changed), spellings(text.replace(call, changed))), ([spelling], [spelling]))
        # The other options of the workflows that start the same way are not the argument.
        for other in ('--release', '--resume', '--region', '--record', '--repository', '--rm', '--receipts-dir'):
            self.assertEqual(spellings(f'tool {other} value'), [])

    def test_the_parser_takes_exactly_these_spellings(self):
        # What the text check refuses is what argparse takes: one more letter or one less is not the argument.
        parser = cli.parser()
        for spelling in SPELLINGS:
            self.assertTrue(parser.parse_args(reconcile_args(spelling)).receipts, spelling)
        for other in ('--receiptsx', '--receipt-s', '-r', '--Receipts'):
            with self.subTest(other=other), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as caught:
                parser.parse_args(reconcile_args(other))
            self.assertEqual(caught.exception.code, 2)
        self.assertFalse(parser.parse_args(reconcile_args()).receipts)


if __name__ == '__main__':
    unittest.main()
