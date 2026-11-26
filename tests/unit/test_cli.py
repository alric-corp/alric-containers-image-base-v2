"""Command line rendering and exit status.

Most tests use a stand-in catalog with canned answers; the selection rules
themselves are the catalog domain's and are tested there. The last class runs
the command line on the integrated domain, so a domain that stops importing
fails here instead of being skipped elsewhere.
"""
from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
import runpy
import subprocess
import sys
import unittest
from unittest import mock

from distroless_factory import __version__
from distroless_factory.catalog.model import (
    IssueCode, ReleaseUnit, Selection, SelectionError, SelectionIssue,
)
from distroless_factory import cli
from distroless_factory.cli import main, version_line

GO = ReleaseUnit('go1-26', 'go1-26-dev')
# A one-member unit, which the model allows: the stand-in keeps the CLI rendering of a unit without dev
# covered, although the real python3-14 has a -dev since #122 (IntegratedCatalogTests uses the real catalog).
PYTHON = ReleaseUnit('python3-14')
ISSUES = (SelectionIssue(IssueCode.UNKNOWN_NAME, 'ruby3', 'ruby3 is not a catalog artifact'),
          SelectionIssue(IssueCode.INCOMPLETE_UNIT, 'go1-26', 'go1-26 also needs go1-26-dev'))


class StandInCatalog:
    def __init__(self):
        self.calls = []

    def canonical_units(self):
        return (GO, PYTHON)

    def validate_selection(self, names):
        self.calls.append(names)
        if names == ['python3-14', 'go1-26-dev', 'go1-26']:
            return Selection((GO, PYTHON))
        raise SelectionError(ISSUES)


def run(*argv):
    catalog, out, err = StandInCatalog(), io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        status = main(list(argv), catalog=catalog)
    return status, out.getvalue(), err.getvalue(), catalog


class ListTests(unittest.TestCase):
    def test_text_lists_units_then_totals(self):
        status, out, err, _ = run('units', 'list')
        self.assertEqual((status, err), (0, ''))
        self.assertEqual(out.splitlines(), [
            'go1-26      go1-26 go1-26-dev', 'python3-14  python3-14', '2 units, 3 artifacts'])

    def test_json_describes_every_unit(self):
        status, out, err, _ = run('units', 'list', '--format', 'json')
        self.assertEqual((status, err), (0, ''))
        self.assertEqual(json.loads(out), {'schema_version': 1, 'units': [
            {'unit_id': 'go1-26', 'runtime': 'go1-26', 'dev': 'go1-26-dev',
             'members': ['go1-26', 'go1-26-dev']},
            {'unit_id': 'python3-14', 'runtime': 'python3-14', 'dev': None,
             'members': ['python3-14']}]})


class ValidateTests(unittest.TestCase):
    ACCEPTED = ('python3-14', 'go1-26-dev', 'go1-26')

    def test_names_reach_the_domain_unchanged(self):
        for names in (self.ACCEPTED, ('go1-26', 'go1-26'), ()):
            with self.subTest(names=names):
                _, _, _, catalog = run('units', 'validate', *names)
                self.assertEqual(catalog.calls, [list(names)])

    def test_accepted_text_reports_units_in_domain_order(self):
        status, out, err, _ = run('units', 'validate', *self.ACCEPTED)
        self.assertEqual((status, err), (0, ''))
        self.assertEqual(out.splitlines(), [
            'accepted: 2 units, 3 artifacts', 'go1-26      go1-26 go1-26-dev', 'python3-14  python3-14'])

    def test_accepted_json_lists_units_and_artifacts(self):
        status, out, err, _ = run('units', 'validate', *self.ACCEPTED, '--format', 'json')
        self.assertEqual((status, err), (0, ''))
        document = json.loads(out)
        self.assertEqual((document['schema_version'], document['valid']), (1, True))
        self.assertEqual([unit['unit_id'] for unit in document['units']], ['go1-26', 'python3-14'])
        self.assertEqual(document['artifacts'], ['go1-26', 'go1-26-dev', 'python3-14'])
        self.assertNotIn('issues', document)

    def test_refused_json_goes_to_stdout_with_every_issue(self):
        status, out, err, _ = run('units', 'validate', 'ruby3', 'go1-26', '--format', 'json')
        self.assertEqual((status, err), (1, ''))
        self.assertEqual(json.loads(out), {'schema_version': 1, 'valid': False, 'issues': [
            {'code': 'UNKNOWN_NAME', 'subject': 'ruby3', 'detail': 'ruby3 is not a catalog artifact'},
            {'code': 'INCOMPLETE_UNIT', 'subject': 'go1-26', 'detail': 'go1-26 also needs go1-26-dev'}]})

    def test_refused_text_goes_to_stderr(self):
        status, out, err, _ = run('units', 'validate', 'ruby3', 'go1-26')
        self.assertEqual((status, out), (1, ''))
        self.assertEqual(err.splitlines(), [
            'refused: 2 issue(s)', 'UNKNOWN_NAME: ruby3 is not a catalog artifact',
            'INCOMPLETE_UNIT: go1-26 also needs go1-26-dev'])


class UsageTests(unittest.TestCase):
    def test_usage_errors_exit_2_without_reaching_the_domain(self):
        for argv in ((), ('units',), ('units', 'remove'), ('units', 'list', '--format', 'yaml'),
                     ('images', 'list')):
            with self.subTest(argv=argv), redirect_stderr(io.StringIO()), \
                    self.assertRaises(SystemExit) as caught:
                run(*argv)
            self.assertEqual(caught.exception.code, 2)

    def test_version(self):
        # CL-17 §4.2/§4.3: --version carries the program name, the version and the revision from
        # the one build-info source. parser() binds the string at build time (argparse 'version'
        # action), so each regime is checked by reparsing under a patched REVISION, not only the
        # committed development build. git is never run; version_line names no SHA when absent.
        revision = 'a' * 40
        cases = ((None, 'distroless-factory 0.1.0.dev0 revision unavailable'),
                 (revision, f'distroless-factory 0.1.0.dev0+g{revision} (git {revision})'))
        for build_revision, expected in cases:
            with self.subTest(revision=build_revision):
                with mock.patch.object(cli, 'REVISION', build_revision), \
                        mock.patch.object(cli, '__version__',
                                          '0.1.0.dev0' if build_revision is None else f'0.1.0.dev0+g{build_revision}'):
                    self.assertEqual(version_line(), expected)
        out = io.StringIO()
        with redirect_stdout(out), self.assertRaises(SystemExit) as caught:
            main(['--version'], catalog=StandInCatalog())
        self.assertEqual((caught.exception.code, out.getvalue()), (0, version_line() + '\n'))

    def test_module_entrypoint_runs_the_same_command_line(self):
        out = io.StringIO()
        with mock.patch.object(sys, 'argv', ['python -m distroless_factory', '--version']), \
                redirect_stdout(out), self.assertRaises(SystemExit) as caught:
            runpy.run_module('distroless_factory', run_name='__main__')
        # CL-17 §3.2.8 reads exactly "distroless-factory <version> (git <SHA>)": the program name
        # in --version is the fixed distribution name, not argparse's prog, so the module and the
        # script entry points print the same line.
        self.assertEqual((caught.exception.code, out.getvalue()), (0, version_line() + '\n'))


class IntegratedCatalogTests(unittest.TestCase):
    """The command line on the real catalog domain, without a stand-in."""

    def run_domain(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            status = main(list(argv))
        return status, out.getvalue(), err.getvalue()

    def test_list_reports_nine_units_covering_eighteen_artifacts(self):
        status, out, err = self.run_domain('units', 'list', '--format', 'json')
        self.assertEqual((status, err), (0, ''))
        units = json.loads(out)['units']
        self.assertEqual(len(units), 12)   # twelve units and 24 artifacts since D11 (#211); the name keeps the ID
        self.assertEqual(sum(len(unit['members']) for unit in units), 24)
        self.assertEqual([unit['unit_id'] for unit in units if unit['dev'] is None], [])
        self.assertEqual([unit['dev'] for unit in units if unit['unit_id'].startswith('python3-')],
                         ['python3-13-dev', 'python3-14-dev', 'python3-15-dev'])

    def test_validate_accepts_a_pair_and_refuses_half_of_one(self):
        self.assertEqual(self.run_domain('units', 'validate', 'go1-26-dev', 'go1-26')[0], 0)
        status, out, _ = self.run_domain('units', 'validate', 'go1-26', '--format', 'json')
        self.assertEqual((status, [issue['code'] for issue in json.loads(out)['issues']]),
                         (1, ['INCOMPLETE_UNIT']))

    def test_empty_selection_is_refused_by_the_domain(self):
        status, out, _ = self.run_domain('units', 'validate', '--format', 'json')
        self.assertEqual((status, [issue['code'] for issue in json.loads(out)['issues']]),
                         (1, ['EMPTY_SELECTION']))


PINNED_SHA = 'a' * 40
# The pinned identity line is ~92 characters, longer than any narrow terminal, so argparse's
# HelpFormatter (action='version') would fold it; the custom action must not. The driver builds the
# real parser() with REVISION patched to this SHA and runs --version, so the regime under test is
# the pinned build that the promote-dev read-back (CL-17 §3.2.8) exercises, whatever the checkout bakes.
_VERSION_DRIVER = (
    'from unittest import mock\n'
    'from distroless_factory import cli\n'
    f'with mock.patch.object(cli, "REVISION", {PINNED_SHA!r}), '
    f'mock.patch.object(cli, "__version__", "0.1.0.dev0+g{PINNED_SHA}"):\n'
    '    cli.main(["--version"])\n'
)


class VersionWrappingTests(unittest.TestCase):
    """--version must print one stable line, never folded to the terminal width (CL-17 §3.2.8).

    The byte-exact read-back of promote-dev step 8 ([ "$v2" = "distroless-factory ... (git <SHA>)" ])
    broke because argparse's action='version' passes the text through HelpFormatter, which wraps it
    to COLUMNS; on the runner (env -i, no COLUMNS, no TTY) a newline landed before "(git <SHA>)".
    These tests run the CLI as a subprocess, stdout to a pipe (no TTY), under narrow and wide COLUMNS.
    They fail on action='version' (the narrow run folds) and pass on the custom action.
    """

    def _version_under(self, columns):
        env = dict(os.environ, PYTHONPATH=os.pathsep.join(sys.path), COLUMNS=str(columns))
        done = subprocess.run([sys.executable, '-c', _VERSION_DRIVER],
                              capture_output=True, text=True, env=env, check=False)
        self.assertEqual(done.returncode, 0, done.stderr)
        return done.stdout

    def test_narrow_columns_do_not_fold_the_version_line(self):
        narrow = self._version_under(20)
        expected = f'distroless-factory 0.1.0.dev0+g{PINNED_SHA} (git {PINNED_SHA})\n'
        # The whole identity is one line: exactly one trailing newline, none inside it.
        self.assertEqual(narrow, expected)
        self.assertEqual(narrow.count('\n'), 1)
        self.assertNotIn('\n(git', narrow)

    def test_output_is_identical_across_terminal_widths(self):
        self.assertEqual(self._version_under(20), self._version_under(200))


if __name__ == '__main__':
    unittest.main()
