"""Command line rendering and exit status.

Most tests use a stand-in catalog with canned answers; the selection rules
themselves are the catalog domain's and are tested there. The last class runs
the command line on the integrated domain, so a domain that stops importing
fails here instead of being skipped elsewhere.
"""
from contextlib import redirect_stderr, redirect_stdout
import io
import json
import runpy
import sys
import unittest
from unittest import mock

from distroless_factory import __version__
from distroless_factory.catalog.model import (
    IssueCode, ReleaseUnit, Selection, SelectionError, SelectionIssue,
)
from distroless_factory.cli import main

GO = ReleaseUnit('go1-26', 'go1-26-dev')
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
        out = io.StringIO()
        with redirect_stdout(out), self.assertRaises(SystemExit) as caught:
            main(['--version'], catalog=StandInCatalog())
        self.assertEqual((caught.exception.code, out.getvalue()), (0, f'distroless-factory {__version__}\n'))

    def test_module_entrypoint_runs_the_same_command_line(self):
        out = io.StringIO()
        with mock.patch.object(sys, 'argv', ['python -m distroless_factory', '--version']), \
                redirect_stdout(out), self.assertRaises(SystemExit) as caught:
            runpy.run_module('distroless_factory', run_name='__main__')
        self.assertEqual((caught.exception.code, out.getvalue()), (0, f'distroless-factory {__version__}\n'))


class IntegratedCatalogTests(unittest.TestCase):
    """The command line on the real catalog domain, without a stand-in."""

    def run_domain(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            status = main(list(argv))
        return status, out.getvalue(), err.getvalue()

    def test_list_reports_nine_units_covering_sixteen_artifacts(self):
        status, out, err = self.run_domain('units', 'list', '--format', 'json')
        self.assertEqual((status, err), (0, ''))
        units = json.loads(out)['units']
        self.assertEqual(len(units), 9)
        self.assertEqual(sum(len(unit['members']) for unit in units), 16)
        self.assertEqual([unit['unit_id'] for unit in units if unit['dev'] is None],
                         ['python3-13', 'python3-14'])

    def test_validate_accepts_a_pair_and_refuses_half_of_one(self):
        self.assertEqual(self.run_domain('units', 'validate', 'go1-26-dev', 'go1-26')[0], 0)
        status, out, _ = self.run_domain('units', 'validate', 'go1-26', '--format', 'json')
        self.assertEqual((status, [issue['code'] for issue in json.loads(out)['issues']]),
                         (1, ['INCOMPLETE_UNIT']))

    def test_empty_selection_is_refused_by_the_domain(self):
        status, out, _ = self.run_domain('units', 'validate', '--format', 'json')
        self.assertEqual((status, [issue['code'] for issue in json.loads(out)['issues']]),
                         (1, ['EMPTY_SELECTION']))


if __name__ == '__main__':
    unittest.main()
