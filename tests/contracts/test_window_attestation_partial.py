"""The PARTIAL result of the DEV attestation and the red job of promote-dev (CL-09 §10.6; F-3 of the R2, #119).

A promotion is partial when one concluded execution promotes at least one unit of the release and
leaves at least one without promoting. For it, and only for it, ``window_attestation.py`` writes
``result`` PARTIAL in ``schema_version`` 2 with ``units``, and the job stays red. This module fixes:

- the legitimate controls: promoted + REFUSED (the closing read ends with 0 and may not list the
  operation), promoted + FAILED with the closing read that shows that failure, and promoted + a unit
  that was already current (``REFUSED`` with ``reasons == ["CURRENT"]``);
- each negative of conditions 1 to 5, one change away from a control, with the problem that decided
  it: an exit 1 of the closing read is never accepted because a unit FAILED;
- ``units`` copied from the promote report, in its order, with three keys and nothing inferred;
- every run that is not a mixed execution keeps the bytes the builder of the base wrote
  (``UNCHANGED``, SHA-256 of the written file, taken from the builder at the base commit);
- the chain as the workflow runs it: the reports the real CLI writes over the doubles, the checker
  embedded in promote-dev.yml, the builder and the steps "Promote to DEV", "Closing read" and
  "Verdict" read from the YAML and run with bash. PARTIAL is red, and the attestation is in the
  folder that the upload step sends.

No network, no AWS, no git. Fixtures inline. What the chain stands in for is named in ``Chain``.
"""
import contextlib
import copy
from dataclasses import replace
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from distroless_factory import cli
from distroless_factory.composition import CallerIdentity, PolicyDigest, Preflight, PreflightResult
from distroless_factory.lifecycle.identity import OperationId
from distroless_factory.lifecycle.model import Gate
from distroless_factory.lifecycle.ports import Indeterminate
from tests.contracts.test_promote_dev_workflow import CHECK_SOURCE, STEPS, TEXT, _step
from tests.contracts.test_window_attestation import good_context
from tests.unit.composition_fakes import (
    CONFIG_SHA256, DEV_CONFIGURATION, DEV_TOML, ROLE, EvidenceVerifier, stand_in, wall_clock,
)
from tests.unit.lifecycle.test_caracterizacao_unidade_corrente import arranged
from tests.unit.lifecycle.usecase_fakes import GO, PY, World, release

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / 'pipeline' / 'scripts' / 'window_attestation.py'
POLICIES = ROOT / 'policies'
CLI_CONCLUDED = ROOT / 'tests' / 'fixtures' / 'cli' / 'promote-concluded.json'

_spec = importlib.util.spec_from_file_location('window_attestation_partial', SCRIPT)
attestation = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(attestation)

OP = 'op-promote-r4100-a2'
OTHER_OP = 'op-promote-r4099-a1'
REF = {'producer': {'owner_id': 10, 'repository': 'factory/v2', 'repository_id': 100}, 'release_id': 'r100-a1'}
OTHER_REF = dict(REF, release_id='r101-a1')
# The keys of a schema 1 document; schema 2 is these and ``units``.
KEYS = {'record', 'schema_version', 'environment', 'issuer', 'identity', 'emitter', 'operation', 'policies',
        'window_times', 'concurrency', 'steps', 'problems', 'result'}
READ_BACK = 'Read-back did not confirm the candidate: go1-26=None, go1-26-dev=sha256:0000.'
TRUST = 'TRUST go1-26: TRUST go1-26: TRUST refused.'

# The problems of the builder, as it writes them.
EXIT = 'the execution promoted one unit and not another, and the promote ended with {}, not 1'
CHECK = 'the report check of the promote is {}, not 0'
ATTEMPT = 'the promote attempt is {}, not CONCLUDED'
CAUSE = 'the promote attempt names the end cause {}'
FORM = 'a unit of the execution is not {"unit", "outcome", "reasons"} as in CL-09 §9.5'
SAME_NAME = 'two units of the execution have the same name'
OUTCOME = 'the execution has a unit that is not PROMOTED, REFUSED or FAILED: {}'
PROMOTED_LIST = 'the units with outcome PROMOTED are not exactly those of execution.promoted'
CLOSE_CHECK = 'the report check of the closing read is {}, not 0'
CLOSE_EXIT = 'the closing read ended with {}, neither 0 nor 1'
CLOSE_MISSING = 'the closing read report is missing, so the closing is not shown'
CLOSE_OBJECT = 'the closing read report is not one JSON object, so the closing is not shown'
CLOSE_CHANGED = 'the closing read report is not the one named in steps, so the closing is not shown'
PROMOTE_CHANGED = 'the promote report is not the one named in steps, so no result is shown'
BLOCK_FORM = 'the reconciliation block of the closing read is not as in CL-09 §9.5'
NO_OP_ID = 'the promote report names no op_id, so the operation of this run is not known'
TWICE = 'the closing read lists the operation of this run more than once'
OTHER_RELEASE = 'the closing read lists the operation of this run with another release'
NOT_COMPLETE = 'a unit with outcome PROMOTED is not COMPLETE in the operation of this run'
ELSEWHERE = 'the closing read has a unit of class FAILED in another operation'
NOT_REPORTED = 'the closing read has a unit of class FAILED that the execution did not report FAILED'
NOT_CLASSIFIED = 'a unit that the execution reported FAILED is not of class FAILED in the closing read'
ONE_WITHOUT = 'the closing read ended with 1 with no unit of class FAILED'
ZERO_WITH = 'the closing read ended with 0 with a unit of class FAILED'
NO_UNIT = 'the promote report names no promoted unit (execution.promoted)'
NOTHING = 'the promote plan is NOTHING_TO_DO, not EXECUTABLE, so nothing was promoted'
OUTSIDE = 'absent or outside CL-09 §8.3'


def unit(name, outcome, *reasons):
    """One unit of ``execution.units`` with the keys the CLI writes (CL-09 §9.5): more than the three
    that the attestation copies."""
    return {'confirmed': ['receipt'] if outcome == 'PROMOTED' else [], 'effects': 'NONE', 'holds': [],
            'outcome': outcome, 'phase': None if outcome == 'PROMOTED' else 'GATES', 'reasons': list(reasons),
            'receipt': None, 'unit': name, 'unknown': []}


def promote(*units, op_id=OP, ref=REF, status='EXECUTABLE'):
    """A promote report reduced to what the builder reads; ``execution.promoted`` is derived as the CLI
    derives it, the units whose outcome is PROMOTED, in the order of the report."""
    execution = {'aggregate_ready': False, 'attempt': 'CONCLUDED', 'cause': None, 'detail': '',
                 'promoted': [item['unit'] for item in units if item['outcome'] == 'PROMOTED'],
                 'replan': None, 'units': list(units)}
    return {'record': 'operation-report', 'schema_version': 2, 'command': 'promote', 'op_id': op_id,
            'plan': {'status': status, 'release': {'ref': ref}}, 'execution': execution if units else None}


def operation(op_id, *classes, ref=REF):
    """One operation of the reconciliation block (CL-09 §9.5): ``classes`` are (unit, class) pairs."""
    return {'op_id': op_id, 'release': ref, 'units': [
        {'classification': classification, 'detail': '', 'evidence': 'ABSENT', 'repaired': [], 'unconfirmed': [],
         'unit': name} for name, classification in classes]}


def closing(*operations):
    return {'record': 'operation-report', 'schema_version': 2, 'command': 'reconcile', 'op_id': OP,
            'reconciliation': {'mode': 'inspect', 'operation': None, 'operations': list(operations)}}


class Case:
    """The inputs of one run of the builder: the two reports, the exit and the check of the two steps
    and the context. ``promote_body`` and ``close_body`` are an object, raw bytes, or None for no file."""

    def __init__(self, promote_body, close_body, promote=(1, 0), close=(0, 0), **context):
        self.promote_body, self.close_body = promote_body, close_body
        self.promote, self.close, self.context = promote, close, context

    def but(self, **changes):
        other = copy.deepcopy(self)
        for name, value in changes.items():
            if name in ('promote_body', 'close_body', 'promote', 'close'):
                setattr(other, name, value)
            else:
                other.context[name] = value
        return other

    def write(self, directory):
        for label in ('1-inspect', '2-plan'):
            (directory / f'{label}.json').write_text(json.dumps({'record': 'operation-report', 'command': label}))
            (directory / f'{label}.exit').write_text('0\n')
        for label, body, (code, check) in (('3-promote', self.promote_body, self.promote),
                                           ('4-close', self.close_body, self.close)):
            if body is not None:
                (directory / f'{label}.json').write_bytes(
                    body if isinstance(body, bytes) else json.dumps(body, indent=2, sort_keys=True).encode())
            for suffix, value in (('exit', code), ('check', check)):
                if value is not None:
                    (directory / f'{label}.{suffix}').write_text(f'{value}\n')
        return good_context(**self.context)

    def build(self, module=attestation):
        with tempfile.TemporaryDirectory() as raw:
            return module.build(self.write(Path(raw)), raw)

    def written(self, module=attestation):
        """(exit of main, bytes of the attestation file, standard error): what a run leaves behind."""
        with tempfile.TemporaryDirectory() as raw:
            directory = Path(raw)
            (directory / 'context.json').write_text(json.dumps(self.write(directory)))
            out, err = directory / 'attestation.json', io.StringIO()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
                code = module.main([str(directory / 'context.json'), raw, str(out)])
            return code, out.read_bytes(), err.getvalue()


# The two legitimate controls (§10.6, condition 5). The report order is not the alphabetical one.
REFUSED = Case(promote(unit('python3-14', 'PROMOTED'), unit('go1-26', 'REFUSED', TRUST)), closing())
FAILED = Case(promote(unit('python3-14', 'PROMOTED'), unit('go1-26', 'FAILED', READ_BACK)),
              closing(operation(OP, ('python3-14', 'COMPLETE'), ('go1-26', 'FAILED'))), close=(1, 0))


REMOVED = object()


def paths(node, prefix=()):
    """Every path of a JSON value: the keys of each object and the positions of each list, at any depth."""
    items = node.items() if isinstance(node, dict) else enumerate(node) if isinstance(node, list) else ()
    for key, value in items:
        yield prefix + (key,)
        yield from paths(value, prefix + (key,))


def replace_at(body, path, value):
    """Put ``value`` at ``path`` of ``body``, or remove what is there when ``value`` is REMOVED."""
    for key in path[:-1]:
        body = body[key]
    if value is REMOVED:
        del body[path[-1]]
    else:
        body[path[-1]] = value


def edited(case, report, change):
    """A copy of ``case`` whose ``report`` ('promote_body' or 'close_body') went through ``change``."""
    body = copy.deepcopy(getattr(case, report))
    change(body)
    return case.but(**{report: body})


class Assertions(unittest.TestCase):
    def assertPartial(self, case, expected):
        document, problems = case.build()
        self.assertEqual((document['result'], problems, document['problems']), ('PARTIAL', [], []))
        self.assertEqual((document['record'], document['schema_version']), ('operation-attestation', 2))
        self.assertEqual(document['units'], expected)
        self.assertEqual(set(document), KEYS | {'units'})
        self.assertEqual((document['emitter']['result'], document['concurrency']['result']),
                         ('AUTHORIZED', 'DEMONSTRATED'))
        return document

    def assertBlocked(self, case, expected):
        """BLOCKED in schema 1, with exactly the ``expected`` problems and no ``units``."""
        document, problems = case.build()
        self.assertEqual(problems, expected)
        self.assertEqual((document['result'], document['problems']), ('BLOCKED', expected))
        self.assertEqual((document['schema_version'], set(document)), (1, KEYS))
        return document


class PartialTests(Assertions):
    """The contracted cases: conditions 1 to 5 hold, and the result is PARTIAL in schema 2."""

    def test_promoted_and_refused_with_a_closing_read_that_lists_nothing(self):
        # D-02 and D-03 of §8.6: with no unit FAILED the operation leaves no hold and the closing read ends with 0.
        self.assertPartial(REFUSED, [{'unit': 'python3-14', 'outcome': 'PROMOTED', 'reasons': []},
                                     {'unit': 'go1-26', 'outcome': 'REFUSED', 'reasons': [TRUST]}])

    def test_promoted_and_failed_with_the_closing_read_that_shows_that_failure(self):
        # The expected local failure: exit 1, the operation of this run, its release, FAILED and COMPLETE.
        self.assertPartial(FAILED, [{'unit': 'python3-14', 'outcome': 'PROMOTED', 'reasons': []},
                                    {'unit': 'go1-26', 'outcome': 'FAILED', 'reasons': [READ_BACK]}])

    def test_a_unit_that_was_already_current_appears_as_the_cli_reports_it(self):
        case = Case(promote(unit('go1-26', 'REFUSED', 'CURRENT'), unit('python3-14', 'PROMOTED')), closing())
        self.assertPartial(case, [{'unit': 'go1-26', 'outcome': 'REFUSED', 'reasons': ['CURRENT']},
                                  {'unit': 'python3-14', 'outcome': 'PROMOTED', 'reasons': []}])

    def test_three_units_one_of_each_outcome(self):
        units = (unit('python3-14', 'FAILED', READ_BACK), unit('nodejs22', 'PROMOTED'), unit('go1-26', 'REFUSED', TRUST))
        listed = operation(OP, ('python3-14', 'FAILED'), ('nodejs22', 'COMPLETE'), ('go1-26', 'NOT_STARTED'))
        expected = [{'unit': 'python3-14', 'outcome': 'FAILED', 'reasons': [READ_BACK]},
                    {'unit': 'nodejs22', 'outcome': 'PROMOTED', 'reasons': []},
                    {'unit': 'go1-26', 'outcome': 'REFUSED', 'reasons': [TRUST]}]
        self.assertPartial(Case(promote(*units), closing(listed), close=(1, 0)), expected)
        # The REFUSED unit stays out of the comparison: listed as NOT_STARTED above, not listed here.
        without = operation(OP, ('python3-14', 'FAILED'), ('nodejs22', 'COMPLETE'))
        self.assertPartial(Case(promote(*units), closing(without), close=(1, 0)), expected)

    def test_the_operation_of_this_run_listed_with_no_failed_unit(self):
        # Not what the CLI lists today (no hold), but when the block lists it the same rules hold.
        listed = closing(operation(OP, ('python3-14', 'COMPLETE'), ('go1-26', 'NOT_STARTED')))
        self.assertPartial(REFUSED.but(close_body=listed), REFUSED.build()[0]['units'])

    def test_other_operations_without_a_failed_unit_do_not_matter(self):
        others = (operation(OTHER_OP, ('ruby3-4', 'COMPLETE'), ('go1-26', 'NOT_STARTED'), ref=OTHER_REF),
                  operation(None, ('python3-14', 'NOT_STARTED'), ref=None))
        self.assertPartial(REFUSED.but(close_body=closing(*others)), REFUSED.build()[0]['units'])
        both = closing(others[0], FAILED.close_body['reconciliation']['operations'][0])
        self.assertPartial(FAILED.but(close_body=both), FAILED.build()[0]['units'])

    def test_units_are_three_keys_copied_in_the_order_of_the_report(self):
        names = ['zeta', 'alpha', 'python3-14', 'go1-26', 'mid']
        outcomes = ['REFUSED', 'PROMOTED', 'REFUSED', 'PROMOTED', 'REFUSED']
        reasons = [['z 1', 'a 0'], [], ['  PROMOTED  ', ''], [], ['CURRENT', 'CURRENT']]
        units = [unit(name, outcome, *texts) for name, outcome, texts in zip(names, outcomes, reasons)]
        document = self.assertPartial(Case(promote(*units), closing()), [
            {'unit': name, 'outcome': outcome, 'reasons': texts}
            for name, outcome, texts in zip(names, outcomes, reasons)])
        self.assertEqual([item['unit'] for item in document['units']], names)
        self.assertNotEqual(names, sorted(names))
        self.assertNotEqual(names, sorted(names, reverse=True))
        for item in document['units']:
            self.assertEqual(list(item), ['unit', 'outcome', 'reasons'])

    def test_the_result_is_not_read_as_promoted_by_a_text_comparison(self):
        document, _ = REFUSED.build()
        self.assertNotIn('PROMOTED', document['result'])
        self.assertNotEqual(document['result'], 'PROMOTED')

    def test_the_document_is_of_the_pipeline_and_has_no_signature(self):
        for case in (REFUSED, FAILED):
            document, _ = case.build()
            self.assertEqual((document['issuer']['actor_type'], document['issuer']['automated']), ('pipeline', True))
            self.assertNotIn('signature', document)
            self.assertEqual(document['concurrency']['statement'],
                             'garantia organizacional, não prova contra escritor externo')

    def test_main_writes_the_document_once_and_ends_with_one(self):
        for case in (REFUSED, FAILED):
            code, body, err = case.written()
            written = json.loads(body)
            self.assertEqual((code, written['result'], written['schema_version']), (1, 'PARTIAL', 2))
            self.assertEqual(written, case.build()[0])
            self.assertEqual(body, (json.dumps(written, indent=2, sort_keys=True) + '\n').encode())
            self.assertEqual(err, '::error::attestation result is PARTIAL, not PROMOTED\n')

    def test_a_second_emission_is_refused(self):
        with tempfile.TemporaryDirectory() as raw:
            directory = Path(raw)
            (directory / 'context.json').write_text(json.dumps(REFUSED.write(directory)))
            arguments = [str(directory / 'context.json'), raw, str(directory / 'attestation.json')]
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual([attestation.main(arguments), attestation.main(arguments)], [1, 2])


class NotAPartialTests(Assertions):
    """Conditions 1 to 4: what is not a partial promotion never gets the result or the schema."""

    def test_every_unit_promoted_is_promoted_in_schema_1(self):
        case = Case(promote(unit('python3-14', 'PROMOTED'), unit('go1-26', 'PROMOTED')), closing(), promote=(0, 0))
        document, problems = case.build()
        self.assertEqual((document['result'], problems, document['schema_version'], set(document)),
                         ('PROMOTED', [], 1, KEYS))

    def test_every_unit_promoted_with_an_exit_of_one_is_blocked_not_partial(self):
        # Incoherent with §8.3, so the check would refuse it; the builder does not rely on that.
        self.assertBlocked(Case(promote(unit('python3-14', 'PROMOTED'), unit('go1-26', 'PROMOTED')), closing()), [])

    def test_no_unit_promoted_is_blocked(self):
        listed = closing(operation(OP, ('python3-14', 'FAILED'), ('go1-26', 'FAILED')))
        mixed = closing(operation(OP, ('python3-14', 'FAILED'), ('go1-26', 'NOT_STARTED')))
        cases = (Case(promote(unit('python3-14', 'REFUSED', TRUST), unit('go1-26', 'REFUSED', 'CURRENT')), closing()),
                 Case(promote(unit('python3-14', 'FAILED', READ_BACK), unit('go1-26', 'FAILED', READ_BACK)), listed,
                      close=(1, 0)),
                 Case(promote(unit('python3-14', 'FAILED', READ_BACK), unit('go1-26', 'REFUSED', TRUST)), mixed,
                      close=(1, 0)))
        for case in cases:
            with self.subTest(outcomes=[item['outcome'] for item in case.promote_body['execution']['units']]):
                self.assertBlocked(case, [NO_UNIT])

    def test_no_unit_promoted_is_blocked_even_when_the_report_names_one(self):
        # An incoherent report: no outcome PROMOTED, and execution.promoted names a unit all the same.
        body = promote(unit('python3-14', 'REFUSED', TRUST), unit('go1-26', 'FAILED', READ_BACK))
        body['execution']['promoted'] = ['python3-14']
        listed = closing(operation(OP, ('python3-14', 'COMPLETE'), ('go1-26', 'FAILED')))
        self.assertBlocked(Case(body, listed, close=(1, 0)), [])

    def test_a_release_of_one_unit_is_never_partial(self):
        promoted = Case(promote(unit('go1-26', 'PROMOTED')), closing(), promote=(0, 0))
        self.assertEqual(promoted.build()[0]['result'], 'PROMOTED')
        self.assertEqual((promoted.build()[0]['schema_version'], set(promoted.build()[0])), (1, KEYS))
        self.assertBlocked(Case(promote(unit('go1-26', 'REFUSED', TRUST)), closing()), [NO_UNIT])
        failed = Case(promote(unit('go1-26', 'FAILED', READ_BACK)), closing(operation(OP, ('go1-26', 'FAILED'))),
                      close=(1, 0))
        self.assertBlocked(failed, [NO_UNIT])
        # Even with the exit of a partial promotion forged on a promoted unit.
        self.assertBlocked(Case(promote(unit('go1-26', 'PROMOTED')), closing()), [])

    def test_nothing_to_do_has_no_execution_and_stays_blocked(self):
        # Every unit current: the plan is NOTHING_TO_DO, the promote ends with 0 and there is no execution (§8.2).
        self.assertBlocked(Case(promote(status='NOTHING_TO_DO'), closing(), promote=(0, 0)), [NOTHING, NO_UNIT])
        self.assertBlocked(Case(promote(status='NOTHING_TO_DO'), closing()), [NOTHING, NO_UNIT])

    def test_a_unit_not_resolved_or_not_started_is_blocked(self):
        for outcome in ('UNRESOLVED', 'NOT_STARTED'):
            body = promote(unit('python3-14', 'PROMOTED'), unit('go1-26', outcome))
            with self.subTest(outcome=outcome, exit=3):     # the code of §8.3 for it
                self.assertBlocked(Case(body, closing(), promote=(3, 0)), [EXIT.format(3), OUTCOME.format(outcome)])
            with self.subTest(outcome=outcome, exit=1):     # and with the exit of a partial promotion forged
                self.assertBlocked(Case(body, closing()), [OUTCOME.format(outcome)])
        both = promote(unit('a', 'PROMOTED'), unit('b', 'UNRESOLVED'), unit('c', 'NOT_STARTED'), unit('d', 'REFUSED'))
        self.assertBlocked(Case(both, closing()), [OUTCOME.format('NOT_STARTED, UNRESOLVED')])

    def test_an_outcome_outside_the_contract_is_named_as_such(self):
        for outcome in ('promoted', 'DONE', '', 'PROMOTED '):
            with self.subTest(outcome=outcome):
                body = promote(unit('python3-14', 'PROMOTED'), unit('go1-26', outcome))
                self.assertBlocked(Case(body, closing()), [OUTCOME.format(OUTSIDE)])

    def test_an_attempt_that_ended_is_blocked(self):
        def ended(body):
            body['execution'].update(attempt='ENDED', cause='PORT_ERROR')
        self.assertBlocked(edited(REFUSED, 'promote_body', ended).but(promote=(3, 0)),
                           [EXIT.format(3), ATTEMPT.format('ENDED'), CAUSE.format('PORT_ERROR')])
        self.assertBlocked(edited(REFUSED, 'promote_body', ended), [ATTEMPT.format('ENDED'), CAUSE.format('PORT_ERROR')])
        for change, expected in (({'attempt': 'ENDED'}, [ATTEMPT.format('ENDED')]),
                                 ({'attempt': None}, [ATTEMPT.format(OUTSIDE)]),
                                 ({'attempt': ['CONCLUDED']}, [ATTEMPT.format(OUTSIDE)]),
                                 ({'cause': 'STALE_PLAN'}, [CAUSE.format('STALE_PLAN')]),
                                 ({'cause': 'a text of the report'}, [CAUSE.format(OUTSIDE)]),
                                 ({'cause': ''}, [CAUSE.format(OUTSIDE)])):
            with self.subTest(change=change):
                self.assertBlocked(edited(REFUSED, 'promote_body', lambda body: body['execution'].update(change)),
                                   expected)

    def test_a_plan_that_is_not_executable_is_blocked(self):
        # Condition 3. Incoherent with §8.2, where only an EXECUTABLE plan has an execution: the builder
        # reads the status all the same (promotion_problems), and that problem keeps condition 1 from holding.
        for status in ('NOTHING_TO_DO', 'BLOCKED', 'DISABLED', 'AMBIGUOUS'):
            for case in (REFUSED, FAILED):
                with self.subTest(status=status):
                    self.assertBlocked(edited(case, 'promote_body', lambda body: body['plan'].update(status=status)),
                                       [f'the promote plan is {status}, not EXECUTABLE, so nothing was promoted'])
        self.assertBlocked(edited(REFUSED, 'promote_body', lambda body: body['plan'].pop('status')),
                           ['the promote plan is absent or outside CL-09 §8.2, not EXECUTABLE, so nothing was promoted'])

    def test_no_problem_names_a_unit_or_copies_a_text_of_a_report(self):
        # The problems go to the log of the step; a name or a text of a report never reaches them.
        marks = ('unit-of-the-report', 'reason-of-the-report', 'cause-of-the-report', 'class-of-the-report',
                 'op-of-the-report')
        body = promote(unit('python3-14', 'PROMOTED'), unit(marks[0], 'outcome-of-the-report', marks[1]),
                       unit('go1-26', 'FAILED', marks[1]))
        body['execution'].update(attempt=marks[2], cause=marks[2])
        listed = closing(operation(marks[4], (marks[0], 'FAILED'), ('go1-26', marks[3])),
                         operation(OP, ('python3-14', marks[3]), (marks[0], 'FAILED'), ref=OTHER_REF))
        case = Case(body, listed, promote=(3, 1), close=(1, 1))
        document, problems = case.build()
        self.assertEqual(document['result'], 'BLOCKED')
        self.assertEqual(problems, [
            EXIT.format(3), CHECK.format(1), ATTEMPT.format(OUTSIDE), CAUSE.format(OUTSIDE), OUTCOME.format(OUTSIDE),
            CLOSE_CHECK.format(1), OTHER_RELEASE, NOT_COMPLETE, ELSEWHERE, NOT_REPORTED, NOT_CLASSIFIED])
        code, written, err = case.written()
        for text in (json.dumps(problems), err):
            for mark in marks + ('outcome-of-the-report', 'python3-14', 'go1-26', OP, 'r101-a1'):
                self.assertNotIn(mark, text)
        self.assertEqual(code, 1)

    def test_the_exit_and_the_check_of_the_promote(self):
        for code in (0, 2, 3, 70, None):
            with self.subTest(exit=code):
                self.assertBlocked(REFUSED.but(promote=(code, 0)), [EXIT.format('absent' if code is None else code)])
        for check in (1, 2, None):
            with self.subTest(check=check):
                self.assertBlocked(REFUSED.but(promote=(1, check)), [CHECK.format('absent' if check is None else check)])

    def test_a_mixed_execution_is_never_promoted_even_with_every_exit_zero(self):
        # Before the F-3 this incoherent run was PROMOTED: the builder trusted the check for it.
        document = self.assertBlocked(REFUSED.but(promote=(0, 0)), [EXIT.format(0)])
        self.assertEqual(document['concurrency']['result'], 'DEMONSTRATED')

    def test_condition_1_the_context_the_emitter_and_the_base(self):
        for case in (REFUSED, FAILED):
            hom = self.assertBlocked(case.but(environment='HOM'),
                                     ['environment is DEV (the automatic attestation is DEV-only)'])
            self.assertEqual(hom['environment'], 'HOM')
            for change, block in (({'ref': 'refs/heads/other'}, 'emitter'),
                                  ({'workflow': '.github/workflows/other.yml'}, 'emitter'),
                                  ({'repository': 'other/copy'}, 'emitter'),
                                  ({'concurrency_group': 'factory-v2-other'}, 'concurrency'),
                                  ({'concurrency_contract_sha256': 'not-a-sha'}, 'concurrency')):
                with self.subTest(change=change):
                    document = self.assertBlocked(case.but(**change), [])
                    self.assertEqual(document[block]['result'], 'UNAUTHORIZED' if block == 'emitter' else 'BLOCKED')
                    # As before the F-3: the base does not hold with a promote that ended with 1.
                    self.assertEqual(document['concurrency']['result'], 'BLOCKED')

    def test_the_promoted_units_are_exactly_those_of_execution_promoted(self):
        for value in ([], ['go1-26'], ['python3-14', 'go1-26'], ['python3-14', 'python3-14'], 'python3-14', None,
                      [['python3-14']]):
            with self.subTest(promoted=value):
                document, problems = edited(
                    REFUSED, 'promote_body', lambda body: body['execution'].update(promoted=value)).build()
                self.assertEqual((document['result'], document['schema_version']), ('BLOCKED', 1))
                self.assertIn(PROMOTED_LIST, problems)
                self.assertNotIn('units', document)

    def test_a_unit_that_cannot_be_copied_is_blocked(self):
        changes = {'no reasons': lambda item: item.pop('reasons'), 'reasons a text': lambda item: item.update(reasons='x'),
                   'a reason not a text': lambda item: item.update(reasons=['x', 1]),
                   'no name': lambda item: item.pop('unit'), 'an empty name': lambda item: item.update(unit=''),
                   'a name not a text': lambda item: item.update(unit=7),
                   'no outcome': lambda item: item.pop('outcome'), 'an outcome not a text': lambda item: item.update(outcome=1)}
        for name, change in changes.items():
            with self.subTest(change=name):
                self.assertBlocked(edited(REFUSED, 'promote_body', lambda body: change(body['execution']['units'][1])),
                                   [FORM])
        self.assertBlocked(edited(REFUSED, 'promote_body', lambda body: body['execution']['units'].append('go1-27')),
                           [FORM])

    def test_two_units_with_the_same_name_are_blocked(self):
        body = promote(unit('go1-26', 'PROMOTED'), unit('go1-26', 'REFUSED', TRUST))
        self.assertBlocked(Case(body, closing()), [SAME_NAME])

    def test_a_missing_or_unreadable_promote_report_is_blocked_as_before(self):
        self.assertBlocked(REFUSED.but(promote_body=None), ['the promote report is missing, so no promotion is shown'])
        for raw in (b'', b'{', b'[]', b'null'):
            with self.subTest(raw=raw):
                self.assertBlocked(REFUSED.but(promote_body=raw),
                                   ['the promote report is not one JSON object, so no promotion is shown'])

    def test_a_report_that_changes_while_it_is_read_is_blocked(self):
        # ``units`` and the comparison come from the bytes whose SHA-256 is in ``steps``, or from none.
        for label, expected in (('3-promote', PROMOTE_CHANGED), ('4-close', CLOSE_CHANGED)):
            with self.subTest(report=label), tempfile.TemporaryDirectory() as raw:
                context, read, summary, later = FAILED.write(Path(raw)), attestation._read_text, [], []

                def summarised(reports, steps_summary=attestation.steps_summary, summary=summary):
                    summary.append(steps_summary(reports))
                    return summary[0]

                def changing(path, label=label, read=read, summary=summary, later=later):
                    data = read(path)
                    if summary and os.path.basename(path) == f'{label}.json':
                        later.append(path)      # a read after the summary of the steps sees other bytes
                        return data + b' '
                    return data
                with mock.patch.object(attestation, 'steps_summary', summarised), \
                        mock.patch.object(attestation, '_read_text', changing):
                    document, problems = attestation.build(context, raw)
                self.assertEqual(len(later), 1)
                self.assertEqual((document['result'], document['schema_version'], problems), ('BLOCKED', 1, [expected]))
                self.assertNotIn('units', document)


class ClosingReadTests(Assertions):
    """Condition 5: a unit FAILED in the execution does not explain an exit 1 of the closing read by
    itself. Each negative is one change away from a control that is PARTIAL."""

    def setUp(self):
        self.assertEqual((REFUSED.build()[0]['result'], FAILED.build()[0]['result']), ('PARTIAL', 'PARTIAL'))

    def test_a_missing_or_unreadable_closing_report(self):
        for case, code in ((REFUSED, 0), (FAILED, 1)):
            # With no report the check of the step fails too; each is its own problem.
            self.assertBlocked(case.but(close_body=None), [CLOSE_MISSING])
            self.assertBlocked(case.but(close_body=None, close=(code, 1)), [CLOSE_CHECK.format(1), CLOSE_MISSING])
            for raw in (b'', b'{', b'\xff\xfe{}', b'[]', b'null', b'"inspect"', b'7'):
                with self.subTest(exit=code, raw=raw):
                    self.assertBlocked(case.but(close_body=raw), [CLOSE_OBJECT])

    def test_the_check_of_the_closing_read(self):
        for case in (REFUSED, FAILED):
            for check in (1, 2, None):
                with self.subTest(check=check):
                    self.assertBlocked(case.but(close=(case.close[0], check)),
                                       [CLOSE_CHECK.format('absent' if check is None else check)])

    def test_an_exit_of_the_closing_read_that_is_neither_0_nor_1(self):
        for code in (2, 3, 70, -1, None):
            with self.subTest(exit=code):
                text = 'absent' if code is None else code
                self.assertBlocked(REFUSED.but(close=(code, 0)), [CLOSE_EXIT.format(text)])
                self.assertBlocked(FAILED.but(close=(code, 0)), [CLOSE_EXIT.format(text)])
        # A class of rule 1 of §8.4 gives 3: the closing read did not close.
        incomplete = closing(operation(OP, ('python3-14', 'COMPLETE'), ('go1-26', 'INCOMPLETE')))
        self.assertBlocked(FAILED.but(close_body=incomplete, close=(3, 0)), [CLOSE_EXIT.format(3), NOT_CLASSIFIED])

    def test_a_failed_unit_does_not_explain_an_exit_of_one_by_itself(self):
        # The execution has a unit FAILED and the closing read ends with 1, and still nothing shows that failure.
        self.assertBlocked(FAILED.but(close_body=closing()), [NOT_CLASSIFIED, ONE_WITHOUT])
        self.assertBlocked(FAILED.but(close_body=closing(operation(OP, ('python3-14', 'COMPLETE')))),
                           [NOT_CLASSIFIED, ONE_WITHOUT])

    def test_a_failed_unit_of_another_operation(self):
        own = FAILED.close_body['reconciliation']['operations'][0]
        for other in (OTHER_OP, None, 'op-promote-r4100-a1', OP + ' '):
            with self.subTest(op_id=other):
                # The same unit, the same release and the same classes, under another operation.
                elsewhere = closing(operation(other, ('python3-14', 'COMPLETE'), ('go1-26', 'FAILED')))
                self.assertBlocked(FAILED.but(close_body=elsewhere), [ELSEWHERE, NOT_CLASSIFIED])
                # The failure of this run is shown, and another operation has a FAILED unit as well.
                extra = closing(own, operation(other, ('ruby3-4', 'FAILED'), ref=OTHER_REF))
                self.assertBlocked(FAILED.but(close_body=extra), [ELSEWHERE])
                # No unit FAILED in the execution: the exit 1 comes from another operation.
                self.assertBlocked(REFUSED.but(close_body=elsewhere, close=(1, 0)), [ELSEWHERE])

    def test_the_operation_of_this_run_with_another_release(self):
        for ref in (OTHER_REF, None, {}, dict(REF, producer=dict(REF['producer'], repository_id=101)), 'r100-a1'):
            with self.subTest(release=ref):
                def other(body, ref=ref):
                    body['reconciliation']['operations'][0]['release'] = ref
                self.assertBlocked(edited(FAILED, 'close_body', other), [OTHER_RELEASE])
        # The plan names no release reference to compare with.
        for change in (lambda body: body['plan'].pop('release'), lambda body: body['plan'].update(release=None),
                       lambda body: body['plan']['release'].update(ref=None)):
            self.assertBlocked(edited(FAILED, 'promote_body', change), [OTHER_RELEASE])
        listed = closing(operation(OP, ('python3-14', 'COMPLETE'), ('go1-26', 'NOT_STARTED'), ref=OTHER_REF))
        self.assertBlocked(REFUSED.but(close_body=listed), [OTHER_RELEASE])

    def test_a_promoted_unit_that_is_not_complete_in_the_operation(self):
        for classification in ('FAILED', 'NOT_STARTED', 'PROMOTED_UNVERIFIED', 'PROMOTED_INCOMPLETE', 'INCOMPLETE',
                               'INDETERMINATE', 'CONFLICT', 'V1_HOLD', 'complete', 'PROMOTED'):
            with self.subTest(classification=classification):
                listed = closing(operation(OP, ('python3-14', classification), ('go1-26', 'FAILED')))
                document, problems = FAILED.but(close_body=listed).build()
                self.assertEqual((document['result'], document['schema_version']), ('BLOCKED', 1))
                self.assertIn(NOT_COMPLETE, problems)
                self.assertEqual(NOT_REPORTED in problems, classification == 'FAILED')
        # Absent from the operation that the block lists.
        self.assertBlocked(FAILED.but(close_body=closing(operation(OP, ('go1-26', 'FAILED')))), [NOT_COMPLETE])
        self.assertBlocked(REFUSED.but(close_body=closing(operation(OP, ('go1-26', 'NOT_STARTED')))), [NOT_COMPLETE])
        # COMPLETE in another operation is not COMPLETE in this one.
        split = closing(operation(OP, ('go1-26', 'FAILED')), operation(OTHER_OP, ('python3-14', 'COMPLETE')))
        self.assertBlocked(FAILED.but(close_body=split), [NOT_COMPLETE])

    def test_a_failed_class_that_the_execution_did_not_report(self):
        # The REFUSED unit of the execution, of class FAILED in the closing read.
        listed = closing(operation(OP, ('python3-14', 'COMPLETE'), ('go1-26', 'FAILED')))
        self.assertBlocked(REFUSED.but(close_body=listed, close=(1, 0)), [NOT_REPORTED])
        # A unit that is not of the execution at all.
        extra = closing(operation(OP, ('python3-14', 'COMPLETE'), ('go1-26', 'FAILED'), ('ruby3-4', 'FAILED')))
        self.assertBlocked(FAILED.but(close_body=extra), [NOT_REPORTED])

    def test_a_failed_unit_that_the_closing_read_does_not_classify_failed(self):
        for classification in ('COMPLETE', 'NOT_STARTED'):
            with self.subTest(classification=classification):
                listed = closing(operation(OP, ('python3-14', 'COMPLETE'), ('go1-26', classification)))
                self.assertBlocked(FAILED.but(close_body=listed, close=(0, 0)), [NOT_CLASSIFIED])
        # The closing read does not list the operation and ends with 0.
        self.assertBlocked(FAILED.but(close_body=closing(), close=(0, 0)), [NOT_CLASSIFIED])
        # Two units FAILED in the execution, one of them in the closing read.
        body = promote(unit('python3-14', 'PROMOTED'), unit('go1-26', 'FAILED', READ_BACK), unit('nodejs22', 'FAILED'))
        listed = closing(operation(OP, ('python3-14', 'COMPLETE'), ('go1-26', 'FAILED'), ('nodejs22', 'NOT_STARTED')))
        self.assertBlocked(Case(body, listed, close=(1, 0)), [NOT_CLASSIFIED])

    def test_the_exit_follows_the_failed_set(self):
        self.assertBlocked(REFUSED.but(close=(1, 0)), [ONE_WITHOUT])
        self.assertBlocked(FAILED.but(close=(0, 0)), [ZERO_WITH])

    def test_the_operation_of_this_run_listed_twice(self):
        own = FAILED.close_body['reconciliation']['operations'][0]
        self.assertBlocked(FAILED.but(close_body=closing(own, own)), [TWICE])

    def test_a_reconciliation_block_outside_the_contract(self):
        changes = {'no block': lambda body: body.pop('reconciliation'),
                   'a null block': lambda body: body.update(reconciliation=None),
                   'no operations': lambda body: body['reconciliation'].pop('operations'),
                   'operations an object': lambda body: body['reconciliation'].update(operations={}),
                   'an operation that is a text': lambda body: body['reconciliation']['operations'].append(OP),
                   'an op_id that is a number': lambda body: body['reconciliation']['operations'][0].update(op_id=4100),
                   # The checker of the step lets this one through: it reads the classes, not the op_id.
                   'an operation with no op_id': lambda body: body['reconciliation']['operations'][0].pop('op_id'),
                   'an operation with no op_id, after the one of this run':
                       lambda body: body['reconciliation']['operations'].append(
                           {'release': OTHER_REF, 'units': [{'unit': 'ruby3-4', 'classification': 'COMPLETE'}]}),
                   'no units': lambda body: body['reconciliation']['operations'][0].pop('units'),
                   'a unit with no name': lambda body: body['reconciliation']['operations'][0]['units'][0].pop('unit'),
                   'a unit with no class':
                       lambda body: body['reconciliation']['operations'][0]['units'][0].pop('classification'),
                   'a class that is a list':
                       lambda body: body['reconciliation']['operations'][0]['units'][0].update(classification=['FAILED']),
                   'the same unit twice':
                       lambda body: body['reconciliation']['operations'][0]['units'].append(
                           dict(body['reconciliation']['operations'][0]['units'][0]))}
        for name, change in changes.items():
            with self.subTest(change=name):
                self.assertBlocked(edited(FAILED, 'close_body', change), [BLOCK_FORM])

    def test_a_closing_report_nested_too_deep_to_decode_is_unreadable(self):
        deep = b'{"reconciliation":' * 200000 + b'null' + b'}' * 200000
        for case in (REFUSED, FAILED):
            self.assertBlocked(case.but(close_body=deep), [CLOSE_OBJECT])

    def test_no_single_edit_of_a_report_stops_the_builder(self):
        # Every key and every value of the two reports, one at a time: removed, or replaced by a value of
        # another type. The builder always answers, and a mixed execution is PARTIAL or BLOCKED, never an
        # exception with no attestation and never PROMOTED.
        junk = (None, 0, 1, 1.5, True, '', 'x', [], {}, [None], {'x': 1})
        for name, case in (('FAILED', FAILED), ('REFUSED', REFUSED)):
            results = {'PARTIAL': 0, 'BLOCKED': 0}
            for report in ('promote_body', 'close_body'):
                for path in paths(getattr(case, report)):
                    for value in (REMOVED,) + junk:
                        with self.subTest(case=name, report=report, path=path, value=value):
                            document, problems = edited(case, report, lambda body: replace_at(body, path, value)).build()
                            results[document['result']] += 1
                            self.assertEqual(document['schema_version'], 2 if document['result'] == 'PARTIAL' else 1)
                            self.assertEqual('units' in document, document['result'] == 'PARTIAL')
                            # BLOCKED with no problem is the run that the edit made not mixed, as before the F-3.
                            self.assertTrue(problems == [] or document['result'] == 'BLOCKED')
            # The sweep is not vacuous: edits that do not matter stay PARTIAL, and the others are BLOCKED.
            self.assertGreater(results['PARTIAL'], 100)
            self.assertGreater(results['BLOCKED'], 100)

    def test_a_promote_report_with_no_op_id(self):
        for value in (None, '', 4100, [OP]):
            with self.subTest(op_id=value):
                self.assertBlocked(edited(FAILED, 'promote_body', lambda body: body.update(op_id=value)), [NO_OP_ID])
        self.assertBlocked(edited(REFUSED, 'promote_body', lambda body: body.pop('op_id')), [NO_OP_ID])

    def test_the_operation_is_the_one_of_the_promote_report(self):
        # The closing read shows the failure under the op_id that the promote report does not have.
        self.assertBlocked(edited(FAILED, 'promote_body', lambda body: body.update(op_id=OTHER_OP)),
                           [ELSEWHERE, NOT_CLASSIFIED])


# The runs that are not a mixed execution, and the SHA-256 of the file the builder of the base commit
# (844b9159) writes for each: taken by running that builder over these same cases. The F-3 changes none.
BOTH = promote(unit('python3-14', 'PROMOTED'), unit('go1-26', 'PROMOTED'))
NONE = promote(unit('python3-14', 'REFUSED', TRUST), unit('go1-26', 'REFUSED', 'CURRENT'))
ALL_FAILED = promote(unit('python3-14', 'FAILED', READ_BACK), unit('go1-26', 'FAILED', READ_BACK))
ENDED = promote(unit('python3-14', 'NOT_STARTED'), unit('go1-26', 'UNRESOLVED'))
ENDED['execution'].update(attempt='ENDED', cause='PORT_ERROR')
NOT_MIXED = {
    'every unit promoted': Case(BOTH, closing(), promote=(0, 0)),
    'one unit promoted': Case(promote(unit('go1-26', 'PROMOTED')), closing(), promote=(0, 0)),
    'the fixture the CLI wrote': Case(CLI_CONCLUDED.read_bytes(), closing(), promote=(0, 0)),
    'nothing to do': Case(promote(status='NOTHING_TO_DO'), closing(), promote=(0, 0)),
    'a blocked plan': Case(promote(status='BLOCKED'), closing(operation(OTHER_OP, ('go1-26', 'FAILED'))),
                           promote=(1, 0), close=(1, 0)),
    'every unit refused': Case(NONE, closing()),
    'every unit failed': Case(ALL_FAILED, closing(operation(OP, ('python3-14', 'FAILED'), ('go1-26', 'FAILED'))),
                              close=(1, 0)),
    'one unit refused': Case(promote(unit('go1-26', 'REFUSED', TRUST)), closing()),
    'one unit failed': Case(promote(unit('go1-26', 'FAILED', READ_BACK)), closing(operation(OP, ('go1-26', 'FAILED'))),
                            close=(1, 0)),
    'an attempt that ended with nothing promoted': Case(ENDED, closing(), promote=(3, 0)),
    'every unit promoted and an exit of one': Case(BOTH, closing()),
    'every unit promoted and a closing read that ended with three': Case(BOTH, closing(), promote=(0, 0),
                                                                         close=(3, 0)),
    'every unit promoted and a closing check that failed': Case(BOTH, closing(), promote=(0, 0), close=(0, 1)),
    'every unit promoted and no closing report': Case(BOTH, None, promote=(0, 0), close=(0, 1)),
    'no promote report': Case(None, closing(), promote=(2, 1)),
    'a promote report that is not JSON': Case(b'{', closing(), promote=(70, 1)),
    'HOM': Case(BOTH, closing(), promote=(0, 0), environment='HOM'),
    'another ref': Case(BOTH, closing(), promote=(0, 0), ref='refs/heads/other'),
    'another group': Case(BOTH, closing(), promote=(0, 0), concurrency_group='factory-v2-other'),
}
UNCHANGED = {
    'every unit promoted':
        '1962640e04e400febbdfc3059a3ac321c636b8702640a7394c189e30f11c38cc',
    'one unit promoted':
        '363011b53dcf41b6cdaf0effa213e3d7807be6b9185b9755207c8f95dac0026d',
    'the fixture the CLI wrote':
        '2e52be3e86f453b93f7e9f130437291c5a1d5d2561f94c17a6d9fd68447a981f',
    'nothing to do':
        '6bd8f0c3132a266c67a7b4b568249de2f5f981a7398cb0dd4873d3b5f863c2a3',
    'a blocked plan':
        '99b674958d33d1b24c2653c7b652d3e475b11ce0824d4f656610e11728f166c9',
    'every unit refused':
        '863f475eb7cb1953ddbbdaa1d80b3ca1e648d3f8ddb812f2cbaffeb718150ef0',
    'every unit failed':
        'b74baa615d323f770194599da33efec2ef298b6515e5bd3d39ac805fb93aabad',
    'one unit refused':
        '2e4569c2da683173dcc499988ce5947569fcc5f0accde50e089488e9c5b32805',
    'one unit failed':
        'dcaa3763d50826d2689fac41d9624c19a432f68baf5e6e93a2fa16be80ea5ca5',
    'an attempt that ended with nothing promoted':
        '1dc5acd7d9be3573e94a574db93730b626110849e928e19109ef89c7358be36b',
    'every unit promoted and an exit of one':
        'a3ac9d9a38a7aac4ace29567cf8da0bc2780b7b9221abfa9f6dafaf8306719be',
    'every unit promoted and a closing read that ended with three':
        'a674e8cd8e7a4ad951fcbdbc9e1cdba4a4a9da300eb10dcecf1fa9ad440273ec',
    'every unit promoted and a closing check that failed':
        '2f759e3e25775593461f54244e9897e335910cbe70d937c144e88f886aa66da3',
    'every unit promoted and no closing report':
        '4fcb3b187d72008e64d5ad98fa8019af65fcd298dd69f4325c5ee0cbad5c39d1',
    'no promote report':
        '5908fa6751182edd49145f452222bbeaaa36689fa90e08d1a4b990682f1d12ef',
    'a promote report that is not JSON':
        'e83c2681cc3145e533029abdd81acdd6266ea98f4899f2e6d58195697f97ebc1',
    'HOM':
        '364ddf8ac2baac0501fc6b33936c0d03f0abff573690a99847f47036c1e0561e',
    'another ref':
        '8cad9b1127e65da3d205f4142f3faecd71556cc101b26ac2ec3f6ded43c91ff9',
    'another group':
        '0c590c45cb952cd16320b088fdda29c5ce6d4217b3c84a749a93d0bfb42708a9',
}


class BytesOfTheBaseTests(unittest.TestCase):
    """Schema 1 and the bytes of before for every run that is not a mixed execution (§10.6)."""

    def test_no_case_is_a_mixed_execution(self):
        for name, case in NOT_MIXED.items():
            report = case.promote_body
            if isinstance(report, bytes):
                try:
                    report = json.loads(report)
                except ValueError:
                    report = None
            with self.subTest(case=name):
                self.assertIsNone(attestation.mixed_units(report))

    def test_the_file_written_is_the_one_of_the_base(self):
        self.assertEqual(sorted(UNCHANGED), sorted(NOT_MIXED))
        for name, case in NOT_MIXED.items():
            with self.subTest(case=name):
                code, body, _ = case.written()
                document = json.loads(body)
                self.assertEqual(hashlib.sha256(body).hexdigest(), UNCHANGED[name])
                self.assertEqual((document['schema_version'], set(document)), (1, KEYS))
                self.assertIn(document['result'], ('PROMOTED', 'BLOCKED'))
                self.assertEqual(code, 0 if document['result'] == 'PROMOTED' else 1)

    def test_both_results_of_schema_1_are_among_the_cases(self):
        results = [json.loads(case.written()[1])['result'] for case in NOT_MIXED.values()]
        self.assertEqual((results.count('PROMOTED'), results.count('BLOCKED')), (3, len(NOT_MIXED) - 3))


# --- the chain as the workflow runs it ------------------------------------------------------------

SHA = 'c' * 40
VERSION = f'0.1.0.dev0+g{SHA}'
RUN = OperationId.parse('op-promote-r200-a1')
WINDOW = 'dev-2026102401'
REPOSITORY = 'alric-corp/alric-containers-image-base-v2'
DIGESTS = tuple(PolicyDigest(path.relative_to(POLICIES).as_posix(), hashlib.sha256(path.read_bytes()).hexdigest())
                for path in sorted(POLICIES.rglob('*')) if path.is_file())
LABELS = {'promote': '3-promote', 'reconcile': '4-close'}
# Stand-in of the installed CLI: answers the report that the real CLI wrote in process, and its code.
CLI_STAND_IN = ('#!/bin/sh\nanswers="$(dirname "$0")/../../answers"\ncat "$answers/$1.json"\n'
                'exit "$(cat "$answers/$1.exit")"\n')
# Stand-in of oidc_token.py: no token is asked; the file the step removes is created.
TOKEN_STAND_IN = 'import sys\nopen(sys.argv[1], "w").write("stand-in, not a token\\n")\n'
SHA256SUM_STAND_IN = ('import hashlib, sys\nfor name in sys.argv[1:]:\n'
                      '    print(hashlib.sha256(open(name, "rb").read()).hexdigest() + "  " + name)\n')


def session(label):
    """The preflight of a run whose session is the one the step of ``label`` names (CL-09 §10.3)."""
    name = f'github-r{RUN.run.run}-a{RUN.run.attempt}-{label}'
    account = DEV_CONFIGURATION.account
    return Preflight(PreflightResult.MATCH, account, DEV_CONFIGURATION.role_arn, CallerIdentity(
        account, f'arn:aws:sts::{account}:assumed-role/{ROLE}/{name}', f'AROAEXAMPLE:{name}'))


def invoke(world, command):
    """(exit code, report) of the real CLI over the doubles of ``world``, called as the step calls it."""
    argv = [command, '--config', str(DEV_TOML), '--env', 'DEV', '--op-id', str(RUN)]
    argv += ['--release', 'r100-a1'] if command == 'promote' else ['--mode', 'inspect']
    ports, channel = world.ports, None
    if command == 'promote':        # the verifier with its evidence channel, as the real backend has (§9.9, item 7)
        backend = EvidenceVerifier(ports.verifier)
        ports, channel = replace(ports, verifier=backend), backend.channel
    out = io.StringIO()
    with mock.patch.object(cli, 'REVISION', SHA), mock.patch.object(cli, '__version__', VERSION), \
            contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        code = cli.main(argv + ['--window', WINDOW], wall_clock=wall_clock(), compose=stand_in(
            ports, policies=DIGESTS, preflight=session(LABELS[command]), verifier_evidence=channel))
    return code, out.getvalue()


def published(units=(GO, PY)):
    world = World()
    world.publish(release(units=units))
    return world


def refused_by_a_gate():
    world = published()
    world.gate_failures[('python3-14', Gate.TRUST)] = 'TRUST python3-14: TRUST refused.'
    return world


def failed_read_back(member='python3-14'):
    world = published()
    world.lost_writes = {member}
    return world


def unresolved():
    """go1-26 is promoted, and the read-back of python3-14 never concludes: the attempt ends."""
    world = published()
    world.fail('ImageRegistry.read_stable', Indeterminate('read-back did not conclude'),
               when=lambda environment, artifact: artifact.startswith('python3-14') and world.written(artifact), times=3)
    return world


class Chain:
    """The steps "Promote to DEV", "Closing read - reconcile --mode inspect" and "Verdict" of
    promote-dev.yml, read from the YAML and run with bash as the runner runs them, over a temporary
    runner directory.

    Real: the three step scripts; ``check_report.py`` as the YAML embeds it; ``window_attestation.py``
    of this tree; the policies and the contract file of this tree; the two reports, written by the
    real CLI in this process over the doubles of the use cases. Stand-ins: the installed CLI (a
    script that answers those reports and their exit codes), ``oidc_token.py`` (no token), and
    ``python3`` and ``sha256sum`` on the PATH (this interpreter; a three-line equivalent where the
    system has none). No AWS, no network, no token."""

    def __init__(self, case, world, close_world=None):
        self.case = case
        holder = tempfile.TemporaryDirectory()
        case.addCleanup(holder.cleanup)
        self.root = Path(holder.name)
        self.base = self.root / 'runner-temp' / 'factory-v2'
        for folder in ('bin', 'venv/bin', 'answers', 'reports', 'run', 'identity/3-promote', 'identity/4-close',
                       'tools'):
            (self.root / folder if folder == 'tools' else self.base / folder).mkdir(parents=True)
        (self.base / 'bin' / 'check_report.py').write_text(CHECK_SOURCE, encoding='utf-8')
        shutil.copyfile(SCRIPT, self.base / 'bin' / 'window_attestation.py')
        (self.base / 'bin' / 'oidc_token.py').write_text(TOKEN_STAND_IN, encoding='utf-8')
        self.program('venv/bin/distroless-factory', CLI_STAND_IN, self.base)
        self.program('tools/python3', f'#!/bin/sh\nexec "{sys.executable}" "$@"\n', self.root)
        if shutil.which('sha256sum', path='/usr/bin:/bin') is None:
            (self.root / 'tools' / 'sha256sum.py').write_text(SHA256SUM_STAND_IN, encoding='utf-8')
            self.program('tools/sha256sum', f'#!/bin/sh\nexec "{sys.executable}" -I "$(dirname "$0")/sha256sum.py" "$@"\n',
                         self.root)
        self.summary = self.root / 'summary'
        self.summary.write_text('', encoding='utf-8')
        self.codes = {}
        for command, source in (('promote', world), ('reconcile', close_world or world)):
            code, report = invoke(source, command)
            (self.base / 'answers' / f'{command}.json').write_text(report, encoding='utf-8')
            (self.base / 'answers' / f'{command}.exit').write_text(f'{code}\n', encoding='utf-8')
            self.codes[command] = code

    @staticmethod
    def program(name, text, root):
        path = root / name
        path.write_text(text, encoding='utf-8')
        path.chmod(0o755)

    def step(self, name):
        environment = {
            'PATH': f'{self.root / "tools"}:/usr/bin:/bin', 'LANG': 'C.UTF-8',
            'RUNNER_TEMP': str(self.root / 'runner-temp'), 'GITHUB_WORKSPACE': str(ROOT),
            'GITHUB_STEP_SUMMARY': str(self.summary), 'GITHUB_EVENT_NAME': 'workflow_dispatch',
            'GITHUB_RUN_ID': str(RUN.run.run), 'GITHUB_RUN_ATTEMPT': str(RUN.run.attempt),
            'GITHUB_REPOSITORY': REPOSITORY, 'GITHUB_REF': 'refs/heads/develop', 'GITHUB_ACTOR': 'someone',
            'GITHUB_WORKFLOW_REF': f'{REPOSITORY}/.github/workflows/promote-dev.yml@refs/heads/develop',
            'DISPATCH_SHA': SHA, 'DISPATCH_RELEASE': 'r100-a1', 'DISPATCH_WINDOW': WINDOW,
            'DISPATCH_CONFIG_SHA256': CONFIG_SHA256, 'DISPATCH_RESUME': 'false', 'FACTORY_PUBLIC_VERSION': '0.1.0.dev0'}
        done = subprocess.run(['bash', '--noprofile', '--norc', '-e', '-o', 'pipefail', '-c', _step(name)['run']],
                              cwd=self.root, env=environment, capture_output=True, text=True, timeout=300, check=False)
        return done.returncode, done.stdout + done.stderr

    def run(self):
        """Run the three steps. Returns the exit code of "Verdict", the code that colours the job."""
        for name in ('Promote to DEV', 'Closing read - reconcile --mode inspect'):
            code, log = self.step(name)
            self.case.assertEqual(code, 0, log)     # the two steps record the codes and do not fail by them
        code, self.log = self.step('Verdict')
        return code

    def read(self, name):
        return (self.base / 'reports' / name).read_text(encoding='utf-8')

    def receipts(self):
        """(exit, check) of the promote, (exit, check) of the closing read, exit of the builder, result."""
        return (tuple(int(self.read(f'3-promote.{suffix}')) for suffix in ('exit', 'check')),
                tuple(int(self.read(f'4-close.{suffix}')) for suffix in ('exit', 'check')),
                int(self.read('attestation.exit')), self.read('attestation.result').strip())

    def attestation(self):
        return json.loads(self.read('attestation.json'))


class ChainTests(unittest.TestCase):
    """The reports of the real CLI, the embedded checker, the builder and the Verdict, one after the other."""

    def assertRed(self, chain, promote, close, result):
        self.assertEqual(chain.run(), 1, chain.log)
        self.assertEqual(chain.receipts(), ((promote, 0), (close, 0), 1, result))
        document = chain.attestation()
        self.assertEqual(document['result'], result)
        self.assertIn(f'attestation: builder exit 1, result {result}', chain.summary.read_text(encoding='utf-8'))
        # What the step "Upload the reports" sends is the whole folder: the attestation is in it.
        present = {path.name for path in (chain.base / 'reports').iterdir()}
        self.assertLessEqual({'attestation.json', 'attestation.exit', 'attestation.result', 'context.json',
                              '3-promote.json', '4-close.json', 'checks.jsonl'}, present)
        # No token is left on the disk by the steps.
        self.assertEqual([path.name for path in (chain.base / 'identity').rglob('oidc-token')], [])
        for label in ('3-promote', '4-close'):
            entry = next(step for step in document['steps'] if step['step'] == label)
            self.assertEqual(entry['report_sha256'],
                             hashlib.sha256((chain.base / 'reports' / f'{label}.json').read_bytes()).hexdigest())
        return document

    def test_control_every_unit_promoted_is_green(self):
        chain = Chain(self, published())
        self.assertEqual(chain.run(), 0, chain.log)
        self.assertEqual(chain.receipts(), ((0, 0), (0, 0), 0, 'PROMOTED'))
        document = chain.attestation()
        self.assertEqual((document['schema_version'], document['problems'], 'units' in document), (1, [], False))

    def test_promoted_and_refused_by_a_gate_is_partial_and_red(self):
        document = self.assertRed(Chain(self, refused_by_a_gate()), 1, 0, 'PARTIAL')
        self.assertEqual((document['schema_version'], document['problems']), (2, []))
        self.assertEqual(document['units'], [
            {'unit': 'go1-26', 'outcome': 'PROMOTED', 'reasons': []},
            {'unit': 'python3-14', 'outcome': 'REFUSED', 'reasons': ['TRUST python3-14: TRUST python3-14: TRUST refused.']}])
        self.assertEqual(document['concurrency']['result'], 'DEMONSTRATED')

    def test_promoted_and_failed_with_the_closing_read_of_the_same_operation_is_partial_and_red(self):
        for member, expected in (('python3-14', ['PROMOTED', 'FAILED']), ('go1-26-dev', ['FAILED', 'PROMOTED'])):
            with self.subTest(lost=member):
                chain = Chain(self, failed_read_back(member))
                document = self.assertRed(chain, 1, 1, 'PARTIAL')
                self.assertEqual(document['schema_version'], 2)
                self.assertEqual([(item['unit'], item['outcome']) for item in document['units']],
                                 list(zip(('go1-26', 'python3-14'), expected)))
                # Copied from the promote report of the run, and the closing read lists that operation.
                report = json.loads(chain.read('3-promote.json'))
                self.assertEqual(document['units'], [{key: item[key] for key in ('unit', 'outcome', 'reasons')}
                                                     for item in report['execution']['units']])
                listed = json.loads(chain.read('4-close.json'))['reconciliation']['operations']
                self.assertEqual([(item['op_id'], item['release']) for item in listed],
                                 [(str(RUN), report['plan']['release']['ref'])])

    def test_promoted_and_a_unit_already_current_is_partial_and_red(self):
        document = self.assertRed(Chain(self, arranged()[0]), 1, 0, 'PARTIAL')
        self.assertEqual(document['units'], [{'unit': 'go1-26', 'outcome': 'REFUSED', 'reasons': ['CURRENT']},
                                             {'unit': 'python3-14', 'outcome': 'PROMOTED', 'reasons': []}])

    def test_a_failed_unit_with_a_closing_read_that_does_not_show_it_is_blocked(self):
        # The promote of this run, and the closing read of a destination where nothing failed.
        document = self.assertRed(Chain(self, failed_read_back(), close_world=published()), 1, 0, 'BLOCKED')
        self.assertEqual((document['schema_version'], document['problems'], 'units' in document),
                         (1, [NOT_CLASSIFIED], False))

    def test_a_failed_unit_of_another_operation_or_release_is_blocked(self):
        other_operation, other_release = failed_read_back(), World()
        other_release.publish(release(run=101))
        other_release.lost_writes = {'python3-14'}
        for world, operation_id in ((other_operation, 'op-promote-r199-a1'), (other_release, str(RUN))):
            arguments = ['promote', '--config', str(DEV_TOML), '--env', 'DEV', '--op-id', operation_id,
                         '--window', WINDOW]
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(cli.main(arguments, compose=stand_in(world.ports), wall_clock=wall_clock()), 1)
        with self.subTest(case='another operation'):
            document = self.assertRed(Chain(self, failed_read_back(), close_world=other_operation), 1, 1, 'BLOCKED')
            self.assertEqual((document['schema_version'], document['problems'], 'units' in document),
                             (1, [ELSEWHERE, NOT_CLASSIFIED], False))
        with self.subTest(case='another release'):
            document = self.assertRed(Chain(self, failed_read_back(), close_world=other_release), 1, 1, 'BLOCKED')
            self.assertEqual((document['schema_version'], document['problems'], 'units' in document),
                             (1, [OTHER_RELEASE], False))

    def test_a_closing_report_with_no_op_id_in_its_operation_is_blocked_and_red(self):
        # The control is the expected local failure, PARTIAL. With the op_id of the operation removed from
        # the closing report, the checker of the workflow still holds it (0), and the builder writes BLOCKED.
        chain = Chain(self, failed_read_back())
        answer = chain.base / 'answers' / 'reconcile.json'
        report = json.loads(answer.read_text(encoding='utf-8'))
        self.assertEqual([item['op_id'] for item in report['reconciliation']['operations']], [str(RUN)])
        del report['reconciliation']['operations'][0]['op_id']
        answer.write_text(json.dumps(report), encoding='utf-8')
        document = self.assertRed(chain, 1, 1, 'BLOCKED')
        self.assertEqual((document['schema_version'], document['problems'], 'units' in document),
                         (1, [BLOCK_FORM], False))

    def test_a_unit_not_resolved_is_blocked_and_red(self):
        # One unit promoted and one whose read-back did not conclude: the promote and the closing read end with 3.
        chain = Chain(self, unresolved())
        self.assertEqual(chain.run(), 1, chain.log)
        self.assertEqual(chain.receipts(), ((3, 0), (3, 0), 1, 'BLOCKED'))
        execution = json.loads(chain.read('3-promote.json'))['execution']
        self.assertEqual(([item['outcome'] for item in execution['units']], execution['attempt'], execution['cause']),
                         (['PROMOTED', 'UNRESOLVED'], 'ENDED', 'PORT_ERROR'))
        document = chain.attestation()
        self.assertEqual((document['schema_version'], 'units' in document), (1, False))
        self.assertEqual(document['problems'], [
            EXIT.format(3), ATTEMPT.format('ENDED'), CAUSE.format('PORT_ERROR'), OUTCOME.format('UNRESOLVED'),
            CLOSE_EXIT.format(3)])

    def test_a_closing_read_that_wrote_no_report_is_blocked_and_red(self):
        # The execution has a unit FAILED, and the CLI of the closing read ended with 70 and no report.
        chain = Chain(self, failed_read_back())
        (chain.base / 'answers' / 'reconcile.json').write_text('', encoding='utf-8')
        (chain.base / 'answers' / 'reconcile.exit').write_text('70\n', encoding='utf-8')
        self.assertEqual(chain.run(), 1, chain.log)
        self.assertEqual(chain.receipts(), ((1, 0), (70, 1), 1, 'BLOCKED'))
        document = chain.attestation()
        self.assertEqual((document['schema_version'], 'units' in document), (1, False))
        self.assertEqual(document['problems'], [CLOSE_CHECK.format(1), CLOSE_EXIT.format(70), CLOSE_OBJECT])

    def test_every_unit_current_is_blocked_and_red(self):
        # In a real run the job stops before these steps, at GO/NO_GO 2 (the plan is not EXECUTABLE), and
        # there is no attestation. Run all the same, the steps give no PARTIAL and no green: the promote
        # ends with 0 and no execution, its check refuses a plan with no release, and the result is BLOCKED.
        chain = Chain(self, arranged(current=(GO, PY))[0])
        self.assertEqual(chain.run(), 1, chain.log)
        self.assertEqual(chain.receipts(), ((0, 1), (0, 0), 1, 'BLOCKED'))
        report = json.loads(chain.read('3-promote.json'))
        self.assertEqual((report['plan']['status'], report['execution']), ('NOTHING_TO_DO', None))
        document = chain.attestation()
        self.assertEqual((document['schema_version'], document['problems'], 'units' in document),
                         (1, [NOTHING, NO_UNIT], False))

    def test_a_release_of_one_unit_is_never_partial(self):
        refused, failed = published(units=(GO,)), published(units=(GO,))
        refused.gate_failures[('go1-26', Gate.TRUST)] = 'TRUST go1-26: TRUST refused.'
        failed.lost_writes = {'go1-26'}
        for world, close in ((refused, 0), (failed, 1)):
            document = self.assertRed(Chain(self, world), 1, close, 'BLOCKED')
            self.assertEqual((document['schema_version'], document['problems'], 'units' in document),
                             (1, [NO_UNIT], False))
        chain = Chain(self, published(units=(GO,)))
        self.assertEqual((chain.run(), chain.receipts()[3], chain.attestation()['schema_version']), (0, 'PROMOTED', 1))


class VerdictTests(unittest.TestCase):
    """The rule of the step "Verdict" is the one of before: green only with every code 0 and PROMOTED."""

    def verdict(self, promote, close, builder, result):
        with tempfile.TemporaryDirectory() as raw:
            reports = Path(raw) / 'factory-v2' / 'reports'
            reports.mkdir(parents=True)
            for name, value in (('3-promote.exit', promote[0]), ('3-promote.check', promote[1]),
                                ('4-close.exit', close[0]), ('4-close.check', close[1]),
                                ('attestation.exit', builder), ('attestation.result', result)):
                if value is not None:
                    (reports / name).write_text(f'{value}\n')
            summary = Path(raw) / 'summary'
            done = subprocess.run(
                ['bash', '--noprofile', '--norc', '-e', '-o', 'pipefail', '-c', _step('Verdict')['run']],
                env={'PATH': '/usr/bin:/bin', 'RUNNER_TEMP': raw, 'GITHUB_STEP_SUMMARY': str(summary)},
                capture_output=True, text=True, timeout=60, check=False)
            return done.returncode, summary.read_text() if summary.exists() else ''

    def test_green_only_with_every_code_zero_and_promoted(self):
        self.assertEqual(self.verdict((0, 0), (0, 0), 0, 'PROMOTED')[0], 0)

    def test_partial_is_red_with_the_codes_of_the_run_and_with_any_other(self):
        code, summary = self.verdict((1, 0), (0, 0), 1, 'PARTIAL')       # promoted + REFUSED
        self.assertEqual(code, 1)
        self.assertIn('attestation: builder exit 1, result PARTIAL', summary)
        self.assertEqual(self.verdict((1, 0), (1, 0), 1, 'PARTIAL')[0], 1)   # promoted + FAILED
        # No code makes a PARTIAL green, and no result makes the codes of a partial promotion green.
        self.assertEqual(self.verdict((0, 0), (0, 0), 0, 'PARTIAL')[0], 1)
        self.assertEqual(self.verdict((0, 0), (0, 0), 1, 'PROMOTED')[0], 1)
        self.assertEqual(self.verdict((1, 0), (0, 0), 0, 'PROMOTED')[0], 1)
        self.assertEqual(self.verdict((0, 0), (1, 0), 0, 'PROMOTED')[0], 1)

    def test_no_other_result_and_no_other_code_is_green(self):
        for result in ('BLOCKED', 'UNKNOWN', 'missing', 'PARTIAL PROMOTED', 'PROMOTED PARTIAL', 'promoted', '', None):
            with self.subTest(result=result):
                self.assertEqual(self.verdict((0, 0), (0, 0), 0, result)[0], 1)
        for position in range(5):
            for value in (1, 3, 70):
                codes = [0, 0, 0, 0, 0]
                codes[position] = value
                with self.subTest(codes=codes):
                    self.assertEqual(self.verdict(codes[0:2], codes[2:4], codes[4], 'PROMOTED')[0], 1)


class WorkflowTests(unittest.TestCase):
    """What the workflow keeps: nothing produces, expects or forces a PARTIAL."""

    def test_no_instruction_of_the_workflow_names_the_result(self):
        code = [line for line in TEXT.splitlines() if not line.lstrip().startswith('#')]
        self.assertEqual([line for line in code if 'PARTIAL' in line], [])
        self.assertIn('PARTIAL', TEXT)      # the comment of the step "Verdict" names it

    def test_the_only_result_a_step_compares_is_promoted(self):
        verdict = _step('Verdict')['run']
        compared = [line.strip() for line in verdict.splitlines() if '"$result"' in line]
        self.assertEqual(compared, ['if [ "$att" != 0 ] || [ "$result" != PROMOTED ]; then status=1; fi'])
        readers = [step['name'] for step in STEPS if 'attestation.result' in step.get('run', '')]
        self.assertEqual(readers, ['Closing read - reconcile --mode inspect', 'Verdict'])

    def test_the_closing_read_and_the_builder_run_after_a_promote_that_ended_with_one(self):
        promote = _step('Promote to DEV')['run']
        self.assertIn('> "$base/reports/$label.json" 2> "$base/reports/$label.stderr.txt" || rc=$?', promote)
        self.assertIn('|| check=$?', promote)
        closing_step = _step('Closing read - reconcile --mode inspect')
        self.assertNotIn('if', closing_step)
        self.assertIn('"$base/reports" "$base/reports/attestation.json" || att=$?', closing_step['run'])

    def test_the_upload_runs_whatever_the_verdict_and_uses_only_the_public_path(self):
        names = [step['name'] for step in STEPS]
        projection = _step('Prepare the public reports')
        upload = _step('Upload the reports (retention RD-09)')
        self.assertEqual(names.index(projection['name']), names.index('Verdict') + 1)
        self.assertEqual(names.index(upload['name']), names.index(projection['name']) + 1)
        self.assertEqual((projection['if'], upload['if']), ('always()', 'always()'))
        self.assertEqual(upload['with']['path'], '${{ steps.public_reports.outputs.path }}')
        run = projection['run']
        self.assertIn('set -euo pipefail', run)
        self.assertLess(run.index('publish promote'), run.index('>> "$GITHUB_OUTPUT"'))


if __name__ == '__main__':
    unittest.main()
