"""Offline controls of the GitHub Actions adapter of the cycle (#179, slice OP 3).

Nothing here opens a network connection or dispatches a workflow: the transport is a fake
written inline. The workflow files of this checkout are read, never written.
"""
import ast
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'pipeline/scripts/cycle_actions_adapter.py'
WORKFLOWS = ROOT / '.github/workflows'
spec = importlib.util.spec_from_file_location('cycle_actions_adapter', SCRIPT)
adapter = importlib.util.module_from_spec(spec)
spec.loader.exec_module(adapter)

R = adapter.REPOSITORY
SOURCE = '6d2be1e26c32cbff0017134e082bc6c0b8e5c350'
HEAD = '2a8772ba8a46df69776d736a76fd2fb820240a14'
BUILD = 'build-scan-publish-dev.yml'
BUILD_PATH = f'.github/workflows/{BUILD}'
WINDOW = 'dev-v2-mvp-python3-13-20261114'
DIGESTS = ('python3-13=sha256:' + '8' * 64 + ' python3-13-dev=sha256:' + '0' * 64)
PUBLISH_JOB = 'Publish the unit by digest to DEV ECR'
BUILD_TITLE = f'build-scan-publish DEV python3-13 window {WINDOW}'


def step(workflow=BUILD, of=('python3-13',), **inputs):
    """A valid step of each workflow of the chain; keyword arguments replace or add inputs."""
    base = {
        BUILD: {'sha': SOURCE, 'unit': 'python3-13', 'window': WINDOW, 'publish': 'true'},
        'sign-dev.yml': {'sha': HEAD, 'unit': 'python3-13', 'digests': DIGESTS,
                         'build_run': '43631324998'},
        'release-register-dev.yml': {
            'sha': HEAD, 'unit': 'python3-13', 'release': 'r43631324998-a1',
            'source_run': '43631324998', 'source_attempt': '1', 'build_evidence': 'ref:build',
            'scan_evidence': 'ref:scan', 'signature': 'ref:signature'},
        'promote-dev.yml': {'sha': HEAD, 'release': 'r43631324998-a1', 'window': WINDOW,
                            'config_sha256': 'c' * 64},
        'independent-read-dev.yml': {
            'sha': HEAD, 'window': WINDOW, 'config_sha256': 'c' * 64, 'release': 'r43631324998-a1',
            'source_sha': SOURCE, 'units': 'python3-13'},
    }.get(workflow, {'sha': HEAD})
    merged = dict(base, **inputs)
    return {'units': list(of), 'workflow': workflow, 'ref': 'develop', 'source_sha': SOURCE,
            'destination': 'DEV', 'inputs': {k: v for k, v in merged.items() if v is not None}}


def document(*steps, **over):
    return dict({'schema': 1, 'repository': R, 'source_sha': SOURCE, 'steps': list(steps)}, **over)


def prepare(*steps, workflows=WORKFLOWS, transport=None, **over):
    return adapter.prepare_document(document(*steps, **over), workflows, transport)


def codes(report):
    found = {item['code'] for item in report['document_refusals']}
    for entry in report['steps']:
        found |= {item['code'] for item in entry['refusals']}
    return found


def dispatch_of(one_step):
    report = prepare(one_step)
    assert report['accepted'], report
    return report['steps'][0]['dispatch']


@contextlib.contextmanager
def workflows_with(name=None, change=None, remove=()):
    """A copy of the real workflow directory with one file rewritten, in a temporary directory."""
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / 'workflows'
        shutil.copytree(WORKFLOWS, target)
        for gone in remove:
            (target / gone).unlink()
        if name is not None:
            path = target / name
            text = path.read_text(encoding='utf-8') if path.exists() else ''
            changed = change(text)
            assert changed != text, 'the fixture did not change the workflow'
            path.write_text(changed, encoding='utf-8')
        yield target


class SpyTransport:
    """Records every call. `dispatch` answers what the test says, or raises it."""

    def __init__(self, answer=None, effect=None):
        self.prepared, self.dispatched = [], []
        self.answer, self.effect = answer, effect

    def prepare(self, request):
        self.prepared.append(copy.deepcopy(request))
        return {'spy': True}

    def dispatch(self, request):
        self.dispatched.append(copy.deepcopy(request))
        if self.effect:
            self.effect()
        answer = self.answer
        if isinstance(answer, list):  # one answer per call; the last one repeats
            answer = answer[min(len(self.dispatched), len(answer)) - 1]
        if isinstance(answer, Exception):
            raise answer
        return answer


# ---------------------------------------------------------------------------------------------
# The ten counter-proofs of the request, one class per rule.
# ---------------------------------------------------------------------------------------------

class DryRunByDefaultTests(unittest.TestCase):
    """Counter-proof 1: dry-run is the default and the spy transport receives no dispatch."""

    def test_preparation_calls_prepare_and_never_dispatch(self):
        spy = SpyTransport()
        report = prepare(step(), step('sign-dev.yml'), transport=spy)
        self.assertTrue(report['accepted'])
        self.assertEqual(len(spy.prepared), 2)
        self.assertEqual(spy.dispatched, [])
        self.assertEqual(report['mode'], 'dry-run')
        self.assertEqual(report['summary']['dispatches_sent'], 0)

    def test_default_transport_refuses_to_dispatch(self):
        request = dispatch_of(step())['request']
        with self.assertRaises(adapter.DispatchRefused):
            adapter.DryRunTransport().dispatch(request)
        self.assertEqual(adapter.DryRunTransport().prepare(request),
                         {'method': 'POST', 'path': request['path'], 'body': request['body']})

class ExecutionOptionRefusedTests(unittest.TestCase):
    """Counter-proof 2: the real execution option of the command line is refused in this slice."""

    def run_cli(self, *arguments):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            status = adapter.main(list(arguments))
        return status, json.loads(out.getvalue())

    def test_execute_is_refused_with_exit_3_even_for_valid_steps(self):
        with tempfile.TemporaryDirectory() as tmp:
            steps = Path(tmp) / 'steps.json'
            steps.write_text(json.dumps(document(step())))
            status, report = self.run_cli('--steps', str(steps), '--execute')
            self.assertEqual(status, 3)
            self.assertFalse(report['accepted'])
            self.assertEqual(report['document_refusals'][0]['code'], 'execution_refused')
            self.assertEqual((report['steps'], report['summary']['dispatches_sent']), ([], 0))
            status, report = self.run_cli('--steps', str(steps))
            self.assertEqual((status, report['summary']['prepared']), (0, 1))

    def test_usage_errors_exit_2(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as raised:
            adapter.main([])
        self.assertEqual(raised.exception.code, 2)


class WorkflowExistsAndDispatchesTests(unittest.TestCase):
    """Counter-proof 3: a workflow that does not exist, or has no workflow_dispatch, is refused."""

    def test_missing_workflow_file(self):
        with workflows_with(remove=['sign-dev.yml']) as directory:
            report = prepare(step('sign-dev.yml'), workflows=directory)
        self.assertEqual(codes(report), {'workflow_not_found'})

    def test_workflow_without_the_dispatch_trigger(self):
        def no_dispatch(text):
            head, _, rest = text.partition('\non:\n')
            return head + '\non:\n  push:\n    branches: [develop]\n\npermissions:' + \
                rest.partition('\npermissions:')[2]
        with workflows_with('sign-dev.yml', no_dispatch) as directory:
            report = prepare(step('sign-dev.yml'), workflows=directory)
        self.assertIn('workflow_without_dispatch_trigger', codes(report))
        self.assertFalse(report['accepted'])

    def test_target_with_a_schedule_trigger(self):
        def scheduled(text):
            return text.replace('\non:\n', "\non:\n  schedule:\n    - cron: '0 6 * * *'\n", 1)
        with workflows_with('sign-dev.yml', scheduled) as directory:
            report = prepare(step('sign-dev.yml'), workflows=directory)
        self.assertEqual(codes(report), {'workflow_has_schedule'})

    def test_workflow_names_that_are_not_one_file_of_the_directory(self):
        for name in ('../workflows/sign-dev.yml', 'sub/sign-dev.yml', '/etc/sign-dev.yml',
                     'sign-dev.yaml', 'Sign-dev.yml', '', None, 7, '..'):
            report = prepare(dict(step('sign-dev.yml'), workflow=name))
            self.assertEqual(codes(report), {'workflow_name_refused'}, name)

    def test_a_symbolic_link_is_not_a_workflow_file(self):
        def link(directory):
            (directory / 'sign-dev.yml').unlink()
            os.symlink(directory / 'promote-dev.yml', directory / 'sign-dev.yml')
        with workflows_with() as directory:
            link(directory)
            report = prepare(step('sign-dev.yml'), workflows=directory)
        self.assertEqual(codes(report), {'workflow_not_found'})

    def test_workflows_outside_the_chain(self):
        self.assertEqual(codes(prepare(step('ci.yml', sha=None))),
                         {'workflow_not_in_chain', 'workflow_without_dispatch_trigger',
                          'workflow_without_destination_group'})
        self.assertIn('workflow_not_in_chain', codes(prepare(step('inspect-dev.yml'))))
        self.assertIn('workflow_not_in_chain', codes(prepare(step('health-collect-dev.yml'))))

    def test_the_approval_is_never_prepared(self):
        report = prepare(step('approve-dev.yml', release='r43631324998-a1', digests=DIGESTS))
        self.assertEqual(codes(report), {'owner_only_workflow'})
        self.assertEqual(report['summary']['prepared'], 0)

    def test_an_unrecognised_shape_is_refused_not_guessed(self):
        def flow(text):
            return text.replace('\non:\n', '\non: {workflow_dispatch: {}}\n', 1)
        with workflows_with('sign-dev.yml', flow) as directory:
            report = prepare(step('sign-dev.yml'), workflows=directory)
        self.assertEqual(codes(report), {'workflow_shape_not_recognised'})


class DeclaredInputsTests(unittest.TestCase):
    """Counter-proof 4: an input the workflow does not declare is refused."""

    def test_undeclared_input(self):
        report = prepare(step(correlation_id='abc'))
        self.assertEqual(codes(report), {'input_not_declared'})
        self.assertEqual(codes(prepare(step('sign-dev.yml', window=WINDOW))), {'input_not_declared'})

    def test_required_input_missing_or_empty(self):
        self.assertEqual(codes(prepare(step(window=None))), {'required_input_missing'})
        self.assertEqual(codes(prepare(step(window=''))), {'required_input_missing'})
        self.assertIn('required_input_missing', codes(prepare(step('sign-dev.yml', digests=None))))

    def test_declared_inputs_of_the_chain_are_the_ones_this_adapter_was_written_for(self):
        expected = {
            BUILD: {'sha', 'unit', 'units', 'window', 'publish'},
            'sign-dev.yml': {'sha', 'unit', 'digests', 'build_run'},
            'release-register-dev.yml': {'sha', 'unit', 'units', 'release', 'source_run',
                                         'source_attempt', 'build_evidence', 'scan_evidence',
                                         'signature', 'signatures'},
            'promote-dev.yml': {'sha', 'release', 'window', 'config_sha256', 'resume'},
            'independent-read-dev.yml': {'sha', 'window', 'config_sha256', 'release', 'source_sha',
                                         'units', 'operation', 'operation_sha'},
        }
        workflows = adapter.Workflows(WORKFLOWS)
        self.assertEqual(set(expected), set(dict(adapter.CHAIN)))
        for name, inputs in expected.items():
            self.assertEqual(set(workflows.facts(name)['inputs']), inputs, name)
            self.assertLessEqual(set(adapter.INPUT_SHAPES[name]), inputs, name)

    def test_inputs_that_are_not_resolved_strings(self):
        for value in ({'binding': 'publish.digest'}, None, 7, ['a'], True):
            report = prepare(dict(step('sign-dev.yml'), inputs=dict(step('sign-dev.yml')['inputs'],
                                                                    digests=value)))
            self.assertEqual(codes(report), {'input_not_resolved'}, value)
        self.assertEqual(codes(prepare(step(publish='yes'))), {'input_not_resolved'})
        self.assertEqual(codes(prepare(dict(step(), inputs=['sha']))), {'inputs_not_an_object'})

    def test_input_shapes_the_workflow_guard_would_refuse(self):
        cases = [step(window='A'), step(window='x' * 64), step(sha='A' * 40, unit='python3-13'),
                 step('sign-dev.yml', digests='python3-13=sha256:abc'),
                 step('sign-dev.yml', build_run='0'), step('sign-dev.yml', build_run='12a'),
                 step('promote-dev.yml', config_sha256='c' * 63),
                 step('promote-dev.yml', release='43631324998-1'),
                 step('independent-read-dev.yml', operation='op-promote-1', operation_sha=HEAD)]
        for case in cases:
            self.assertIn('input_shape_refused', codes(prepare(case)), case['inputs'])
        self.assertEqual(codes(prepare(step(window=WINDOW + '\nx'))), {'input_not_single_line'})

    def test_more_text_than_a_dispatch_takes(self):
        pairs = ' '.join(f'member-{number}=sha256:' + '0' * 64 for number in range(900))
        self.assertEqual(codes(prepare(step('sign-dev.yml', digests=pairs))), {'inputs_over_the_limit'})
        self.assertTrue(prepare(step('sign-dev.yml', digests=' '.join(pairs.split()[:700])))['accepted'])

    def test_the_mirrored_guards_are_the_text_of_the_workflow_files(self):
        pinned = {
            BUILD: ['^[a-z0-9][a-z0-9-]{2,62}$', '^[0-9a-f]{40}$', '^[a-z0-9][a-z0-9-]{0,62}$',
                    "name='[a-z0-9][a-z0-9-]{0,62}'", '^${name}(\\ +${name})+$'],
            'sign-dev.yml': ["pair='[a-z0-9][a-z0-9-]{0,62}=sha256:[0-9a-f]{64}'",
                             '^${pair}(\\ +${pair})*$', '^[1-9][0-9]*$',
                             '[ "$GITHUB_REF" = refs/heads/develop ]'],
            'release-register-dev.yml': ['^r[1-9][0-9]*-a[1-9][0-9]*$', "'^[!-~]{1,512}$'",
                                         '^${name}=[!-~]+(\\ +${name}=[!-~]+)+$',
                                         '"r${SOURCE_RUN}-a${SOURCE_ATTEMPT}"'],
            'promote-dev.yml': ["short='r[1-9][0-9]*-a[1-9][0-9]*'", '^[0-9a-f]{64}$',
                                '^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+@${short}$',
                                f'AUTHORIZED_REPOSITORY: {R}', 'AUTHORIZED_REF: refs/heads/develop'],
            'independent-read-dev.yml': ['^[a-z0-9][a-z0-9[:space:]-]*$',
                                         '^op-promote-r[1-9][0-9]*-a[1-9][0-9]*$',
                                         f'[ "$GITHUB_REPOSITORY" = {R} ]'],
        }
        for name, literals in pinned.items():
            text = (WORKFLOWS / name).read_text(encoding='utf-8')
            for literal in literals:
                self.assertIn(literal, text, f'{name}: {literal}')
            self.assertIn('"$DISPATCH_SHA" = "$GITHUB_SHA"', text, name)


class IdentityAndPermissionsTests(unittest.TestCase):
    """Counter-proof 5: a step that brings permissions, environment, an OIDC role, concurrency or
    a secret is refused, and the workflow file keeps deciding those properties."""

    FORBIDDEN = ('permissions', 'environment', 'role', 'role_arn', 'role-to-assume', 'oidc',
                 'id-token', 'concurrency', 'secrets', 'secret', 'token', 'env', 'Permissions',
                 'ROLE_ARN')

    def test_forbidden_property_in_the_step_the_inputs_or_the_document(self):
        for name in self.FORBIDDEN:
            in_step = prepare(dict(step(), **{name: {'id-token': 'write'}}))
            self.assertEqual(codes(in_step), {'forbidden_property'}, name)
            in_inputs = prepare(step(**{name: 'x'}))
            self.assertIn('forbidden_property', codes(in_inputs), name)
            in_document = prepare(step(), **{name: 'x'})
            self.assertEqual(codes(in_document), {'forbidden_property'}, name)
            for report in (in_step, in_inputs, in_document):
                self.assertEqual(report['summary']['prepared'], 0)

    def test_the_request_carries_only_ref_and_inputs(self):
        def keys(value):
            if isinstance(value, dict):
                for key, item in value.items():
                    yield key
                    yield from keys(item)
            elif isinstance(value, list):
                for item in value:
                    yield from keys(item)
        for name, _ in adapter.CHAIN:
            prepared = dispatch_of(step(name))
            self.assertEqual(set(prepared['request']), {'method', 'path', 'body'})
            self.assertEqual(set(prepared['request']['body']), {'ref', 'inputs'})
            self.assertEqual(prepared['request']['body']['ref'], 'develop')
            self.assertEqual(prepared['request']['path'],
                             f'/repos/{R}/actions/workflows/{name}/dispatches')
            sent = set(keys(prepared['request'])) | set(keys(prepared['would_send']))
            self.assertFalse(sent & {adapter._normalise(word) for word in self.FORBIDDEN})
            self.assertLessEqual(set(prepared['request']['body']['inputs']),
                                 set(adapter.Workflows(WORKFLOWS).facts(name)['inputs']))

    def test_what_the_report_echoes_is_what_the_workflow_file_says(self):
        for name, _ in adapter.CHAIN:
            raw = (WORKFLOWS / name).read_bytes()
            text = raw.decode('utf-8')
            declares = dispatch_of(step(name))['workflow_declares']
            self.assertEqual(declares['sha256'], hashlib.sha256(raw).hexdigest())
            self.assertEqual(declares['permissions'], {'contents': 'read'})
            self.assertIn('\npermissions:\n  contents: read\n', text)
            self.assertIsNone(declares['concurrency'])
            self.assertNotRegex(text, r'(?m)^concurrency:')
            writers = [job for job in declares['jobs'].values() if job['concurrency']]
            self.assertEqual(len(writers), 1, name)
            self.assertEqual(writers[0]['concurrency'],
                             {'group': 'factory-v2-destination-DEV', 'cancel-in-progress': 'false',
                              'queue': None})
            self.assertEqual(text.count('      group: factory-v2-destination-DEV\n'
                                        '      cancel-in-progress: false\n'), 1, name)
            self.assertEqual(writers[0]['permissions'].get('id-token'), 'write')
            self.assertRegex(text, r'(?m)^      id-token: write')
            for job in declares['jobs'].values():
                self.assertIsNone(job['environment'])
            self.assertNotRegex(text, r'(?m)^\s+environment:')

    def test_a_workflow_that_changes_the_destination_contract_is_refused(self):
        changes = {
            'workflow_cancels_in_progress':
                lambda t: t.replace('cancel-in-progress: false', 'cancel-in-progress: true'),
            'workflow_pending_not_single':
                lambda t: t.replace('      cancel-in-progress: false\n',
                                    '      cancel-in-progress: false\n      queue: max\n'),
            'workflow_concurrency_not_literal':
                lambda t: t.replace('group: factory-v2-destination-DEV',
                                    'group: factory-v2-destination-${{ inputs.unit }}'),
            'workflow_without_destination_group':
                lambda t: t.replace('group: factory-v2-destination-DEV', 'group: another-group'),
            'workflow_calls_another':
                lambda t: t.replace('\n  sign:\n', '\n  called:\n    uses: ./.github/workflows/'
                                    'promote-dev.yml\n    secrets: inherit\n  sign:\n'),
        }
        for code, change in changes.items():
            with workflows_with('sign-dev.yml', change) as directory:
                self.assertEqual(codes(prepare(step('sign-dev.yml'), workflows=directory)), {code})


class MutableDestinationTests(unittest.TestCase):
    """Counter-proof 6: two steps on the same mutable destination are refused."""

    def test_two_promotions_of_one_unit(self):
        report = prepare(step('promote-dev.yml'), step('promote-dev.yml', release='r43631324999-a1'))
        self.assertEqual(codes(report), {'mutable_destination_conflict'})
        self.assertEqual(report['summary'], {'prepared': 0, 'refused': 2, 'withheld': 0,
                                             'repeated_steps_collapsed': 0, 'dispatches_sent': 0})

    def test_a_batch_and_one_of_its_units(self):
        batch = step(of=('go1-26', 'python3-13'), unit=None, units='go1-26 python3-13')
        report = prepare(batch, step())
        self.assertEqual(codes(report), {'mutable_destination_conflict'})
        self.assertEqual(report['summary']['refused'], 2)

    def test_distinct_units_and_distinct_workflows_do_not_conflict(self):
        other = step(of=('go1-26',), unit='go1-26')
        report = prepare(step(), other, step('sign-dev.yml'))
        self.assertTrue(report['accepted'])
        self.assertEqual(report['summary']['prepared'], 3)

    def test_a_refused_step_withholds_every_request_of_the_document(self):
        report = prepare(step(), step('sign-dev.yml', nope='x'))
        self.assertFalse(report['accepted'])
        self.assertEqual([entry['outcome'] for entry in report['steps']], ['WITHHELD', 'REFUSED'])
        self.assertNotIn('dispatch', report['steps'][0])
        self.assertEqual(report['sequence'], [])


class DestinationTests(unittest.TestCase):
    """Counter-proof 7: stable, HOM and recovery are refused as destinations."""

    def test_named_destinations_are_refused(self):
        for name in ('stable', 'HOM', 'hom', 'recovery', 'Recovery', 'PROD', 'production'):
            report = prepare(dict(step(), destination=name))
            self.assertEqual(codes(report), {'destination_not_admitted'}, name)

    def test_any_other_destination_is_unknown(self):
        for name in ('QA', 'dev', '', None, ['DEV']):
            self.assertEqual(codes(prepare(dict(step(), destination=name))),
                             {'destination_unknown'}, name)

    def test_only_develop_is_dispatched_and_a_resume_is_never_prepared(self):
        for ref in ('main', 'refs/heads/develop', 'v2-287/kiro-candidato-177-lote', SOURCE, None):
            self.assertEqual(codes(prepare(dict(step(), ref=ref))), {'ref_not_admitted'}, ref)
        for resume in ('true', True):
            self.assertEqual(codes(prepare(step('promote-dev.yml', resume=resume))),
                             {'resume_is_manual_only'})
        self.assertTrue(prepare(step('promote-dev.yml', resume=False))['accepted'])


class SourceShaTests(unittest.TestCase):
    """Counter-proof 8: a source SHA that diverges from the plan is refused."""

    def test_step_of_another_source(self):
        for sha in ('b' * 40, SOURCE[:39], SOURCE.upper(), None):
            self.assertIn('source_sha_diverges_from_plan',
                          codes(prepare(dict(step('sign-dev.yml'), source_sha=sha))), sha)
        self.assertEqual(codes(prepare(step(), source_sha='zz')), {'source_sha_refused'})

    def test_the_build_builds_the_source_and_a_consumer_runs_at_its_own_commit(self):
        self.assertEqual(codes(prepare(step(sha=HEAD))), {'build_sha_is_not_the_source'})
        prepared = dispatch_of(step('sign-dev.yml'))
        self.assertEqual((prepared['source_sha'], prepared['workflow_sha']), (SOURCE, HEAD))
        self.assertEqual(codes(prepare(step('independent-read-dev.yml', source_sha=HEAD))),
                         {'source_sha_diverges_from_plan'})


class SameStepTwiceTests(unittest.TestCase):
    """Counter-proof 9: the same step twice is one request."""

    def test_repeated_step_is_collapsed(self):
        report = prepare(step(), step(), step())
        self.assertTrue(report['accepted'])
        self.assertEqual(len(report['steps']), 1)
        self.assertEqual(report['steps'][0]['occurrences'], 3)
        self.assertEqual(report['summary']['repeated_steps_collapsed'], 2)
        self.assertEqual(report['sequence'], [report['steps'][0]['step_sha256']])

    def test_two_spellings_of_one_dispatch_have_one_key(self):
        spellings = [step(), step(publish=True), step(units=None), step(units='')]
        for other in spellings[1:]:
            report = prepare(spellings[0], other)
            self.assertEqual((len(report['steps']), report['steps'][0]['occurrences']), (1, 2))
        self.assertNotEqual(dispatch_of(step())['key'], dispatch_of(step(publish='false'))['key'])

    def test_a_repeated_refused_step_is_listed_once(self):
        report = prepare(step(nope='x'), step(nope='x'))
        self.assertEqual([(e['outcome'], e['occurrences']) for e in report['steps']], [('REFUSED', 2)])


class DeterminismTests(unittest.TestCase):
    """Counter-proof 10: the same input gives the same bytes, whatever the order of the steps."""

    def test_order_of_steps_and_of_keys_does_not_change_the_report(self):
        steps = [step(), step('sign-dev.yml'), step('release-register-dev.yml'),
                 step('promote-dev.yml'), step('independent-read-dev.yml'),
                 step(of=('go1-26',), unit='go1-26')]
        first = adapter.canonical(prepare(*steps))
        self.assertEqual(first, adapter.canonical(prepare(*steps)))
        self.assertEqual(first, adapter.canonical(prepare(*reversed(steps))))
        shuffled = [dict(reversed(list(item.items()))) for item in steps[3:] + steps[:3]]
        self.assertEqual(first, adapter.canonical(prepare(*shuffled)))
        report = json.loads(first)
        self.assertEqual([entry['dispatch']['workflow'] for entry in report['steps']],
                         [BUILD, BUILD, 'sign-dev.yml', 'release-register-dev.yml',
                          'promote-dev.yml', 'independent-read-dev.yml'])
        self.assertEqual(first, json.dumps(report, sort_keys=True, ensure_ascii=True, indent=2) + '\n')

    def test_a_refused_document_is_deterministic_too(self):
        steps = [step(nope='x'), step('sign-dev.yml'), dict(step(), destination='stable')]
        self.assertEqual(adapter.canonical(prepare(*steps)),
                         adapter.canonical(prepare(*reversed(steps))))


# ---------------------------------------------------------------------------------------------
# Edges beyond the ten.
# ---------------------------------------------------------------------------------------------

class DocumentEdgeTests(unittest.TestCase):
    def test_an_empty_list_is_a_report_with_nothing_to_send(self):
        report = prepare()
        self.assertTrue(report['accepted'])
        self.assertEqual((report['steps'], report['sequence']), ([], []))

    def test_documents_outside_the_declared_format(self):
        cases = {
            'document_not_an_object': [None, [], 'steps', 3],
            'document_key_missing': [{'schema': 1, 'repository': R, 'source_sha': SOURCE}],
            'document_key_unknown': [document(extra=1)],
            'schema_not_recognised': [document(schema=2), document(schema=True), document(schema='1')],
            'repository_not_admitted': [document(repository='alric-corp/another')],
            'steps_not_a_list': [document(steps={}), document(steps=None)],
        }
        for code, documents in cases.items():
            for item in documents:
                report = adapter.prepare_document(item, WORKFLOWS)
                self.assertIn(code, codes(report), item)
                self.assertEqual((report['accepted'], report['steps']), (False, []))

    def test_steps_outside_the_declared_format(self):
        self.assertEqual(codes(prepare('build')), {'step_not_an_object'})
        self.assertIn('step_key_unknown', codes(prepare(dict(step(), stage='build'))))
        missing = step()
        del missing['destination']
        self.assertIn('step_key_missing', codes(prepare(missing)))

    def test_units_of_a_step(self):
        for units in ((), ('python3-13', 'python3-13'), ('Python',), 'python3-13', None, (7,)):
            report = prepare(dict(step(), units=list(units) if isinstance(units, tuple) else units))
            self.assertEqual(codes(report), {'units_refused'}, units)

    def test_units_and_inputs_must_agree(self):
        self.assertEqual(codes(prepare(step(of=('go1-26',)))), {'units_diverge_from_inputs'})
        self.assertEqual(codes(prepare(step(units='go1-26 python3-13'))), {'unit_form_refused'})
        self.assertEqual(codes(prepare(step(unit=None))), {'unit_form_refused'})
        swapped = step(of=('go1-26', 'python3-13'), unit=None, units='python3-13 go1-26')
        self.assertTrue(prepare(swapped)['accepted'])
        self.assertEqual(codes(prepare(step('sign-dev.yml', unit='go1-26'))),
                         {'units_diverge_from_inputs'})
        self.assertEqual(codes(prepare(step('independent-read-dev.yml', units='go1-26'))),
                         {'units_diverge_from_inputs'})

    def test_register_forms(self):
        self.assertEqual(codes(prepare(step('release-register-dev.yml', source_attempt='2'))),
                         {'release_diverges_from_origin'})
        self.assertEqual(codes(prepare(step('release-register-dev.yml', signature=None))),
                         {'required_input_missing'})
        batch = step('release-register-dev.yml', of=('go1-26', 'python3-13'), unit=None,
                     signature=None)
        batch['inputs'].update(units='go1-26 python3-13', signatures='go1-26=ref:a python3-13=null')
        self.assertTrue(prepare(batch)['accepted'])
        batch['inputs']['signatures'] = 'go1-26=null python3-13=null'
        self.assertEqual(codes(prepare(batch)), {'unit_form_refused'})
        batch['inputs']['signatures'] = 'go1-26=ref:a java21=ref:b'
        self.assertEqual(codes(prepare(batch)), {'units_diverge_from_inputs'})
        batch['inputs'].update(signatures='go1-26=ref:a python3-13=null', unit='go1-26')
        self.assertEqual(codes(prepare(batch)), {'unit_form_refused'})

    def test_operation_and_its_sha_go_together(self):
        self.assertEqual(codes(prepare(step('independent-read-dev.yml',
                                            operation='op-promote-r43632074978-a1'))),
                         {'unit_form_refused'})
        self.assertTrue(prepare(step('independent-read-dev.yml', operation_sha=HEAD,
                                     operation='op-promote-r43632074978-a1'))['accepted'])

    def test_what_one_run_covers_and_which_build_a_consumer_names(self):
        self.assertEqual(dispatch_of(step())['covers'], ['build', 'scan', 'publish'])
        self.assertEqual(dispatch_of(step(publish=None))['covers'], ['build', 'scan'])
        self.assertIsNone(dispatch_of(step())['origin_run'])
        self.assertEqual(dispatch_of(step('sign-dev.yml'))['origin_run'],
                         {'run_id': 43631324998, 'attempt': None})
        for name in ('release-register-dev.yml', 'promote-dev.yml', 'independent-read-dev.yml'):
            self.assertEqual(dispatch_of(step(name))['origin_run'],
                             {'run_id': 43631324998, 'attempt': 1}, name)
        full = step('promote-dev.yml', release='alric-corp/python3-13@r43631324998-a2')
        self.assertEqual(dispatch_of(full)['origin_run'], {'run_id': 43631324998, 'attempt': 2})

    def test_the_destination_group_membership_must_be_readable(self):
        def broken(text):
            return text.replace('\non:\n', '\non: {workflow_dispatch: {}}\n', 1)
        with workflows_with('inspect-dev.yml', broken) as directory:
            report = prepare(step(), workflows=directory)
        self.assertEqual(codes(report), {'destination_group_membership_unknown'})
        self.assertEqual([entry['outcome'] for entry in report['steps']], ['WITHHELD'])

    def test_exclusion_names_every_workflow_of_the_group(self):
        exclusion = dispatch_of(step())['exclusion']
        self.assertEqual(exclusion['group'], 'factory-v2-destination-DEV')
        self.assertEqual(exclusion['workflows'], sorted(
            f'.github/workflows/{path.name}' for path in WORKFLOWS.iterdir()
            if 'group: factory-v2-destination-DEV' in path.read_text(encoding='utf-8')))
        self.assertEqual(len(exclusion['workflows']), 8)
        self.assertIn('never a FIFO queue', exclusion['pending'])


class CorrelationTests(unittest.TestCase):
    """No correlation input exists and none is invented: the title is what the workflow renders."""

    def test_titles_are_the_ones_of_the_real_runs(self):
        real = {
            BUILD: BUILD_TITLE,
            'sign-dev.yml': 'sign DEV python3-13 build 43631324998',
            'release-register-dev.yml': 'register DEV Release r43631324998-a1',
            'promote-dev.yml': f'promote DEV r43631324998-a1 window {WINDOW}',
            'independent-read-dev.yml': 'independent DEV release r43631324998-a1',
        }
        for name, title in real.items():
            correlation = dispatch_of(step(name))['correlation']
            self.assertEqual(correlation['expected_display_title'], title)
        batch = step(of=('go1-26', 'python3-14'), unit=None, units='go1-26 python3-14',
                     window='dev-v2-lote-ecr-20261115-01')
        self.assertEqual(dispatch_of(batch)['correlation']['expected_display_title'],
                         'build-scan-publish DEV go1-26 python3-14 window dev-v2-lote-ecr-20261115-01')

    def test_inputs_the_title_does_not_carry_are_named(self):
        self.assertEqual(dispatch_of(step('sign-dev.yml'))['correlation']['inputs_not_in_title'],
                         ['digests', 'sha'])
        self.assertEqual(dispatch_of(step())['correlation']['inputs_not_in_title'], ['publish', 'sha'])

    def test_a_title_that_cannot_be_predicted_is_none(self):
        self.assertIsNone(adapter.render_title('run ${{ github.run_id }}', {}, {}))
        self.assertIsNone(adapter.render_title(None, {}, {}))
        self.assertEqual(adapter.render_title('a  ${{ inputs.x }}  ${{inputs.y}} b', {'x': '1'},
                                              {'y': {'default': 'd'}}), 'a 1 d b')

    def test_no_input_of_the_chain_is_a_correlation_input(self):
        workflows = adapter.Workflows(WORKFLOWS)
        for name, _ in adapter.CHAIN:
            for declared in workflows.facts(name)['inputs']:
                self.assertNotRegex(declared, r'correlat|request_id|nonce|token')


class WorkflowReaderTests(unittest.TestCase):
    def read(self, text):
        return adapter.read_workflow(text, 'x.yml')

    def test_trigger_forms(self):
        self.assertEqual(self.read('on: workflow_dispatch\n')['triggers'], ['workflow_dispatch'])
        self.assertEqual(self.read('on: [push, workflow_dispatch]  # two\n')['triggers'],
                         ['push', 'workflow_dispatch'])
        self.assertEqual(self.read('"on":\n  - push\n  - schedule\n')['triggers'], ['push', 'schedule'])
        self.assertEqual(self.read("on:\n  workflow_dispatch:\n  schedule:\n    - cron: 'x'\n")['triggers'],
                         ['schedule', 'workflow_dispatch'])

    def test_inputs_and_their_attributes(self):
        facts = self.read('on:\n  workflow_dispatch:\n    inputs:\n      sha:\n'
                          '        description: "a: b # c"\n        required: true\n'
                          '      publish:\n        type: boolean\n        default: false  # no\n')
        self.assertEqual(facts['inputs'], {
            'sha': {'required': True, 'type': 'string', 'default': None},
            'publish': {'required': False, 'type': 'boolean', 'default': 'false'}})

    def test_text_of_a_block_scalar_is_not_read_as_keys(self):
        facts = self.read('on: workflow_dispatch\njobs:\n  one:\n    runs-on: x\n    steps:\n'
                          '      - run: |\n          concurrency:\n            group: fake\n'
                          '          permissions: write-all\n')
        self.assertEqual(facts['jobs'], {'one': {'name': 'one', 'uses': None, 'concurrency': None,
                                                 'environment': None, 'permissions': None}})

    def test_concurrency_forms(self):
        facts = self.read('on: workflow_dispatch\nconcurrency: top\njobs:\n  one:\n'
                          '    concurrency:\n      group: g\n      cancel-in-progress: true\n'
                          '      queue: max\n')
        self.assertEqual(adapter.concurrency_groups(facts), [
            {'group': 'top', 'cancel-in-progress': 'false', 'queue': None},
            {'group': 'g', 'cancel-in-progress': 'true', 'queue': 'max'}])

    def test_shapes_that_are_refused(self):
        for text in ('jobs: {}\n', 'on:\n\tworkflow_dispatch:\n', 'on: workflow_dispatch\r\n',
                     'on: {push: {}}\n', 'on:\n  workflow_dispatch:\n    other: 1\n',
                     'on:\n  workflow_dispatch:\n    inputs:\n      a:\n        kind: x\n',
                     'on:\n  workflow_dispatch:\n    inputs:\n      a:\n        type: text\n',
                     'on: push\non: workflow_dispatch\n', 'on: push\njobs:\n  a:\n    concurrency:\n'
                     '      nope: 1\n', '---\non: push\n', 'on: [push\n', "on: 'push' x\n"):
            with self.assertRaises(adapter.ShapeError, msg=text):
                self.read(text)

    def test_every_workflow_of_this_checkout_is_read(self):
        workflows = adapter.Workflows(WORKFLOWS)
        names = sorted(path.name for path in WORKFLOWS.iterdir())
        self.assertEqual(len(names), 12)
        for name in names:
            facts = workflows.facts(name)
            self.assertNotIn('schedule', facts['triggers'], name)
            self.assertEqual(facts['path'], f'.github/workflows/{name}')


class NoEffectsTests(unittest.TestCase):
    """The module has no network, no process and no write outside the output that was asked for."""

    def test_imports_are_the_declared_ones(self):
        tree = ast.parse(SCRIPT.read_text(encoding='utf-8'))
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported |= {alias.name.split('.')[0] for alias in node.names}
            elif isinstance(node, ast.ImportFrom):
                imported.add(node.module.split('.')[0])
        self.assertEqual(imported, {'argparse', 'hashlib', 'json', 're', 'sys', 'pathlib', 'typing'})
        names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)} | \
            {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
        self.assertFalse(names & {'subprocess', 'socket', 'urllib', 'http', 'requests', 'boto3',
                                  'os', 'system', 'popen', 'Popen', 'urlopen', 'eval', 'exec',
                                  '__import__', 'time', 'datetime', 'random', 'uuid', 'environ',
                                  'unlink', 'rmdir', 'mkdir', 'write_bytes', 'rename', 'open'})
        writes = [node for node in ast.walk(tree)
                  if isinstance(node, ast.Attribute) and node.attr == 'write_text']
        self.assertEqual(len(writes), 1)

    def test_cli_runs_with_network_and_processes_forbidden_and_writes_only_the_output(self):
        forbidden = AssertionError('the adapter reached for the network or a process')
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(socket, 'socket', side_effect=forbidden), \
                mock.patch.object(socket, 'create_connection', side_effect=forbidden), \
                mock.patch.object(subprocess, 'Popen', side_effect=forbidden), \
                mock.patch.object(os, 'system', side_effect=forbidden):
            steps, out = Path(tmp) / 'steps.json', Path(tmp) / 'report.json'
            text = json.dumps(document(step(), step('sign-dev.yml')))
            steps.write_text(text)
            self.assertEqual(adapter.main(['--steps', str(steps), '--out', str(out)]), 0)
            self.assertEqual(sorted(path.name for path in Path(tmp).iterdir()),
                             ['report.json', 'steps.json'])
            self.assertEqual(steps.read_text(), text)
            written = out.read_text(encoding='utf-8')
            self.assertEqual(written, adapter.canonical(json.loads(written)))
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                self.assertEqual(adapter.main(['--steps', str(steps)]), 0)
            self.assertEqual(stdout.getvalue(), written)
            self.assertEqual(sorted(path.name for path in Path(tmp).iterdir()),
                             ['report.json', 'steps.json'])

    def test_cli_refuses_input_with_exit_3_and_says_why(self):
        with tempfile.TemporaryDirectory() as tmp:
            steps = Path(tmp) / 'steps.json'
            for text, code in (('{not json', 'steps_not_readable'), ('[]', 'document_not_an_object'),
                               (json.dumps(document(step(nope='x'))), 'input_not_declared')):
                steps.write_text(text)
                stdout = io.StringIO()
                with contextlib.redirect_stdout(stdout):
                    self.assertEqual(adapter.main(['--steps', str(steps)]), 3)
                self.assertIn(code, codes(json.loads(stdout.getvalue())))
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                self.assertEqual(adapter.main(['--steps', str(Path(tmp) / 'absent.json')]), 3)
            self.assertIn('steps_not_readable', codes(json.loads(stdout.getvalue())))

    def test_cli_as_a_script_reads_the_workflows_of_its_own_checkout(self):
        with tempfile.TemporaryDirectory() as tmp:
            steps = Path(tmp) / 'steps.json'
            steps.write_text(json.dumps(document(step())))
            done = subprocess.run([sys.executable, '-I', '-B', str(SCRIPT), '--steps', str(steps)],
                                  capture_output=True, text=True, cwd=tmp, check=False)
            self.assertEqual((done.returncode, done.stderr), (0, ''))
            self.assertEqual(json.loads(done.stdout)['summary']['prepared'], 1)

    def test_the_workflow_files_and_the_tree_are_not_touched(self):
        before = {path.name: path.read_bytes() for path in WORKFLOWS.iterdir()}
        prepare(step(), step('sign-dev.yml'), step('promote-dev.yml'))
        self.assertEqual(before, {path.name: path.read_bytes() for path in WORKFLOWS.iterdir()})


if __name__ == '__main__':
    unittest.main()
