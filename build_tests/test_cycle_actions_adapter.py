"""Offline controls of the GitHub Actions adapter of the cycle (#179, slice OP 3).

Nothing here opens a network connection or dispatches a workflow: the reader, the transport and
the connection the real client would open are fakes written inline. The workflow files of this
checkout are read, never written. The run bodies are the fields of real runs of the
repository, reduced to what the adapter reads.
"""
import ast
import calendar
import contextlib
import copy
from email.message import Message
import hashlib
import importlib.util
import inspect
import io
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, urlsplit
from urllib.request import Request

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
# The workflows the adapter names: the ones of the chain, in its order. Every other file of the
# directory is read only to know who shares a concurrency group.
SMOKE, APPROVAL = 'consumer-smoke-dev.yml', 'approve-policy-dev.yml'
CHAIN_WORKFLOWS = (BUILD, 'sign-dev.yml', 'release-register-dev.yml', SMOKE, APPROVAL, 'promote-dev.yml',
                   'independent-read-dev.yml')
# Every workflow of the chain but the consumer smoke writes to the destination, in its group.
WRITERS = tuple(name for name in CHAIN_WORKFLOWS if name != SMOKE)
SMOKE_GROUP = 'factory-v2-consumer-smoke-DEV'
# The workflow of the human approver, retired by #219 slice 1b-2: no longer a file of the directory, and
# never named by the adapter.
HUMAN_APPROVER = 'approve-dev.yml'
# No consumer smoke ran for release r43631324998-a1: the run named for it in these steps is synthetic.
SMOKE_RUNS = 'python3-13=r43631850001-a1'
WINDOW = 'dev-v2-mvp-python3-13-20261114'
DIGESTS = ('python3-13=sha256:' + '8' * 64 + ' python3-13-dev=sha256:' + '0' * 64)
PUBLISH_JOB = 'Publish the unit by digest to DEV ECR'
BUILD_TITLE = f'build-scan-publish DEV python3-13 window {WINDOW}'
CREATED = '2026-11-14T19:17:57Z'   # when the runs of these fixtures were created
NOW = calendar.timegm(time.strptime('2026-11-14T19:17:50Z', '%Y-%m-%dT%H:%M:%SZ'))  # the clock of a call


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
        SMOKE: {'sha': HEAD, 'window': WINDOW, 'config_sha256': 'c' * 64, 'release': 'r43631324998-a1',
                'unit': 'python3-13'},
        APPROVAL: {'sha': HEAD, 'release': 'r43631324998-a1', 'units': 'python3-13', 'smoke_runs': SMOKE_RUNS,
                   'window': WINDOW, 'config_sha256': 'c' * 64},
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


class FakeReader:
    """Routes a GET by its path. An unknown path raises, which the adapter reads as UNREADABLE."""

    def __init__(self, routes):
        self.routes, self.calls = routes, []

    def get(self, path, query):
        self.calls.append((path, dict(query)))
        route = self.routes[path]
        if isinstance(route, Exception):
            raise route
        return route(query) if callable(route) else route


def listing(key, rows, per_page=None, total=None):
    """A paged listing answer; `rows` may be a callable so a test can change it between reads."""
    def answer(query):
        items = rows() if callable(rows) else rows
        size = per_page or len(items) or 1
        start = (query['page'] - 1) * size
        return 200, {'total_count': len(items) if total is None else total,
                     key: items[start:start + size]}
    return answer


def run(run_id, path=BUILD_PATH, branch='develop', sha=SOURCE, status='completed',
        conclusion='success', title=BUILD_TITLE, attempt=1, event='workflow_dispatch', repo=R,
        created=CREATED, actor='operator'):
    return {'id': run_id, 'run_attempt': attempt, 'path': path, 'event': event, 'status': status,
            'conclusion': conclusion, 'head_branch': branch, 'head_sha': sha,
            'display_title': title, 'created_at': created, 'run_started_at': created,
            'repository': {'full_name': repo}, 'triggering_actor': {'login': actor}}


def job(job_id, name, conclusion='success', status='completed', attempt=1, sha=SOURCE, steps=3):
    return {'id': job_id, 'name': name, 'status': status, 'conclusion': conclusion,
            'run_attempt': attempt, 'head_sha': sha, 'steps': [{}] * steps}


def artifact(artifact_id, name, run_id, sha=SOURCE, expired=False):
    return {'id': artifact_id, 'name': name, 'expired': expired, 'size_in_bytes': 2577,
            'digest': 'sha256:' + '5' * 64, 'workflow_run': {'id': run_id, 'head_sha': sha}}


BUILD_JOBS = [job(132558364684, 'Build and scan the unit'), job(132558782934, PUBLISH_JOB)]
BUILD_ARTIFACTS = [artifact(14128530846, 'publish-evidence-1', 43631324998),
                   artifact(14128187212, 'sbom-and-build-inputs-1', 43631324998),
                   artifact(14128062464, 'scan-evidence-1', 43631324998)]


def run_routes(body, jobs=(), artifacts=(), attempt=None):
    base = f"/repos/{R}/actions/runs/{body['id']}"
    attempt = attempt or body['run_attempt']
    return {f'{base}/attempts/{attempt}': (200, body), base: (200, body),
            f'{base}/attempts/{attempt}/jobs': listing('jobs', list(jobs)),
            f'{base}/artifacts': listing('artifacts', list(artifacts))}


def observe(body, jobs=BUILD_JOBS, artifacts=BUILD_ARTIFACTS, expect=None, attempt=1, routes=None):
    reader = FakeReader(dict(run_routes(body, jobs, artifacts, attempt), **(routes or {})))
    return adapter.observe_run(reader, R, 43631324998, attempt, expect)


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
        self.assertEqual(adapter.DryRunTransport().prepare(request), {
            'method': 'POST', 'path': request['path'],
            'headers': {'Accept': 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28'},
            'body': {'ref': 'develop', 'inputs': request['body']['inputs'], 'return_run_details': True}})

    def test_execute_without_the_explicit_option_sends_nothing_and_reads_nothing(self):
        prepared = dispatch_of(step())
        for context in (None, {}, {'execute': False}, {'execute': 'true'}, {'execute': 1}):
            spy, reader = SpyTransport(), FakeReader({})
            journal = MemoryJournal()
            result = adapter.execute(prepared, spy, reader, context,
                                     lambda d: {'authorized': True, 'key': d['key']}, journal)
            self.assertEqual((result['outcome'], result['dispatch_calls']), ('DRY_RUN', 0), context)
            self.assertEqual((spy.dispatched, reader.calls, journal.records), ([], [], {}))


class ExecutionOptionRefusedTests(unittest.TestCase):
    """Counter-proof 2: the execution option of the command line is refused: execution is closed."""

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
            self.assertEqual(report['document_refusals'][0]['code'], 'execution_closed')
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

    def test_the_approval_is_prepared_only_as_the_policy_workflow_of_the_chain(self):
        # The workflow of the human approver was retired: its name is outside the chain and names no file.
        self.assertFalse((WORKFLOWS / HUMAN_APPROVER).exists())
        report = prepare(step(HUMAN_APPROVER, release='r43631324998-a1', digests=DIGESTS))
        self.assertEqual(codes(report), {'workflow_not_in_chain', 'workflow_not_found'})
        self.assertEqual(report['summary']['prepared'], 0)
        self.assertNotIn(HUMAN_APPROVER, dict(adapter.CHAIN))
        self.assertNotIn(HUMAN_APPROVER, SCRIPT.read_text(encoding='utf-8'))
        # The approval by policy is a step of the chain like the others: prepared, never sent here.
        spy = SpyTransport()
        prepared = prepare(step(APPROVAL), transport=spy)
        self.assertEqual((prepared['accepted'], prepared['summary']['prepared'], spy.dispatched), (True, 1, []))
        dispatch = prepared['steps'][0]['dispatch']
        self.assertEqual((dispatch['workflow'], dispatch['covers'], dispatch['workflow_sha'], dispatch['units']),
                         (APPROVAL, ['approve'], HEAD, ['python3-13']))
        self.assertEqual(dispatch['request'], {
            'method': 'POST', 'path': f'/repos/{R}/actions/workflows/{APPROVAL}/dispatches',
            'body': {'ref': 'develop', 'inputs': {
                'sha': HEAD, 'release': 'r43631324998-a1', 'units': 'python3-13', 'smoke_runs': SMOKE_RUNS,
                'window': WINDOW, 'config_sha256': 'c' * 64}}})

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
            'sign-dev.yml': {'sha', 'unit', 'units', 'digests', 'build_run'},
            'release-register-dev.yml': {'sha', 'unit', 'units', 'release', 'source_run',
                                         'source_attempt', 'build_evidence', 'scan_evidence',
                                         'signature', 'signatures'},
            SMOKE: {'sha', 'window', 'config_sha256', 'release', 'unit', 'mode'},
            APPROVAL: {'sha', 'release', 'units', 'smoke_runs', 'window', 'config_sha256'},
            'promote-dev.yml': {'sha', 'release', 'window', 'config_sha256', 'resume'},
            'independent-read-dev.yml': {'sha', 'window', 'config_sha256', 'release', 'source_sha',
                                         'units', 'operation', 'operation_sha', 'observe_promotion'},
        }
        workflows = adapter.Workflows(WORKFLOWS)
        self.assertEqual(set(expected), set(dict(adapter.CHAIN)))
        for name, inputs in expected.items():
            self.assertEqual(set(workflows.facts(name)['inputs']), inputs, name)
            self.assertLessEqual(set(adapter.INPUT_SHAPES[name]), inputs, name)
        # Every input of the consumer smoke and of the approval is required, and each one has a mirrored shape; the one
        # exception is the optional mode of the smoke (#55), which the chain never sends. A new optional input fails here.
        optional = {SMOKE: {'mode'}, APPROVAL: set()}
        for name in (SMOKE, APPROVAL):
            declared = workflows.facts(name)['inputs']
            required = {key for key, item in declared.items() if item['required']}
            self.assertEqual(set(declared) - required, optional[name], name)
            self.assertEqual(set(adapter.INPUT_SHAPES[name]), required, name)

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
                 step(SMOKE, release='alric-corp/python3-13@r43631324998-a1'), step(SMOKE, release='r43631324998'),
                 step(SMOKE, unit='Python3-13', of=('python3-13',)), step(SMOKE, window='A'),
                 step(SMOKE, config_sha256='c' * 63), step(SMOKE, sha='a' * 39),
                 step(APPROVAL, release='alric-corp/python3-13@r43631324998-a1'),
                 step(APPROVAL, units='python3-13  go1-26'), step(APPROVAL, units='python3-13,go1-26'),
                 step(APPROVAL, smoke_runs='python3-13=43631850001'), step(APPROVAL, smoke_runs='r43631850001-a1'),
                 step(APPROVAL, smoke_runs='python3-13=r43631850001-a1,go1-26=r43631850002-a1'),
                 step(APPROVAL, smoke_runs='python3-13=r43631850001-a1  go1-26=r43631850002-a1'),
                 step(APPROVAL, smoke_runs='python3-13=r43631850001-a0'), step(APPROVAL, smoke_runs='python3-13=r0-a1'),
                 step(APPROVAL, smoke_runs='python3-13=r43631850001-a1 '), step(APPROVAL, window='A'),
                 step(APPROVAL, config_sha256='C' * 64),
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
                             '[ "$GITHUB_REF" = refs/heads/develop ]',
                             "unit_name='[a-z0-9][a-z0-9-]{0,62}'", '^${unit_name}(\\ +${unit_name})+$',
                             'fail "unit and units are exclusive"', '^[a-z0-9][a-z0-9-]{0,62}$',
                             'run-name: sign DEV ${{ inputs.unit || inputs.units }} build'],
            'release-register-dev.yml': ['^r[1-9][0-9]*-a[1-9][0-9]*$', "'^[!-~]{1,512}$'",
                                         '^${name}=[!-~]+(\\ +${name}=[!-~]+)+$',
                                         '"r${SOURCE_RUN}-a${SOURCE_ATTEMPT}"'],
            SMOKE: ['"$SMOKE_RELEASE" =~ ^r[1-9][0-9]*-a[1-9][0-9]*$ ]]', '"$SMOKE_UNIT" =~ ^[a-z0-9][a-z0-9-]{0,62}$ ]]',
                    '"$DISPATCH_WINDOW" =~ ^[a-z0-9][a-z0-9-]{2,62}$ ]]', '"$DISPATCH_CONFIG_SHA256" =~ ^[0-9a-f]{64}$ ]]',
                    '"$DISPATCH_SHA" =~ ^[0-9a-f]{40}$', '[ "$GITHUB_REF" = refs/heads/develop ]',
                    f'[ "$GITHUB_REPOSITORY" = {R} ]',
                    'run-name: consumer smoke DEV ${{ inputs.unit }} ${{ inputs.release }}',
                    '\nconcurrency:\n  group: factory-v2-consumer-smoke-DEV\n  cancel-in-progress: false\n  queue: max\n'],
            APPROVAL: ["short='r[1-9][0-9]*-a[1-9][0-9]*'", "unit='[a-z0-9][a-z0-9-]{0,62}'",
                       '"$DISPATCH_RELEASE" =~ ^${short}$ ]]', '"$DISPATCH_UNITS" =~ ^${unit}(\\ ${unit})*$ ]]',
                       '"$DISPATCH_SMOKE_RUNS" =~ ^${unit}=${short}(\\ ${unit}=${short})*$ ]]',
                       '"$DISPATCH_WINDOW" =~ ^[a-z0-9][a-z0-9-]{2,62}$ ]]', '"$DISPATCH_CONFIG_SHA256" =~ ^[0-9a-f]{64}$ ]]',
                       '"$DISPATCH_SHA" =~ ^[0-9a-f]{40}$ ]]', '[ "$GITHUB_REF" = refs/heads/develop ]',
                       'fail "smoke_runs names ${unit} more than once"',
                       'run-name: approve DEV Release ${{ inputs.release }} by policy'],
            'promote-dev.yml': ["short='r[1-9][0-9]*-a[1-9][0-9]*'", '^[0-9a-f]{64}$',
                                '^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+@${short}$',
                                f'AUTHORIZED_REPOSITORY: {R}', 'AUTHORIZED_REF: refs/heads/develop'],
            'independent-read-dev.yml': ['^[a-z0-9][a-z0-9[:space:]-]*$',
                                         '^op-promote-r[1-9][0-9]*-a[1-9][0-9]*$',
                                         f'[ "$GITHUB_REPOSITORY" = {R} ]',
                                         'fail "promotion observation requires operation"'],
        }
        self.assertEqual(set(pinned), set(CHAIN_WORKFLOWS))
        for name, literals in pinned.items():
            text = (WORKFLOWS / name).read_text(encoding='utf-8')
            for literal in literals:
                self.assertIn(literal, text, f'{name}: {literal}')
            self.assertIn('"$DISPATCH_SHA" = "$GITHUB_SHA"', text, name)


class SignSelectionTests(unittest.TestCase):
    """The signing step as the workflow takes it now: one unit, or two or more whole units."""

    PAIRS = ('go1-26=sha256:' + '1' * 64 + ' go1-26-dev=sha256:' + '2' * 64
             + ' python3-14=sha256:' + '3' * 64 + ' python3-14-dev=sha256:' + '4' * 64)

    def batch(self, of=('go1-26', 'python3-14'), **inputs):
        merged = dict(unit=None, units='go1-26 python3-14', digests=self.PAIRS)
        return step('sign-dev.yml', of=of, **dict(merged, **inputs))

    def test_one_unit_and_two_or_more_units_are_both_prepared(self):
        single = dispatch_of(step('sign-dev.yml'))
        self.assertEqual((single['units'], 'units' in single['request']['body']['inputs']),
                         (['python3-13'], False))
        batch = dispatch_of(self.batch())
        self.assertEqual(batch['units'], ['go1-26', 'python3-14'])
        self.assertEqual(batch['request']['body']['inputs'], {
            'sha': HEAD, 'units': 'go1-26 python3-14', 'digests': self.PAIRS, 'build_run': '43631324998'})
        self.assertEqual(batch['correlation']['expected_display_title'],
                         'sign DEV go1-26 python3-14 build 43631324998')
        self.assertEqual(batch['origin_run'], {'run_id': 43631324998, 'attempt': None})
        self.assertNotEqual(batch['key'], single['key'])
        # The order of units is the one the plan gives: the workflow checks it against the catalog.
        other = dispatch_of(self.batch(units='python3-14 go1-26'))
        self.assertEqual(other['request']['body']['inputs']['units'], 'python3-14 go1-26')
        self.assertEqual(other['units'], ['go1-26', 'python3-14'])

    def test_unit_and_units_exclude_each_other_and_one_is_needed(self):
        both = self.batch(unit='go1-26')
        neither = step('sign-dev.yml', unit=None)
        empty = step('sign-dev.yml', unit='')
        for case in (both, neither, empty):
            self.assertEqual(codes(prepare(case)), {'unit_form_refused'}, case['inputs'])

    def test_units_are_two_or_more_and_are_the_units_of_the_step(self):
        self.assertIn('input_shape_refused', codes(prepare(self.batch(of=('go1-26',), units='go1-26'))))
        for units in ('go1-26,python3-14', 'Go1-26 python3-14', 'go1-26  ', ' go1-26 python3-14'):
            self.assertIn('input_shape_refused', codes(prepare(self.batch(units=units))), units)
        self.assertEqual(codes(prepare(self.batch(of=('go1-26', 'python3-13')))),
                         {'units_diverge_from_inputs'})
        self.assertEqual(codes(prepare(self.batch(of=('go1-26',)))), {'units_diverge_from_inputs'})
        self.assertEqual(codes(prepare(step('sign-dev.yml', of=('go1-26',)))), {'units_diverge_from_inputs'})
        self.assertEqual(codes(prepare(self.batch(units='go1-26 go1-26'))), {'units_diverge_from_inputs'})

    def test_a_member_named_twice_in_the_digests_is_refused(self):
        twice = self.PAIRS + ' go1-26=sha256:' + '9' * 64
        self.assertEqual(codes(prepare(self.batch(digests=twice))), {'unit_form_refused'})
        single = step('sign-dev.yml', digests=DIGESTS + ' python3-13=sha256:' + '9' * 64)
        self.assertEqual(codes(prepare(single)), {'unit_form_refused'})

    def test_the_promotion_observation_of_the_independent_read_requires_the_operation(self):
        read = 'independent-read-dev.yml'
        self.assertEqual(codes(prepare(step(read, observe_promotion=True))), {'unit_form_refused'})
        self.assertEqual(codes(prepare(step(read, observe_promotion='yes'))), {'input_not_resolved'})
        with_operation = dict(operation='op-promote-r43631324998-a1', operation_sha=HEAD)
        sent = dispatch_of(step(read, observe_promotion=True, **with_operation))['request']['body']['inputs']
        self.assertEqual(sent['observe_promotion'], 'true')
        for off in (False, 'false'):
            sent = dispatch_of(step(read, observe_promotion=off))['request']['body']['inputs']
            self.assertEqual(sent['observe_promotion'], 'false')
        self.assertNotIn('observe_promotion', dispatch_of(step(read))['request']['body']['inputs'])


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
        self.assertEqual([name for name, _ in adapter.CHAIN if name not in WRITERS], [SMOKE])
        for name, _ in adapter.CHAIN:
            raw = (WORKFLOWS / name).read_bytes()
            text = raw.decode('utf-8')
            declares = dispatch_of(step(name))['workflow_declares']
            self.assertEqual(declares['sha256'], hashlib.sha256(raw).hexdigest())
            self.assertEqual(declares['permissions'], {'contents': 'read'})
            self.assertIn('\npermissions:\n  contents: read\n', text)
            for job in declares['jobs'].values():
                self.assertIsNone(job['environment'])
            self.assertNotRegex(text, r'(?m)^\s+environment:')
            if name == SMOKE:
                # The reader of the chain: one group of its own at the top of the file, every pending run kept,
                # and no job in the group of the destination.
                self.assertEqual(declares['concurrency'], {'group': SMOKE_GROUP, 'cancel-in-progress': 'false',
                                                           'queue': 'max'})
                self.assertEqual([job for job in declares['jobs'].values() if job['concurrency']], [])
                self.assertEqual(text.count('\nconcurrency:\n  group: factory-v2-consumer-smoke-DEV\n'
                                            '  cancel-in-progress: false\n  queue: max\n'), 1)
                self.assertNotIn('factory-v2-destination-DEV', '\n'.join(
                    line for line in text.split('\n') if not line.lstrip().startswith('#')))
                self.assertEqual({job['permissions'].get('id-token') for job in declares['jobs'].values()
                                  if job['permissions']} - {None}, {'write'})
                continue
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
        for name in ('release-register-dev.yml', SMOKE, APPROVAL, 'promote-dev.yml', 'independent-read-dev.yml'):
            self.assertEqual(dispatch_of(step(name))['origin_run'],
                             {'run_id': 43631324998, 'attempt': 1}, name)
        self.assertEqual((dispatch_of(step(SMOKE))['covers'], dispatch_of(step(APPROVAL))['covers']),
                         (['consumer_smoke'], ['approve']))
        self.assertEqual({stage for _, stages in adapter.CHAIN for stage in stages},
                         {'build', 'scan', 'publish', 'sign', 'register', 'consumer_smoke', 'approve', 'promote',
                          'independent_read'})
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
        # No total is pinned: the writers the adapter names are in the group, and another workflow
        # may join it or leave it without a change here. The reader of the chain is not in it.
        self.assertLessEqual({f'.github/workflows/{name}' for name in WRITERS}, set(exclusion['workflows']))
        self.assertNotIn(f'.github/workflows/{SMOKE}', exclusion['workflows'])
        self.assertIn('never a FIFO queue', exclusion['pending'])
        for name in WRITERS:
            self.assertEqual(dispatch_of(step(name))['exclusion'], exclusion, name)

    def test_a_further_workflow_changes_only_who_shares_the_group(self):
        """A workflow that enters the directory later, as a reader of the group or outside it."""
        def without_members(dispatch):
            return dict(dispatch, exclusion=dict(dispatch['exclusion'], workflows=None))
        before = dispatch_of(step())
        reader = (WORKFLOWS / 'independent-read-dev.yml').read_text(encoding='utf-8')
        plain = 'on: workflow_dispatch\npermissions:\n  contents: read\njobs:\n  one:\n    runs-on: x\n'
        for text, added in ((reader, ['.github/workflows/further-dev.yml']), (plain, [])):
            with workflows_with('further-dev.yml', lambda _: text) as directory:
                report = prepare(step(), workflows=directory)
                refused = prepare(step('further-dev.yml'), workflows=directory)
            self.assertTrue(report['accepted'], added)
            after = report['steps'][0]['dispatch']
            self.assertEqual(after['exclusion']['workflows'],
                             sorted(before['exclusion']['workflows'] + added))
            self.assertEqual(without_members(after), without_members(before))
            self.assertIn('workflow_not_in_chain', codes(refused))
            self.assertEqual(refused['summary']['prepared'], 0)


class ConsumerSmokeAndApprovalTests(unittest.TestCase):
    """The two workflows the chain gained (#219): one consumer smoke run for one unit, and the approval by policy
    with one consumer smoke run for each unit of the release."""

    BATCH = dict(of=('go1-26', 'python3-13'), units='go1-26 python3-13',
                 smoke_runs='go1-26=r43631850002-a1 python3-13=r43631850001-a1')

    def test_a_consumer_smoke_is_of_the_one_unit_of_its_step(self):
        self.assertTrue(prepare(step(SMOKE))['accepted'])
        self.assertEqual(codes(prepare(step(SMOKE, of=('go1-26',)))), {'units_diverge_from_inputs'})
        self.assertEqual(codes(prepare(step(SMOKE, of=('go1-26', 'python3-13')))), {'units_diverge_from_inputs'})
        self.assertEqual(codes(prepare(step(SMOKE, unit='go1-26'))), {'units_diverge_from_inputs'})
        self.assertEqual(codes(prepare(step(SMOKE, units='python3-13'))), {'input_not_declared'})
        self.assertEqual(codes(prepare(step(SMOKE, smoke_runs=SMOKE_RUNS))), {'input_not_declared'})
        # One step for each unit: two units are two steps, and two steps of one unit are refused.
        both = prepare(step(SMOKE), step(SMOKE, of=('go1-26',), unit='go1-26'))
        self.assertEqual((both['accepted'], both['summary']['prepared']), (True, 2))
        twice = prepare(step(SMOKE), step(SMOKE, release='r43631324999-a1'))
        self.assertEqual(codes(twice), {'mutable_destination_conflict'})

    def test_no_input_the_two_workflows_require_may_be_missing_or_empty(self):
        for name in (SMOKE, APPROVAL):
            inputs = adapter.Workflows(WORKFLOWS).facts(name)['inputs']
            declared = {key: item for key, item in inputs.items() if item['required']}
            # the optional mode of the smoke (#55) is the only input the chain does not send; any other optional fails
            self.assertEqual(set(inputs) - set(declared), {'mode'} if name == SMOKE else set())
            self.assertEqual(sorted(step(name)['inputs']), sorted(declared))
            for missing in sorted(declared):
                for value in (None, ''):
                    with self.subTest(workflow=name, missing=missing, value=value):
                        report = prepare(step(name, **{missing: value}))
                        self.assertIn('required_input_missing', codes(report))
                        self.assertEqual((report['accepted'], report['summary']['prepared']), (False, 0))

    def test_the_approval_names_one_consumer_smoke_run_for_each_unit_of_its_step(self):
        self.assertTrue(prepare(step(APPROVAL))['accepted'])
        batch = prepare(step(APPROVAL, **self.BATCH))
        self.assertEqual((batch['accepted'], batch['steps'][0]['dispatch']['units']), (True, ['go1-26', 'python3-13']))
        turned = step(APPROVAL, **dict(self.BATCH, units='python3-13 go1-26'))
        self.assertTrue(prepare(turned)['accepted'])
        cases = [
            (dict(of=('go1-26',)), {'units_diverge_from_inputs'}),
            (dict(units='go1-26'), {'units_diverge_from_inputs'}),
            (dict(smoke_runs='go1-26=r43631850001-a1'), {'units_diverge_from_inputs'}),
            (dict(self.BATCH, smoke_runs=SMOKE_RUNS), {'units_diverge_from_inputs'}),
            (dict(self.BATCH, smoke_runs='go1-26=r43631850002-a1'), {'units_diverge_from_inputs'}),
            (dict(self.BATCH, smoke_runs='go1-26=r43631850002-a1 python3-13=r43631850001-a1 java21=r43631850003-a1'),
             {'units_diverge_from_inputs'}),
            (dict(self.BATCH, smoke_runs='go1-26=r43631850002-a1 go1-26=r43631850003-a1'), {'units_diverge_from_inputs'}),
            (dict(smoke_runs='python3-13=r43631850001-a1 python3-13=r43631850004-a1'), {'units_diverge_from_inputs'}),
            # One consumer smoke run is of one unit: the same run for two units, in any attempt, is no evidence.
            (dict(self.BATCH, smoke_runs='go1-26=r43631850001-a1 python3-13=r43631850001-a1'), {'smoke_run_named_twice'}),
            (dict(self.BATCH, smoke_runs='go1-26=r43631850001-a2 python3-13=r43631850001-a1'), {'smoke_run_named_twice'}),
            # The build run of the release is not a consumer smoke of it, whatever the attempt named.
            (dict(smoke_runs='python3-13=r43631324998-a1'), {'smoke_run_is_the_build_run'}),
            (dict(smoke_runs='python3-13=r43631324998-a2'), {'smoke_run_is_the_build_run'}),
            (dict(self.BATCH, smoke_runs='go1-26=r43631850002-a1 python3-13=r43631324998-a1'),
             {'smoke_run_is_the_build_run'}),
        ]
        for change, expected in cases:
            with self.subTest(change=change):
                report = prepare(step(APPROVAL, **change))
                self.assertEqual(codes(report), expected)
                self.assertEqual(report['summary']['prepared'], 0)
        # A run id that only begins with the one of the build is another run.
        self.assertTrue(prepare(step(APPROVAL, smoke_runs='python3-13=r436313249981-a1'))['accepted'])
        # An input that is not of this workflow is refused: the digests come from the record, never from a step.
        for extra in ('digests', 'unit', 'approver', 'resume'):
            self.assertEqual(codes(prepare(step(APPROVAL, **{extra: 'x'}))), {'input_not_declared'}, extra)

    def test_the_reader_of_the_chain_is_excluded_in_its_own_group_and_the_writers_in_the_one_of_the_destination(self):
        smoke, approval = dispatch_of(step(SMOKE)), dispatch_of(step(APPROVAL))
        self.assertEqual(smoke['exclusion'], {
            'group': SMOKE_GROUP, 'workflows': [f'.github/workflows/{SMOKE}'],
            'pending': 'queue: max, as the workflow of this group declares: a pending run is kept, not replaced by a '
                       'newer one; the adapter does not rely on it',
            'rule': 'one dispatch at a time, and only when no run of these workflows is active'})
        self.assertEqual(approval['exclusion']['group'], 'factory-v2-destination-DEV')
        self.assertIn(f'.github/workflows/{APPROVAL}', approval['exclusion']['workflows'])
        self.assertEqual((adapter.group_of(SMOKE, 'DEV'), {adapter.group_of(name, 'DEV') for name in WRITERS}),
                         (SMOKE_GROUP, {'factory-v2-destination-DEV'}))
        # One document with a writer and the reader: each dispatch has the exclusion of its own group.
        both = prepare(step(SMOKE), step('promote-dev.yml'))
        self.assertEqual([(entry['dispatch']['workflow'], entry['dispatch']['exclusion']['group']) for entry in both['steps']],
                         [(SMOKE, SMOKE_GROUP), ('promote-dev.yml', 'factory-v2-destination-DEV')])
        # What is active in one group does not make the other one busy.
        def active(*paths):
            rows = [run(number, path=path, status='in_progress', conclusion=None) for number, path in enumerate(paths, 1)]
            return FakeReader({f'/repos/{R}/actions/runs': lambda query: listing(
                'workflow_runs', rows if query['status'] == 'in_progress' else [])(query)})
        promote, smoking = '.github/workflows/promote-dev.yml', f'.github/workflows/{SMOKE}'
        states = {(name, tuple(paths)): adapter.destination_state(active(*paths), R, dispatch['exclusion'])['state']
                  for name, dispatch in (('smoke', smoke), ('approval', approval))
                  for paths in ((), (promote,), (smoking,), (promote, smoking))}
        self.assertEqual(states, {
            ('smoke', ()): 'FREE', ('smoke', (promote,)): 'FREE', ('smoke', (smoking,)): 'BUSY',
            ('smoke', (promote, smoking)): 'BUSY', ('approval', ()): 'FREE', ('approval', (promote,)): 'BUSY',
            ('approval', (smoking,)): 'FREE', ('approval', (promote, smoking)): 'BUSY'})
        # The consumer smoke has no job that writes to the destination; the approval has one.
        workflows = adapter.Workflows(WORKFLOWS)
        self.assertEqual((adapter.writer_jobs(workflows.facts(SMOKE)), adapter.writer_jobs(workflows.facts(APPROVAL))),
                         ([], ['Approve DEV Release by policy']))
        # A prepared approval says what was not verified about the consumer smoke runs it names.
        self.assertEqual([text for text in prepare(step(APPROVAL))['not_verified'] if 'consumer smoke' in text], [
            'that a consumer smoke run an approval names is of that unit and release and passed: the approval workflow '
            'reads each run'])

    def test_a_reader_in_any_other_form_than_the_declared_one_is_refused(self):
        top = '\nconcurrency:\n  group: factory-v2-consumer-smoke-DEV\n  cancel-in-progress: false\n  queue: max\n'
        in_a_job = '    timeout-minutes: 160\n'
        changes = {
            'reader_group_not_the_declared_one': [
                lambda t: t.replace('group: factory-v2-consumer-smoke-DEV', 'group: another-group'),
                lambda t: t.replace('group: factory-v2-consumer-smoke-DEV', 'group: factory-v2-destination-DEV'),
                lambda t: t.replace(in_a_job, in_a_job + '    concurrency:\n      group: factory-v2-destination-DEV\n'
                                    '      cancel-in-progress: false\n      queue: max\n'),
                lambda t: t.replace(in_a_job, in_a_job + '    concurrency:\n      group: factory-v2-consumer-smoke-DEV\n'
                                    '      cancel-in-progress: false\n      queue: max\n'),
            ],
            'reader_pending_not_the_declared_one': [
                lambda t: t.replace('  queue: max\n', '', 1), lambda t: t.replace('  queue: max\n', '  queue: single\n', 1)],
            'workflow_cancels_in_progress': [
                lambda t: t.replace('  cancel-in-progress: false\n  queue: max', '  cancel-in-progress: true\n  queue: max')],
            'workflow_concurrency_not_literal': [
                lambda t: t.replace('group: factory-v2-consumer-smoke-DEV', 'group: factory-v2-consumer-smoke-${{ inputs.unit }}')],
        }
        self.assertEqual((WORKFLOWS / SMOKE).read_text(encoding='utf-8').count(top), 1)
        for code, ways in changes.items():
            for number, change in enumerate(ways):
                with self.subTest(code=code, way=number), workflows_with(SMOKE, change) as directory:
                    self.assertEqual(codes(prepare(step(SMOKE), workflows=directory)), {code})
        # With no concurrency at all, or with its group in a job and not at the top of the file, it is not the
        # reader that was declared.
        with workflows_with(SMOKE, lambda t: t.replace(top, '\n')) as directory:
            self.assertEqual(codes(prepare(step(SMOKE), workflows=directory)), {'reader_group_not_the_declared_one'})
        # only in the job smoke (the first job with that timeout; the job verify of #55 has the same one)
        moved = lambda t: t.replace(top, '\n').replace(in_a_job, in_a_job + (
            '    concurrency:\n      group: factory-v2-consumer-smoke-DEV\n      cancel-in-progress: false\n'
            '      queue: max\n'), 1)
        with workflows_with(SMOKE, moved) as directory:
            self.assertEqual(adapter.concurrency_groups(adapter.Workflows(directory).facts(SMOKE)),
                             [{'group': SMOKE_GROUP, 'cancel-in-progress': 'false', 'queue': 'max'}])
            self.assertEqual(codes(prepare(step(SMOKE), workflows=directory)), {'reader_group_not_the_declared_one'})
        # A writer is not taken with the pending rule of the reader, nor outside the group of the destination.
        with workflows_with(APPROVAL, lambda t: t.replace('      cancel-in-progress: false\n',
                                                          '      cancel-in-progress: false\n      queue: max\n')) as directory:
            self.assertEqual(codes(prepare(step(APPROVAL), workflows=directory)), {'workflow_pending_not_single'})
        with workflows_with(APPROVAL, lambda t: t.replace('group: factory-v2-destination-DEV', 'group: ' + SMOKE_GROUP)) \
                as directory:
            self.assertEqual(codes(prepare(step(APPROVAL), workflows=directory)), {'workflow_without_destination_group'})

    def test_the_caller_must_not_hold_the_group_the_consumer_smoke_waits_in(self):
        smoke = dispatch_of(step(SMOKE))
        world, spy = World(smoke), SpyTransport()
        world.routes.update(run_routes(run(43631324998), BUILD_JOBS, BUILD_ARTIFACTS))
        held = world.execute(spy, {'execute': True, 'holding_groups': [SMOKE_GROUP]})
        self.assertEqual((held['outcome'], held['dispatch_calls'], spy.dispatched), ('REFUSED', 0, []))
        # The release a consumer smoke names is a build run: one that is not admissible sends nothing.
        for over, outcome in ((dict(conclusion='failure'), 'REFUSED'), (dict(sha=HEAD), 'REFUSED'),
                              (dict(status='in_progress', conclusion=None), 'UNKNOWN')):
            world, spy = World(smoke), SpyTransport()
            world.routes.update(run_routes(run(43631324998, **over), BUILD_JOBS, BUILD_ARTIFACTS))
            stopped = world.execute(spy)
            self.assertEqual((stopped['outcome'], stopped['dispatch_calls'], spy.dispatched), (outcome, 0, []), over)
        # Holding the group of the destination does not hold a reader that is outside it.
        world = World(smoke)
        world.routes.update(run_routes(run(43631324998), BUILD_JOBS, BUILD_ARTIFACTS))
        spy = SpyTransport(answer={'status': 200, 'body': {'workflow_run_id': 43800000021}},
                           effect=lambda: world.new_run(43800000021))
        sent = world.execute(spy, {'execute': True, 'holding_groups': ['factory-v2-destination-DEV']})
        self.assertEqual((sent['outcome'], sent['dispatch_calls'], len(spy.dispatched)), ('DISPATCHED', 1, 1))

    def test_the_approval_is_sent_once_by_a_caller_that_authorizes_it_and_only_on_an_admissible_build(self):
        approval = dispatch_of(step(APPROVAL))
        # The release the approval names is a build run: without an admissible one nothing is sent.
        world, spy = World(approval), SpyTransport()
        unread = world.execute(spy)
        self.assertEqual((unread['outcome'], unread['dispatch_calls'], spy.dispatched), ('UNKNOWN', 0, []))
        for over in (dict(conclusion='failure'), dict(branch='v2-287/kiro-candidato-177-lote'), dict(sha=HEAD)):
            world, spy = World(approval), SpyTransport()
            world.routes.update(run_routes(run(43631324998, **over), BUILD_JOBS, BUILD_ARTIFACTS))
            refused = world.execute(spy)
            self.assertEqual((refused['outcome'], refused['dispatch_calls'], spy.dispatched), ('REFUSED', 0, []), over)
        # Without the authorization of the caller it is not sent; the command line has no such caller.
        world, spy = World(approval), SpyTransport()
        world.routes.update(run_routes(run(43631324998), BUILD_JOBS, BUILD_ARTIFACTS))
        denied = world.execute(spy, authorize=world.authorize([False]))
        self.assertEqual((denied['outcome'], denied['dispatch_calls'], spy.dispatched), ('NOT_AUTHORIZED', 0, []))
        # Authorized, with the build admissible and the destination free: one dispatch, read back, never repeated.
        world = World(approval)
        world.routes.update(run_routes(run(43631324998), BUILD_JOBS, BUILD_ARTIFACTS))
        spy = SpyTransport(answer={'status': 200, 'body': {'workflow_run_id': 43800000022}},
                           effect=lambda: world.new_run(43800000022))
        sent = world.execute(spy)
        self.assertEqual((sent['outcome'], sent['dispatch_calls'], sent['repetition'], spy.dispatched),
                         ('DISPATCHED', 1, 'BLOCKED', [approval['request']]))
        self.assertEqual(sent['identity'], {'workflow': APPROVAL, 'run_id': 43800000022, 'attempt': 1,
                                            'workflow_sha': HEAD, 'source_sha': SOURCE})
        again = world.execute(spy)
        self.assertEqual((again['outcome'], again['dispatch_calls'], len(spy.dispatched)), ('PRIOR_ATTEMPT_EXISTS', 0, 1))
        # A writer of the destination that is running holds it; a consumer smoke that is running does not.
        for path, outcome in (('.github/workflows/promote-dev.yml', 'DESTINATION_BUSY'),
                              (f'.github/workflows/{SMOKE}', 'REJECTED')):
            world = World(approval, active=[run(9, path=path, status='in_progress', conclusion=None)])
            world.routes.update(run_routes(run(43631324998), BUILD_JOBS, BUILD_ARTIFACTS))
            spy = SpyTransport(answer={'status': 422, 'body': {}})
            self.assertEqual(world.execute(spy)['outcome'], outcome, path)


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
        # The consumer smoke and the approval by policy: the titles of the real runs 45034790464 and 45035441254,
        # of release r44981190456-a1 (2026-11-22), with the inputs those runs were given.
        go = dict(of=('go1-26',), release='r44981190456-a1', window='dev-v2-prova-219-go1-26-20261122')
        self.assertEqual(dispatch_of(step(SMOKE, unit='go1-26', **go))['correlation']['expected_display_title'],
                         'consumer smoke DEV go1-26 r44981190456-a1')
        approval = step(APPROVAL, units='go1-26', smoke_runs='go1-26=r45034790464-a1', **go)
        self.assertEqual(dispatch_of(approval)['correlation']['expected_display_title'],
                         'approve DEV Release r44981190456-a1 by policy')
        self.assertEqual(set(real) | {SMOKE, APPROVAL}, set(CHAIN_WORKFLOWS))
        batch = step(of=('go1-26', 'python3-14'), unit=None, units='go1-26 python3-14',
                     window='dev-v2-lote-ecr-20261115-01')
        self.assertEqual(dispatch_of(batch)['correlation']['expected_display_title'],
                         'build-scan-publish DEV go1-26 python3-14 window dev-v2-lote-ecr-20261115-01')

    def test_inputs_the_title_does_not_carry_are_named(self):
        self.assertEqual(dispatch_of(step('sign-dev.yml'))['correlation']['inputs_not_in_title'],
                         ['digests', 'sha'])
        self.assertEqual(dispatch_of(step())['correlation']['inputs_not_in_title'], ['publish', 'sha'])
        self.assertEqual(dispatch_of(step(SMOKE))['correlation']['inputs_not_in_title'],
                         ['config_sha256', 'sha', 'window'])
        # The title of an approval names only its release: the units and the consumer smoke runs are not in it.
        self.assertEqual(dispatch_of(step(APPROVAL))['correlation']['inputs_not_in_title'],
                         ['config_sha256', 'sha', 'smoke_runs', 'units', 'window'])

    def test_a_title_with_alternatives_is_the_first_one_that_is_not_empty(self):
        text = {'default': None, 'type': 'string'}
        declared = {'unit': text, 'units': text, 'flag': {'default': 'false', 'type': 'boolean'},
                    'named': {'default': 'd', 'type': 'string'}}
        render = adapter.render_title
        title = 'sign ${{ inputs.unit || inputs.units }} build'
        self.assertEqual(adapter.render_title(title, {'unit': 'a'}, declared), 'sign a build')
        self.assertEqual(adapter.render_title(title, {'units': 'b c'}, declared), 'sign b c build')
        self.assertEqual(adapter.render_title(title, {'unit': 'a', 'units': 'b c'}, declared), 'sign a build')
        self.assertEqual(adapter.render_title(title, {}, declared), 'sign build')
        self.assertEqual(render('${{inputs.unit||inputs.named||inputs.units}}', {}, declared), 'd')
        self.assertEqual(render('${{ inputs.flag || inputs.unit }}', {'unit': 'a'}, declared), 'a')
        self.assertEqual(render('${{ inputs.flag || inputs.unit }}', {'flag': 'true'}, declared), 'true')
        self.assertEqual(render('${{ inputs.unit || inputs.flag }}', {}, declared), 'false')
        self.assertEqual(adapter._inputs_in_title(title), {'unit', 'units'})
        for other in ('${{ inputs.unit && inputs.units }}', '${{ inputs.unit || github.sha }}',
                      "${{ inputs.unit || 'all' }}", '${{ format(inputs.unit) }}', '${{ !inputs.unit }}',
                      '${{ inputs.unit || }}', '${{ inputs.unit | inputs.units }}'):
            self.assertIsNone(adapter.render_title(other, {'unit': 'a'}, declared), other)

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
        # The adapter reads every file of the directory to know who shares the destination group,
        # so each one must be readable. How many there are is not a fact of the adapter.
        workflows = adapter.Workflows(WORKFLOWS)
        names = sorted(path.name for path in WORKFLOWS.iterdir())
        self.assertLessEqual({*CHAIN_WORKFLOWS}, set(names))
        for name in names:
            facts = workflows.facts(name)
            if name == 'cycle-schedule.yml':   # the evaluator (3c-2): it reads and starts nothing, so it is not a dispatched workflow
                self.assertEqual(facts['triggers'], ['schedule', 'workflow_dispatch'])
            else:
                self.assertNotIn('schedule', facts['triggers'], name)
            self.assertEqual(facts['path'], f'.github/workflows/{name}')

    def test_the_workflows_the_adapter_names_are_these_seven(self):
        self.assertEqual(adapter.CHAIN, (
            (BUILD, ('build', 'scan', 'publish')), ('sign-dev.yml', ('sign',)),
            ('release-register-dev.yml', ('register',)), ('consumer-smoke-dev.yml', ('consumer_smoke',)),
            ('approve-policy-dev.yml', ('approve',)), ('promote-dev.yml', ('promote',)),
            ('independent-read-dev.yml', ('independent_read',))))
        self.assertEqual(tuple(name for name, _ in adapter.CHAIN), CHAIN_WORKFLOWS)
        # No workflow is set apart as the action of a person, and the one of the human approver is not named.
        self.assertFalse(hasattr(adapter, 'OWNER_ONLY'))
        self.assertNotIn('owner_only', SCRIPT.read_text(encoding='utf-8'))
        self.assertEqual(set(adapter.INPUT_SHAPES), set(CHAIN_WORKFLOWS))
        self.assertEqual(adapter.READER_GROUPS, {SMOKE: ('factory-v2-consumer-smoke-{destination}', 'max')})
        workflows = adapter.Workflows(WORKFLOWS)
        for name in CHAIN_WORKFLOWS:
            facts = workflows.facts(name)
            self.assertEqual((facts['file'], facts['path']), (name, f'.github/workflows/{name}'))
            self.assertEqual(facts['triggers'], ['workflow_dispatch'], name)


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
        self.assertEqual(imported, {'argparse', 'calendar', 'hashlib', 'json', 'os', 're', 'sys',
                                    'time', 'pathlib', 'typing', 'urllib'})
        names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)} | \
            {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
        self.assertFalse(names & {'subprocess', 'socket', 'http', 'requests', 'boto3', 'system',
                                  'popen', 'Popen', 'urlopen', 'eval', 'exec', '__import__', 'datetime',
                                  'random', 'uuid', 'getenv', 'putenv', 'unlink', 'remove', 'rmdir',
                                  'mkdir', 'write_bytes', 'rename', 'kill', 'chmod', 'shell',
                                  'check_output', 'install_opener', 'ProxyHandler'})
        writes = [node for node in ast.walk(tree)
                  if isinstance(node, ast.Attribute) and node.attr == 'write_text']
        self.assertEqual(len(writes), 1)

    def test_the_network_the_clock_the_environment_and_the_files_are_reached_in_named_places_only(self):
        source = SCRIPT.read_text(encoding='utf-8')
        tree = ast.parse(source)
        used, called = {}, []
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) \
                    and node.value.id in ('os', 'time', 'calendar'):
                used.setdefault(node.value.id, []).append(node.attr)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                called.append(node.func.id)
        # The network: one place builds a request, and the two real classes build their opener.
        self.assertEqual((called.count('Request'), called.count('build_opener')), (1, 2))
        self.assertEqual(source.count('opener(request, timeout=timeout)'), 1)
        # The environment: the credential, in one function. The files beyond reads: a journal record.
        self.assertEqual(sorted(used['os']),
                         ['O_CREAT', 'O_EXCL', 'O_WRONLY', 'environ', 'fdopen', 'open'])
        self.assertEqual(source.count('os.environ'), 1)
        self.assertEqual(source.count("'Bearer ' + credential()"), 1)
        self.assertEqual(source.count('Bearer'), 1)
        # The clock: the window of an attempt, the pause of the command line, a timestamp parser.
        self.assertEqual(sorted(used['time']), ['sleep', 'strptime', 'time', 'time'])
        self.assertEqual(used['calendar'], ['timegm'])
        for word in ('--show-token', 'auth token', '/cancel', '/rerun', '/approve', 'pending_deployments',
                     "'DELETE'", "'PUT'", "'PATCH'", 'schedule:', 'cron', 'print(', 'logging'):
            self.assertFalse(word in source, word)
        # The one write: the prepared request, its two checks and the one place that sends it.
        self.assertEqual(source.count("'POST'"), 4)
        self.assertEqual(source.count("'GET'"), 1)

    def test_cli_runs_with_network_and_processes_forbidden_and_writes_only_the_output(self):
        forbidden = AssertionError('the adapter reached for the network or a process')
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(socket, 'socket', side_effect=forbidden), \
                mock.patch.object(socket, 'create_connection', side_effect=forbidden), \
                mock.patch.object(subprocess, 'Popen', side_effect=forbidden), \
                mock.patch.object(time, 'sleep', side_effect=forbidden), \
                mock.patch.dict(os.environ, clear=True), \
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


# ---------------------------------------------------------------------------------------------
# Queries, replayed from the fields of real runs.
# ---------------------------------------------------------------------------------------------

class ObserveRunTests(unittest.TestCase):
    def test_a_completed_run_with_its_jobs_and_artifacts(self):
        observed = observe(run(43631324998), expect={
            'path': BUILD_PATH, 'head_branch': 'develop', 'head_sha': SOURCE,
            'event': 'workflow_dispatch', 'display_title': BUILD_TITLE})
        self.assertEqual((observed['state'], observed['conclusion']), ('COMPLETED', 'success'))
        self.assertEqual(observed['read'], {'attempt': 'OK', 'jobs': 'OK', 'artifacts': 'OK'})
        self.assertEqual([item['name'] for item in observed['jobs']],
                         ['Build and scan the unit', PUBLISH_JOB])
        self.assertEqual([(item['name'], item['attempt'], item['of_this_attempt'])
                          for item in observed['artifacts']],
                         [('scan-evidence-1', 1, True), ('sbom-and-build-inputs-1', 1, True),
                          ('publish-evidence-1', 1, True)])
        self.assertEqual(observed['refusals'], [])

    def test_an_absent_attempt_is_not_found_and_an_unreadable_one_is_unknown(self):
        base = f'/repos/{R}/actions/runs/43631324998/attempts/2'
        self.assertEqual(observe(run(43631324998), attempt=2,
                                 routes={base: (404, {'message': 'Not Found'})})['state'], 'NOT_FOUND')
        for answer in ((500, {}), (403, {'message': 'rate limit'}), (200, []), (200, None),
                       TimeoutError('slow'), (200, {'id': 43631324998})):
            observed = observe(run(43631324998), attempt=2, routes={base: answer})
            self.assertEqual((observed['state'], observed['conclusion']), ('UNKNOWN', None), answer)

    def test_a_listing_that_is_not_read_to_its_end_is_unknown(self):
        base = f'/repos/{R}/actions/runs/43631324998'
        for routes in ({f'{base}/attempts/1/jobs': listing('jobs', BUILD_JOBS, total=3)},
                       {f'{base}/attempts/1/jobs': (500, {})},
                       {f'{base}/artifacts': ConnectionError('reset')},
                       {f'{base}/artifacts': (200, {'total_count': 1, 'artifacts': [{'name': 'x'}]})},
                       {f'{base}/artifacts': (200, {'total_count': '3', 'artifacts': []})}):
            observed = observe(run(43631324998), routes=routes)
            self.assertEqual(observed['state'], 'UNKNOWN', routes)
            self.assertIn('UNREADABLE', observed['read'].values())

    def test_values_of_the_wrong_type_are_unreadable_or_refused_and_never_an_error(self):
        base = f'/repos/{R}/actions/runs/43631324998'
        odd = observe(dict(run(43631324998), repository='text'))
        self.assertEqual((odd['state'], odd['refusals'][0]['code']), ('REFUSED', 'mixed_origin'))
        odd = observe(run(43631324998), jobs=[dict(job(1, 'x'), steps=7)],
                      artifacts=[dict(artifact(1, 'publish-evidence-1', 43631324998),
                                      workflow_run='text')])
        self.assertEqual((odd['state'], odd['jobs'][0]['steps']), ('REFUSED', 0))
        for body in (dict(run(43631324998), head_sha=None), dict(run(43631324998), id='43631324998'),
                     dict(run(43631324998), run_attempt=True), dict(run(43631324998), conclusion=1)):
            observed = observe(run(43631324998), routes={f'{base}/attempts/1': (200, body)})
            self.assertEqual((observed['state'], observed['read']['attempt']),
                             ('UNKNOWN', 'UNREADABLE'), body)

    def test_a_listing_is_read_across_pages(self):
        jobs = [job(number, f'job {number}') for number in range(1, 6)]
        base = f'/repos/{R}/actions/runs/43631324998/attempts/1/jobs'
        reader = FakeReader(dict(run_routes(run(43631324998), jobs, []),
                                 **{base: listing('jobs', jobs, per_page=2)}))
        observed = adapter.observe_run(reader, R, 43631324998, 1)
        self.assertEqual([item['id'] for item in observed['jobs']], [1, 2, 3, 4, 5])
        pages = [query['page'] for path, query in reader.calls if path == base]
        self.assertEqual(pages, [1, 2, 3])

    def test_a_mixture_of_origins_is_refused(self):
        cases = {
            'another repository': dict(body=run(43631324998, repo='alric-corp/another')),
            'another run': dict(body=dict(run(43631324998), id=43631324999)),
            'another attempt': dict(body=run(43631324998, attempt=2)),
            'job of another attempt': dict(jobs=[job(1, 'x', attempt=2)]),
            'job of another commit': dict(jobs=[job(1, 'x', sha=HEAD)]),
            'job of another run': dict(jobs=[dict(job(1, 'x'), run_id=7)]),
            'artifact of another run': dict(artifacts=[artifact(1, 'publish-evidence-1', 7)]),
            'artifact of another commit': dict(artifacts=[artifact(1, 'publish-evidence-1',
                                                                   43631324998, sha=HEAD)]),
            'artifact named for another run': dict(artifacts=[artifact(
                1, 'factory-v2-dev-promote-reports-r43632074978-a1', 43631324998)]),
        }
        for label, case in cases.items():
            routes = run_routes(run(43631324998), case.get('jobs', BUILD_JOBS),
                                case.get('artifacts', BUILD_ARTIFACTS))
            routes[f'/repos/{R}/actions/runs/43631324998/attempts/1'] = (
                200, case.get('body', run(43631324998)))
            observed = adapter.observe_run(FakeReader(routes), R, 43631324998, 1)
            self.assertEqual(observed['state'], 'REFUSED', label)
            self.assertEqual({item['code'] for item in observed['refusals']}, {'mixed_origin'}, label)
            self.assertIsNone(observed['conclusion'], label)

    def test_an_expectation_that_does_not_hold_is_refused(self):
        for name, wanted in (('head_sha', HEAD), ('head_branch', 'v2-287/kiro-candidato-177-lote'),
                             ('path', '.github/workflows/sign-dev.yml'), ('event', 'schedule'),
                             ('display_title', 'build-scan-publish DEV go1-26 window x')):
            observed = observe(run(43631324998), expect={name: wanted})
            self.assertEqual(observed['state'], 'REFUSED', name)
            self.assertEqual(observed['refusals'][0]['code'], 'identity_mismatch')
        spaced = run(43631324998, title=BUILD_TITLE.replace(' window', '  window') + ' ')
        self.assertEqual(observe(spaced, expect={'display_title': BUILD_TITLE})['state'], 'COMPLETED')
        self.assertEqual(observe(run(43631324998), expect={'display_title': None})['state'], 'COMPLETED')

    def test_states_of_a_run_that_did_not_complete(self):
        for status in adapter.ACTIVE_STATUSES:
            observed = observe(run(43631324998, status=status, conclusion=None), jobs=[], artifacts=[])
            self.assertEqual((observed['state'], observed['conclusion']), ('IN_FLIGHT', None), status)
        observed = observe(run(43631324998, status='weird', conclusion=None))
        self.assertEqual(observed['state'], 'UNKNOWN')

    def test_the_attempt_of_an_artifact_comes_only_from_its_name(self):
        artifacts = [artifact(1, 'oci-layouts-1', 43631324998), artifact(2, 'evidence', 43631324998),
                     artifact(3, 'factory-v2-dev-promote-reports-r43631324998-a2', 43631324998)]
        observed = observe(run(43631324998, attempt=2), artifacts=artifacts, attempt=2,
                           jobs=[job(9, 'x', attempt=2)])
        self.assertEqual([(item['attempt'], item['of_this_attempt']) for item in observed['artifacts']],
                         [(1, False), (None, False), (2, True)])


class ClassifyTests(unittest.TestCase):
    """A red run is not proof that nothing was written, and no outcome says "repeat"."""

    def classify(self, conclusion, jobs, status='completed'):
        observed = observe(run(43631324998, conclusion=conclusion, status=status), jobs=jobs)
        return adapter.classify(observed, [PUBLISH_JOB])

    def test_success(self):
        verdict = self.classify('success', BUILD_JOBS)
        self.assertEqual(verdict, {'outcome': 'SUCCESS', 'writers': {PUBLISH_JOB: 'RAN_SUCCESS'},
                                   'destination_effect': 'AS_THE_WRITERS_SAY'})
        skipped = [BUILD_JOBS[0], job(2, PUBLISH_JOB, conclusion='skipped', steps=0)]
        self.assertEqual(self.classify('success', skipped)['writers'], {PUBLISH_JOB: 'NOT_RUN'})

    def test_a_failure_before_the_writer_left_the_destination_untouched(self):
        real = [job(130744554966, 'Build and scan the unit', conclusion='failure'),
                job(130745469165, PUBLISH_JOB, conclusion='skipped', steps=0)]
        for jobs in (real, [real[0], job(3, PUBLISH_JOB, conclusion='cancelled', steps=0)]):
            verdict = self.classify('failure', jobs)
            self.assertEqual((verdict['outcome'], verdict['destination_effect']),
                             ('FAILURE_WITHOUT_WRITER', 'NONE_BY_THIS_ATTEMPT'))

    def test_a_writer_job_that_is_not_in_the_listing_proves_nothing_and_the_effect_is_unknown(self):
        # #235 review: the absence of the writer job used to read as "it did not run" and the stage was dispatched again
        real = [job(130744554966, 'Build and scan the unit', conclusion='failure')]
        verdict = self.classify('failure', real)
        self.assertEqual((verdict['outcome'], verdict['destination_effect'], verdict['writers']),
                         ('FAILURE_EFFECT_UNKNOWN', 'UNKNOWN_READ_THE_DESTINATION', {PUBLISH_JOB: 'NOT_LISTED'}))
        self.assertEqual(self.classify('failure', [])['destination_effect'], 'UNKNOWN_READ_THE_DESTINATION')
        other = [real[0], job(3, 'Publish the unit by digest to DEV ECR (renamed)', conclusion='skipped', steps=0)]
        self.assertEqual(self.classify('failure', other)['destination_effect'], 'UNKNOWN_READ_THE_DESTINATION')

    def test_a_writer_job_that_did_not_begin_is_proven_by_skipped_or_by_having_no_start_time(self):
        build = job(130744554966, 'Build and scan the unit', conclusion='failure')
        cases = (
            ('skipped', dict(conclusion='skipped'), 'NONE_BY_THIS_ATTEMPT'),
            ('no start time, said as null', dict(conclusion='cancelled', started_at=None, steps=2), 'NONE_BY_THIS_ATTEMPT'),
            ('a start time', dict(conclusion='cancelled', started_at='2026-11-14T21:36:01Z', steps=2), 'UNKNOWN_READ_THE_DESTINATION'),
            ('start time not said at all', dict(conclusion='failure', steps=2), 'UNKNOWN_READ_THE_DESTINATION'),
        )
        for name, over, effect in cases:
            with self.subTest(case=name):
                extra = {key: over.pop(key) for key in ('started_at',) if key in over}
                writer = dict(job(3, PUBLISH_JOB, **over), **extra)
                self.assertEqual(self.classify('failure', [build, writer])['destination_effect'], effect)

    def test_a_red_writer_job_leaves_the_effect_unknown(self):
        for conclusion, steps in (('failure', 22), ('cancelled', 4), ('timed_out', 9), (None, 1)):
            jobs = [BUILD_JOBS[0], job(2, PUBLISH_JOB, conclusion=conclusion, steps=steps)]
            verdict = self.classify('failure', jobs)
            self.assertEqual((verdict['outcome'], verdict['destination_effect']),
                             ('FAILURE_EFFECT_UNKNOWN', 'UNKNOWN_READ_THE_DESTINATION'), conclusion)
            self.assertEqual(verdict['writers'], {PUBLISH_JOB: 'RAN_EFFECT_UNKNOWN'})

    def test_a_partial_promotion_ends_red_and_is_not_read_as_nothing_promoted(self):
        promote = adapter.Workflows(WORKFLOWS).facts('promote-dev.yml')
        self.assertEqual(adapter.writer_jobs(promote), ['Promote DEV'])
        observed = observe(run(43631324998, path='.github/workflows/promote-dev.yml',
                               conclusion='failure'), jobs=[job(1, 'Promote DEV', conclusion='failure')])
        verdict = adapter.classify(observed, adapter.writer_jobs(promote))
        self.assertEqual(verdict['outcome'], 'FAILURE_EFFECT_UNKNOWN')

    def test_what_was_not_read_is_not_classified(self):
        self.assertEqual(self.classify(None, [], status='in_progress'),
                         {'outcome': 'IN_FLIGHT', 'writers': {}, 'destination_effect': 'UNKNOWN'})
        unread = observe(run(43631324998), routes={
            f'/repos/{R}/actions/runs/43631324998/attempts/1/jobs': (500, {})})
        self.assertEqual(adapter.classify(unread, [PUBLISH_JOB])['outcome'], 'UNKNOWN')

    def test_writer_jobs_of_the_build_workflow(self):
        self.assertEqual(adapter.writer_jobs(adapter.Workflows(WORKFLOWS).facts(BUILD)), [PUBLISH_JOB])


class BuildOriginTests(unittest.TestCase):
    """A build is admissible only as a successful build run of develop at the source of the plan."""

    def origin(self, **over):
        sha = over.get('sha', SOURCE)
        observed = observe(run(43631324998, **over),
                           jobs=[job(item['id'], item['name'], sha=sha) for item in BUILD_JOBS],
                           artifacts=[artifact(item['id'], item['name'], 43631324998, sha=sha)
                                      for item in BUILD_ARTIFACTS])
        self.assertNotEqual(observed['state'], 'REFUSED')
        return adapter.check_build_origin(observed, SOURCE)

    def test_the_real_build_of_develop_is_admissible(self):
        self.assertEqual(self.origin(), [])

    def test_a_run_of_another_branch_does_not_become_admissible(self):
        problems = self.origin(branch='v2-287/kiro-candidato-177-lote')
        self.assertEqual([item['code'] for item in problems], ['origin_not_admissible'])
        self.assertIn('develop', problems[0]['detail'])

    def test_other_reasons(self):
        reasons = {'did not conclude success': dict(conclusion='failure'),
                   'not of the plan source_sha': dict(sha=HEAD),
                   'not a workflow_dispatch run': dict(event='push'),
                   'not a build-scan-publish run': dict(path='.github/workflows/sign-dev.yml')}
        for reason, over in reasons.items():
            problems = self.origin(**over)
            self.assertEqual([item['code'] for item in problems], ['origin_not_admissible'], over)
            self.assertIn(reason, problems[0]['detail'])
        self.assertEqual(self.origin(status='in_progress', conclusion=None)[0]['code'], 'origin_not_read')
        mixed = observe(run(43631324998, repo='alric-corp/another'))
        self.assertEqual(adapter.check_build_origin(mixed, SOURCE)[0]['code'], 'origin_not_admissible')


class RunsLikeAndDestinationTests(unittest.TestCase):
    def setUp(self):
        self.dispatch = dispatch_of(step('release-register-dev.yml'))
        self.path = f'/repos/{R}/actions/workflows/release-register-dev.yml/runs'
        self.title = 'register DEV Release r43631324998-a1'
        register = '.github/workflows/release-register-dev.yml'
        self.rows = [run(43631805320, path=register, sha=HEAD, title=self.title),
                     run(43631758217, path=register, sha=HEAD, title=self.title, conclusion='failure'),
                     run(43083555964, path=register, sha=HEAD,
                         title='register DEV Release r43082846665-a1')]

    def test_runs_with_the_title_are_found_even_when_dispatched_twice(self):
        reader = FakeReader({self.path: listing('workflow_runs', self.rows)})
        state, runs = adapter.runs_like(reader, self.dispatch)
        self.assertEqual((state, [item['id'] for item in runs]), ('OK', [43631758217, 43631805320]))
        self.assertEqual(reader.calls[0][1], {'branch': 'develop', 'event': 'workflow_dispatch',
                                              'per_page': 100, 'page': 1})

    def test_what_is_not_read_is_unknown(self):
        for route in ((500, {}), TimeoutError(), listing('workflow_runs', self.rows, total=1001),
                      listing('workflow_runs', [dict(self.rows[0], head_sha='short')]),
                      listing('workflow_runs', [run(1, repo='alric-corp/another', title=self.title)])):
            state, _ = adapter.runs_like(FakeReader({self.path: route}), self.dispatch)
            self.assertEqual(state, 'UNKNOWN')
        untitled = dict(self.dispatch, correlation={'expected_display_title': None})
        self.assertEqual(adapter.runs_like(FakeReader({}), untitled)[0], 'UNKNOWN')

    def active(self, by_status):
        return FakeReader({f'/repos/{R}/actions/runs':
                           lambda query: listing('workflow_runs', by_status.get(query['status'], []))(query)})

    def test_destination_free_busy_and_unknown(self):
        exclusion = self.dispatch['exclusion']
        reader = self.active({})
        self.assertEqual(adapter.destination_state(reader, R, exclusion)['state'], 'FREE')
        self.assertEqual(sorted(query['status'] for _, query in reader.calls),
                         sorted(adapter.ACTIVE_STATUSES))
        other = run(5, path='.github/workflows/ci.yml', status='in_progress')
        self.assertEqual(adapter.destination_state(self.active({'in_progress': [other]}), R,
                                                   exclusion)['state'], 'FREE')
        for status in adapter.ACTIVE_STATUSES:
            mine = run(6, path='.github/workflows/promote-dev.yml', status=status)
            state = adapter.destination_state(self.active({status: [mine, other]}), R, exclusion)
            self.assertEqual((state['state'], [item['id'] for item in state['active']]),
                             ('BUSY', [6]), status)

        def flaky(query):
            if query['status'] == 'pending':
                return 502, {}
            return listing('workflow_runs', [])(query)
        unknown = adapter.destination_state(FakeReader({f'/repos/{R}/actions/runs': flaky}), R, exclusion)
        self.assertEqual((unknown['state'], unknown['active']), ('UNKNOWN', []))


# ---------------------------------------------------------------------------------------------
# Controlled execution, with a fake transport and a fake reader. Nothing is dispatched for real.
# ---------------------------------------------------------------------------------------------

class MemoryJournal:
    """A journal in memory, with the contract of the real one: `begin` is exclusive."""

    def __init__(self):
        self.records = {}

    def begin(self, key, record):
        if (key, 'attempt') in self.records:
            return False
        self.records[key, 'attempt'] = copy.deepcopy(record)
        return True

    def finish(self, key, result):
        self.records.setdefault((key, 'result'), copy.deepcopy(result))

    def read(self, key):
        return (copy.deepcopy(self.records.get((key, 'attempt'))),
                copy.deepcopy(self.records.get((key, 'result'))))


class World:
    """A fake repository: one branch head, the runs of one workflow and the active runs."""

    def __init__(self, dispatch, prior=(), active=(), head=None):
        self.dispatch = dispatch
        self.runs = list(prior)
        self.active = list(active)
        self.journal = MemoryJournal()
        self.waits = []
        self.routes = {
            '/user': (200, {'login': 'operator'}),
            f'/repos/{R}/branches/develop': (200, {'commit': {'sha': head or dispatch['workflow_sha']}}),
            f"/repos/{R}/actions/workflows/{dispatch['workflow']}/runs":
                listing('workflow_runs', lambda: self.runs),
            f'/repos/{R}/actions/runs': lambda query: listing(
                'workflow_runs', [r for r in self.active if r['status'] == query['status']])(query),
        }
        self.reader = FakeReader(self.routes)
        self.asked = []

    def new_run(self, run_id, **over):
        body = run(run_id, **dict(dict(path=self.dispatch['workflow_path'],
                                       sha=self.dispatch['workflow_sha'], status='queued',
                                       conclusion=None,
                                       title=self.dispatch['correlation']['expected_display_title']),
                                  **over))
        self.runs.append(body)
        self.routes.update(run_routes(body))
        return body

    def authorize(self, answers=None):
        answers = iter(answers) if answers is not None else None

        def check(dispatch):
            self.asked.append(dispatch['key'])
            verdict = True if answers is None else next(answers)
            return {'authorized': verdict, 'key': dispatch['key']}
        return check

    def execute(self, transport, context=None, authorize=None, journal=None, clock=None, wait=None):
        context = {'execute': True} if context is None else context
        if isinstance(context, dict) and 'workflows' not in context:
            context = dict(context, workflows=WORKFLOWS)
        return adapter.execute(self.dispatch, transport, self.reader, context,
                               authorize or self.authorize(), journal or self.journal,
                               clock or (lambda: NOW), wait or (lambda: self.waits.append(1)))


class ExecuteGuardTests(unittest.TestCase):
    """Every guard stops before the dispatch call, and says that repetition is still allowed."""

    def setUp(self):
        self.dispatch = dispatch_of(step())

    def stopped(self, result, outcome, spy):
        self.assertEqual((result['outcome'], result['dispatch_calls'], result['repetition']),
                         (outcome, 0, 'ALLOWED'), result['reason'])
        self.assertEqual(spy.dispatched, [])

    def test_a_governed_authorization_expires_while_the_create_once_journal_is_being_written(self):
        world, spy = World(self.dispatch), SpyTransport()
        current = [1000]
        class DelayedJournal(MemoryJournal):
            def begin(self, key, record):
                created = super().begin(key, record)
                current[0] = 1001
                return created
        def authorize(dispatch):
            return {'authorized': True, 'key': dispatch['key'], 'valid_from': 995, 'valid_until': 1001}
        result = world.execute(spy, authorize=authorize, journal=DelayedJournal(), clock=lambda: current[0])
        self.stopped(result, 'NOT_AUTHORIZED', spy)

    def test_the_authorizer_must_authorize_exactly_this_dispatch(self):
        answers = [lambda d: {'authorized': False, 'key': d['key']}, lambda d: True,
                   lambda d: {'authorized': 'true', 'key': d['key']}, lambda d: {'authorized': True},
                   lambda d: {'authorized': True, 'key': 'f' * 64}, lambda d: None,
                   lambda d: (_ for _ in ()).throw(RuntimeError('no decision'))]
        for answer in answers:
            world, spy = World(self.dispatch), SpyTransport()
            self.stopped(world.execute(spy, authorize=answer), 'NOT_AUTHORIZED', spy)
            self.assertEqual(world.reader.calls, [])

    def test_a_request_changed_after_it_was_prepared_is_refused(self):
        def changed(**over):
            other = copy.deepcopy(self.dispatch)
            for name, value in over.items():
                target = other
                *parents, last = name.split('.')
                for parent in parents:
                    target = target[parent]
                target[last] = value
            return other
        tampered = [changed(**{'request.body.inputs.publish': 'false'}),
                    changed(**{'request.body.inputs.window': 'another-window'}),
                    changed(**{'request.body.ref': 'main'}),
                    changed(**{'request.body.permissions': 'write-all'}),
                    changed(**{'request.path': self.dispatch['request']['path'].replace(
                        BUILD, 'approve-dev.yml')}),
                    changed(**{'request.method': 'DELETE'}), changed(**{'request.headers': {}}),
                    changed(workflow='sign-dev.yml'), changed(units=['go1-26']),
                    changed(destination='stable'), changed(source_sha=HEAD),
                    changed(workflow_sha=HEAD), changed(key='0' * 64), changed(request=None),
                    {}, None]
        for other in tampered:
            world, spy = World(self.dispatch), SpyTransport()
            result = adapter.execute(other, spy, world.reader, {'execute': True},
                                     lambda d: {'authorized': True, 'key': d['key']}, world.journal)
            self.stopped(result, 'REFUSED', spy)
            self.assertEqual(world.journal.records, {})
            self.assertEqual(world.reader.calls, [])
            self.assertIn('not the one that was prepared', result['reason'])

    def test_what_the_guards_read_is_prepared_again_from_the_request_and_the_files(self):
        # R1 of the review: the key names the request, not what was derived from it.
        sign = dispatch_of(step('sign-dev.yml'))

        def candidate_origin(world):
            world.routes.update(run_routes(run(43631324998, branch='v2-287/kiro-candidato-177-lote'),
                                           BUILD_JOBS, BUILD_ARTIFACTS))
        world, spy = World(sign), SpyTransport()
        candidate_origin(world)
        control = world.execute(spy)
        self.stopped(control, 'REFUSED', spy)
        self.assertIn('not a run of develop', control['reason'])
        tampered = [dict(sign, origin_run=None), dict(sign, origin_run={'run_id': 7, 'attempt': None}),
                    dict(sign, workflow_path='.github/workflows/build-scan-publish-dev.yml'),
                    dict(sign, exclusion=dict(sign['exclusion'], workflows=[])),
                    dict(sign, exclusion=dict(sign['exclusion'], workflows=[sign['workflow_path']])),
                    dict(sign, exclusion=dict(sign['exclusion'], group='another-group')),
                    dict(sign, exclusion=None),
                    dict(sign, correlation=dict(sign['correlation'], expected_display_title='another')),
                    dict(sign, workflow_declares=dict(sign['workflow_declares'], jobs={})),
                    dict(sign, covers=[]), dict(sign, extra='field'),
                    {name: value for name, value in sign.items() if name != 'covers'}]
        for other in tampered:
            self.assertEqual(other['key'], sign['key'])
            self.assertEqual(other['request'], sign['request'])
            world, spy = World(sign), SpyTransport()
            candidate_origin(world)
            world.dispatch = other
            result = world.execute(spy)
            self.stopped(result, 'REFUSED', spy)
            self.assertIn('not what the workflow files prepare', result['reason'])
            self.assertEqual((world.reader.calls, world.asked), ([], []))
        # `would_send` is the view of the transport that prepared it, and is not compared.
        world, spy = World(sign), SpyTransport(answer={'status': 422, 'body': {}})
        world.routes.update(run_routes(run(43631324998), BUILD_JOBS, BUILD_ARTIFACTS))
        world.dispatch = dict(sign, would_send={'spy': True})
        self.assertEqual((world.execute(spy)['outcome'], len(spy.dispatched)), ('REJECTED', 1))

    def test_the_workflow_files_the_dispatch_is_checked_against_are_named_by_the_context(self):
        for workflows in (None, '', 7, [str(WORKFLOWS)], str(ROOT / 'absent')):
            world, spy = World(self.dispatch), SpyTransport()
            result = world.execute(spy, {'execute': True, 'workflows': workflows})
            self.stopped(result, 'REFUSED', spy)
            self.assertIn('not what the workflow files prepare', result['reason'])
            self.assertEqual(world.reader.calls, [])
        world, spy = World(self.dispatch), SpyTransport()
        result = adapter.execute(self.dispatch, spy, world.reader, {'execute': True}, world.authorize())
        self.stopped(result, 'REFUSED', spy)
        # An empty name is not the directory the process happens to be in.
        with contextlib.chdir(WORKFLOWS):
            for workflows, outcome in (('', 'REFUSED'), ('.', 'REJECTED'), (Path(''), 'REJECTED')):
                world, spy = World(self.dispatch), SpyTransport(answer={'status': 422, 'body': {}})
                result = world.execute(spy, {'execute': True, 'workflows': workflows})
                self.assertEqual(result['outcome'], outcome, repr(workflows))
        # A workflow file that changed after the preparation: the run title is another one now.
        with workflows_with(BUILD, lambda text: text.replace(
                'run-name: build-scan-publish DEV', 'run-name: build-scan-publish in DEV')) as changed:
            world, spy = World(self.dispatch), SpyTransport()
            self.stopped(world.execute(spy, {'execute': True, 'workflows': changed}), 'REFUSED', spy)
            self.assertEqual(world.reader.calls, [])
        world, spy = World(self.dispatch), SpyTransport(answer={'status': 422, 'body': {}})
        result = world.execute(spy, {'execute': True, 'workflows': str(WORKFLOWS)})
        self.assertEqual(result['outcome'], 'REJECTED')

    def test_the_authorization_is_asked_again_immediately_before_the_dispatch(self):
        world, spy = World(self.dispatch), SpyTransport()
        self.stopped(world.execute(spy, authorize=world.authorize([True, False])),
                     'NOT_AUTHORIZED', spy)
        self.assertEqual(len(world.asked), 2)
        self.assertTrue(world.reader.calls)

    def test_the_caller_must_not_hold_the_group_of_the_run_it_would_wait_for(self):
        world, spy = World(self.dispatch), SpyTransport()
        context = {'execute': True, 'holding_groups': ['factory-v2-destination-DEV']}
        self.stopped(world.execute(spy, context), 'REFUSED', spy)
        self.assertEqual(world.reader.calls, [])
        context['holding_groups'] = ['another-group']
        self.assertEqual(World(self.dispatch).execute(
            SpyTransport(answer={'status': 422, 'body': {}}), context)['outcome'], 'REJECTED')

    def test_the_ref_must_point_at_the_sha_input(self):
        world, spy = World(self.dispatch, head=HEAD), SpyTransport()
        self.stopped(world.execute(spy), 'REFUSED', spy)
        for answer in ((503, {}), (200, {'commit': 'text'}), (200, {}), (404, {}), TimeoutError()):
            world = World(self.dispatch)
            world.routes[f'/repos/{R}/branches/develop'] = answer
            self.stopped(world.execute(spy), 'UNKNOWN', spy)

    def test_the_origin_build_must_be_admissible(self):
        sign = dispatch_of(step('sign-dev.yml'))
        cases = [(dict(), None), (dict(branch='v2-287/kiro-candidato-177-lote'), 'REFUSED'),
                 (dict(conclusion='failure'), 'REFUSED'), (dict(sha=HEAD), 'REFUSED'),
                 (dict(status='in_progress', conclusion=None), 'UNKNOWN')]
        for over, outcome in cases:
            world, spy = World(sign), SpyTransport(answer={'status': 422, 'body': {}})
            world.routes.update(run_routes(run(43631324998, **over), BUILD_JOBS, BUILD_ARTIFACTS))
            result = world.execute(spy)
            if outcome is None:
                self.assertEqual((result['outcome'], len(spy.dispatched)), ('REJECTED', 1))
            else:
                self.stopped(result, outcome, spy)
        world, spy = World(sign), SpyTransport()
        self.stopped(world.execute(spy), 'UNKNOWN', spy)

    def test_an_earlier_run_with_the_title_blocks_unless_the_action_names_it(self):
        world, spy = World(self.dispatch, prior=[run(43631324998)]), SpyTransport()
        result = world.execute(spy)
        self.stopped(result, 'PRIOR_RUN_EXISTS', spy)
        self.assertEqual(result['candidates'], [43631324998])
        for named in ([43631324998, 7], [7], []):
            context = {'execute': True, 'acknowledged_prior_runs': named}
            self.stopped(world.execute(spy, context), 'PRIOR_RUN_EXISTS', spy)
        context = {'execute': True, 'acknowledged_prior_runs': [43631324998]}
        rejected = SpyTransport(answer={'status': 422, 'body': {}})
        self.assertEqual(world.execute(rejected, context)['outcome'], 'REJECTED')
        self.stopped(World(self.dispatch).execute(spy, {'execute': True,
                                                        'acknowledged_prior_runs': [7]}),
                     'PRIOR_RUN_EXISTS', spy)

    def test_unreadable_earlier_runs_block(self):
        world, spy = World(self.dispatch), SpyTransport()
        world.routes[f'/repos/{R}/actions/workflows/{BUILD}/runs'] = TimeoutError()
        self.stopped(world.execute(spy), 'UNKNOWN', spy)

    def test_a_busy_or_unread_destination_blocks(self):
        for status in adapter.ACTIVE_STATUSES:
            busy = run(9, path='.github/workflows/promote-dev.yml', status=status, conclusion=None)
            world, spy = World(self.dispatch, active=[busy]), SpyTransport()
            result = world.execute(spy)
            self.stopped(result, 'DESTINATION_BUSY', spy)
            self.assertEqual(result['candidates'], [9])
        world = World(self.dispatch)
        world.routes[f'/repos/{R}/actions/runs'] = (500, {})
        self.stopped(world.execute(spy), 'DESTINATION_UNKNOWN', spy)

    def test_an_active_run_that_does_not_say_its_workflow_is_unknown_never_free(self):
        # R2 of the review: a row whose membership of the group cannot be established.
        promote = run(9, path='.github/workflows/promote-dev.yml', status='in_progress', conclusion=None)
        for change in (lambda row: row.pop('path'), lambda row: row.update(path=None),
                       lambda row: row.update(path=''), lambda row: row.update(path=7),
                       lambda row: row.update(path=['.github/workflows/promote-dev.yml'])):
            unsaid = dict(promote)
            change(unsaid)
            world, spy = World(self.dispatch, active=[unsaid]), SpyTransport()
            result = world.execute(spy)
            self.stopped(result, 'DESTINATION_UNKNOWN', spy)
            self.assertEqual(result['candidates'], [])
        # A run that says a workflow outside the group is shown to be outside it.
        outside = dict(promote, path='.github/workflows/ci.yml')
        world = World(self.dispatch, active=[outside])
        self.assertEqual(world.execute(SpyTransport(answer={'status': 422, 'body': {}}))['outcome'],
                         'REJECTED')
        # A path that carries the ref it ran at is still the workflow of the group.
        at_ref = dict(promote, path='.github/workflows/promote-dev.yml@refs/heads/develop')
        world, spy = World(self.dispatch, active=[at_ref]), SpyTransport()
        result = world.execute(spy)
        self.stopped(result, 'DESTINATION_BUSY', spy)
        self.assertEqual(result['candidates'], [9])


class ExecuteDispatchTests(unittest.TestCase):
    """After the dispatch call: at most one call, a read-back, and repetition always blocked."""

    def setUp(self):
        self.dispatch = dispatch_of(step())

    def sent(self, world, spy, context=None):
        result = world.execute(spy, context)
        self.assertEqual((result['dispatch_calls'], len(spy.dispatched), result['repetition']),
                         (1, 1, 'BLOCKED'), result)
        self.assertEqual(spy.dispatched[0], self.dispatch['request'])
        return result

    def test_dispatched_and_read_back(self):
        world = World(self.dispatch)
        spy = SpyTransport(answer={'status': 200, 'body': {'workflow_run_id': 43800000001}},
                           effect=lambda: world.new_run(43800000001))
        result = self.sent(world, spy)
        self.assertEqual((result['outcome'], result['run']['state']), ('DISPATCHED', 'IN_FLIGHT'))
        self.assertEqual(result['run']['identity'], {'repository': R, 'run_id': 43800000001, 'attempt': 1})
        self.assertEqual(result['correlation'], 'workflow_run_id of the dispatch response, read back')
        self.assertEqual(len(world.asked), 2)

    def test_the_run_of_the_response_must_be_the_one_that_was_asked_for(self):
        for over in (dict(sha=HEAD), dict(branch='main'), dict(title='another title'),
                     dict(path='.github/workflows/sign-dev.yml'), dict(event='push')):
            world = World(self.dispatch)
            spy = SpyTransport(answer={'status': 200, 'body': {'workflow_run_id': 43800000001}},
                               effect=lambda world=world, over=over: world.new_run(43800000001, **over))
            self.assertEqual(self.sent(world, spy)['outcome'], 'AMBIGUOUS', over)

    def test_a_run_of_the_response_whose_answer_mixes_origins_is_not_confirmed(self):
        world = World(self.dispatch)

        def appear():
            world.new_run(43800000001)
            world.routes[f'/repos/{R}/actions/runs/43800000001/attempts/1/jobs'] = listing(
                'jobs', [job(1, 'Build and scan the unit', sha=HEAD, status='queued', conclusion=None)])
        spy = SpyTransport(answer={'status': 200, 'body': {'workflow_run_id': 43800000001}}, effect=appear)
        result = self.sent(world, spy)
        self.assertEqual((result['outcome'], result['run']['state'], result['identity']),
                         ('AMBIGUOUS', 'REFUSED', None))
        self.assertIn('job 1 is of another origin', result['reason'])

    def test_a_response_that_names_an_earlier_run_is_ambiguous(self):
        world = World(self.dispatch, prior=[run(43631324998)])
        spy = SpyTransport(answer={'status': 200, 'body': {'workflow_run_id': 43631324998}})
        context = {'execute': True, 'acknowledged_prior_runs': [43631324998]}
        self.assertEqual(self.sent(world, spy, context)['outcome'], 'AMBIGUOUS')

    def test_a_run_id_that_cannot_be_read_back_yet(self):
        world = World(self.dispatch)
        spy = SpyTransport(answer={'status': 200, 'body': {'workflow_run_id': 43800000001}})
        result = self.sent(world, spy)
        self.assertEqual((result['outcome'], result['run']['state']), ('DISPATCHED_UNREAD', 'UNKNOWN'))

    def test_a_rejected_request(self):
        for status in (401, 403, 404, 422):
            world = World(self.dispatch)
            result = self.sent(world, SpyTransport(answer={'status': status, 'body': {'message': 'x'}}))
            self.assertEqual((result['outcome'], result['run']), ('REJECTED', None), status)

    def test_no_answer_is_reconciled_by_listing_and_never_sent_again(self):
        silent = [TimeoutError('no answer'), ConnectionError('reset'), {'status': 500, 'body': None},
                  {'status': 200, 'body': {}}, {'status': 200, 'body': {'workflow_run_id': True}},
                  {'status': 204, 'body': None}, None, 'ok']
        for answer in silent:
            world = World(self.dispatch)
            spy = SpyTransport(answer=answer, effect=lambda world=world: world.new_run(43800000002))
            result = self.sent(world, spy)
            self.assertEqual((result['outcome'], result['candidates']),
                             ('RECONCILED_BY_LISTING', [43800000002]), answer)
            self.assertIn('does not show that the run is of this dispatch', result['correlation'])
            self.assertEqual(result['run']['identity']['run_id'], 43800000002)

    def test_no_answer_and_no_new_run_does_not_show_that_none_started(self):
        world = World(self.dispatch)
        result = self.sent(world, SpyTransport(answer=TimeoutError()))
        self.assertEqual((result['outcome'], result['candidates'], result['run']),
                         ('AMBIGUOUS', [], None))
        self.assertIn('does not show that none started', result['reason'])

    def test_no_answer_and_more_than_one_new_run(self):
        world = World(self.dispatch)

        def two():
            world.new_run(43800000003)
            world.new_run(43800000004)
        result = self.sent(world, SpyTransport(answer=TimeoutError(), effect=two))
        self.assertEqual((result['outcome'], result['candidates']),
                         ('AMBIGUOUS', [43800000003, 43800000004]))

    def test_no_answer_and_an_unreadable_listing_afterwards(self):
        world = World(self.dispatch)

        def break_listing():
            world.routes[f'/repos/{R}/actions/workflows/{BUILD}/runs'] = (502, {})
        result = self.sent(world, SpyTransport(answer=TimeoutError(), effect=break_listing))
        self.assertEqual(result['outcome'], 'AMBIGUOUS')
        self.assertIn('were not read afterwards', result['reason'])
        self.assertEqual((result['candidates'], result['run']), ([], None))

    def test_a_dispatch_without_an_answer_is_not_followed_by_a_second_one(self):
        world = World(self.dispatch)
        spy = SpyTransport(answer=[TimeoutError('no answer'),
                                   {'status': 200, 'body': {'workflow_run_id': 43800000009}}])
        result = world.execute(spy)
        self.assertEqual(len(spy.dispatched), 1)
        self.assertEqual((result['outcome'], result['dispatch_calls'], result['repetition']),
                         ('AMBIGUOUS', 1, 'BLOCKED'))

    def test_a_new_run_of_another_commit_is_not_taken_as_this_dispatch(self):
        world = World(self.dispatch)
        spy = SpyTransport(answer=TimeoutError(),
                           effect=lambda: world.new_run(43800000005, sha=HEAD))
        self.assertEqual(self.sent(world, spy)['candidates'], [])

    def test_a_later_read_failure_never_sends_the_promotion_again(self):
        promote = dispatch_of(step('promote-dev.yml'))
        world = World(promote)
        world.routes.update(run_routes(run(43631324998), BUILD_JOBS, BUILD_ARTIFACTS))
        spy = SpyTransport(answer={'status': 200, 'body': {'workflow_run_id': 43800000006}},
                           effect=lambda: world.new_run(43800000006))
        self.assertEqual(world.execute(spy)['outcome'], 'DISPATCHED')
        world.runs[-1].update(status='completed', conclusion='failure')
        # With the journal of the attempt, the key is not sent again, whatever is read.
        again = world.execute(spy)
        self.assertEqual((again['outcome'], again['dispatch_calls'], len(spy.dispatched)),
                         ('PRIOR_ATTEMPT_EXISTS', 0, 1))
        # Without it (another machine), the run that exists is what stops the second dispatch.
        again = world.execute(spy, journal=MemoryJournal())
        self.assertEqual((again['outcome'], again['dispatch_calls'], len(spy.dispatched)),
                         ('PRIOR_RUN_EXISTS', 0, 1))
        world.routes[f'/repos/{R}/actions/workflows/promote-dev.yml/runs'] = TimeoutError()
        unread = world.execute(spy, journal=MemoryJournal())
        self.assertEqual((unread['outcome'], len(spy.dispatched)), ('UNKNOWN', 1))


class FollowTests(unittest.TestCase):
    def test_follow_reads_until_the_run_completes_and_no_longer(self):
        states = iter([('queued', None), ('in_progress', None), ('completed', 'success'),
                       ('completed', 'failure')])
        waits = []

        def attempt(query):
            status, conclusion = next(states)
            return 200, run(43631324998, status=status, conclusion=conclusion)
        routes = run_routes(run(43631324998), BUILD_JOBS, BUILD_ARTIFACTS)
        routes[f'/repos/{R}/actions/runs/43631324998/attempts/1'] = attempt
        observed = adapter.follow(FakeReader(routes), R, 43631324998, 1, None, 10,
                                  lambda: waits.append(1))
        self.assertEqual((observed['state'], observed['conclusion'], len(waits)),
                         ('COMPLETED', 'success', 2))

    def test_follow_stops_at_its_bound_and_says_in_flight(self):
        waits = []
        routes = run_routes(run(43631324998, status='in_progress', conclusion=None), [], [])
        for polls, expected in ((3, 2), (1, 0), (0, 0)):
            del waits[:]
            reader = FakeReader(routes)
            observed = adapter.follow(reader, R, 43631324998, 1, None, polls, lambda: waits.append(1))
            self.assertEqual((observed['state'], len(waits)), ('IN_FLIGHT', expected), polls)


# ---------------------------------------------------------------------------------------------
# The real client, the attempt journal, the Owner's decision record and the real command line.
# The connection is a fake: no test of this file opens one.
# ---------------------------------------------------------------------------------------------

DECISION = 6903999001
TOKEN = 'synthetic-token-of-the-tests'
API = 'https://api.github.com'


class FakeResponse:
    """What an opener returns for a 2xx answer: a status, the headers and the bytes."""

    def __init__(self, status, headers, raw):
        self.status, self.headers, self._raw = status, headers, raw

    def __enter__(self):
        return self

    def __exit__(self, *_arguments):
        return False

    def read(self, amount=-1):
        return self._raw if amount < 0 else self._raw[:amount]


class FakeHttp:
    """Stands for the connection: a GET is answered from the routes of a FakeReader, a POST from
    `post`. Every request is recorded as it would leave, and no connection is opened. As the
    real opener does, an answer with an error status is raised as an HTTPError."""

    def __init__(self, routes=None, post=None, version='2022-11-28'):
        self.routes, self.post, self.version = routes if routes is not None else {}, post, version
        self.commands = []

    def __call__(self, request, timeout=None):
        address = urlsplit(request.full_url)
        assert f'{address.scheme}://{address.netloc}' == API, request.full_url
        method, path = request.get_method(), address.path
        fields = {name: int(value) if value.isdigit() else value for name, value in parse_qsl(address.query)}
        self.commands.append({'method': method, 'path': path, 'fields': fields, 'input': request.data,
                              'timeout': timeout, 'headers': dict(request.header_items())})
        route = self.routes.get(path, (404, {'message': 'Not Found'})) if method == 'GET' else self.post
        if route is None:
            route = (405, {'message': 'this fake expected no request that is not a GET'})
        if isinstance(route, Exception):
            raise route
        if callable(route):
            route = route(fields if method == 'GET' else json.loads(request.data))
        status, body = route[0], route[1]
        headers = Message()
        headers['Content-Type'] = 'application/json; charset=utf-8'
        if (route[2] if len(route) > 2 else self.version) is not None:
            headers['X-GitHub-Api-Version-Selected'] = route[2] if len(route) > 2 else self.version
        for name, value in (route[3] if len(route) > 3 else {}).items():
            headers[name] = value
        raw = body if isinstance(body, bytes) else b'' if body is None else json.dumps(body).encode('utf-8')
        if status >= 300:
            raise HTTPError(request.full_url, status, 'X', headers, io.BytesIO(raw))
        return FakeResponse(status, headers, raw)

    def methods(self):
        return [command['method'] for command in self.commands]


def credential():
    return TOKEN


def decision_text(key, decisao='aceite', fields=None, prose='Registro:\n- janela e escopo como decididos.\n'):
    """The body of an OWNER_DECISION record in the grammar of the project, authorizing `key`."""
    lines = ['- decisao: ' + decisao, '- registrado_por: Kiro Worker',
             '- referencia: decisão do Owner citada por referência', '- dispatch_autorizado: ' + key]
    lines = lines if fields is None else fields
    return ('<!-- factory-distroless:v1 msg=OWNER_DECISION task=KI-21 sha=' + SOURCE + ' -->\n'
            '## HANDOFF — OWNER_DECISION\n\n' + '\n'.join(lines) + '\n\n' + prose)


def decision(key, **over):
    """The fields of a real OWNER_DECISION comment the authorizer reads, authorizing `key`."""
    body = decision_text(key)
    return dict({'id': DECISION, 'body': body, 'author_association': 'MEMBER',
                 'issue_url': f'https://api.github.com/repos/{R}/issues/187',
                 'created_at': '2026-11-14T19:00:00Z', 'updated_at': '2026-11-14T19:00:00Z'}, **over)


class RealReaderTests(unittest.TestCase):
    """HttpReader: one request per GET, the REST version confirmed, and no way to write."""

    def test_a_get_is_one_request_with_the_version_the_query_and_no_body(self):
        http = FakeHttp({f'/repos/{R}/branches/develop': (200, {'commit': {'sha': SOURCE}})})
        reader = adapter.HttpReader(http, credential, timeout=17)
        self.assertEqual(reader.get(f'/repos/{R}/branches/develop', {'per_page': 100, 'page': 1}),
                         (200, {'commit': {'sha': SOURCE}}))
        self.assertEqual(len(http.commands), 1)
        command = http.commands[0]
        self.assertEqual((command['method'], command['path'], command['fields'], command['input'],
                          command['timeout']),
                         ('GET', f'/repos/{R}/branches/develop', {'page': 1, 'per_page': 100}, None, 17))
        self.assertEqual(command['headers'], {
            'Authorization': 'Bearer ' + TOKEN, 'Accept': 'application/vnd.github+json',
            'X-github-api-version': '2022-11-28', 'User-agent': 'factory-cycle-actions-adapter'})
        self.assertEqual(reader.calls, [{'path': f'/repos/{R}/branches/develop', 'status': 200,
                                         'query': {'per_page': 100, 'page': 1}, 'api_version': '2022-11-28'}])

    def test_an_error_answer_keeps_its_status_and_is_never_a_success(self):
        http = FakeHttp({'/x': (503, {'message': 'unavailable'}), '/moved': (302, None),
                         '/limit': (403, {'message': 'API rate limit exceeded'}, '2022-11-28',
                                    {'X-RateLimit-Remaining': '0', 'Retry-After': '60'}),
                         '/secondary': (429, {'message': 'You have exceeded a secondary rate limit'})})
        reader = adapter.HttpReader(http, credential)
        self.assertEqual(reader.get('/absent', {}), (404, {'message': 'Not Found'}))
        self.assertEqual(adapter._get(reader, '/absent'), ('NOT_FOUND', None))
        for path, status in (('/x', 503), ('/moved', 302), ('/limit', 403), ('/secondary', 429)):
            self.assertEqual(reader.get(path, {})[0], status)
            self.assertEqual(adapter._get(reader, path), ('UNREADABLE', f'status {status}'))

    def test_a_read_that_fails_or_meets_a_rate_limit_is_unknown_never_free_or_success(self):
        dispatch = dispatch_of(step('sign-dev.yml'))
        limited = (403, {'message': 'API rate limit exceeded'}, '2022-11-28', {'X-RateLimit-Remaining': '0'})
        for answer in (limited, (429, {}), (500, {}), TimeoutError(), URLError('unreachable')):
            routes = dict(run_routes(run(43631324998), BUILD_JOBS, BUILD_ARTIFACTS))
            routes[f'/repos/{R}/actions/runs/43631324998/attempts/1/jobs'] = answer
            reader = adapter.HttpReader(FakeHttp(routes), credential)
            observed = adapter.observe_run(reader, R, 43631324998, 1)
            self.assertEqual((observed['state'], observed['conclusion']), ('UNKNOWN', None), answer)
            self.assertEqual(adapter.classify(observed, [PUBLISH_JOB])['outcome'], 'UNKNOWN')
            world = World(dispatch)
            world.routes[f'/repos/{R}/actions/runs'] = answer
            reader = adapter.HttpReader(FakeHttp(world.routes), credential)
            state = adapter.destination_state(reader, R, dispatch['exclusion'])
            self.assertEqual((state['state'], state['active']), ('UNKNOWN', []), answer)
            world.routes[f'/repos/{R}/actions/workflows/sign-dev.yml/runs'] = answer
            self.assertEqual(adapter.runs_like(reader, dispatch)[0], 'UNKNOWN')
            world.routes[f'/repos/{R}/branches/develop'] = answer
            self.assertIsNone(adapter._ref_head(reader, R, 'develop'))

    def test_an_answer_of_another_rest_version_is_not_read(self):
        for version in ('2026-03-10', None, ''):
            http = FakeHttp({'/x': (200, {'ok': True})}, version=version)
            reader = adapter.HttpReader(http, credential)
            with self.assertRaises(adapter.ClientError):
                reader.get('/x', {})
            self.assertEqual(adapter._get(reader, '/x'), ('UNREADABLE', 'ClientError'))
            self.assertEqual(reader.calls[0]['api_version'], version)

    def test_a_failed_connection_a_broken_body_and_a_large_answer_are_unreadable(self):
        for answer in (TimeoutError('timed out'), URLError('unreachable'), ConnectionResetError(),
                       OSError('no route'), (200, b'x' * (adapter.MAX_BODY + 1))):
            reader = adapter.HttpReader(FakeHttp({'/x': answer}), credential)
            self.assertEqual(adapter._get(reader, '/x')[0], 'UNREADABLE', answer)
        self.assertEqual(adapter.HttpReader(FakeHttp({'/x': (200, b'{not json')}), credential).get('/x', {}),
                         (200, None))
        reader = adapter.HttpReader(FakeHttp({'/x': (200, b'x' * adapter.MAX_BODY)}), credential)
        self.assertEqual(adapter._get(reader, '/x'), ('UNREADABLE', 'status 200'))
        large = adapter.HttpReader(FakeHttp({'/x': (200, b'x' * (adapter.MAX_BODY + 1))}), credential)
        raised = None
        try:
            large.get('/x', {})
        except Exception as error:
            raised = type(error)
        self.assertIs(raised, adapter.ClientError)

    def test_the_reader_reads_what_the_fake_reader_reads_and_only_with_get(self):
        routes = run_routes(run(43631324998), BUILD_JOBS, BUILD_ARTIFACTS)
        http = FakeHttp(routes)
        through_http = adapter.observe_run(adapter.HttpReader(http, credential), R, 43631324998, 1)
        self.assertEqual(through_http, adapter.observe_run(FakeReader(routes), R, 43631324998, 1))
        self.assertEqual(through_http['state'], 'COMPLETED')
        self.assertEqual(set(http.methods()), {'GET'})
        self.assertTrue(all(command['input'] is None for command in http.commands))
        written = [name for name in vars(adapter.HttpReader) if not name.startswith('_')]
        self.assertEqual(written, ['get'])

    def test_no_redirect_is_followed(self):
        handler = adapter._NoRedirect()
        request = Request(API + '/x', headers={'Authorization': 'Bearer ' + TOKEN})
        self.assertIsNone(handler.redirect_request(request, None, 302, 'Found', {},
                                                   'https://example.invalid/'))

    def test_the_credential_is_read_when_a_request_leaves_and_is_written_nowhere(self):
        http = FakeHttp({'/x': (200, {'ok': True})})
        asked = []

        def late():
            asked.append(len(http.commands))
            return TOKEN
        reader = adapter.HttpReader(http, late)
        self.assertEqual(asked, [])                     # not when the reader is built
        reader.get('/x', {})
        reader.get('/x', {})
        self.assertEqual(asked, [0, 1])                 # once per request, before it leaves
        self.assertNotIn(TOKEN, repr(vars(reader)))
        with mock.patch.dict(os.environ, {'GITHUB_TOKEN': 'from-github-token', 'GH_TOKEN': 'from-gh-token'}):
            adapter.HttpReader(http).get('/x', {})
            self.assertEqual(http.commands[-1]['headers']['Authorization'], 'Bearer from-github-token')
        with mock.patch.dict(os.environ, {'GITHUB_TOKEN': '', 'GH_TOKEN': 'from-gh-token'}):
            adapter.HttpReader(http).get('/x', {})
            self.assertEqual(http.commands[-1]['headers']['Authorization'], 'Bearer from-gh-token')
        with mock.patch.dict(os.environ, clear=True):
            sent = len(http.commands)
            with self.assertRaises(adapter.ClientError):
                adapter.HttpReader(http).get('/x', {})
            self.assertEqual(adapter._get(adapter.HttpReader(http), '/x'), ('UNREADABLE', 'ClientError'))
            self.assertEqual(len(http.commands), sent)   # without a credential nothing leaves

    def test_nothing_is_opened_at_import_or_when_the_real_classes_are_built(self):
        forbidden = AssertionError('a connection or a process was started')
        with mock.patch.object(socket, 'socket', side_effect=forbidden), \
                mock.patch.object(socket, 'create_connection', side_effect=forbidden), \
                mock.patch.object(subprocess, 'Popen', side_effect=forbidden), \
                mock.patch.dict(os.environ, clear=True):
            again = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(again)
            again.HttpReader()
            again.HttpTransport().prepare(dispatch_of(step())['request'])
            again.FileJournal('/nonexistent')
        http = FakeHttp()
        adapter.HttpReader(http, credential), adapter.HttpTransport(http, credential)
        adapter.DecisionRecord(adapter.HttpReader(http, credential), R, 1)
        self.assertEqual(http.commands, [])


class RealTransportTests(unittest.TestCase):
    """HttpTransport: it sends exactly what `prepare` shows, once, and nothing but a dispatch."""

    def setUp(self):
        self.request = dispatch_of(step())['request']

    def test_what_is_sent_is_what_prepare_shows(self):
        http = FakeHttp(post=(200, {'workflow_run_id': 43800000001}))
        transport = adapter.HttpTransport(http, credential, timeout=23)
        shown = transport.prepare(self.request)
        self.assertEqual(shown, adapter.DryRunTransport().prepare(self.request))
        self.assertEqual(shown, dispatch_of(step())['would_send'])
        answer = transport.dispatch(self.request)
        self.assertEqual(answer, {'status': 200, 'body': {'workflow_run_id': 43800000001},
                                  'error': None, 'api_version': '2022-11-28'})
        self.assertEqual((len(http.commands), transport.calls), (1, 1))
        command = http.commands[0]
        self.assertEqual((command['method'], command['path'], command['fields'], command['timeout']),
                         ('POST', shown['path'], {}, 23))
        self.assertEqual(json.loads(command['input']), shown['body'])
        self.assertEqual(set(shown['body']), {'ref', 'inputs', 'return_run_details'})
        self.assertIs(shown['body']['return_run_details'], True)
        self.assertEqual(shown['body']['inputs'], self.request['body']['inputs'])
        self.assertEqual(shown['headers'], {'Accept': 'application/vnd.github+json',
                                            'X-GitHub-Api-Version': '2022-11-28'})
        self.assertEqual(command['headers'], {
            'Authorization': 'Bearer ' + TOKEN, 'Accept': 'application/vnd.github+json',
            'X-github-api-version': '2022-11-28', 'User-agent': 'factory-cycle-actions-adapter',
            'Content-type': 'application/json'})
        self.assertNotIn(TOKEN, adapter.canonical(shown) + adapter.canonical(answer))

    def test_prepare_is_deterministic_and_does_not_alias_the_request(self):
        transport = adapter.HttpTransport(FakeHttp(), credential)
        first = transport.prepare(self.request)
        first['body']['inputs']['sha'] = 'changed'
        self.assertEqual(self.request['body']['inputs']['sha'], SOURCE)
        self.assertEqual(adapter.canonical(transport.prepare(self.request)),
                         adapter.canonical(transport.prepare(copy.deepcopy(self.request))))
        self.assertNotIn('return_run_details', self.request['body'])

    def test_every_answer_comes_back_as_it_came(self):
        for status, body in ((204, None), (200, {}), (401, {'message': 'Bad credentials'}),
                             (403, {'message': 'x'}), (404, {'message': 'Not Found'}),
                             (422, {'message': 'Unexpected inputs provided'}), (500, None), (502, {}),
                             (302, None)):
            transport = adapter.HttpTransport(FakeHttp(post=(status, body)), credential)
            answer = transport.dispatch(self.request)
            self.assertEqual((answer['status'], answer['body'], answer['error']), (status, body, None))

    def test_a_timeout_or_a_failed_connection_is_no_answer_never_not_sent(self):
        for answer, error in ((TimeoutError('timed out'), 'timeout'),
                              (URLError(TimeoutError('timed out')), 'timeout'),
                              (URLError('unreachable'), 'no HTTP answer'),
                              (ConnectionResetError(), 'no HTTP answer'),
                              ((200, b'x' * (adapter.MAX_BODY + 1)), 'no HTTP answer')):
            http = FakeHttp(post=answer)
            transport = adapter.HttpTransport(http, credential)
            self.assertEqual(transport.dispatch(self.request),
                             {'status': None, 'body': None, 'error': error, 'api_version': None})
            self.assertEqual((transport.calls, len(http.commands)), (1, 1))

    def test_it_sends_the_dispatch_of_a_workflow_and_nothing_else(self):
        base = f'/repos/{R}/actions'
        others = [dict(self.request, path=f'{base}/runs/43631324998/cancel'),
                  dict(self.request, path=f'{base}/runs/43631324998/rerun'),
                  dict(self.request, path=f'{base}/runs/43631324998/approve'),
                  dict(self.request, path=f'{base}/runs/43631324998/pending_deployments'),
                  dict(self.request, path=f'{base}/workflows/promote-dev.yml/enable'),
                  dict(self.request, path=self.request['path'] + '/../../runs/1/cancel'),
                  dict(self.request, path=self.request['path'] + '?x=1'),
                  dict(self.request, path=f'/repos/{R}/issues/187/comments'),
                  dict(self.request, method='DELETE'), dict(self.request, method='PUT'),
                  dict(self.request, method='GET'),
                  dict(self.request, body=dict(self.request['body'], permissions='write-all'))]
        for other in others:
            http = FakeHttp(post=(200, {}))
            transport = adapter.HttpTransport(http, credential)
            with self.assertRaises(adapter.DispatchRefused):
                transport.dispatch(other)
            self.assertEqual((http.commands, transport.calls), ([], 0), other['path'])

    def test_the_real_transport_is_not_reached_without_the_option_and_the_authorizer(self):
        dispatch = dispatch_of(step())
        asked = {'execute': True, 'workflows': WORKFLOWS}
        cases = [(None, lambda d: {'authorized': True, 'key': d['key']}),
                 (dict(asked, execute=False), lambda d: {'authorized': True, 'key': d['key']}),
                 ({'workflows': WORKFLOWS}, lambda d: {'authorized': True, 'key': d['key']}),
                 (asked, None), (asked, lambda d: {'authorized': False, 'key': d['key']}),
                 (asked, lambda d: True)]
        for context, authorize in cases:
            world = World(dispatch)
            http = FakeHttp(world.routes, post=(200, {'workflow_run_id': 43800000001}))
            transport = adapter.HttpTransport(http, credential)
            result = adapter.execute(dispatch, transport, adapter.HttpReader(http, credential), context,
                                     authorize, world.journal, lambda: NOW)
            self.assertIn(result['outcome'], ('DRY_RUN', 'NOT_AUTHORIZED'))
            self.assertEqual((transport.calls, http.commands, world.journal.records), (0, [], {}))


class DispatchAnswerTests(unittest.TestCase):
    """Which run is the run of a dispatch: every identifier the API gives, never the title alone."""

    def setUp(self):
        self.dispatch = dispatch_of(step())
        self.ok = {'status': 200, 'body': {'workflow_run_id': 43800000001}}

    def world_with_run(self, answer, run_id=43800000001, **over):
        world = World(self.dispatch)
        return world, SpyTransport(answer=answer, effect=lambda: world.new_run(run_id, **over))

    def test_the_result_carries_the_identity_the_core_reads_and_the_answer(self):
        world, spy = self.world_with_run(dict(self.ok, api_version='2022-11-28', error=None))
        result = world.execute(spy)
        self.assertEqual(result['outcome'], 'DISPATCHED')
        self.assertEqual(result['identity'], {'workflow': BUILD, 'run_id': 43800000001, 'attempt': 1,
                                              'workflow_sha': SOURCE, 'source_sha': SOURCE})
        self.assertEqual(result['response'], {'status': 200, 'run_id': 43800000001, 'error': None,
                                              'api_version': '2022-11-28'})
        self.assertEqual((result['window'], result['actor'], result['journal']),
                         ({'not_before': NOW, 'not_after': NOW}, 'operator', 'RECORDED'))
        sign = dispatch_of(step('sign-dev.yml'))
        self.assertEqual(
            adapter.result_identity(sign, {'state': 'IN_FLIGHT', 'run': run(7, sha=HEAD, attempt=2)}),
            {'workflow': 'sign-dev.yml', 'run_id': 7, 'attempt': 2, 'workflow_sha': HEAD,
             'source_sha': SOURCE})
        for observation in (None, {'state': 'REFUSED', 'run': run(7)}, {'state': 'UNKNOWN', 'run': None}):
            self.assertIsNone(adapter.result_identity(sign, observation))

    def test_204_is_an_accepted_dispatch_without_a_run_id(self):
        world, spy = self.world_with_run({'status': 204, 'body': None})
        result = world.execute(spy)
        self.assertEqual((result['outcome'], result['candidates'], result['repetition']),
                         ('RECONCILED_BY_LISTING', [43800000001], 'BLOCKED'))
        self.assertIn('accepted without run details', result['reason'])
        self.assertEqual(result['identity']['run_id'], 43800000001)
        world = World(self.dispatch)
        result = world.execute(SpyTransport(answer={'status': 204, 'body': None}))
        self.assertEqual((result['outcome'], result['identity']), ('AMBIGUOUS', None))
        self.assertIn('accepted without run details', result['reason'])
        for status in (500, 502, None):
            result = World(self.dispatch).execute(SpyTransport(answer={'status': status, 'body': None}))
            self.assertIn('no usable answer', result['reason'])

    def test_the_addresses_of_the_response_must_name_the_run_of_the_response(self):
        good = {'run_url': f'https://api.github.com/repos/{R}/actions/runs/43800000001',
                'html_url': f'https://github.com/{R}/actions/runs/43800000001'}
        world, spy = self.world_with_run({'status': 200, 'body': dict(good, workflow_run_id=43800000001)})
        self.assertEqual(world.execute(spy)['outcome'], 'DISPATCHED')
        for name, address in (('run_url', good['run_url'][:-1] + '2'), ('html_url', good['html_url'] + '0'),
                              ('run_url', good['run_url'].replace(R, 'another/repository')),
                              ('html_url', None), ('run_url', 43800000001)):
            body = dict(good, workflow_run_id=43800000001, **{name: address})
            world, spy = self.world_with_run({'status': 200, 'body': body})
            result = world.execute(spy)
            self.assertEqual((result['outcome'], result['run']), ('AMBIGUOUS', None), (name, address))
            self.assertIn('address of another run', result['reason'])

    def test_a_run_id_that_is_not_a_positive_integer_is_not_a_run_id(self):
        for value in (0, -5, '43800000001', 43800000001.0, None, [43800000001]):
            world = World(self.dispatch)
            result = world.execute(SpyTransport(answer={'status': 200, 'body': {'workflow_run_id': value}}))
            self.assertEqual((result['outcome'], result['response']['run_id']), ('AMBIGUOUS', None), value)

    def test_a_run_outside_the_window_of_the_call_is_not_this_dispatch(self):
        def stamp(seconds):
            return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(NOW + seconds))
        skew = 300   # five minutes: the tolerance the adapter states, pinned here
        self.assertEqual(adapter.CLOCK_SKEW, skew)
        for created, inside in ((stamp(-skew), True), (stamp(skew), True), (stamp(-skew - 1), False),
                                (stamp(skew + 1), False), ('2026-11-14T18:00:00Z', False),
                                ('not a date', False), ('2026-11-14 19:17:57', False)):
            world, spy = self.world_with_run(self.ok, created=created)
            result = world.execute(spy)
            self.assertEqual(result['outcome'], 'DISPATCHED' if inside else 'AMBIGUOUS', created)
            if not inside:
                self.assertIn('not created in the window', result['reason'])
            world, spy = self.world_with_run(TimeoutError(), created=created)
            self.assertEqual(world.execute(spy)['candidates'], [43800000001] if inside else [], created)

    def test_the_window_is_the_one_of_the_call_from_before_it_to_after_it(self):
        ticks = iter([NOW - 4000, NOW - 5])   # a call that took long: started early, ended now
        world, spy = self.world_with_run(self.ok)
        result = world.execute(spy, clock=lambda: next(ticks))
        self.assertEqual((result['outcome'], result['window']),
                         ('DISPATCHED', {'not_before': NOW - 4000, 'not_after': NOW - 5}))
        ticks = iter([NOW - 4000, NOW - 3000])  # the call ended long before the run was created
        world, spy = self.world_with_run(self.ok)
        self.assertEqual(world.execute(spy, clock=lambda: next(ticks))['outcome'], 'AMBIGUOUS')

    def test_a_run_of_another_actor_is_not_this_dispatch(self):
        world, spy = self.world_with_run(self.ok, actor='someone-else')
        result = world.execute(spy)
        self.assertEqual((result['outcome'], result['identity']), ('AMBIGUOUS', None))
        self.assertEqual(result['run']['state'], 'IN_FLIGHT')   # it was read; it is not confirmed
        self.assertIn('another actor', result['reason'])
        world, spy = self.world_with_run(TimeoutError(), actor='someone-else')
        self.assertEqual(world.execute(spy)['candidates'], [])

    def test_a_credential_that_cannot_name_itself_leaves_the_actor_out_and_says_so(self):
        for answer in ((403, {'message': 'Resource not accessible by integration'}), (200, {'login': 7}),
                       TimeoutError()):
            world, spy = self.world_with_run(self.ok, actor='github-actions[bot]')
            world.routes['/user'] = answer
            result = world.execute(spy)
            self.assertEqual((result['outcome'], result['actor']), ('DISPATCHED', 'NOT_COMPARED'))
            self.assertIsNone(world.journal.read(self.dispatch['key'])[0]['actor'])

    def test_the_title_alone_never_makes_a_run_the_run_of_the_dispatch(self):
        others = (dict(sha=HEAD), dict(branch='main'), dict(event='push'), dict(event='schedule'),
                  dict(path='.github/workflows/sign-dev.yml'), dict(actor='someone-else'),
                  dict(created='2026-11-14T10:00:00Z'), dict(title=BUILD_TITLE + ' again'))
        for over in others:
            world, spy = self.world_with_run({'status': 204, 'body': None}, **over)
            result = world.execute(spy)
            self.assertEqual((result['outcome'], result['candidates'], result['identity']),
                             ('AMBIGUOUS', [], None), over)
            self.assertEqual((result['dispatch_calls'], result['repetition']), (1, 'BLOCKED'))

    def test_a_run_that_existed_before_is_never_a_candidate(self):
        world = World(self.dispatch, prior=[run(43631324998, sha=SOURCE)])
        context = {'execute': True, 'acknowledged_prior_runs': [43631324998]}
        result = world.execute(SpyTransport(answer=TimeoutError()), context)
        self.assertEqual((result['outcome'], result['candidates']), ('AMBIGUOUS', []))

    def test_the_listing_is_read_again_up_to_the_polls_and_no_further(self):
        def later(world, after):
            def wait():
                world.waits.append(1)
                if len(world.waits) == after:
                    world.new_run(43800000001)
            return wait
        world = World(self.dispatch)
        result = world.execute(SpyTransport(answer=TimeoutError()), {'execute': True, 'polls': 4},
                               wait=later(world, 2))
        self.assertEqual((result['outcome'], len(world.waits)), ('RECONCILED_BY_LISTING', 2))
        world = World(self.dispatch)
        result = world.execute(SpyTransport(answer=TimeoutError()), {'execute': True, 'polls': 2},
                               wait=later(world, 2))
        self.assertEqual((result['outcome'], len(world.waits)), ('AMBIGUOUS', 1))
        for polls in (None, 0, -1, True, '5', 61, 1.5):
            world = World(self.dispatch)
            context = {'execute': True} if polls is None else {'execute': True, 'polls': polls}
            result = world.execute(SpyTransport(answer=TimeoutError()), context, wait=later(world, 1))
            self.assertEqual((result['outcome'], world.waits), ('AMBIGUOUS', []), polls)

    def test_a_run_id_is_read_back_again_up_to_the_polls(self):
        world = World(self.dispatch)

        def wait():
            world.waits.append(1)
            world.new_run(43800000001)
        result = world.execute(SpyTransport(answer=self.ok), {'execute': True, 'polls': 3}, wait=wait)
        self.assertEqual((result['outcome'], len(world.waits)), ('DISPATCHED', 1))
        world = World(self.dispatch)
        result = world.execute(SpyTransport(answer=self.ok), {'execute': True, 'polls': 3})
        self.assertEqual((result['outcome'], len(world.waits)), ('DISPATCHED_UNREAD', 2))

    def test_a_title_that_is_not_rendered_yet_is_read_again_up_to_the_polls_and_never_accepted(self):
        """#239, first real proof: the run of the response was read with a title that was not the rendered one."""
        shown = 'Build, scan and publish DEV (manual dispatch)'
        expected = self.dispatch['correlation']['expected_display_title']
        world = World(self.dispatch)
        body = world.new_run(43800000001, status='in_progress', conclusion=None, title=shown)

        def render():
            world.waits.append(1)
            body['display_title'] = expected
        result = world.execute(SpyTransport(answer=self.ok), {'execute': True, 'polls': 3}, wait=render)
        self.assertEqual((result['outcome'], len(world.waits)), ('DISPATCHED', 1))
        # a title that stays another one is AMBIGUOUS when the polls are used, and says both titles
        world = World(self.dispatch)
        world.new_run(43800000001, status='in_progress', conclusion=None, title=shown)
        result = world.execute(SpyTransport(answer=self.ok), {'execute': True, 'polls': 3})
        self.assertEqual((result['outcome'], len(world.waits), result['identity']), ('AMBIGUOUS', 2, None))
        self.assertIn(repr(shown), result['reason'])
        self.assertIn(repr(expected), result['reason'])
        # one poll: no second read, as before
        world = World(self.dispatch)
        world.new_run(43800000001, status='in_progress', conclusion=None, title=shown)
        result = world.execute(SpyTransport(answer=self.ok), {'execute': True})
        self.assertEqual((result['outcome'], len(world.waits)), ('AMBIGUOUS', 0))

    def test_only_a_title_is_waited_for_any_other_identifier_that_differs_is_refused_at_once(self):
        shown = 'Build, scan and publish DEV (manual dispatch)'
        for over in (dict(sha=HEAD), dict(branch='main'), dict(event='push'),
                     dict(path='.github/workflows/sign-dev.yml')):
            world = World(self.dispatch)
            world.new_run(43800000001, status='in_progress', conclusion=None, title=shown, **over)
            result = world.execute(SpyTransport(answer=self.ok), {'execute': True, 'polls': 5})
            self.assertEqual((result['outcome'], len(world.waits)), ('AMBIGUOUS', 0), over)


class JournalTests(unittest.TestCase):
    """The attempt is recorded before it is sent, and a recorded attempt is never sent again."""

    def setUp(self):
        self.dispatch = dispatch_of(step())
        self.key = self.dispatch['key']

    def test_without_a_journal_nothing_is_read_and_nothing_is_sent(self):
        world, spy = World(self.dispatch), SpyTransport()
        result = adapter.execute(self.dispatch, spy, world.reader,
                                 {'execute': True, 'workflows': WORKFLOWS}, world.authorize())
        self.assertEqual((result['outcome'], result['dispatch_calls'], result['repetition']),
                         ('REFUSED', 0, 'ALLOWED'))
        self.assertIn('no journal', result['reason'])
        self.assertEqual((spy.dispatched, world.reader.calls, world.asked), ([], [], []))

    def test_the_attempt_is_recorded_before_the_request_leaves(self):
        world, seen = World(self.dispatch), []
        spy = SpyTransport(answer={'status': 200, 'body': {'workflow_run_id': 43800000001}},
                           effect=lambda: (seen.append(world.journal.read(self.key)),
                                           world.new_run(43800000001)))
        self.assertEqual(world.execute(spy)['outcome'], 'DISPATCHED')
        self.assertEqual(seen, [({'key': self.key, 'known': [], 'actor': 'operator',
                                  'not_before': NOW, 'not_after': None}, None)])
        attempt, result = world.journal.read(self.key)
        self.assertEqual(attempt['not_after'], None)
        self.assertEqual(result, {'key': self.key, 'outcome': 'DISPATCHED', 'reason': None,
                                  'candidates': [], 'window': {'not_before': NOW, 'not_after': NOW},
                                  'response': {'status': 200, 'run_id': 43800000001, 'error': None,
                                               'api_version': None}})

    def test_a_guard_that_stops_the_dispatch_records_no_attempt(self):
        world = World(self.dispatch, head=HEAD)
        world.execute(SpyTransport())
        world = World(self.dispatch)
        world.execute(SpyTransport(), authorize=world.authorize([True, False]))
        self.assertEqual(world.journal.records, {})

    def test_an_ambiguous_result_blocks_the_repetition_of_the_key(self):
        world, spy = World(self.dispatch), SpyTransport(answer=TimeoutError())
        self.assertEqual(world.execute(spy)['outcome'], 'AMBIGUOUS')
        reads, asked = len(world.reader.calls), len(world.asked)
        for _ in range(2):
            again = world.execute(spy)
            self.assertEqual((again['outcome'], again['dispatch_calls'], again['repetition']),
                             ('PRIOR_ATTEMPT_EXISTS', 0, 'BLOCKED'))
            self.assertIn('reconcile it, do not resend', again['reason'])
        self.assertEqual((len(spy.dispatched), len(world.reader.calls)), (1, reads))
        self.assertEqual(len(world.asked), asked + 2)   # still asked first: no leak without authorization

    def test_a_rejected_request_is_a_recorded_attempt_too(self):
        world, spy = World(self.dispatch), SpyTransport(answer={'status': 422, 'body': {}})
        self.assertEqual(world.execute(spy)['outcome'], 'REJECTED')
        self.assertEqual(world.execute(spy)['outcome'], 'PRIOR_ATTEMPT_EXISTS')
        self.assertEqual(len(spy.dispatched), 1)

    def test_a_journal_that_fails_never_lets_a_dispatch_through(self):
        class Broken(MemoryJournal):
            def __init__(self, fail):
                super().__init__()
                self.fail = fail

            def read(self, key):
                if self.fail == 'read':
                    raise OSError('unreadable')
                return super().read(key)

            def begin(self, key, record):
                if self.fail == 'begin':
                    raise OSError('read-only')
                return {'taken': False, 'none': None, 'truthy': 1}.get(self.fail, super().begin(key, record))

            def finish(self, key, result):
                if self.fail == 'finish':
                    raise OSError('full')
                super().finish(key, result)

        for fail, outcome, repetition in (('read', 'PRIOR_ATTEMPT_EXISTS', 'BLOCKED'),
                                          ('begin', 'REFUSED', 'ALLOWED'),
                                          ('taken', 'PRIOR_ATTEMPT_EXISTS', 'BLOCKED'),
                                          ('none', 'PRIOR_ATTEMPT_EXISTS', 'BLOCKED'),
                                          ('truthy', 'PRIOR_ATTEMPT_EXISTS', 'BLOCKED')):
            world, spy = World(self.dispatch), SpyTransport()
            result = world.execute(spy, journal=Broken(fail))
            self.assertEqual((result['outcome'], result['repetition'], result['dispatch_calls']),
                             (outcome, repetition, 0), fail)
            self.assertEqual(spy.dispatched, [])
        world = World(self.dispatch)
        spy = SpyTransport(answer={'status': 200, 'body': {'workflow_run_id': 43800000001}},
                           effect=lambda: world.new_run(43800000001))
        result = world.execute(spy, journal=Broken('finish'))
        self.assertEqual((result['outcome'], result['journal'], result['repetition']),
                         ('DISPATCHED', 'RESULT_NOT_RECORDED', 'BLOCKED'))

    def test_the_file_journal_creates_each_record_once_and_never_rewrites_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            journal = adapter.FileJournal(tmp)
            self.assertEqual(journal.read(self.key), (None, None))
            self.assertIs(journal.begin(self.key, {'key': self.key, 'known': [1]}), True)
            self.assertIs(journal.begin(self.key, {'key': self.key, 'known': [2]}), False)
            journal.finish(self.key, {'outcome': 'AMBIGUOUS'})
            journal.finish(self.key, {'outcome': 'DISPATCHED'})
            self.assertEqual(journal.read(self.key), ({'key': self.key, 'known': [1]},
                                                      {'outcome': 'AMBIGUOUS'}))
            names = sorted(path.name for path in Path(tmp).iterdir())
            self.assertEqual(names, [f'{self.key}.attempt.json', f'{self.key}.result.json'])
            attempt = Path(tmp) / names[0]
            self.assertEqual(attempt.read_text(), adapter.canonical({'key': self.key, 'known': [1]}))
            self.assertEqual(attempt.stat().st_mode & 0o777, 0o600)
            self.assertEqual(journal.read('0' * 64), (None, None))

    def test_the_file_journal_under_execute(self):
        with tempfile.TemporaryDirectory() as tmp:
            world, spy = World(self.dispatch), SpyTransport(answer=TimeoutError())
            journal = adapter.FileJournal(tmp)
            self.assertEqual(world.execute(spy, journal=journal)['outcome'], 'AMBIGUOUS')
            self.assertEqual(world.execute(spy, journal=adapter.FileJournal(tmp))['outcome'],
                             'PRIOR_ATTEMPT_EXISTS')
            self.assertEqual(len(spy.dispatched), 1)
            # A record that exists and cannot be read is a record: never the same as none.
            (Path(tmp) / f'{self.key}.result.json').unlink()
            (Path(tmp) / f'{self.key}.attempt.json').write_text('{broken')
            self.assertEqual(adapter.FileJournal(tmp).read(self.key), ({}, None))
            self.assertEqual(world.execute(spy, journal=adapter.FileJournal(tmp))['outcome'],
                             'PRIOR_ATTEMPT_EXISTS')
            # A directory that does not exist records nothing, so nothing is sent.
            world, spy = World(self.dispatch), SpyTransport()
            result = world.execute(spy, journal=adapter.FileJournal(Path(tmp) / 'absent'))
            self.assertEqual((result['outcome'], spy.dispatched), ('REFUSED', []))
            self.assertIn('could not be recorded', result['reason'])


class ReconcileTests(unittest.TestCase):
    """Reconciling reads again what an attempt left. It has no transport, so it cannot send."""

    def setUp(self):
        self.dispatch = dispatch_of(step())
        self.key = self.dispatch['key']

    def reconcile(self, world, **options):
        context = dict({'workflows': WORKFLOWS}, **options.pop('context', {}))
        return adapter.reconcile(self.dispatch, world.reader, world.journal, context,
                                 clock=options.pop('clock', lambda: NOW), **options)

    def test_it_takes_no_transport(self):
        self.assertEqual(list(inspect.signature(adapter.reconcile).parameters),
                         ['dispatch', 'reader', 'journal', 'context', 'clock', 'wait'])
        source = inspect.getsource(adapter.reconcile) + inspect.getsource(adapter._settle)
        self.assertNotIn('transport', source.replace('It sends nothing: it takes no transport', '')
                         .replace('it has no transport', ''))

    def test_no_recorded_attempt(self):
        world = World(self.dispatch)
        result = self.reconcile(world)
        self.assertEqual((result['outcome'], result['repetition'], world.reader.calls),
                         ('NO_ATTEMPT', 'ALLOWED', []))

    def test_a_run_that_appears_after_an_ambiguous_dispatch(self):
        world, spy = World(self.dispatch), SpyTransport(answer=TimeoutError())
        self.assertEqual(world.execute(spy)['outcome'], 'AMBIGUOUS')
        still = self.reconcile(world)
        self.assertEqual((still['outcome'], still['repetition'], still['dispatch_calls']),
                         ('AMBIGUOUS', 'BLOCKED', 0))
        world.new_run(43800000001)
        found = self.reconcile(world)
        self.assertEqual((found['outcome'], found['candidates'], found['repetition']),
                         ('RECONCILED_BY_LISTING', [43800000001], 'BLOCKED'))
        self.assertEqual(found['identity']['run_id'], 43800000001)
        self.assertEqual(found['window'], {'not_before': NOW, 'not_after': NOW})
        world.new_run(43800000002)
        self.assertEqual(self.reconcile(world)['outcome'], 'AMBIGUOUS')
        self.assertEqual(len(spy.dispatched), 1)

    def test_a_run_id_that_was_not_read_back_is_read_back_later(self):
        world = World(self.dispatch)
        spy = SpyTransport(answer={'status': 200, 'body': {'workflow_run_id': 43800000001}})
        self.assertEqual(world.execute(spy)['outcome'], 'DISPATCHED_UNREAD')
        self.assertEqual(self.reconcile(world)['outcome'], 'DISPATCHED_UNREAD')
        world.new_run(43800000001)
        world.new_run(43800000002)   # another run with the title does not change the answer by id
        result = self.reconcile(world)
        self.assertEqual((result['outcome'], result['identity']['run_id']), ('DISPATCHED', 43800000001))
        self.assertIn('workflow_run_id of the dispatch response', result['correlation'])

    def test_a_run_of_another_window_actor_or_commit_is_not_reconciled(self):
        for over in (dict(created='2026-11-14T12:00:00Z'), dict(actor='someone-else'), dict(sha=HEAD)):
            world = World(self.dispatch)
            world.execute(SpyTransport(answer=TimeoutError()))
            world.new_run(43800000001, **over)
            self.assertEqual(self.reconcile(world)['outcome'], 'AMBIGUOUS', over)

    def test_an_attempt_that_never_closed_is_open_until_the_reconciliation(self):
        world = World(self.dispatch)
        world.journal.begin(self.key, {'key': self.key, 'known': [], 'actor': 'operator',
                                       'not_before': NOW - 7200, 'not_after': None})
        world.new_run(43800000001)
        result = self.reconcile(world)
        self.assertEqual((result['outcome'], result['window']),
                         ('RECONCILED_BY_LISTING', {'not_before': NOW - 7200, 'not_after': NOW}))
        early = self.reconcile(world, clock=lambda: NOW - 3600)
        self.assertEqual(early['outcome'], 'AMBIGUOUS')

    def test_the_polls_of_a_reconciliation(self):
        world = World(self.dispatch)
        world.execute(SpyTransport(answer=TimeoutError()))
        waits = []

        def wait():
            waits.append(1)
            world.new_run(43800000001)
        result = self.reconcile(world, context={'polls': 3}, wait=wait)
        self.assertEqual((result['outcome'], len(waits)), ('RECONCILED_BY_LISTING', 1))

    def test_a_record_that_is_not_readable_or_is_of_another_key(self):
        good = {'key': self.key, 'known': [], 'actor': None, 'not_before': NOW, 'not_after': None}
        for record in ({}, dict(good, key='0' * 64), dict(good, known='none'), dict(good, known=['1']),
                       dict(good, not_before='now'), dict(good, not_before=True), dict(good, actor=7)):
            world = World(self.dispatch)
            world.journal.records[self.key, 'attempt'] = record
            result = self.reconcile(world)
            self.assertEqual((result['outcome'], result['repetition'], world.reader.calls),
                             ('UNKNOWN', 'BLOCKED', []), record)
        world = World(self.dispatch)
        world.journal.records[self.key, 'result'] = {'outcome': 'AMBIGUOUS'}
        self.assertEqual(self.reconcile(world)['outcome'], 'UNKNOWN')

        class Unreadable:
            def read(self, key):
                raise OSError('gone')
        result = adapter.reconcile(self.dispatch, world.reader, Unreadable(), {'workflows': WORKFLOWS})
        self.assertEqual((result['outcome'], result['repetition']), ('UNKNOWN', 'BLOCKED'))
        for context in (None, {}, {'workflows': str(ROOT / 'absent')}):
            result = adapter.reconcile(self.dispatch, world.reader, world.journal, context)
            self.assertEqual((result['outcome'], world.reader.calls), ('REFUSED', []))
            self.assertIn('not what the workflow files prepare', result['reason'])

    def test_a_changed_request_is_not_reconciled(self):
        world = World(self.dispatch)
        other = copy.deepcopy(self.dispatch)
        other['request']['body']['inputs']['window'] = 'another-window'
        result = adapter.reconcile(other, world.reader, world.journal, {'workflows': WORKFLOWS})
        self.assertEqual((result['outcome'], world.reader.calls), ('REFUSED', []))
        self.assertIn('not the one that was prepared', result['reason'])


class DecisionRecordTests(unittest.TestCase):
    """The record of an Owner decision can be read for what it binds. It is never an authorization."""

    def setUp(self):
        self.dispatch = dispatch_of(step())
        self.key = self.dispatch['key']
        self.path = f'/repos/{R}/issues/comments/{DECISION}'

    def ask(self, comment, times=1):
        reader = FakeReader({self.path: comment})
        record = adapter.DecisionRecord(reader, R, DECISION)
        answers = [record.binds(self.dispatch) for _ in range(times)]
        self.assertEqual([path for path, _ in reader.calls], [self.path] * times)
        return answers[-1]

    def test_a_record_binds_exactly_the_dispatch_whose_key_its_field_carries(self):
        self.assertEqual(self.ask((200, decision(self.key))), {
            'binds': True, 'key': self.key, 'reason': None, 'decided_at': NOW - 1070,
            'is_an_authorization': False})
        self.assertEqual(self.ask((200, decision(self.key)), times=2)['binds'], True)
        other = dispatch_of(step(window='dev-v2-another-window'))
        reader = FakeReader({self.path: (200, decision(self.key))})
        answer = adapter.DecisionRecord(reader, R, DECISION).binds(other)
        self.assertEqual((answer['binds'], answer['key']), (False, other['key']))
        self.assertIn('does not bind the key', answer['reason'])

    def test_a_record_that_binds_is_still_not_an_authorization(self):
        # The existence of a record, however well formed, never opens the dispatch: the accounts
        # of the project are shared with agents. `execute` reads the answer as a refusal.
        world, spy = World(self.dispatch), SpyTransport()
        world.routes[self.path] = (200, decision(self.key))
        record = adapter.DecisionRecord(world.reader, R, DECISION)
        self.assertTrue(record.binds(self.dispatch)['binds'])
        result = world.execute(spy, authorize=record.binds)
        self.assertEqual((result['outcome'], result['dispatch_calls'], spy.dispatched),
                         ('NOT_AUTHORIZED', 0, []))
        self.assertEqual(world.journal.records, {})
        self.assertFalse(callable(record))
        self.assertNotIn('authorized', record.binds(self.dispatch))

    def test_what_is_not_the_record_of_a_decision_for_this_key(self):
        marker = decision(self.key)['body'].split('\n', 1)
        cases = [
            ((404, {'message': 'Not Found'}), 'was not read'), ((500, {}), 'was not read'),
            (TimeoutError(), 'was not read'), ((200, ['a list']), 'was not read'),
            ((200, {'body': 7}), 'malformed'), ((200, decision(self.key, issue_url=None)), 'malformed'),
            ((200, decision(self.key, issue_url='https://api.github.com/repos/another/repository/issues/1')),
             'another repository'),
            ((200, decision(self.key, issue_url=f'https://example.invalid/repos/{R}/issues/1')),
             'another repository'),
            ((200, decision(self.key, body='authorized: yes, key ' + self.key)), 'not an OWNER_DECISION'),
            ((200, decision(self.key, body=marker[0].replace('OWNER_DECISION', 'REVIEW_RESULT')
                            + '\n' + marker[1])), 'not an OWNER_DECISION'),
            ((200, decision(self.key, body='\n' + decision(self.key)['body'])), 'not an OWNER_DECISION'),
            ((200, decision(self.key, body=' ' + decision(self.key)['body'])), 'not an OWNER_DECISION'),
            ((200, decision(self.key, author_association='NONE')), 'not written by a member'),
            ((200, decision(self.key, author_association='CONTRIBUTOR')), 'not written by a member'),
            ((200, decision(self.key, author_association=None)), 'not written by a member'),
            ((200, decision(self.key, updated_at='2026-11-14T19:05:00Z')), 'edited'),
            ((200, decision(self.key, created_at=None, updated_at=None)), 'malformed'),
            ((200, decision(self.key, created_at='yesterday', updated_at='yesterday')), 'malformed'),
            ((200, decision('0' * 64)), 'does not bind the key'),
            ((200, decision(self.key[:-1])), 'does not bind the key'),
            ((200, decision('a' + self.key)), 'does not bind the key'),
            ((200, decision(self.key + '0')), 'does not bind the key'),
            ((200, decision(self.key.upper())), 'does not bind the key'),
        ]
        for comment, why in cases:
            answer = self.ask(comment)
            self.assertEqual((answer['binds'], answer['key']), (False, self.key), why)
            self.assertIn(why, answer['reason'])

    def test_a_record_that_denies_is_pending_or_only_mentions_the_key_binds_nothing(self):
        # R3 of the review: a mention of the key is not assent. Only the field that says so is.
        key = self.key
        base = ['- decisao: aceite', '- registrado_por: Kiro Worker', '- referencia: decisão do Owner']
        allow = '- dispatch_autorizado: ' + key
        no_decision, no_key = 'carries no decision, or one that refuses', 'does not bind the key'
        header = '## HANDOFF — OWNER_DECISION'
        cases = [
            # The reviewer's control: the same record, with the sentence that denies.
            (decision_text(key, fields=base, prose='- dispatch NOT AUTHORIZED — do not execute, key '
                                                  + key + '\n'), no_key),
            (decision_text(key, fields=base, prose='- dispatch authorized, key ' + key + '\n'), no_key),
            (decision_text(key, fields=base + ['- dispatch_autorizado: pendente']), no_key),
            (decision_text(key, fields=base + ['- dispatch_autorizado: nao ' + key]), no_key),
            (decision_text(key, fields=base + [allow + ' (pendente)']), no_key),
            (decision_text(key, fields=base + ['- dispatch_negado: ' + key]), no_key),
            (decision_text(key, fields=base[:2] + ['- referencia: sobre a chave ' + key]), no_key),
            (decision_text(key, fields=base + ['', 'Registro:', allow]), no_key),   # below the block
            (decision_text(key, fields=base + ['  ' + allow]), no_key),             # not a field line
            (decision_text(key, fields=base + ['- Dispatch_Autorizado: ' + key]), no_key),
            (decision_text(key, fields=base + [allow, '- dispatch_autorizado: ' + '0' * 64]),
             'not an OWNER_DECISION'),                                              # a field given twice
            (decision_text(key, fields=base + [allow, allow]), 'not an OWNER_DECISION'),
            (decision_text(key, decisao='rejeicao'), no_decision),
            (decision_text(key, decisao='pendente'), no_decision),
            (decision_text(key, decisao='ACEITE'), no_decision),
            (decision_text(key, fields=base[1:] + [allow]), no_decision),           # no decision at all
            (decision_text(key).replace(header, '## HANDOFF — REVIEW_RESULT'), 'not an OWNER_DECISION'),
            (decision_text(key).replace('\n' + header, '\n\n' + header), 'not an OWNER_DECISION'),
        ]
        for text, why in cases:
            answer = self.ask((200, decision(key, body=text)))
            self.assertEqual((answer['binds'], answer['decided_at']), (False, None), text)
            self.assertIn(why, answer['reason'], text)
        for decisao in ('aceite', 'operacao_aws', 'publicacao', 'excecao_contratual'):
            self.assertTrue(self.ask((200, decision(key, body=decision_text(key, decisao))))['binds'])
        quoted = decision_text(key, fields=base + ['- dispatch_autorizado: `' + key + '`'])
        self.assertTrue(self.ask((200, decision(key, body=quoted)))['binds'])

    def test_the_decisions_are_the_ones_of_the_handoff_parser_of_the_project(self):
        source = (ROOT / 'tools/projects_sync/markers.py').read_text(encoding='utf-8')
        scope = {}
        for node in ast.parse(source).body:
            if isinstance(node, ast.Assign) and getattr(node.targets[0], 'id', None) in ('DECISIONS',
                                                                                        'HEADER_PREFIX'):
                exec(compile(ast.Module([node], []), 'markers', 'exec'), scope)
        self.assertEqual(adapter.DECISIONS, scope['DECISIONS'])
        self.assertEqual(adapter.DECISION_HEADER, scope['HEADER_PREFIX'] + 'OWNER_DECISION')
        self.assertIn("FIELD_RE = re.compile(r'- (?P<name>[a-z][a-z0-9_]*): (?P<value>\\S.*)')", source)
        self.assertEqual(adapter._FIELD.pattern, r'- ([a-z][a-z0-9_]*): (\S.*)')
        self.assertEqual(adapter.DECISIONS_THAT_REFUSE, ('rejeicao',))

    def test_a_record_that_changes_between_the_two_reads_does_not_hold(self):
        first = decision(self.key)
        second = decision(self.key, body=first['body'] + '\n- and also another thing\n')
        answers = iter([(200, first), (200, second), (200, first)])
        reader = FakeReader({self.path: lambda query: next(answers)})
        record = adapter.DecisionRecord(reader, R, DECISION)
        self.assertTrue(record.binds(self.dispatch)['binds'])
        changed = record.binds(self.dispatch)
        self.assertEqual((changed['binds'], changed['reason']),
                         (False, 'the decision record changed between two reads'))
        self.assertTrue(record.binds(self.dispatch)['binds'])
        self.assertEqual(record.reasons, [None, 'the decision record changed between two reads', None])


class AuthorizerOfTheCallerTests(unittest.TestCase):
    """What `execute` asks of the authorizer its caller brings: asked twice, and never a second licence."""

    def setUp(self):
        self.dispatch = dispatch_of(step())

    def test_an_authorization_withdrawn_before_the_dispatch_sends_nothing(self):
        for second in (False, None, 'yes', RuntimeError('gone')):
            answers = iter([True, second])

            def authorize(dispatch, answers=answers):
                answer = next(answers)
                if isinstance(answer, Exception):
                    raise answer
                return {'authorized': answer, 'key': dispatch['key']}
            world, spy = World(self.dispatch), SpyTransport()
            result = world.execute(spy, authorize=authorize)
            self.assertEqual((result['outcome'], result['dispatch_calls'], spy.dispatched),
                             ('NOT_AUTHORIZED', 0, []), second)
            self.assertIn('immediately before the dispatch', result['reason'])
            self.assertEqual(world.journal.records, {})

    def test_a_decision_is_not_a_licence_for_a_second_dispatch(self):
        # The first dispatch left a run. Sending the key again needs that run acknowledged, and a
        # decision made after it: the one that authorized the first is older than the run.
        context = {'execute': True, 'acknowledged_prior_runs': [43631324998]}
        created = calendar.timegm(time.strptime(CREATED, '%Y-%m-%dT%H:%M:%SZ'))
        for decided, outcome in ((created - 1000, 'NOT_AUTHORIZED'), (created, 'NOT_AUTHORIZED'),
                                 (created + 1, 'DISPATCHED')):
            world = World(self.dispatch, prior=[run(43631324998)])
            spy = SpyTransport(answer={'status': 200, 'body': {'workflow_run_id': 43800000001}},
                               effect=lambda world=world: world.new_run(43800000001))
            result = world.execute(spy, context, lambda d, decided=decided: {
                'authorized': True, 'key': d['key'], 'decided_at': decided})
            self.assertEqual((result['outcome'], len(spy.dispatched)),
                             (outcome, 1 if outcome == 'DISPATCHED' else 0), decided)
            if outcome != 'DISPATCHED':
                self.assertIn('not newer than a run', result['reason'])
                self.assertEqual(world.journal.records, {})
        undated = World(self.dispatch, prior=[run(43631324998, created='not a date')])
        result = undated.execute(SpyTransport(), context, lambda d: {
            'authorized': True, 'key': d['key'], 'decided_at': created + 1})
        self.assertEqual(result['outcome'], 'NOT_AUTHORIZED')
        for decided in ('2026-11-14', True, 1.5, [NOW]):
            world, spy = World(self.dispatch), SpyTransport()
            result = world.execute(spy, authorize=lambda d, decided=decided: {
                'authorized': True, 'key': d['key'], 'decided_at': decided})
            self.assertEqual((result['outcome'], spy.dispatched), ('NOT_AUTHORIZED', []), decided)

    def test_what_the_destination_shows_after_the_dispatch_is_read_and_said(self):
        # Two journals do not keep two operators apart: the second run in the group is seen.
        world = World(self.dispatch)
        other = run(77, path='.github/workflows/promote-dev.yml', status='queued', conclusion=None)

        def arrive():
            world.new_run(43800000001)
            world.active.append(dict(world.runs[-1], status='queued'))
            world.active.append(other)
        spy = SpyTransport(answer={'status': 200, 'body': {'workflow_run_id': 43800000001}}, effect=arrive)
        result = world.execute(spy)
        self.assertEqual(result['outcome'], 'DISPATCHED')
        self.assertEqual(result['destination_after'], {'state': 'BUSY', 'other_active_runs': [77]})
        alone = World(self.dispatch)
        spy = SpyTransport(answer={'status': 200, 'body': {'workflow_run_id': 43800000001}},
                           effect=lambda: alone.new_run(43800000001))
        self.assertEqual(alone.execute(spy)['destination_after'],
                         {'state': 'FREE', 'other_active_runs': []})
        unread = World(self.dispatch)

        def break_runs():
            unread.new_run(43800000001)
            unread.routes[f'/repos/{R}/actions/runs'] = (502, {})
        spy = SpyTransport(answer={'status': 200, 'body': {'workflow_run_id': 43800000001}},
                           effect=break_runs)
        result = unread.execute(spy)
        self.assertEqual((result['outcome'], result['destination_after']),
                         ('DISPATCHED', {'state': 'UNKNOWN', 'other_active_runs': []}))
        dry = World(self.dispatch).execute(SpyTransport(), {'execute': False})
        self.assertIsNone(dry['destination_after'])


class RealStateTests(unittest.TestCase):
    """`read_state` and `recurrence_facts` read and decide nothing."""

    def test_the_state_a_prepared_dispatch_would_meet(self):
        sign = dispatch_of(step('sign-dev.yml'))
        world = World(sign, prior=[run(43700000001, path='.github/workflows/sign-dev.yml', sha=HEAD,
                                       title=sign['correlation']['expected_display_title'])])
        world.routes.update(run_routes(run(43631324998), BUILD_JOBS, BUILD_ARTIFACTS))
        state = adapter.read_state(sign, world.reader)
        self.assertEqual(state['key'], sign['key'])
        self.assertEqual(state['ref_head'], {'sha': HEAD, 'is_the_sha_input': True})
        self.assertEqual(state['origin'], {'named': True, 'state': 'ADMISSIBLE', 'reason': None})
        self.assertEqual(state['runs_with_the_title'], {'read': 'OK', 'reason': None, 'runs': [
            {'id': 43700000001, 'status': 'completed', 'conclusion': 'success', 'head_sha': HEAD,
             'created_at': CREATED}]})
        self.assertEqual(state['destination'], {'state': 'FREE', 'active': [], 'reason': None})

    def test_what_was_not_read_is_said_and_nothing_is_guessed(self):
        build = dispatch_of(step())
        world = World(build, head=HEAD)
        world.routes[f'/repos/{R}/actions/workflows/{BUILD}/runs'] = (502, {})
        world.routes[f'/repos/{R}/actions/runs'] = TimeoutError()
        state = adapter.read_state(build, world.reader)
        self.assertEqual(state['ref_head'], {'sha': HEAD, 'is_the_sha_input': False})
        self.assertEqual(state['origin'], {'named': False, 'state': 'ADMISSIBLE', 'reason': None})
        self.assertEqual((state['runs_with_the_title']['read'], state['runs_with_the_title']['runs']),
                         ('UNKNOWN', []))
        self.assertEqual(state['destination']['state'], 'UNKNOWN')
        world.routes[f'/repos/{R}/branches/develop'] = (200, {'commit': {'sha': 'short'}})
        self.assertEqual(adapter.read_state(build, world.reader)['ref_head'],
                         {'sha': None, 'is_the_sha_input': None})
        sign = dispatch_of(step('sign-dev.yml'))
        refused = World(sign)
        refused.routes.update(run_routes(run(43631324998, branch='v2-287/kiro-candidato-177-lote'),
                                         BUILD_JOBS, BUILD_ARTIFACTS))
        self.assertEqual(adapter.read_state(sign, refused.reader)['origin']['state'], 'REFUSED')
        self.assertEqual(adapter.read_state(sign, World(sign).reader)['origin']['state'], 'UNKNOWN')

    def test_the_facts_a_schedule_would_depend_on_are_read_and_nothing_is_enabled(self):
        workflows = adapter.Workflows(WORKFLOWS)
        reader = FakeReader({f'/repos/{R}': (200, {'default_branch': 'develop'})})
        self.assertEqual(adapter.recurrence_facts(reader, R, workflows), {
            'default_branch': 'develop', 'admitted_ref_is_the_default_branch': True,
            'workflows_with_a_schedule_trigger': ['cycle-schedule.yml'], 'schedule_enabled_by_the_adapter': False})
        reader = FakeReader({f'/repos/{R}': (200, {'default_branch': 'main'})})
        self.assertIs(adapter.recurrence_facts(reader, R, workflows)['admitted_ref_is_the_default_branch'],
                      False)
        for answer in ((404, {}), (200, {'default_branch': None}), TimeoutError()):
            facts = adapter.recurrence_facts(FakeReader({f'/repos/{R}': answer}), R, workflows)
            self.assertEqual((facts['default_branch'], facts['admitted_ref_is_the_default_branch']),
                             (None, None))
        with workflows_with('sign-dev.yml', lambda text: text.replace(
                'on:\n  workflow_dispatch:',
                'on:\n  schedule:\n    - cron: "0 5 * * 1"\n  workflow_dispatch:')) as directory:
            facts = adapter.recurrence_facts(reader, R, adapter.Workflows(directory))
            self.assertEqual(facts['workflows_with_a_schedule_trigger'], ['cycle-schedule.yml', 'sign-dev.yml'])
        self.assertEqual([path for path, _ in reader.calls], [f'/repos/{R}'] * 2)


class RealCommandLineTests(unittest.TestCase):
    """The options that reach GitHub, with the connection replaced: they read, and never dispatch."""

    def setUp(self):
        self.dispatch = dispatch_of(step())
        self.key = self.dispatch['key']
        self.world = World(self.dispatch)
        self.world.routes[f'/repos/{R}'] = (200, {'default_branch': 'develop'})
        self.world.routes[f'/repos/{R}/issues/comments/{DECISION}'] = (200, decision(self.key))
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.steps = Path(self.tmp.name) / 'steps.json'
        self.steps.write_text(json.dumps(document(step())))
        self.journal = Path(self.tmp.name) / 'journal'
        self.journal.mkdir()

    def cli(self, gh, *arguments):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), mock.patch.dict(os.environ, {'GITHUB_TOKEN': TOKEN}):
            status = adapter.main(list(arguments), opener=gh, clock=lambda: NOW, wait=lambda: None)
        # The credential leaves in one header of each request and is written nowhere.
        self.assertNotIn(TOKEN, out.getvalue())
        for path in Path(self.tmp.name).rglob('*'):
            if path.is_file():
                self.assertNotIn(TOKEN, path.read_text())
        if not callable(getattr(gh, 'methods', None)):
            return status, json.loads(out.getvalue())
        self.assertTrue(all(command['headers']['Authorization'] == 'Bearer ' + TOKEN
                            for command in gh.commands))
        return status, json.loads(out.getvalue())

    def by_a_caller(self, post, journal=None):
        """One dispatch as a caller of the library makes it: its own authorizer, the real classes."""
        http = FakeHttp(self.world.routes, post=post)
        return adapter.execute(
            self.dispatch, adapter.HttpTransport(http, credential), adapter.HttpReader(http, credential),
            {'execute': True, 'workflows': WORKFLOWS}, lambda d: {'authorized': True, 'key': d['key']},
            adapter.FileJournal(journal or self.journal), lambda: NOW, lambda: None), http

    def test_the_default_builds_no_client(self):
        def forbidden(*arguments, **options):
            raise AssertionError('the default mode started the client')
        status, report = self.cli(forbidden, '--steps', str(self.steps))
        self.assertEqual((status, report['mode'], report['summary']['dispatches_sent']), (0, 'dry-run', 0))
        self.assertEqual(report['steps'][0]['dispatch']['would_send']['body']['return_run_details'], True)

    def test_execution_is_closed_in_the_command_line_whatever_comes_with_it(self):
        def forbidden(*arguments, **options):
            raise AssertionError('a closed execution opened a connection')
        for more in ([], ['--key', self.key], ['--key', self.key, '--journal', str(self.journal)],
                     ['--out', str(Path(self.tmp.name) / 'out.json')]):
            status = None
            with contextlib.redirect_stdout(io.StringIO()) as out, \
                    mock.patch.dict(os.environ, {'GITHUB_TOKEN': TOKEN}):
                status = adapter.main(['--steps', str(self.steps), '--execute'] + more, opener=forbidden)
            text = out.getvalue() or (Path(self.tmp.name) / 'out.json').read_text()
            report = json.loads(text)
            self.assertEqual((status, report['accepted'], report['steps']), (3, False, []), more)
            self.assertEqual(report['document_refusals'][0]['code'], 'execution_closed')
            self.assertEqual(report['summary']['dispatches_sent'], 0)
            self.assertEqual(list(self.journal.iterdir()), [])
        # The command line names neither the real transport nor an authorizer.
        source = inspect.getsource(adapter.main)
        for word in ('HttpTransport', ' execute(', 'authorize(', 'authorize=', "'authorized'", '.dispatch('):
            self.assertFalse(word in source, word)

    def test_one_run_is_read_by_its_id_with_get_only(self):
        self.world.routes.update(run_routes(run(43631324998), BUILD_JOBS, BUILD_ARTIFACTS))
        gh = FakeHttp(self.world.routes)
        status, out = self.cli(gh, '--run', '43631324998', '--source-sha', SOURCE)
        self.assertEqual((status, out['mode'], out['dispatches_sent']), (0, 'observe', 0))
        self.assertEqual((out['observation']['state'], out['observation']['conclusion']),
                         ('COMPLETED', 'success'))
        self.assertEqual(out['observation']['identity'],
                         {'repository': R, 'run_id': 43631324998, 'attempt': 1})
        self.assertEqual(out['classification']['outcome'], 'SUCCESS')
        self.assertEqual(out['classification']['writers'], {PUBLISH_JOB: 'RAN_SUCCESS'})
        self.assertEqual((out['build_origin_refusals'], out['api_version']), ([], '2022-11-28'))
        self.assertEqual((set(gh.methods()), out['reads']), ({'GET'}, len(gh.commands)))
        status, out = self.cli(gh, '--run', '43631324998', '--attempt', '1', '--source-sha', HEAD)
        self.assertEqual((status, [item['detail'] for item in out['build_origin_refusals']]),
                         (0, ['the origin is not of the plan source_sha']))

    def test_a_run_that_is_absent_unread_or_of_mixed_origin(self):
        gh = FakeHttp(self.world.routes)
        status, out = self.cli(gh, '--run', '7')
        self.assertEqual((status, out['observation'], out['reason']), (3, None, 'the run was not read'))
        status, out = self.cli(gh, '--run', '7', '--attempt', '2')
        self.assertEqual((status, out['observation']['state'], out['classification']), (3, 'NOT_FOUND', None))
        self.world.routes[f'/repos/{R}/actions/runs/7'] = (502, {})
        self.assertEqual(self.cli(gh, '--run', '7')[0], 4)
        self.world.routes.update(run_routes(run(43631324998), BUILD_JOBS,
                                            [artifact(1, 'scan-evidence-1', 43631324997)]))
        status, out = self.cli(gh, '--run', '43631324998')
        self.assertEqual((status, out['observation']['state']), (3, 'REFUSED'))
        self.assertEqual(set(gh.methods()), {'GET'})

    def test_read_adds_the_real_state_with_get_only_and_sends_nothing(self):
        gh = FakeHttp(self.world.routes)
        status, report = self.cli(gh, '--steps', str(self.steps), '--read')
        self.assertEqual((status, report['mode'], report['summary']['dispatches_sent']),
                         (0, 'dry-run with reads', 0))
        self.assertEqual([state['key'] for state in report['live']], report['sequence'])
        self.assertEqual(report['live'][0]['ref_head'], {'sha': SOURCE, 'is_the_sha_input': True})
        self.assertEqual(report['live'][0]['destination']['state'], 'FREE')
        self.assertEqual(report['recurrence']['default_branch'], 'develop')
        self.assertIs(report['recurrence']['schedule_enabled_by_the_adapter'], False)
        self.assertNotIn('decision_record', report)
        self.assertEqual((set(gh.methods()), report['reads']), ({'GET'}, len(gh.commands)))
        self.assertEqual(list(self.journal.iterdir()), [])

    def test_read_says_what_a_decision_record_binds_and_that_it_authorizes_nothing(self):
        gh = FakeHttp(self.world.routes)
        status, report = self.cli(gh, '--steps', str(self.steps), '--read', '--decision', str(DECISION))
        self.assertEqual(status, 0)
        self.assertEqual(report['decision_record'], {
            'comment': DECISION, 'is_an_authorization': False,
            'keys': [{'binds': True, 'key': self.key, 'reason': None, 'decided_at': NOW - 1070,
                      'is_an_authorization': False}]})
        self.world.routes[f'/repos/{R}/issues/comments/{DECISION}'] = (200, decision('0' * 64))
        status, report = self.cli(gh, '--steps', str(self.steps), '--read', '--decision', str(DECISION))
        self.assertEqual((status, report['decision_record']['keys'][0]['binds']), (0, False))
        self.assertEqual(set(gh.methods()), {'GET'})

    def test_a_refused_document_reads_nothing_whatever_the_mode(self):
        self.steps.write_text(json.dumps(document(step(nope='x'))))
        for mode in (['--read'], ['--read', '--decision', str(DECISION)],
                     ['--reconcile', '--key', self.key, '--journal', str(self.journal)]):
            gh = FakeHttp(self.world.routes)
            status, report = self.cli(gh, '--steps', str(self.steps), *mode)
            self.assertEqual((status, report['accepted'], gh.commands), (3, False, []), mode)

    def test_a_dispatch_by_a_caller_that_timed_out_is_reconciled_and_never_sent_again(self):
        result, http = self.by_a_caller(TimeoutError('timed out'))
        self.assertEqual((result['outcome'], result['repetition'], http.methods().count('POST')),
                         ('AMBIGUOUS', 'BLOCKED', 1))
        self.assertEqual(result['response'], {'status': None, 'run_id': None, 'error': 'timeout',
                                              'api_version': None})
        # The caller asking again does not send again.
        again, http = self.by_a_caller((200, {'workflow_run_id': 43800000009}))
        self.assertEqual((again['outcome'], http.methods().count('POST')), ('PRIOR_ATTEMPT_EXISTS', 0))
        # Reconciling by the command line reads: nothing yet, then the run that had started after all.
        reconcile = ['--steps', str(self.steps), '--reconcile', '--key', self.key, '--journal',
                     str(self.journal)]
        gh = FakeHttp(self.world.routes, post=AssertionError('reconcile sent a request'))
        status, out = self.cli(gh, *reconcile)
        self.assertEqual((status, out['mode'], out['result']['outcome']), (4, 'reconcile', 'AMBIGUOUS'))
        self.world.new_run(43800000001)
        status, out = self.cli(gh, *reconcile)
        self.assertEqual((status, out['result']['outcome'], out['result']['candidates']),
                         (0, 'RECONCILED_BY_LISTING', [43800000001]))
        self.assertEqual((out['dispatches_sent'], out['result']['repetition'], set(gh.methods())),
                         (0, 'BLOCKED', {'GET'}))

    def test_the_real_classes_under_a_caller_send_one_dispatch_and_read_its_run_back(self):
        def post(body):
            self.world.new_run(43800000001)
            return 200, {'workflow_run_id': 43800000001}
        result, http = self.by_a_caller(post)
        self.assertEqual((result['outcome'], result['repetition'], result['dispatch_calls']),
                         ('DISPATCHED', 'BLOCKED', 1))
        self.assertEqual(result['identity'], {'workflow': BUILD, 'run_id': 43800000001, 'attempt': 1,
                                              'workflow_sha': SOURCE, 'source_sha': SOURCE})
        posts = [command for command in http.commands if command['method'] != 'GET']
        self.assertEqual([(command['method'], command['path']) for command in posts],
                         [('POST', f'/repos/{R}/actions/workflows/{BUILD}/dispatches')])
        self.assertEqual(json.loads(posts[0]['input']), self.dispatch['would_send']['body'])
        self.assertEqual(sorted(path.name for path in self.journal.iterdir()),
                         [f'{self.key}.attempt.json', f'{self.key}.result.json'])
        for path in self.journal.iterdir():
            self.assertNotIn(TOKEN, path.read_text())
        rejected, http = self.by_a_caller((422, {'message': 'Unexpected inputs provided'}),
                                          journal=self.tmp.name)
        self.assertEqual(rejected['outcome'], 'PRIOR_RUN_EXISTS')

    def test_reconcile_with_no_attempt_and_usage_errors(self):
        gh = FakeHttp(self.world.routes)
        status, out = self.cli(gh, '--steps', str(self.steps), '--reconcile', '--key', self.key,
                               '--journal', str(self.journal))
        self.assertEqual((status, out['result']['outcome'], gh.commands), (3, 'NO_ATTEMPT', []))
        status, out = self.cli(gh, '--steps', str(self.steps), '--reconcile', '--key', '0' * 64,
                               '--journal', str(self.journal))
        self.assertEqual((status, out['document_refusals'][0]['code']), (3, 'key_not_prepared'))
        steps = str(self.steps)
        wrong = (['--run', '1', '--steps', steps], ['--run', '1', '--execute'], ['--run', '1', '--read'],
                 ['--steps', steps, '--read', '--execute'], ['--steps', steps, '--execute', '--reconcile'],
                 ['--steps', steps, '--reconcile'], ['--steps', steps, '--reconcile', '--key', self.key],
                 ['--steps', steps, '--polls', '0'], ['--steps', steps, '--timeout', '601'],
                 ['--run', 'abc'], ['--steps', steps, '--read', '--decision', 'x'],
                 ['--steps', steps, '--decision', str(DECISION)],
                 ['--steps', steps, '--execute', '--decision', str(DECISION)],
                 ['--steps', steps, '--execute', '--holding-group', 'g'],
                 ['--steps', steps, '--execute', '--acknowledge-run', '1'], [])
        for arguments in wrong:
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as raised:
                adapter.main(arguments, opener=gh)
            self.assertEqual(raised.exception.code, 2, arguments)
        self.assertEqual(gh.commands, [])


if __name__ == '__main__':
    unittest.main()
