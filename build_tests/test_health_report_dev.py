"""Hosted health report of DEV (#49, KI-34): pipeline/scripts/health_report_dev.py, offline.

The three states come from the reviewed scenarios of ``tests/fixtures/health`` (H-2 HEALTHY, F-4 FAILURE, I-1
INCONCLUSIVE), written as the files the three readings of ``health-collect-dev.yml`` leave in the reports directory and
passed through the same chain the job runs: ``catalog_capture``, ``collect``, ``read_capture``, ``render``. The
Actions come from the scenario (``ActionsSources``) or from a fake of the GitHub REST API behind the real transport
adapter. Nothing here reads a service, AWS or the network.

What is not proven here: the real files of a real run, the Actions API answering as the fake does (N-04), the
permission of the job token (N-05), and the real transport against api.github.com.
"""
import contextlib
from datetime import datetime, timezone
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import re
import sys
import tempfile
import time
import unittest
import urllib.error
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'pipeline' / 'scripts' / f'{name}.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


report = _load('health_report_dev')
sources = _load('health_collect_sources')

from distroless_factory.adapters.health_classification import (  # noqa: E402
    Confirmation, Result, Written, classify,
)
from distroless_factory.adapters.health_collection import ActionsSources  # noqa: E402
from tests.unit.adapters.test_health_fixtures import contract, contract_bytes, observation  # noqa: E402

CONTRACT = contract_bytes()
WINDOW = 'dev-v2-health-test'
REPOSITORY = 'example-org/example-repo'
NOW = datetime(2026, 12, 5, 1, 0, tzinfo=timezone.utc)


# The real files of the hosted proof of #49, run 47542849490/a1 (artifact 15942067107, sanitized by the job:
# <ACCOUNT>, <ARN>, <BUCKET>, <ROLE-ID>): the plan and the inspect, byte for byte as keys and values, except that the
# plan lists its first 2 of 26 decisions. Both ended 0 and concluded: NOTHING_TO_DO and 0 operations.
ARTIFACT_PLAN = (
    '{"command":"plan","configuration":{"account":"<ACCOUNT>","authorized_window":"dev-v2-health-report-20261205","'
    'clock":"system","environment":"DEV","fixed_now":null,"policies_dir":"policies","profile":"factory-v2-dev-opera'
    'tor","records":{"base_prefix":"","bucket":"<BUCKET>","policy_deny_sids":["DenyInsecureTransport","DenyUncondit'
    'ionalRecordWrite","DenyRecordWriteWithOtherCondition","DenyRecordDeletion","DenyVersioningChange","DenyLifecyc'
    'leConfiguration"]},"region":"us-east-1","registry":{"repository_prefix":"image-base-"},"role_arn":"<ARN>"},"en'
    'vironment":"DEV","error":null,"execution":null,"exit_code":0,"gates":null,"op_id":"op-promote-r47542849490-a1"'
    ',"outcome":"DONE","plan":{"decisions":[{"environment":"DEV","ready_at":null,"reasons":["WATERMARK_AHEAD"],"rel'
    'ease":{"producer":{"owner_id":178685987,"repository":"alric-corp/alric-containers-image-base-v2","repository_i'
    'd":1424800881},"release_id":"r42346308351-a1"},"status":"BLOCKED"},{"environment":"DEV","ready_at":null,"reaso'
    'ns":["WATERMARK_AHEAD"],"release":{"producer":{"owner_id":178685987,"repository":"alric-corp/alric-containers-'
    'image-base-v2","repository_id":1424800881},"release_id":"r42772419737-a1"},"status":"BLOCKED"}],"environment":'
    '"DEV","history":[],"now":"2026-12-05T16:35:14.854416Z","observations":[],"op_id":"op-promote-r47542849490-a1",'
    '"operation":null,"release":null,"requested":null,"resume":false,"status":"NOTHING_TO_DO","units":[]},"prefligh'
    't":{"detail":"","expected":{"account":"<ACCOUNT>","role_arn":"<ARN>"},"observed":{"account":"<ACCOUNT>","arn":'
    '"<ARN>","user_id":"<ROLE-ID>:github-r47542849490-a1-h1-plan"},"result":"MATCH"},"provenance":{"arguments":{"co'
    'mmand":"plan","config":"/home/runner/work/_temp/factory-v2/config/dev.toml","environment":"DEV","mode":null,"o'
    'p_id":"op-promote-r47542849490-a1","operation":null,"release":null,"resume":false,"window":"dev-v2-health-repo'
    'rt-20261205"},"caller_arn":"<ARN>","config_sha256":"a46cafbd33a5663f319829094428159f5c7120ea651262d2bca23ade2b'
    'dde443","executor":{"package":"distroless-factory","revision":"8a046af0ee5fe1e9bc720876619bc3e37290060b","vers'
    'ion":"0.1.0.dev0+g8a046af0ee5fe1e9bc720876619bc3e37290060b"},"finished_at":"2026-12-05T16:35:25.206882Z","oper'
    'ator":"github-r47542849490-a1-h1-plan","policies":[{"path":"producers.json","sha256":"b8c78a184efd990752d52279'
    '9e2ae444efb85a8aede40936af351dc4ea92794d"},{"path":"promotion/DEV.json","sha256":"ba98bc00ee81ef7715df4bd3f063'
    '210b3eeac324aabd99c0e57bbbfd9bb67eab"},{"path":"promotion/HOM.json","sha256":"7d7f61f3a8aa86d1a5b4590973bca604'
    '73c2341aa8b9b9d15f80271f941914ae"},{"path":"quarantine.json","sha256":"00266fda6755350f4e0c3660478a16489fa9db2'
    'f9af143c260aadf4319198506"}],"started_at":"2026-12-05T16:35:14.056594Z"},"reconciliation":null,"record":"opera'
    'tion-report","schema_version":2,"verifier":null,"window":"dev-v2-health-report-20261205"}'
)
ARTIFACT_INSPECT = (
    '{"command":"reconcile","configuration":{"account":"<ACCOUNT>","authorized_window":"dev-v2-health-report-202612'
    '05","clock":"system","environment":"DEV","fixed_now":null,"policies_dir":"policies","profile":"factory-v2-dev-'
    'operator","records":{"base_prefix":"","bucket":"<BUCKET>","policy_deny_sids":["DenyInsecureTransport","DenyUnc'
    'onditionalRecordWrite","DenyRecordWriteWithOtherCondition","DenyRecordDeletion","DenyVersioningChange","DenyLi'
    'fecycleConfiguration"]},"region":"us-east-1","registry":{"repository_prefix":"image-base-"},"role_arn":"<ARN>"'
    '},"environment":"DEV","error":null,"execution":null,"exit_code":0,"gates":null,"op_id":"op-promote-r4754284949'
    '0-a1","outcome":"DONE","plan":null,"preflight":{"detail":"","expected":{"account":"<ACCOUNT>","role_arn":"<ARN'
    '>"},"observed":{"account":"<ACCOUNT>","arn":"<ARN>","user_id":"<ROLE-ID>:github-r47542849490-a1-h2-inspect"},"'
    'result":"MATCH"},"provenance":{"arguments":{"command":"reconcile","config":"/home/runner/work/_temp/factory-v2'
    '/config/dev.toml","environment":"DEV","mode":"inspect","op_id":"op-promote-r47542849490-a1","operation":null,"'
    'release":null,"resume":false,"window":"dev-v2-health-report-20261205"},"caller_arn":"<ARN>","config_sha256":"a'
    '46cafbd33a5663f319829094428159f5c7120ea651262d2bca23ade2bdde443","executor":{"package":"distroless-factory","r'
    'evision":"8a046af0ee5fe1e9bc720876619bc3e37290060b","version":"0.1.0.dev0+g8a046af0ee5fe1e9bc720876619bc3e3729'
    '0060b"},"finished_at":"2026-12-05T16:35:29.112239Z","operator":"github-r47542849490-a1-h2-inspect","policies":'
    '[{"path":"producers.json","sha256":"b8c78a184efd990752d522799e2ae444efb85a8aede40936af351dc4ea92794d"},{"path"'
    ':"promotion/DEV.json","sha256":"ba98bc00ee81ef7715df4bd3f063210b3eeac324aabd99c0e57bbbfd9bb67eab"},{"path":"pr'
    'omotion/HOM.json","sha256":"7d7f61f3a8aa86d1a5b4590973bca60473c2341aa8b9b9d15f80271f941914ae"},{"path":"quaran'
    'tine.json","sha256":"00266fda6755350f4e0c3660478a16489fa9db2f9af143c260aadf4319198506"}],"started_at":"2026-12'
    '-05T16:35:25.904442Z"},"reconciliation":{"mode":"inspect","operation":null,"operations":[]},"record":"operatio'
    'n-report","schema_version":2,"verifier":null,"window":"dev-v2-health-report-20261205"}'
)


def actions_of(obs):
    """The Actions of a scenario, as the readers would have answered."""
    a = obs.actions
    return ActionsSources(lambda: a.runs, lambda: dict(a.run_status), lambda: dict(a.artifacts), lambda: a.workflows,
                          a.report_artifact)


def write_reports(directory, obs, *, complete=True, window=WINDOW):
    """The files of the three readings of a job whose reading was ``obs`` (no promote: the job runs none)."""
    d = Path(directory)
    op_id = obs.plan.op_id
    (d / 'plan.json').write_bytes(obs.plan.report.value)
    (d / 'plan.exit').write_text(f'{obs.plan.exit_code}\n', encoding='ascii')
    if obs.inspect.value is not None:
        (d / 'inspect.json').write_bytes(obs.inspect.value)
    catalog = obs.catalog
    values = {'units': catalog.units, 'states': dict(catalog.states), 'stable': dict(catalog.stable),
              'histories': dict(catalog.histories), 'approval': catalog.approval, 'policy': catalog.policy}
    (d / 'catalog.capture.json').write_bytes(sources.catalog_capture(values, op_id))
    (d / 'collection.json').write_text(json.dumps({
        'record': 'health-collection', 'op_id': str(op_id), 'window': window, 'complete': complete,
        'problems': [] if complete else ['inspect: the reading did not complete']}), encoding='ascii')
    return op_id


def moments(obs):
    times = iter((obs.started_at, obs.finished_at))
    return lambda: next(times)


def run(directory, obs, **changes):
    op_id = write_reports(directory, obs, **{k: changes.pop(k) for k in ('complete', 'window') if k in changes})
    arguments = dict(op_id=op_id, window=WINDOW, config_sha256=obs.config_sha256, actions=actions_of(obs),
                     moment=moments(obs), contract_source='reference')
    arguments.update(changes)
    return report.produce(Path(directory), CONTRACT, **arguments)


class StatesTests(unittest.TestCase):
    """Criterion 2: each state is demonstrable, from a reviewed scenario, through the hosted chain."""

    def check(self, scenario, result, code):
        obs = observation(scenario)
        self.assertEqual(len(obs.writes), 0)   # the job runs no promote and no repair
        with tempfile.TemporaryDirectory() as directory:
            got_code, summary = run(directory, obs)
            body = (Path(directory) / 'health-report.json').read_bytes()
            meta = json.loads((Path(directory) / 'health-report.meta.json').read_text())
        self.assertEqual((got_code, summary['state']), (code, result.value))
        self.assertIs(classify(contract(), obs).result, result)
        self.assertEqual(json.loads(body)['result'], result.value)
        self.assertEqual(meta['report_sha256'], hashlib.sha256(body).hexdigest())
        self.assertEqual((meta['contract_source'], meta['collection_complete']), ('reference', True))

    def test_healthy(self):
        self.check('H-2', Result.HEALTHY, 0)

    def test_failure(self):
        self.check('F-4', Result.FAILURE, 1)

    def test_inconclusive(self):
        self.check('I-1', Result.INCONCLUSIVE, 2)


class NeverHealthyByLackOfDataTests(unittest.TestCase):
    """Criterion 3: from the HEALTHY scenario, every way to lose a reading gives something else."""

    def produced(self, damage, **changes):
        obs = observation('H-2')
        with tempfile.TemporaryDirectory() as directory:
            op_id = write_reports(directory, obs)
            damage(Path(directory))
            arguments = dict(op_id=op_id, window=WINDOW, config_sha256=obs.config_sha256, actions=actions_of(obs),
                             moment=moments(obs), contract_source='reference')
            arguments.update(changes)
            code, summary = report.produce(Path(directory), CONTRACT, **arguments)
        return code, summary

    def test_the_undamaged_control_is_healthy(self):
        self.assertEqual(self.produced(lambda d: None)[1]['state'], 'HEALTHY')

    def test_each_loss_is_not_healthy(self):
        def collection(**fields):
            def damage(d):
                document = json.loads((d / 'collection.json').read_text())
                document.update(fields)
                (d / 'collection.json').write_text(json.dumps(document))
            return damage

        def delete(name):
            return lambda d: (d / name).unlink()

        def write(name, text):
            return lambda d: (d / name).write_text(text)

        damages = {
            'collection incomplete': collection(complete=False, problems=['catalog: the reading did not complete']),
            'collection complete with a problem': collection(problems=['x']),
            'collection of another window': collection(window='dev-v2-other-window'),
            'collection of another operation': collection(op_id='op-promote-r1-a1'),
            'collection missing': delete('collection.json'),
            'collection not json': write('collection.json', 'not json'),
            'catalog missing': delete('catalog.capture.json'),
            'catalog truncated': lambda d: (d / 'catalog.capture.json').write_bytes(
                (d / 'catalog.capture.json').read_bytes()[:300]),
            'catalog empty': write('catalog.capture.json', ''),
            'plan missing': delete('plan.json'),
            'plan exit missing': delete('plan.exit'),
            'plan not json': write('plan.json', 'not json'),
            'inspect missing': delete('inspect.json'),
            'inspect not json': write('inspect.json', '[]'),
        }
        for name, damage in damages.items():
            with self.subTest(damage=name):
                code, summary = self.produced(damage)
                self.assertNotEqual(summary['state'], 'HEALTHY')
                self.assertNotEqual(code, 0)

    def test_an_incomplete_collection_is_inconclusive_not_a_refusal(self):
        code, summary = self.produced(lambda d: (d / 'collection.json').write_text(
            json.dumps({'record': 'health-collection', 'op_id': 'op-promote-r9000-a1', 'window': WINDOW,
                        'complete': False, 'problems': ['plan: the reading did not complete']})))
        self.assertEqual((code, summary['state'], summary['collection_complete']), (2, 'INCONCLUSIVE', False))

    def test_an_actions_reading_that_did_not_conclude_is_not_healthy(self):
        obs = observation('H-2')
        for status in (401, 403, 429, 500, 302):
            with self.subTest(status=status):
                api = Api(status=status)
                actions = report.github_actions(report.github_transport('t', api.opener), repository=REPOSITORY,
                                                now=NOW)
                with tempfile.TemporaryDirectory() as directory:
                    op_id = write_reports(directory, obs)
                    code, summary = report.produce(Path(directory), CONTRACT, op_id=op_id, window=WINDOW,
                                                   config_sha256=obs.config_sha256, actions=actions,
                                                   moment=moments(obs), contract_source='reference')
                self.assertNotEqual(summary['state'], 'HEALTHY')

    def test_a_report_that_is_not_read_back_is_never_written(self):
        obs = observation('H-2')
        for written in (Written.INDETERMINATE,):
            with self.subTest(written=written), tempfile.TemporaryDirectory() as directory:
                op_id = write_reports(directory, obs)
                lost = Confirmation('0' * 64, written, Result.INCONCLUSIVE)
                with mock.patch.object(report, 'confirm_written', return_value=lost):
                    with self.assertRaises(report.Refused):
                        report.produce(Path(directory), CONTRACT, op_id=op_id, window=WINDOW,
                                       config_sha256=obs.config_sha256, actions=actions_of(obs), moment=moments(obs),
                                       contract_source='reference')
                self.assertFalse((Path(directory) / 'health-report.json').exists())

    def test_a_refused_contract_is_a_refusal_never_a_state(self):
        obs = observation('H-2')
        with tempfile.TemporaryDirectory() as directory:
            op_id = write_reports(directory, obs)
            with self.assertRaises(report.Refused):
                report.produce(Path(directory), b'{}', op_id=op_id, window=WINDOW, config_sha256=obs.config_sha256,
                               actions=actions_of(obs), moment=moments(obs), contract_source='reference')
            self.assertFalse((Path(directory) / 'health-report.json').exists())


class HostedRunTimeTests(unittest.TestCase):
    """The observation opens at the first reading of the job, not at the report step (#49, run 47542849490/a1).

    The job reads the plan and the inspect in earlier steps and runs the report after them. The classifier takes a
    report whose interval is not inside the observation as INDETERMINATE (KI-33 §6), so with an observation that
    opened at the report step a complete DEV with nothing to do ended INCONCLUSIVE with SH-04 on the plan and on
    the inspect, whatever the catalog said."""
    OP = 'op-promote-r47542849490-a1'
    ARTIFACT_WINDOW = 'dev-v2-health-report-20261205'
    CONFIG = 'a46cafbd33a5663f319829094428159f5c7120ea651262d2bca23ade2bdde443'
    # The report step of the run: after the plan (16:35:14 to 16:35:25) and the inspect (16:35:25 to 16:35:29).
    STEP_START = datetime(2026, 12, 5, 16, 35, 43, tzinfo=timezone.utc)
    STEP_END = datetime(2026, 12, 5, 16, 35, 47, tzinfo=timezone.utc)

    def run_step(self, damage=lambda d: None, step=None):
        obs = observation('H-2')
        step = step or (self.STEP_START, self.STEP_END)
        with tempfile.TemporaryDirectory() as directory:
            d = Path(directory)
            write_reports(d, obs, window=self.ARTIFACT_WINDOW)
            (d / 'plan.json').write_text(ARTIFACT_PLAN, encoding='ascii')
            (d / 'inspect.json').write_text(ARTIFACT_INSPECT, encoding='ascii')
            (d / 'plan.exit').write_text('0\n', encoding='ascii')
            document = json.loads((d / 'collection.json').read_text())
            document['op_id'] = self.OP
            (d / 'collection.json').write_text(json.dumps(document))
            damage(d)
            times = iter(step)
            code, summary = report.produce(d, CONTRACT, op_id=report.OperationId.parse(self.OP),
                                           window=self.ARTIFACT_WINDOW, config_sha256=self.CONFIG,
                                           actions=actions_of(obs), moment=lambda: next(times),
                                           contract_source='reference')
            findings = json.loads((d / 'health-report.json').read_text())['findings']
        return code, summary, [(f['signal'], f['subject']) for f in findings if f['signal'] == 'SH-04']

    def test_a_complete_collection_whose_plan_and_inspect_concluded_is_healthy(self):
        code, summary, sh04 = self.run_step()
        self.assertEqual((code, summary['state'], sh04), (0, 'HEALTHY', []))

    def test_a_report_of_another_operation_is_still_not_healthy(self):
        def other_operation(d):
            plan = json.loads((d / 'plan.json').read_text())
            plan['op_id'] = 'op-promote-r1-a1'
            plan['provenance']['arguments']['op_id'] = 'op-promote-r1-a1'
            (d / 'plan.json').write_text(json.dumps(plan))
        code, summary, sh04 = self.run_step(other_operation)
        self.assertEqual((code, summary['state'], sh04), (2, 'INCONCLUSIVE', [('SH-04', 'plan')]))

    def test_a_start_older_than_the_job_can_be_is_not_taken(self):
        def old(d):
            plan = json.loads((d / 'plan.json').read_text())
            plan['provenance']['started_at'] = '2026-12-05T10:00:00.000000Z'
            (d / 'plan.json').write_text(json.dumps(plan))
        code, summary, sh04 = self.run_step(old)   # no start is taken, so the observation opens at the step
        self.assertEqual((code, summary['state'], sh04), (2, 'INCONCLUSIVE', [('SH-04', 'plan'), ('SH-04', 'inspect')]))

    def test_a_report_that_ended_after_the_observation_is_still_not_healthy(self):
        early = (self.STEP_START.replace(second=20), self.STEP_START.replace(second=21))
        code, summary, sh04 = self.run_step(step=early)
        self.assertEqual((code, summary['state']), (2, 'INCONCLUSIVE'))
        self.assertTrue(sh04)

    def test_an_unreadable_start_is_not_taken(self):
        def unreadable(d):
            inspect = json.loads((d / 'inspect.json').read_text())
            inspect['provenance']['started_at'] = 'yesterday'
            (d / 'inspect.json').write_text(json.dumps(inspect))
        code, summary, sh04 = self.run_step(unreadable)
        self.assertEqual((code, summary['state']), (2, 'INCONCLUSIVE'))
        self.assertTrue(sh04)

    def test_an_incomplete_collection_does_not_open_the_observation_early(self):
        def incomplete(d):
            document = json.loads((d / 'collection.json').read_text())
            document.update(complete=False, problems=['inspect: the reading did not complete'])
            (d / 'collection.json').write_text(json.dumps(document))
        code, summary, sh04 = self.run_step(incomplete)
        self.assertEqual((code, summary['state'], summary['collection_complete']), (2, 'INCONCLUSIVE', False))
        self.assertIn(('SH-04', 'plan'), sh04)   # the plan stays outside an observation that opened at the step

    def test_the_observation_opens_at_the_earliest_of_the_plan_and_the_inspect(self):
        def inspect_first(d):
            inspect = json.loads((d / 'inspect.json').read_text())
            inspect['provenance']['started_at'] = '2026-12-05T16:35:10.000000Z'
            (d / 'inspect.json').write_text(json.dumps(inspect))
        code, summary, sh04 = self.run_step(inspect_first)
        self.assertEqual((code, summary['state'], sh04), (0, 'HEALTHY', []))

    def test_the_job_timeout_is_the_one_of_the_workflow(self):
        text = (ROOT / '.github' / 'workflows' / 'health-collect-dev.yml').read_text()
        job = re.search(r'^    timeout-minutes: (\d+)$', text, re.MULTILINE)
        self.assertEqual(report.JOB_TIMEOUT.total_seconds(), int(job.group(1)) * 60)


class CaptureInputsTests(unittest.TestCase):
    """What the classifier is given, read from the capture the step composes (not only the state it ends in)."""

    def capture(self, **collection):
        obs = observation('H-2')
        with tempfile.TemporaryDirectory() as directory:
            op_id = write_reports(directory, obs)
            if collection:
                path = Path(directory) / 'collection.json'
                document = json.loads(path.read_text())
                document.update(collection)
                path.write_text(json.dumps(document))
            _, built, complete = report.observe(Path(directory), CONTRACT, op_id=op_id, window=WINDOW,
                                                config_sha256=obs.config_sha256, actions=actions_of(obs),
                                                moment=moments(obs))
        return json.loads(built.capture), complete

    def test_a_complete_collection_gives_the_readings_and_claims_coherence(self):
        document, complete = self.capture()
        self.assertTrue(complete)
        self.assertTrue(document['coherent'])
        self.assertEqual(document['inspect'].get('read'), None)   # a report, not a class
        self.assertEqual(document['catalog']['states']['python3-14']['value']['artifact'], 'python3-14')

    def test_an_incomplete_collection_gives_unread_inspect_and_catalog_and_no_coherence(self):
        document, complete = self.capture(complete=False, problems=['catalog: the reading did not complete'])
        self.assertFalse(complete)
        self.assertFalse(document['coherent'])
        self.assertEqual(document['inspect'], {'read': 'INDETERMINATE'})
        readings = [entry['read'] for group in ('states', 'stable', 'histories')
                    for entry in document['catalog'][group].values()]
        self.assertTrue(readings)
        self.assertEqual(set(readings), {'INDETERMINATE'})

    def test_a_report_is_a_reading_only_when_it_is_one_json_object(self):
        self.assertEqual(report._report_read(b'{"a": 1}').status.value, 'CONCLUDED')
        for body in (None, b'', b'not json', b'[]', b'"x"', b'1'):
            with self.subTest(body=body):
                self.assertEqual(report._report_read(body).status.value, 'INDETERMINATE')


class Api:
    """A fake of the GitHub REST API behind an opener: one write workflow, one completed promote run r200-a1 and its
    artifact named by run and attempt. ``status`` other than 200 answers every request with it."""

    def __init__(self, status=200, artifact='factory-v2-dev-promote-reports-r200-a1'):
        self.status, self.artifact, self.requests = status, artifact, []
        self.opener = self

    def open(self, request, timeout=None):
        self.requests.append(request)
        path = request.full_url.removeprefix('https://api.github.com')
        if self.status != 200:
            raise urllib.error.HTTPError(request.full_url, self.status, 'x', {}, io.BytesIO(b'{}'))
        base = f'/repos/{REPOSITORY}/actions'
        if path.startswith(f'{base}/workflows?'):
            document = {'total_count': 1, 'workflows': [{'id': 7, 'path': report.WRITE_WORKFLOW, 'state': 'active'}]}
        elif path.startswith(f'{base}/workflows/7/runs?'):
            run = {'id': 200, 'run_attempt': 1, 'status': 'completed', 'conclusion': 'success',
                   'path': report.WRITE_WORKFLOW, 'head_sha': 'a' * 40}
            document = {'total_count': 1, 'workflow_runs': [run]}
        elif path.startswith(f'{base}/runs/200/artifacts?'):
            document = {'total_count': 1, 'artifacts': [{'id': 1, 'name': self.artifact, 'expired': False,
                                                         'workflow_run': {'id': 200}}]}
        else:
            raise AssertionError(f'unexpected request {path}')
        answer = mock.MagicMock()
        answer.status = 200
        answer.headers = {}
        answer.read.side_effect = io.BytesIO(json.dumps(document).encode()).read
        answer.__enter__.return_value = answer
        return answer


class ActionsTests(unittest.TestCase):
    def listed(self, api):
        actions = report.github_actions(report.github_transport('t', api.opener), repository=REPOSITORY, now=NOW)
        return actions, actions.artifacts()

    def test_the_promote_artifact_of_each_operation_gets_the_fixed_name(self):
        api = Api()
        _, artifacts = self.listed(api)
        (listing,) = artifacts.values()
        self.assertEqual([item.name for page in listing.pages for item in page.items], [report.REPORT_ARTIFACT])

    def test_an_artifact_of_another_run_keeps_its_own_name(self):
        _, artifacts = self.listed(Api(artifact='factory-v2-dev-promote-reports-r201-a1'))
        (listing,) = artifacts.values()
        self.assertEqual([item.name for page in listing.pages for item in page.items],
                         ['factory-v2-dev-promote-reports-r201-a1'])

    def test_runs_are_listed_from_the_last_24_hours_only(self):
        api = Api()
        self.listed(api)
        runs = [r.full_url for r in api.requests if '/runs?' in r.full_url]
        self.assertEqual(len(runs), 1)
        self.assertIn('created=%3E%3D2026-12-04T01%3A00%3A00Z', runs[0])

    def test_the_transport_sends_get_to_the_api_host_with_the_token_in_the_header_only(self):
        api = Api()
        self.listed(api)
        for request in api.requests:
            self.assertEqual(request.get_method(), 'GET')
            self.assertTrue(request.full_url.startswith('https://api.github.com/repos/'))
            self.assertEqual(request.get_header('Authorization'), 'Bearer t')
            self.assertNotIn('Bearer', request.full_url)

    def test_the_transport_refuses_another_host_a_traversal_and_another_api(self):
        get = report.github_transport('t', Api().opener)
        for path in ('https://evil.example/repos/a/b/actions/runs', '//evil.example/repos/a/b/actions/runs',
                     '/repos/a/b/actions/../../../user', '/user', '/repos/a/b/issues', '/repos/a/b/actions/x y', ''):
            with self.subTest(path=path), self.assertRaises(ValueError):
                get(path)

    def test_the_transport_does_not_follow_a_redirect(self):
        handler = report._NoRedirect()
        self.assertIsNone(handler.redirect_request(None, None, 302, 'Found', {}, 'https://evil.example/'))

    def test_a_slow_api_spends_the_deadline_and_the_remaining_readings_are_not_sent(self):
        ticks = [0.0]

        class Slow(Api):
            timeouts = []

            def open(self, request, timeout=None):
                self.timeouts.append(timeout)
                ticks[0] += 150.0   # each GET takes 150 s on the injected clock
                return super().open(request, timeout)

        api = Slow()
        deadline = report.Deadline(report.DEADLINE, lambda: ticks[0])
        get = report.github_transport('t', api.opener, deadline)
        get(f'/repos/{REPOSITORY}/actions/workflows?per_page=100')
        self.assertFalse(deadline.exceeded)
        with self.assertRaises(TimeoutError):   # sent at 150 s with 90 s left, its answer ends at 300 s: past the deadline
            get(f'/repos/{REPOSITORY}/actions/workflows?per_page=100')
        self.assertEqual(api.timeouts, [30, 30])
        self.assertEqual(len(api.requests), 2)
        self.assertTrue(deadline.exceeded)
        with self.assertRaises(TimeoutError):   # at 300 s: nothing is sent
            get(f'/repos/{REPOSITORY}/actions/workflows?per_page=100')
        self.assertEqual(len(api.requests), 2)

    def test_a_request_never_waits_longer_than_what_is_left_of_the_deadline(self):
        ticks = [0.0]
        api = Api()
        deadline = report.Deadline(report.DEADLINE, lambda: ticks[0])
        ticks[0] = report.DEADLINE - 10
        seen = []
        original = api.open
        api.open = lambda request, timeout=None: (seen.append(timeout), original(request, timeout))[1]
        report.github_transport('t', api, deadline)(f'/repos/{REPOSITORY}/actions/workflows?per_page=100')
        self.assertEqual(seen, [10])

    def test_the_deadline_is_below_the_timeout_of_the_step(self):
        text = (ROOT / '.github/workflows/health-collect-dev.yml').read_text(encoding='utf-8')
        step = text.split('name: Report the health of DEV (hosted)', 1)[1]
        minutes = int(re.search(r'timeout-minutes: (\d+)', step).group(1))
        self.assertLess(report.DEADLINE + report.REQUEST_TIMEOUT, minutes * 60)

    def test_a_token_is_required(self):
        for token in (None, ''):
            with self.assertRaises(ValueError):
                report.github_transport(token)


class LateBody(io.BytesIO):
    """A body whose read moves the injected clock: the bytes arrive only at ``until``."""

    def __init__(self, data, ticks, until):
        super().__init__(data)
        self.ticks, self.until = ticks, until

    def read(self, size=-1):
        self.ticks[0] = max(self.ticks[0], self.until)
        return super().read(size)

    def read1(self, size=-1):       # the real response is read with read1 (one socket operation): the same arrival of the bytes
        return self.read(size)


class LastGetTests(unittest.TestCase):
    """The deadline ends inside the last GET: the open gets timeout=5 at t=235 and the body is read until t=305."""

    def late(self, ticks, error):
        class Late(Api):
            timeouts = []

            def open(self, request, timeout=None):
                if '/artifacts?' not in request.full_url:
                    answer = super().open(request, timeout)
                    ticks[0] = 235.0   # the runs listing ends at t=235: the last GET is opened with 5 s left
                    return answer
                self.timeouts.append(timeout)
                self.requests.append(request)
                body = b'{"total_count": 0, "artifacts": []}'
                if error:
                    raise urllib.error.HTTPError(request.full_url, 500, 'x', {}, LateBody(body, ticks, 305.0))
                answer = mock.MagicMock()
                answer.status, answer.headers = 200, {}
                answer.fp = LateBody(b'', ticks, 0.0)
                answer.read.side_effect = LateBody(body, ticks, 305.0).read
                answer.__enter__.return_value = answer
                return answer
        return Late()

    def test_the_body_that_ends_past_the_deadline_is_inconclusive_with_the_reason(self):
        for error in (False, True):
            with self.subTest(http_error=error):
                obs = observation('H-2')
                ticks = [0.0]
                api = self.late(ticks, error)
                with tempfile.TemporaryDirectory() as directory:
                    op_id = write_reports(directory, obs)
                    out = io.StringIO()
                    with contextlib.redirect_stdout(out):
                        code = report.main(MainTests.arguments(self, directory, **{
                            '--op-id': str(op_id), '--config-sha256': obs.config_sha256}),
                            token='t', opener=api.opener, clock=lambda: ticks[0])
                summary = json.loads(out.getvalue())
                self.assertEqual(api.timeouts, [5.0])
                self.assertEqual((code, summary['state'], summary['actions_deadline_exceeded']),
                                 (2, 'INCONCLUSIVE', True))

    def test_the_transport_raises_when_the_body_ends_past_the_deadline(self):
        for error in (False, True):
            with self.subTest(http_error=error):
                ticks = [0.0]
                api = self.late(ticks, error)
                deadline = report.Deadline(report.DEADLINE, lambda: ticks[0])
                get = report.github_transport('t', api.opener, deadline)
                with self.assertRaises(TimeoutError):
                    get(f'/repos/{REPOSITORY}/actions/runs/200/artifacts?per_page=100')
                self.assertTrue(deadline.exceeded)

    def test_a_trickling_body_is_cut_at_the_chunk_where_the_deadline_passes(self):
        ticks = [0.0]
        reads = []

        class Trickle:
            fp = None
            status, headers = 200, {}

            def read(self, size=-1):
                reads.append(size)
                ticks[0] += 100.0
                return b'x'

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        class Opener:
            def open(self, request, timeout=None):
                return Trickle()

        deadline = report.Deadline(report.DEADLINE, lambda: ticks[0])
        with self.assertRaises(TimeoutError):
            report.github_transport('t', Opener(), deadline)(f'/repos/{REPOSITORY}/actions/workflows?per_page=100')
        self.assertEqual(len(reads), 3)   # t=0, 100, 200 start a chunk; at t=300 nothing more is read

    def test_the_end_of_the_body_read_past_the_deadline_is_refused(self):
        for at in (305.0, report.DEADLINE):   # past the deadline, and exactly on it
            with self.subTest(at=at):
                ticks = [0.0]
                answer = mock.MagicMock()
                answer.status, answer.headers = 200, {}
                chunks = [b'{}']

                def read(size=-1):
                    if chunks:
                        return chunks.pop()
                    ticks[0] = at   # only the empty read that ends the body crosses the deadline
                    return b''
                answer.read.side_effect = read
                answer.__enter__.return_value = answer
                opener = mock.MagicMock()
                opener.open.return_value = answer
                deadline = report.Deadline(report.DEADLINE, lambda: ticks[0])
                with self.assertRaises(TimeoutError):
                    report.github_transport('t', opener, deadline)(f'/repos/{REPOSITORY}/actions/workflows?per_page=100')

    def test_each_chunk_binds_the_socket_to_what_is_left(self):
        ticks = [0.0]
        sock = mock.MagicMock()
        answer = mock.MagicMock()
        answer.status, answer.headers = 200, {}
        answer.fp.raw._sock = sock
        answer.read.side_effect = io.BytesIO(b'{}').read
        answer.__enter__.return_value = answer
        opener = mock.MagicMock()
        opener.open.return_value = answer
        deadline = report.Deadline(report.DEADLINE, lambda: ticks[0])
        ticks[0] = 230.0
        report.github_transport('t', opener, deadline)(f'/repos/{REPOSITORY}/actions/workflows?per_page=100')
        self.assertEqual(opener.open.call_args.kwargs['timeout'], 10.0)
        self.assertEqual([c.args for c in sock.settimeout.call_args_list], [(10.0,), (10.0,)])


class RealSocketTests(unittest.TestCase):
    """The body of a real response, over a real local socket (#49/7438423743): ``read(n)`` of ``http.client`` repeats ``recv`` until it has
    ``n`` bytes, so a body that arrives in drops outlives the deadline inside one call. The server sends the headers at once and the
    body one byte every 50 ms (400 bytes, 20 s): a transport bound to a 1 s deadline must raise within about a second, on 2xx and on 500."""

    DEADLINE = 1.0
    LIMIT = 2.0          # slack for a loaded host; the body alone takes 20 s

    @classmethod
    def setUpClass(cls):
        import http.server
        import threading

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                code = 500 if 'code=500' in self.path else 200
                mode = 'stall' if 'mode=stall' in self.path else 'fast' if 'mode=fast' in self.path else 'drip'
                body = b'{"total_count": 0, "workflow_runs": []}' if mode == 'fast' else b'x' * 400
                self.send_response(code)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.flush()
                try:
                    if mode == 'fast':
                        self.wfile.write(body)
                    elif mode == 'drip':
                        for index in range(len(body)):
                            self.wfile.write(body[index:index + 1])
                            self.wfile.flush()
                            time.sleep(0.05)
                    else:
                        time.sleep(30)
                except OSError:
                    pass

        class Server(http.server.ThreadingHTTPServer):
            daemon_threads = True
        cls.server = Server(('127.0.0.1', 0), Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def opener(self):
        import urllib.request
        inner = urllib.request.build_opener(urllib.request.ProxyHandler({}), report._NoRedirect)
        port = self.server.server_address[1]

        class Local:
            def open(self, request, timeout=None):
                url = f'http://127.0.0.1:{port}' + request.full_url[len(report.API):]
                return inner.open(urllib.request.Request(url, headers=dict(request.header_items()), method='GET'), timeout=timeout)
        return Local()

    def get(self, query):
        deadline = report.Deadline(self.DEADLINE)
        get = report.github_transport('t', self.opener(), deadline)
        started = time.monotonic()
        try:
            return get(f'/repos/{REPOSITORY}/actions/runs?{query}'), time.monotonic() - started, deadline
        except TimeoutError:
            return None, time.monotonic() - started, deadline

    def test_a_body_that_arrives_in_drops_is_cut_at_the_deadline_on_2xx_and_on_500(self):
        for code in (200, 500):
            for mode in ('drip', 'stall'):
                with self.subTest(code=code, mode=mode):
                    response, took, deadline = self.get(f'code={code}&mode={mode}')
                    self.assertIsNone(response)                         # never a late answer for the classifier
                    self.assertTrue(deadline.exceeded)
                    self.assertLess(took, self.LIMIT, f'the GET lasted {took:.1f} s past a {self.DEADLINE} s deadline')

    def test_a_fast_body_is_read_whole_on_2xx_and_on_500(self):
        for code in (200, 500):
            with self.subTest(code=code):
                response, took, deadline = self.get(f'code={code}&mode=fast')
                self.assertEqual((response.status, json.loads(response.body)['total_count']), (code, 0))
                self.assertFalse(deadline.exceeded)


class MainTests(unittest.TestCase):
    def arguments(self, directory, **changes):
        base = {'--reports': directory, '--contract-source': 'reference', '--op-id': 'op-promote-r9000-a1', '--window': WINDOW,
                '--config-sha256': 'a' * 64, '--repository': REPOSITORY}
        base.update(changes)
        return [item for pair in base.items() for item in pair]

    def test_the_arguments_are_checked_and_the_token_is_never_an_argument(self):
        with tempfile.TemporaryDirectory() as directory:
            for name, value in (('--op-id', 'op-recover-r1-a1'), ('--window', 'X'), ('--config-sha256', 'z'),
                                ('--repository', 'nope'), ('--contract-source', 'official')):
                with self.subTest(argument=name), contextlib.redirect_stderr(io.StringIO()), \
                        self.assertRaises(SystemExit):
                    report.main(self.arguments(directory, **{name: value}))
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                report.main(self.arguments(directory) + ['--token', 'x'])

    def test_without_a_token_the_step_refuses_with_3_and_writes_no_report(self):
        with tempfile.TemporaryDirectory() as directory:
            for token in (None, ''):
                with self.subTest(token=token), contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(report.main(self.arguments(directory), token=token), 3)
                self.assertFalse((Path(directory) / 'health-report.json').exists())

    def test_the_reference_contract_of_the_script_is_the_fixture_byte_for_byte(self):
        self.assertEqual(report.REFERENCE_CONTRACT, (ROOT / 'tests/fixtures/health/contract-reference.json').read_bytes())
        self.assertEqual(report.REFERENCE_CONTRACT, CONTRACT)

    def test_the_real_chain_with_the_fake_api_ends_in_a_state_and_prints_no_token(self):
        obs = observation('H-2')
        with tempfile.TemporaryDirectory() as directory:
            op_id = write_reports(directory, obs)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = report.main(self.arguments(directory, **{'--op-id': str(op_id), '--config-sha256':
                                                                obs.config_sha256}), token='secret-token',
                                   opener=Api().opener)
            self.assertIn(code, (0, 1, 2))
            self.assertNotIn('secret-token', out.getvalue())
            self.assertEqual(json.loads(out.getvalue())['contract_source'], 'reference')
            self.assertTrue((Path(directory) / 'health-report.json').exists())

    def test_a_slow_api_ends_in_inconclusive_with_its_reason_and_exit_2(self):
        obs = observation('H-2')
        ticks = [0.0]

        class Slow(Api):
            def open(self, request, timeout=None):
                ticks[0] += 150.0
                return super().open(request, timeout)

        with tempfile.TemporaryDirectory() as directory:
            op_id = write_reports(directory, obs)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = report.main(self.arguments(directory, **{'--op-id': str(op_id), '--config-sha256':
                                                                obs.config_sha256}), token='t',
                                   opener=Slow().opener, clock=lambda: ticks[0])
            summary = json.loads(out.getvalue())
            written = json.loads((Path(directory) / 'health-report.json').read_bytes())
        self.assertEqual((code, summary['state'], summary['actions_deadline_exceeded']), (2, 'INCONCLUSIVE', True))
        self.assertEqual(written['result'], 'INCONCLUSIVE')

    def test_a_fast_api_does_not_spend_the_deadline(self):
        obs = observation('H-2')
        with tempfile.TemporaryDirectory() as directory:
            op_id = write_reports(directory, obs)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                report.main(self.arguments(directory, **{'--op-id': str(op_id), '--config-sha256':
                                                         obs.config_sha256}), token='t', opener=Api().opener)
        self.assertIs(json.loads(out.getvalue())['actions_deadline_exceeded'], False)


if __name__ == '__main__':
    unittest.main()
