"""Replay the two sanitized D54 ZIPs and a synthetic DEV OIDC readback (no effect ports)."""
from copy import deepcopy
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from test_cycle_schedule import ROOT, adapter, runner, schedule


FIXTURES = Path(__file__).with_name('fixtures') / 'cycle_d17_hold'
HELD = runner.D17_HOLD_RUN
APPROVE = runner.D17_APPROVAL_RUN
HEAD = 'a' * 40
READBACK = 46801234567
REPO_ID = 1424800881
CATALOG = [(unit, (unit, unit + '-dev')) for unit in (
    'dotnet10', 'go1-25', 'go1-26', 'go1-27', 'java21', 'java25',
    'nodejs22', 'nodejs24', 'nodejs26', 'python3-13', 'python3-14', 'python3-15')]
NAMES = sorted('image-base-' + member for _, members in CATALOG for member in members)
GUARDED = {service: sorted(operations)
           for service, operations in runner._sibling('health_collect_guard').READ_OPERATIONS.items()}
REQUIRED = ['ecr DescribeRepositories', 'sts AssumeRoleWithWebIdentity', 'sts GetCallerIdentity']
NOW = adapter._epoch('2026-12-02T16:10:00Z')
PREFIX = f'/repos/{runner.REPOSITORY}/actions'


def zip_report(member, report, **additional):
    target = BytesIO()
    with ZipFile(target, 'w') as archive:
        archive.writestr(member, json.dumps(report))
        for name, content in additional.items():
            archive.writestr(name, content)
    return target.getvalue()


def report_from(data, member):
    with ZipFile(BytesIO(data)) as archive:
        return json.loads(archive.read(member))


class Evidence:
    def __init__(self):
        cycle = (FIXTURES / '46795777125-a1-cycle-record.zip').read_bytes()
        approval = (FIXTURES / '46796748410-a1-approve.zip').read_bytes()
        self.document = report_from(cycle, 'cycle-record.json')
        title = f'cycle DEV nodejs24 at {runner.D17_HOLD_SHA} decision {self.document["schedule_decision"]["decision"]}'
        self.runs = {
            HELD: self.run(HELD, runner.WORKFLOW_FILE, title, runner.D17_HOLD_SHA, 'failure', '02:32:06', '02:41:45'),
            APPROVE: self.run(APPROVE, runner.STAGE_WORKFLOW['approve'],
                              f'approve DEV Release {runner.D17_HOLD_RELEASE} by policy',
                              runner.D17_HOLD_SHA, 'failure', '02:39:51', '02:41:34'),
        }
        self.artifacts = {}
        self.bytes = {}
        self.latest_attempt = {}
        self.later_cycles, self.later_artifacts, self.later_jobs = {}, {}, {}
        self.add_zip(HELD, runner.D17_HOLD_RECORD[0], f'cycle-dev-record-r{HELD}-a1', cycle)
        self.add_zip(APPROVE, runner.D17_APPROVAL_REPORT[0], f'factory-v2-dev-approve-policy-reports-r{APPROVE}-a1', approval)
        self.jobs = [dict(id=14315000000, run_id=APPROVE, run_attempt=1, head_sha=runner.D17_HOLD_SHA,
                          name='Approve DEV Release by policy', conclusion='failure', steps=[
                              {'name': 'Invocation 1 of 2 - approve-by-policy --before-verifier', 'conclusion': 'failure'},
                              {'name': 'Invocation 2 of 2 - approve-by-policy (the only write)', 'conclusion': 'skipped'},
                          ])]
        self.reads = []
        self.downloads = []

    @staticmethod
    def run(run, workflow, title, sha, conclusion, started, ended):
        return {'id': run, 'run_attempt': 1, 'path': '.github/workflows/' + workflow, 'head_sha': sha,
                'display_title': title, 'head_branch': 'develop', 'event': 'workflow_dispatch',
                'status': 'completed', 'conclusion': conclusion,
                'repository': {'full_name': runner.REPOSITORY, 'id': REPO_ID}, 'head_repository': {'id': REPO_ID},
                'created_at': f'2026-12-02T{started}Z', 'run_started_at': f'2026-12-02T{started}Z',
                'updated_at': f'2026-12-02T{ended}Z'}

    def add_zip(self, run, identifier, name, data):
        origin = {'id': run, 'head_sha': self.runs[run]['head_sha'], 'head_branch': 'develop',
                  'repository_id': REPO_ID, 'head_repository_id': REPO_ID}
        self.bytes[identifier] = data
        self.artifacts[run] = dict(id=identifier, name=name, expired=False,
                                   digest='sha256:' + sha256(data).hexdigest(), workflow_run=origin)

    def readback(self, *, names=NAMES, result='PASSED', member='registry-readback.json', **overrides):
        self.runs[READBACK] = self.run(READBACK, runner.D17_READBACK_WORKFLOW, runner.D17_READBACK_TITLE,
                                       HEAD, 'success', '16:00:00', '16:02:00')
        scope = f'checked {len(names)} of {len(NAMES)} catalog repositories: ' + ', '.join(names) + '; '
        report = {'record': 'dev-registry-readback', 'schema_version': 1, 'environment': 'DEV',
                  'op_id': f'op-promote-r{READBACK}-a1', 'source_sha': HEAD, 'config_sha256': 'b' * 64,
                  'window': runner.D17_READBACK_WINDOW, 'oidc_session': f'github-r{READBACK}-a1-h0-registry',
                  'started_at': '2026-12-02T16:00:15Z', 'finished_at': '2026-12-02T16:01:23Z', 'failure': None,
                  'guard': {'allowed': GUARDED, 'seen': REQUIRED, 'refused': [], 'describe_repositories': len(NAMES)},
                  'destination_gates': {'checks': [{'check': 'registry-repositories', 'permission': 'ecr:DescribeRepositories',
                                                    'result': result, 'detail': scope + 'every image-base repository is as expected'}]}}
        report.update(overrides)
        self.add_zip(READBACK, 15808700613, f'factory-v2-dev-health-collect-reports-r{READBACK}-a1', zip_report(member, report))
        return report

    def rerun(self, attempt):
        started, ended = f'16:0{attempt * 2 - 1}:00', f'16:0{attempt * 2}:00'
        first = self.runs[HELD]
        self.later_cycles[attempt] = {**self.run(HELD, runner.WORKFLOW_FILE, first['display_title'], runner.D17_HOLD_SHA,
                                               'failure', started, ended), 'run_attempt': attempt, 'created_at': first['created_at']}
        self.later_jobs[attempt] = {'id': HELD + attempt, 'run_id': HELD, 'run_attempt': attempt, 'head_sha': runner.D17_HOLD_SHA,
                                    'name': 'Run the DEV cycle', 'conclusion': 'failure', 'steps': [
                                        {'name': 'Run the cycle', 'conclusion': 'failure'},
                                        {'name': 'Upload the cycle record', 'conclusion': 'success'},
                                    ]}
        document = deepcopy(self.document)
        natural = document.pop('schedule_decision')
        document['cycle'].update(attempt=str(attempt), op_id=runner.cycle_op_id(str(HELD), str(attempt)))
        document['continuity'].update(build_sha=None, advances=[])
        document['finops'].update(preflights=[], alert=None, measurement=None)
        document.update(stages=[], decisions=[], hold={
            'stage': 'schedule', 'code': 'GOVERNED_ADMISSION_REFUSED', 'cause': 'SCHEDULE_CHILD_IDENTITY',
            'decision': natural['decision'], 'dispatches': 0, 'detail': 'governed admission refused before the first effect',
        })
        self.seal_rerun(attempt, document)
        return document

    def seal_rerun(self, attempt, document):
        data = zip_report('cycle-record.json', document)
        identifier = 15564970600 + attempt
        self.bytes[identifier] = data
        self.later_artifacts[attempt] = dict(self.artifacts[HELD], id=identifier, name=f'cycle-dev-record-r{HELD}-a{attempt}',
                                             digest='sha256:' + sha256(data).hexdigest())

    def get(self, path, query):
        self.reads.append((path, query))
        if path.startswith(f'{PREFIX}/runs/'):
            run, op, *rest = path.removeprefix(f'{PREFIX}/runs/').split('/')
            run = int(run)
            if op == 'artifacts' and run in self.runs:
                artifacts = [deepcopy(self.artifacts[run])] if run in self.artifacts else []
                if run == HELD:
                    artifacts += deepcopy(list(self.later_artifacts.values()))
                return 200, {'total_count': len(artifacts), 'artifacts': artifacts}
            if op == 'attempts' and rest == ['1'] and run in self.runs:
                return 200, deepcopy(self.runs[run])
            if op == 'attempts' and run == HELD and rest[0] != '1':
                attempt = int(rest[0])
                if rest[1:] == ['jobs'] and attempt in self.later_jobs:
                    return 200, {'total_count': 1, 'jobs': [deepcopy(self.later_jobs[attempt])]}
                if len(rest) == 1 and attempt in self.later_cycles:
                    return 200, deepcopy(self.later_cycles[attempt])
            if op == 'attempts' and rest == ['1', 'jobs'] and run == APPROVE:
                return 200, {'total_count': len(self.jobs), 'jobs': deepcopy(self.jobs)}
            if op == 'attempts' and rest == ['1', 'jobs'] and run == READBACK:
                return 200, {'total_count': 1, 'jobs': [
                    {'id': READBACK + 1, 'run_id': READBACK, 'run_attempt': 1, 'head_sha': HEAD,
                     'name': 'Health collection DEV', 'conclusion': 'success',
                     'steps': [{'name': 'Read the DEV registry gate under OIDC', 'conclusion': 'success'}]},
                ]}
        if path == f'{PREFIX}/workflows/{runner.D17_READBACK_WORKFLOW}/runs':
            assert query['branch'] == 'develop' and query['event'] == 'workflow_dispatch'
            assert query['created'] == '>=2026-12-02T02:41:45Z'
            rows = [dict(deepcopy(run), **self.latest_attempt.get(run['id'], {})) for run in self.runs.values()
                    if run['path'] == '.github/workflows/' + runner.D17_READBACK_WORKFLOW]
            return 200, {'total_count': len(rows), 'workflow_runs': rows}
        return 404, {}

    def artifact_zip(self, repository, identifier):
        assert repository == runner.REPOSITORY
        self.downloads.append(identifier)
        return self.bytes[identifier]

    def classify(self, *, now=NOW):
        return runner.d17_hold_status(self, self, self.runs[HELD], CATALOG, HEAD, now)


class D17EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.fixture = Evidence()

    def test_no_readback_keeps_the_structured_refusal_open(self):
        incident = self.fixture.classify()
        self.assertEqual((incident['state'], incident['code']), ('OPEN_HOLD', 'HOLD_PROOF_READBACK_MISSING'))
        self.assertEqual((incident['release'], incident['attempts_used'], incident['max_attempts']),
                         ('r46795880386-a1', 1, 3))
        failure = incident['refusal']
        self.assertEqual((failure['gate'], failure['check'], failure['approval_write']),
                         ('DESTINATION', 'registry-repositories', False))
        self.assertEqual(failure['member_sha256'], 'a294fa29ada4e417d7685b95f1b330384b0f77d286b54dd33d60834a0c4e8f6b')

    def test_the_synthetic_24_of_24_closes_and_replays_with_identical_evidence(self):
        self.fixture.readback()
        artifacts = deepcopy(self.fixture.artifacts)
        closed = self.fixture.classify()
        self.assertEqual(closed, self.fixture.classify())
        self.assertEqual(closed['state'], 'CLOSED_AFTER_REMEDIATION')
        self.assertEqual((closed['attempts_used'], closed['key']), (1, self.fixture.document['schedule_decision']['key']))
        self.assertEqual(closed['readback']['checked_repositories'], NAMES)
        self.assertEqual(self.fixture.artifacts, artifacts)
        self.assertEqual(self.fixture.document['outcome'], 'HOLD')
        self.assertNotIn('dev_result', closed)
        retry_read = dict(self.fixture.runs[READBACK], id=READBACK + 2, conclusion='failure')
        self.fixture.runs[retry_read['id']] = retry_read
        self.fixture.latest_attempt[READBACK] = {'run_attempt': 2, 'conclusion': 'failure'}
        self.assertEqual(closed, self.fixture.classify())

    def test_one_missing_repository_duplicates_or_failed_result_keep_hold(self):
        for names, result in ((NAMES[:-1], 'PASSED'), (NAMES[:-1] + [NAMES[0]], 'PASSED'), (NAMES, 'FAILED')):
            with self.subTest(names=len(names), result=result):
                self.fixture.readback(names=names, result=result)
                outcome = self.fixture.classify()
                self.assertEqual((outcome['state'], outcome['code']), ('OPEN_HOLD', 'HOLD_PROOF_REGISTRY'))

    def test_wrong_artifact_origin_attempt_member_digest_and_measurement_are_refused(self):
        self.fixture.readback()
        self.fixture.artifacts[READBACK]['workflow_run']['head_sha'] = '0' * 40
        self.assertEqual(self.fixture.classify()['code'], 'HOLD_PROOF_ARTIFACT')
        self.fixture.readback()
        self.fixture.runs[READBACK]['run_attempt'] = 2
        self.assertEqual(self.fixture.classify()['code'], 'HOLD_PROOF_RUN')
        self.fixture.readback(member='another.json')
        self.assertEqual(self.fixture.classify()['code'], 'HOLD_PROOF_MEMBER')
        self.fixture.readback(guard={'allowed': GUARDED, 'seen': REQUIRED, 'refused': [], 'describe_repositories': 23})
        self.assertEqual(self.fixture.classify()['code'], 'HOLD_PROOF_READBACK')
        for seen in (REQUIRED[1:], ['ecr PutImage', *REQUIRED]):
            self.fixture.readback(guard={'allowed': GUARDED, 'seen': seen, 'refused': [], 'describe_repositories': 24})
            self.assertEqual(self.fixture.classify()['code'], 'HOLD_PROOF_READBACK')
        self.fixture.readback(source_sha='f' * 40)
        self.assertEqual(self.fixture.classify()['code'], 'HOLD_PROOF_READBACK')
        self.fixture.readback()
        self.fixture.bytes[15808700613] += b'tampered'
        self.assertEqual(self.fixture.classify()['code'], 'HOLD_PROOF_DIGEST')

    def test_unknown_approval_effect_does_not_close_even_with_a_pass(self):
        self.fixture.readback()
        self.fixture.jobs[0]['steps'].pop()
        incident = self.fixture.classify()
        self.assertEqual((incident['state'], incident['code']), ('OPEN_HOLD', 'HOLD_PROOF_APPROVAL_EFFECT'))
        self.assertNotIn('readback', incident)

    def test_a_refusal_without_explicit_null_write_or_with_p2_is_not_the_known_incident(self):
        self.fixture.readback()
        identifier = runner.D17_APPROVAL_REPORT[0]
        report = report_from(self.fixture.bytes[identifier], 'p1-ready.json')
        for remove_write, p2, reason in ((True, False, 'HOLD_PROOF_APPROVAL'), (False, True, 'HOLD_PROOF_MEMBER')):
            with self.subTest(remove_write=remove_write, p2=p2):
                changed = dict(report)
                if remove_write:
                    changed.pop('write')
                other = {'p1-ready.exit': '1\n'}
                if p2:
                    other['p2-approve.json'] = '{}'
                data = zip_report('p1-ready.json', changed, **other)
                name = self.fixture.artifacts[APPROVE]['name']
                self.fixture.add_zip(APPROVE, identifier, name, data)
                with patch.object(runner, 'D17_APPROVAL_REPORT', (identifier, self.fixture.artifacts[APPROVE]['digest'])):
                    self.assertEqual(self.fixture.classify()['code'], reason)

    def test_run_started_before_the_cycle_ended_or_still_in_progress_is_not_a_readback(self):
        self.fixture.readback()
        self.fixture.runs[READBACK].update(created_at='2026-12-02T02:41:00Z', run_started_at='2026-12-02T02:41:30Z')
        self.assertEqual(self.fixture.classify()['code'], 'HOLD_PROOF_READBACK_TIME')
        self.fixture.readback()
        self.assertEqual(self.fixture.classify(now=adapter._epoch('2026-12-02T16:01:00Z'))['code'],
                         'HOLD_PROOF_READBACK_TIME')
        self.fixture.readback(started_at='2026-12-02T02:41:00Z')
        self.assertEqual(self.fixture.classify()['code'], 'HOLD_PROOF_READBACK_TIME')

    def test_closed_incident_keeps_history_and_uses_the_previous_baseline(self):
        row = dict(self.fixture.runs[HELD], units=['nodejs24'], created=adapter._epoch('2026-12-02T02:32:06Z'))
        history = schedule.Evaluation(sha=HEAD, context={}, params={'window_seconds': 86400, 'max_baseline_age_days': 90},
                                      units=['nodejs24'], reader=self.fixture, fetcher=self.fixture, ask=None,
                                      workflows=ROOT / '.github/workflows', root=ROOT, now=NOW)
        history.catalog = CATALOG
        history._rows = [row]
        self.assertEqual(history.cycle_state('nodejs24')[0], 'OPEN_HOLD')
        self.fixture.readback()
        history.hold_closures.clear()  # a separate evaluation, with the same historical record
        baseline = history.baseline_state('nodejs24')
        self.assertEqual(baseline[0], 'EVIDENCE')
        self.assertNotEqual(baseline[1]['release'], runner.D17_HOLD_RELEASE)
        self.assertEqual(history.hold_closures['nodejs24']['state'], runner.D17_CLOSED)
        self.assertEqual(history.record_of(row)[0], 'HOLD')
        self.assertEqual(history.cycle_rows(), [row])

    def d17_history(self, run):
        row = dict(run, units=['nodejs24'], created=adapter._epoch(run['created_at']))
        history = schedule.Evaluation(sha=HEAD, context={}, params={'window_seconds': 86400, 'max_baseline_age_days': 90},
                                      units=['nodejs24'], reader=self.fixture, fetcher=self.fixture, ask=None,
                                      workflows=ROOT / '.github/workflows', root=ROOT, now=NOW)
        history.catalog, history._rows = CATALOG, [row]
        return history, row

    def test_the_original_incident_closes_with_a_proven_later_pre_effect_refusal(self):
        self.fixture.rerun(2)
        history, row = self.d17_history(self.fixture.later_cycles[2])
        self.assertEqual(history.cycle_state('nodejs24')[0], 'OPEN_HOLD')
        self.assertEqual(history.hold_closures['nodejs24']['code'], 'HOLD_PROOF_READBACK_MISSING')
        self.fixture.readback()
        history, row = self.d17_history(self.fixture.later_cycles[2])
        baseline = history.baseline_state('nodejs24')
        self.assertEqual(baseline[0], 'EVIDENCE')
        self.assertNotEqual(baseline[1]['release'], runner.D17_HOLD_RELEASE)
        closure = history.hold_closures['nodejs24']
        self.assertEqual((closure['state'], closure['cycle']['attempt'], closure['attempts_used'], closure['key']),
                         (runner.D17_CLOSED, 1, 1, self.fixture.document['schedule_decision']['key']))
        later, = closure['later_refusals']
        self.assertEqual((later['attempt'], later['cause'], later['dispatches']), (2, 'SCHEDULE_CHILD_IDENTITY', 0))
        self.assertEqual(history.record_of(row)[1]['cycle']['attempt'], '1')
        with patch.object(history, 'basis', return_value={'same': 'basis'}):
            self.assertEqual(history.started_in_window('nodejs24', {'same': 'basis'}), [HELD])
        self.assertEqual(history.cycle_rows()[0]['run_attempt'], 2)

    def test_an_unproven_earlier_rerun_keeps_the_hold_even_with_a_clean_latest_and_readback(self):
        self.fixture.readback()
        clean = self.fixture.rerun(2)
        self.fixture.rerun(3)
        for change in ('dispatch', 'decision', 'record', 'jobs'):
            with self.subTest(change=change):
                document = deepcopy(clean)
                if change == 'dispatch':
                    document['hold']['dispatches'] = 1
                elif change == 'decision':
                    document['hold']['decision'] += 'a'
                if change == 'record':
                    self.fixture.later_artifacts.pop(2)
                else:
                    self.fixture.seal_rerun(2, document)
                if change == 'jobs':
                    self.fixture.later_jobs.pop(2)
                history, _ = self.d17_history(self.fixture.later_cycles[3])
                self.assertEqual(history.cycle_state('nodejs24')[0], 'OPEN_HOLD')
                closure = history.hold_closures['nodejs24']
                self.assertEqual((closure['state'], closure['code']), ('OPEN_HOLD', 'HOLD_PROOF_LATER_ATTEMPT'))
                self.assertIn('a2:', closure['detail'])
                self.assertNotIn('readback', closure)

    def test_the_expired_or_missing_d17_record_does_not_fall_back_to_a_baseline(self):
        row = dict(self.fixture.runs[HELD], units=['nodejs24'], created=adapter._epoch('2026-12-02T02:32:06Z'))
        for removed in (False, True):
            if removed:
                self.fixture.artifacts.pop(HELD)
            else:
                self.fixture.artifacts[HELD]['expired'] = True
            history = schedule.Evaluation(sha=HEAD, context={}, params={'window_seconds': 86400, 'max_baseline_age_days': 90},
                                          units=['nodejs24'], reader=self.fixture, fetcher=self.fixture, ask=None,
                                          workflows=ROOT / '.github/workflows', root=ROOT, now=NOW + 90 * 86400)
            history.catalog, history._rows = CATALOG, [row]
            with self.assertRaises(schedule.Stop) as stopped:
                history.baseline_state('nodejs24')
            self.assertEqual((stopped.exception.code, stopped.exception.data['hold_code']),
                             ('UNIT_OPEN_HOLD', 'RECORD_EXPIRED'))
            self.assertEqual(history.hold_closures['nodejs24']['state'], 'OPEN_HOLD')

    def test_the_closure_charges_downloads_before_crossing_the_request_budget(self):
        self.fixture.readback()
        counted = schedule.CountingReader(self.fixture, 400)
        counted.made = 391
        try:
            closure = runner.d17_hold_status(counted, self.fixture, self.fixture.runs[HELD], CATALOG, HEAD, NOW)
        except schedule.BudgetExceeded:
            pass
        else:
            self.assertEqual(closure['state'], 'OPEN_HOLD')
        self.assertTrue(counted.exceeded)
        spent = len(self.fixture.reads) + 2 * len(self.fixture.downloads)
        self.assertEqual(counted.made, 391 + spent)
        self.assertLessEqual(counted.made, 400)

    def test_a_closed_run_consumes_its_second_source_key_without_consuming_the_next_window(self):
        row = dict(self.fixture.runs[HELD], units=['nodejs24'], created=adapter._epoch('2026-12-02T02:32:06Z'))
        basis = {part: '1' * 64 for part in schedule.BASIS}
        second = {'reasons': ['WOLFI_CHANGED'], 'upstream': [], 'wolfi': {'changed_count': 1, 'changed': [
            {'package': 'libssl3', 'arch': 'x86_64', 'available': '3.5.10-r0'},
        ]}}
        key_basis = schedule._second_source_basis(basis, second)
        old_window = self.fixture.document['schedule_decision']['window']
        old_key = schedule.dedup_key('nodejs24', key_basis, old_window)
        closure = {'state': runner.D17_CLOSED, 'cycle_run': HELD, 'window': old_window, 'key': old_key}
        for now in (NOW, NOW + 86400):
            history = schedule.Evaluation(sha=HEAD, context={}, params={'window_seconds': 86400, 'max_baseline_age_days': 90},
                                          units=['nodejs24'], reader=self.fixture, fetcher=self.fixture, ask=None,
                                          workflows=ROOT / '.github/workflows', root=ROOT, now=now)
            history.catalog, history._rows = CATALOG, [row]
            with (patch.object(runner, 'd17_hold_status', return_value=closure),
                  patch.object(history, 'basis', return_value=basis),
                  patch.object(history, 'second_source', return_value=second)):
                decision = history.decide('nodejs24')
            if now == NOW:
                self.assertEqual((decision['code'], decision['data']['runs']), ('KEY_ALREADY_STARTED', [HELD]))
            else:
                self.assertEqual((decision['decision'], decision['action']), ('ELIGIBLE', 'CYCLE'))
                self.assertEqual(decision['dedup_key'], schedule.dedup_key('nodejs24', key_basis, history.window))
                self.assertNotEqual(decision['dedup_key'], old_key)
