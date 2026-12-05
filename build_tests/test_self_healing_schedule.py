"""The scheduled link of the daily self-healing (#215, reservation 7415305859, approval 7421230200).

No network: a fake GitHub (the GETs the link makes), a fake artifact fetcher and a fixed clock. ``adapter._settle``, the
correlation of a POST with its run, is the cycle's and is proven by its own suites; here it is replaced where a request
is sent, and the request itself is checked byte for byte.
"""
from datetime import datetime, timezone
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import zipfile

ROOT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / f'pipeline/scripts/{name}.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


link = load('self_healing_schedule')
R = link.REPOSITORY
SHA = 'a' * 40
RUN, ATTEMPT = 900, 1
DAY = '20261205'


def at(hour, minute=0):
    return int(datetime(2026, 12, 5, hour, minute, tzinfo=timezone.utc).timestamp())


def zipped(member, document):
    data = io.BytesIO()
    with zipfile.ZipFile(data, 'w') as archive:
        archive.writestr(member, json.dumps(document))
    return data.getvalue()


class GitHub:
    """The GETs of the link. ``fail`` names path prefixes that answer 500."""

    def __init__(self):
        self.schedule_runs = []           # rows of cycle-schedule.yml
        self.artifacts = {}               # run id -> artifact rows
        self.active = {}                  # status -> run rows
        self.develop = SHA
        self.runs = {}                    # run id -> run body
        self.children = {}                # workflow file -> run rows
        self.first = {}                   # run id -> body of its first attempt, when it differs from the run
        self.fail = set()
        self.asked = []
        # The admissions of the slots (#179/7429412689). None: the run ``admitted_as`` (run, attempt, sha) holds the admission of
        # every slot, listed by its run and by the name of the slot, its ZIP in the fetcher. A list replaces both listings: each run
        # lists its own rows, the name lists every row. ``global_lag``: the listing by name answers 0/0 (#179/7432045159).
        self.admissions = None
        self.admitted_as = (RUN, ATTEMPT, SHA)
        self.global_lag = False
        self.fetcher = None

    def get(self, path, query):
        self.asked.append((path, dict(query)))
        if any(path.startswith(prefix) for prefix in self.fail):
            return 500, {}
        base = f'/repos/{R}'
        if path == f'{base}/actions/artifacts':
            rows = self.admissions if self.admissions is not None else [admission(self.fetcher, query['name'], *self.admitted_as)]
            rows = [] if self.global_lag else [row for row in rows if row['name'] == query['name']]
            return 200, {'total_count': len(rows), 'artifacts': rows}
        if path == f'{base}/actions/workflows/cycle-schedule.yml/runs':
            return 200, {'total_count': len(self.schedule_runs), 'workflow_runs': self.schedule_runs}
        if path.startswith(f'{base}/actions/workflows/') and path.endswith('/runs'):
            rows = self.children.get(path.split('/')[-2], [])
            return 200, {'total_count': len(rows), 'workflow_runs': rows}
        if path.startswith(f'{base}/actions/runs/') and path.endswith('/artifacts'):
            run = int(path.split('/')[-2])
            rows = list(self.artifacts.get(run, [])) + self.admissions_of(run)
            return 200, {'total_count': len(rows), 'artifacts': rows}
        if path == f'{base}/actions/runs':
            rows = self.active.get(query['status'], [])
            return 200, {'total_count': len(rows), 'workflow_runs': rows}
        if path == f'{base}/branches/develop':
            return 200, {'commit': {'sha': self.develop}}
        if path.startswith(f'{base}/actions/runs/') and path.endswith('/attempts/1'):
            run = self.first.get(int(path.split('/')[-3])) or self.runs.get(int(path.split('/')[-3]))
            return (200, dict(run, run_attempt=1)) if run else (404, {})
        if path.startswith(f'{base}/actions/runs/'):
            run = self.runs.get(int(path.split('/')[-1]))
            return (200, run) if run else (404, {})
        raise AssertionError(path)

    def admissions_of(self, run):
        if self.admissions is not None:
            return [row for row in self.admissions if row['workflow_run']['id'] == run]
        if run != self.admitted_as[0]:
            return []
        start = int(datetime(2026, 12, 4, tzinfo=timezone.utc).timestamp()) + 17 * 60
        return [admission(self.fetcher, link.admission_name(start + hours * 3600), *self.admitted_as) for hours in range(0, 72, 2)]


class Fetcher:
    def __init__(self):
        self.zips = {}

    def artifact_zip(self, repository, artifact_id):
        assert repository == R
        return self.zips[artifact_id]


def admission(fetcher, slot_name, run=RUN, attempt=ATTEMPT, sha=SHA, artifact_id=None, **changes):
    """The admission of a slot that the evaluate job of ``run`` uploaded (cycle_schedule.Admission), its ZIP in the fetcher;
    ``changes`` alter its document only."""
    name = slot_name
    document = {'record': 'cycle-schedule-admission', 'schema_version': 1, 'repository': R, 'state': 'ADMITTED', 'code': None,
                'name': name, 'run_id': run, 'attempt': attempt, 'sha': sha, **changes}
    raw = zipped('admission.json', document)
    identifier = artifact_id or 8000 + len(fetcher.zips)
    fetcher.zips[identifier] = raw
    return {'id': identifier, 'name': name, 'expired': False, 'workflow_run': {'id': run, 'head_sha': sha},
            'digest': 'sha256:' + hashlib.sha256(raw).hexdigest(), 'created_at': '2026-12-05T08:18:00Z'}


def run_body(run_id, workflow, title, status='completed', sha=SHA):
    return {'id': run_id, 'run_attempt': 1, 'path': f'.github/workflows/{workflow}', 'event': 'workflow_dispatch',
            'status': status, 'conclusion': 'success' if status == 'completed' else None, 'head_branch': 'develop',
            'head_sha': sha, 'display_title': title, 'created_at': '2026-12-05T08:20:00Z',
            'repository': {'full_name': R}, 'triggering_actor': {'login': 'github-actions[bot]'}}


class Base(unittest.TestCase):
    def setUp(self):
        self.github, self.fetcher = GitHub(), Fetcher()
        self.github.fetcher = self.fetcher
        self.next_artifact = 1000
        self.github.schedule_runs.append(self.schedule_row(RUN))
        self.now = at(8, 20)
        self.env = {'GITHUB_REPOSITORY': R, 'GITHUB_REF': 'refs/heads/develop',
                    'GITHUB_WORKFLOW_REF': f'{R}/.github/workflows/cycle-schedule.yml@refs/heads/develop',
                    'GITHUB_EVENT_NAME': 'schedule', 'SELF_HEALING_SCHEDULE_ENABLED': 'true', 'SCHEDULE_CRON': '17 */2 * * *',
                    'GITHUB_SHA': SHA, 'GITHUB_RUN_ID': str(RUN), 'GITHUB_RUN_ATTEMPT': str(ATTEMPT)}
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dir = Path(temp.name)
        self.env.update(RUNNER_TEMP=str(self.dir), GITHUB_OUTPUT=str(self.dir / 'out'), GITHUB_STEP_SUMMARY=str(self.dir / 'summary'))

    def schedule_row(self, run):
        return {'id': run, 'path': '.github/workflows/cycle-schedule.yml', 'head_branch': 'develop', 'repository': {'full_name': R}}

    def link(self, **env):
        return link.Link({**self.env, **env}, self.github, self.fetcher, lambda: self.now)

    def artifact(self, run, name, member, document, sha=SHA, created='2026-12-05T08:19:00Z'):
        self.next_artifact += 1
        raw = zipped(member, document)
        row = {'id': self.next_artifact, 'name': name, 'workflow_run': {'id': run, 'head_sha': sha}, 'expired': False,
               'digest': 'sha256:' + hashlib.sha256(raw).hexdigest(), 'created_at': created}
        self.fetcher.zips[row['id']] = raw
        self.github.artifacts.setdefault(run, []).append(row)
        if not any(r['id'] == run for r in self.github.schedule_runs):
            self.github.schedule_runs.append(self.schedule_row(run))
        return row

    def prior(self, step, run, *, receipt=None, child=None, day=DAY, extra=None):
        """A prior attempt's intent of ``step`` and, if ``receipt`` names a state, its receipt."""
        other = link.Link({**self.env, 'GITHUB_RUN_ID': str(run)}, self.github, self.fetcher, lambda: self.now)
        default = {'stable_reads': 'auto'} if step == 'deteccao' else {'first_run': 'false', 'detection_run': '500'}
        intent = other.intent(day, step, extra or default)
        self.artifact(run, link.intent_name(day, step, run, 1), 'intent.json', intent)
        if receipt:
            self.artifact(run, link.receipt_name(day, step, run, 1), 'receipt.json',
                          {'schema_version': 1, 'record': 'self-healing-step-receipt', 'intencao': intent, 'estado': receipt,
                           'motivo': None, 'filho': {'workflow': link.STEPS[step], 'id': child, 'attempt': 1, 'sha': SHA}
                           if child else None})
        return intent

    def detection_artifact(self, run_id, attempt=1, raw=b'detection', run=None, sha=SHA):
        """The artifact a detection attempt uploads (``self-healing-detection-r<run>-a<attempt>``)."""
        row = {'id': 5000 + run_id * 10 + attempt, 'name': f'self-healing-detection-r{run_id}-a{attempt}', 'expired': False,
               'workflow_run': {'id': run or run_id, 'head_sha': sha}, 'digest': 'sha256:' + hashlib.sha256(raw).hexdigest(),
               'created_at': '2026-12-05T08:40:00Z'}
        self.github.artifacts.setdefault(run_id, []).append(row)
        return row

    def child(self, run_id, intent, **changes):
        """The run the intent's request created (authentic unless ``changes`` say otherwise)."""
        body = dict(run_body(run_id, intent['workflow'], intent['titulo']), **changes)
        self.github.runs[run_id] = body
        return body


class Authorization(Base):
    def test_only_its_own_activation_on_develop_of_this_repository(self):
        self.link()
        self.link(SCHEDULE_CRON='32 */2 * * *')            # the second opportunity of the slot (#179/7429412689)
        self.link(GITHUB_EVENT_NAME='workflow_dispatch', SELF_HEALING_SCHEDULE_ENABLED='', SELF_HEALING_STEP='true')
        for changes in ({'SELF_HEALING_SCHEDULE_ENABLED': ''}, {'SCHEDULE_CRON': '17 11 * * *'}, {'SCHEDULE_CRON': '32 */3 * * *'},
                        {'SCHEDULE_CRON': ''}, {'GITHUB_REF': 'refs/heads/x'},
                        {'GITHUB_EVENT_NAME': 'push'}, {'GITHUB_REPOSITORY': 'other/repo'},
                        {'GITHUB_EVENT_NAME': 'workflow_dispatch', 'SELF_HEALING_STEP': 'false'},
                        {'GITHUB_SHA': 'nope'}, {'GITHUB_RUN_ID': '0'}):
            with self.subTest(changes):
                with self.assertRaises(link.Hold) as error:
                    self.link(**changes)
                self.assertEqual(error.exception.code, 'SELF_HEALING_NOT_AUTHORIZED')


class Prepare(Base):
    def prepare(self, **env):
        return self.link(**env).prepare(self.dir / 'intent.json')

    def test_the_first_step_of_the_day_is_the_detection_from_the_start_slot(self):
        self.now = at(6, 20)
        self.assertEqual(self.prepare(), {'action': 'NOTHING_DUE', 'motivo': 'ANTES_DO_INICIO', 'intent_key': ''})
        self.assertFalse((self.dir / 'intent.json').exists())
        # a manual proof has no start slot
        out = self.prepare(GITHUB_EVENT_NAME='workflow_dispatch', SELF_HEALING_STEP='true')
        self.assertEqual(out, {'action': 'DETECCAO', 'motivo': '', 'intent_key': f'{DAY}-deteccao'})

    def test_the_detection_intent_names_everything_the_request_will_carry(self):
        self.assertEqual(self.prepare(), {'action': 'DETECCAO', 'motivo': '', 'intent_key': f'{DAY}-deteccao'})
        intent = json.loads((self.dir / 'intent.json').read_text())
        token = f'r{RUN}-a{ATTEMPT}.{DAY}.deteccao'
        self.assertEqual(intent, {'schema_version': 1, 'record': 'self-healing-step-intent', 'repository': R,
                                  'workflow': 'self-healing-detection-dev.yml', 'sha': SHA, 'run': RUN, 'attempt': ATTEMPT,
                                  'dia': DAY, 'passo': 'deteccao', 'token': token,
                                  'titulo': f'detecta DEV at {SHA} intent {token}',
                                  'inputs': {'sha': SHA, 'stable_reads': 'auto', 'intent': token}})

    def test_a_run_that_operates_defers_the_step_and_the_quiet_ones_do_not(self):
        quiet = [{'id': RUN, 'path': '.github/workflows/cycle-schedule.yml', 'status': 'in_progress'},
                 {'id': 2, 'path': '.github/workflows/ci.yml', 'status': 'in_progress'},
                 {'id': 3, 'path': '.github/workflows/identity-gate.yml', 'status': 'queued'},
                 {'id': 4, 'path': '.github/workflows/cycle-schedule.yml', 'status': 'pending'}]
        self.github.active = {'in_progress': quiet[:2], 'queued': quiet[2:3], 'pending': quiet[3:]}
        self.assertEqual(self.prepare()['action'], 'DETECCAO')
        for status, workflow in (('in_progress', 'cycle-dev.yml'), ('queued', 'promote-dev.yml'), ('waiting', 'recover-hom.yml'),
                                 ('requested', 'self-healing-detection-dev.yml'), ('pending', 'resumo-diario.yml')):
            with self.subTest(status=status):
                self.github.active = {status: [{'id': 7, 'path': f'.github/workflows/{workflow}', 'status': status}]}
                with self.assertRaises(link.Deferred) as deferred:
                    self.prepare()
                self.assertEqual(deferred.exception.code, 'OPERACAO_ATIVA')
                self.assertEqual(deferred.exception.detail[0]['path'], f'.github/workflows/{workflow}')
        self.assertEqual({q['status'] for _, q in self.github.asked if 'status' in q},
                         {'in_progress', 'queued', 'waiting', 'requested', 'pending'})

    def test_a_failed_read_or_a_moved_develop_defers(self):
        self.github.fail.add(f'/repos/{R}/actions/runs')
        with self.assertRaises(link.Deferred) as deferred:
            self.link().exclusion()
        self.assertEqual(deferred.exception.code, 'LEITURA_DE_RUNS_FALHOU')
        self.github.fail.clear()
        self.github.fail.add(f'/repos/{R}/branches')
        with self.assertRaises(link.Deferred) as deferred:
            self.prepare()
        self.assertEqual(deferred.exception.code, 'LEITURA_DO_DEVELOP_FALHOU')
        self.github.fail.clear()
        self.github.develop = 'b' * 40
        with self.assertRaises(link.Deferred) as deferred:
            self.prepare()
        self.assertEqual(deferred.exception.code, 'DEVELOP_MOVEU')

    def test_after_the_detection_the_summary_waits_for_it_and_then_names_it(self):
        intent = self.prior('deteccao', 800, receipt=link.SENT, child=500)
        self.github.runs[500] = run_body(500, link.DETECTION, intent['titulo'], status='in_progress')
        with self.assertRaises(link.Deferred) as deferred:
            self.prepare()
        self.assertEqual((deferred.exception.code, deferred.exception.detail), ('DETECCAO_EM_CURSO', [500]))
        self.github.runs[500] = run_body(500, link.DETECTION, intent['titulo'])
        artifact = self.detection_artifact(500)
        self.now = at(10, 20)
        self.assertEqual(self.prepare(), {'action': 'RESUMO', 'motivo': '', 'intent_key': f'{DAY}-resumo'})
        saved = json.loads((self.dir / 'intent.json').read_text())
        token = f'r{RUN}-a{ATTEMPT}.{DAY}.resumo'
        self.assertEqual((saved['workflow'], saved['titulo'], saved['inputs']),
                         ('resumo-diario.yml', f'resumo diario workflow_dispatch at {SHA} intent {token}',
                          {'sha': SHA, 'first_run': 'false', 'detection_run': '500', 'detection_attempt': '1',
                           'detection_digest': artifact['digest'], 'intent': token}))

    def test_a_detection_that_is_not_the_one_of_the_intent_is_never_named(self):
        intent = self.prior('deteccao', 800, receipt=link.SENT, child=500)
        self.github.runs[500] = run_body(500, 'promote-dev.yml', 'x')
        with self.assertRaises(link.Hold) as hold:
            self.prepare()
        self.assertEqual(hold.exception.code, 'SELF_HEALING_CHILD_NOT_AUTHENTICATED')
        # the first attempt authenticates, and the run read to enable the summary is no longer that detection
        self.child(500, intent)
        self.github.first[500] = dict(self.github.runs[500])
        self.github.runs[500] = dict(self.github.runs[500], head_sha='c' * 40)
        with self.assertRaises(link.Hold) as hold:
            self.prepare()
        self.assertEqual(hold.exception.code, 'SELF_HEALING_CHILD_NOT_AUTHENTICATED')
        # a read that fails is deferred, never decided
        del self.github.runs[500]
        with self.assertRaises(link.Deferred) as deferred:
            self.prepare()
        self.assertEqual(deferred.exception.code, 'DETECCAO_ILEGIVEL')

    def test_the_child_is_authenticated_on_every_path_by_its_first_attempt(self):
        # review 7422804990, P2: actor, first attempt, creation window and the whole identity, or HOLD with no request
        intent = self.prior('deteccao', 800)                  # no receipt: found by its title
        cases = {'a person dispatched it': {'triggering_actor': {'login': 'someone'}},
                 'created before the intent': {'created_at': '2026-12-05T08:10:00Z'},
                 'created after the job': {'created_at': '2026-12-05T08:45:00Z'},
                 'another commit': {'head_sha': 'c' * 40},
                 'another branch': {'head_branch': 'other'}}
        for name, changes in cases.items():
            with self.subTest(name):
                child = self.child(501, intent, **changes)
                self.github.children[link.DETECTION] = [child]
                with self.assertRaises(link.Hold) as hold:
                    self.prepare()
                self.assertEqual(hold.exception.code, 'SELF_HEALING_CHILD_NOT_AUTHENTICATED')
        # a re-run of the child keeps the identity of its first attempt, and the step is decided on that attempt
        child = self.child(501, intent, status='in_progress', run_attempt=2)
        self.github.first[501] = run_body(501, intent['workflow'], intent['titulo'])
        self.github.children[link.DETECTION] = [child]
        first = self.detection_artifact(501, 1, b'a1')
        self.assertEqual(self.prepare()['action'], 'RESUMO')
        inputs = json.loads((self.dir / 'intent.json').read_text())['inputs']
        self.assertEqual((inputs['detection_attempt'], inputs['detection_digest']), ('1', first['digest']))
        (self.dir / 'intent.json').unlink()
        self.github.artifacts[501].remove(first)
        # an authentic child next to one with the same title that is not: HOLD
        self.github.children[link.DETECTION] = [child, run_body(502, intent['workflow'], intent['titulo'])]
        self.github.runs[502] = dict(run_body(502, intent['workflow'], intent['titulo']), triggering_actor={'login': 'someone'})
        with self.assertRaises(link.Hold):
            self.prepare()

    def test_the_summary_names_the_authenticated_attempt_and_its_artifact_never_the_current(self):
        # review 7423688078: a1 failed, a manual a2 passed; the summary consumes a1, the request of the intent
        intent = self.prior('deteccao', 800, receipt=link.SENT, child=500)
        self.child(500, intent, run_attempt=2)                              # the current attempt: a2, success
        self.github.first[500] = dict(run_body(500, link.DETECTION, intent['titulo']), conclusion='failure')
        first = self.detection_artifact(500, 1, b'a1 unavailable')
        self.detection_artifact(500, 2, b'a2 available')
        self.assertEqual(self.prepare()['action'], 'RESUMO')
        inputs = json.loads((self.dir / 'intent.json').read_text())['inputs']
        self.assertEqual((inputs['detection_run'], inputs['detection_attempt'], inputs['detection_digest']),
                         ('500', '1', first['digest']))

    def test_an_authenticated_attempt_that_left_no_artifact_is_named_with_no_digest(self):
        intent = self.prior('deteccao', 800, receipt=link.SENT, child=500)
        self.child(500, intent)
        self.prepare()
        self.assertEqual(json.loads((self.dir / 'intent.json').read_text())['inputs']['detection_digest'], '')

    def test_an_artifact_of_the_first_attempt_that_is_not_one_holds(self):
        for name, extra in (('two', {}), ('another run', {'run': 7}), ('another commit', {'sha': 'c' * 40})):
            with self.subTest(name):
                self.setUp()
                intent = self.prior('deteccao', 800, receipt=link.SENT, child=500)
                self.child(500, intent)
                self.detection_artifact(500, 1, b'one', **extra)
                if name == 'two':
                    self.detection_artifact(500, 1, b'two')['id'] += 1000
                with self.assertRaises(link.Hold) as hold:
                    self.prepare()
                self.assertEqual(hold.exception.code, 'SELF_HEALING_DETECTION_ARTIFACT')

    def test_the_summary_child_is_authenticated_too(self):
        # the summary step has no later read: its own authentication is the only one
        intent = self.prior('resumo', 801)                   # no receipt: found by its title
        self.github.children[link.SUMMARY] = [self.child(600, intent, triggering_actor={'login': 'someone'})]
        with self.assertRaises(link.Hold) as hold:
            self.prepare()
        self.assertEqual(hold.exception.code, 'SELF_HEALING_CHILD_NOT_AUTHENTICATED')

    def test_a_summary_receipt_whose_child_is_on_another_commit_holds(self):
        intent = self.prior('resumo', 801, receipt=link.SENT, child=600)
        self.child(600, intent, head_sha='c' * 40)
        with self.assertRaises(link.Hold) as hold:
            self.prepare()
        self.assertEqual(hold.exception.code, 'SELF_HEALING_CHILD_NOT_AUTHENTICATED')

    def test_two_authentic_children_of_one_title_hold(self):
        intent = self.prior('deteccao', 800)
        self.github.children[link.DETECTION] = [self.child(501, intent), self.child(503, intent)]
        with self.assertRaises(link.Hold) as hold:
            self.prepare()
        self.assertEqual(hold.exception.code, 'SELF_HEALING_PRIOR_UNKNOWN')

    def test_a_receipt_keeps_its_child_bound_to_the_intent(self):
        intent = self.prior('deteccao', 800, receipt=link.SENT, child=500)
        self.child(500, intent, display_title=intent['titulo'] + 'x')      # its first attempt is not the request
        with self.assertRaises(link.Hold) as hold:
            self.prepare()
        self.assertEqual(hold.exception.code, 'SELF_HEALING_CHILD_NOT_AUTHENTICATED')
        receipt_row = self.github.artifacts[800][1]
        for changes in ({'sha': 'c' * 40}, {'workflow': 'resumo-diario.yml'}, {'attempt': 2}, {'id': '500'}):
            with self.subTest(changes):
                raw = zipped('receipt.json', {'intencao': intent, 'estado': link.SENT,
                                              'filho': dict({'workflow': link.DETECTION, 'id': 500, 'attempt': 1, 'sha': SHA}, **changes)})
                self.fetcher.zips[receipt_row['id']] = raw
                receipt_row['digest'] = 'sha256:' + hashlib.sha256(raw).hexdigest()
                with self.assertRaises(link.Hold) as hold:
                    self.prepare()
                self.assertEqual(hold.exception.code, 'SELF_HEALING_HISTORY_NOT_READ')

    def test_the_day_ends_with_the_summary(self):
        self.prior('deteccao', 800, receipt=link.SENT, child=500)
        self.child(600, self.prior('resumo', 801, receipt=link.SENT, child=600))
        self.assertEqual(self.prepare(), {'action': 'NOTHING_DUE', 'motivo': 'DIA_CONCLUIDO', 'intent_key': ''})

    def test_an_intent_that_was_never_sent_frees_the_step_and_another_day_is_ignored(self):
        self.prior('deteccao', 800, receipt=link.NOT_SENT)
        self.prior('deteccao', 801, receipt=link.SENT, child=500, day='20261204')
        self.prior('resumo', 802, receipt=link.SENT, child=600, day='20261204')
        self.assertEqual(self.prepare()['action'], 'DETECCAO')

    def test_an_intent_without_a_receipt_is_found_by_its_title_or_holds(self):
        intent = self.prior('deteccao', 800)
        with self.assertRaises(link.Hold) as hold:
            self.prepare()
        self.assertEqual(hold.exception.code, 'SELF_HEALING_PRIOR_UNKNOWN')
        child = run_body(501, link.DETECTION, intent['titulo'], status='in_progress')
        self.github.children[link.DETECTION] = [child]
        self.github.runs[501] = child
        with self.assertRaises(link.Deferred) as deferred:
            self.prepare()
        self.assertEqual((deferred.exception.code, deferred.exception.detail), ('DETECCAO_EM_CURSO', [501]))
        # the same title on another commit is not this child, and two children are never chosen between
        other = dict(child, head_sha='c' * 40)
        self.github.children[link.DETECTION] = [other]
        self.github.runs[501] = other
        with self.assertRaises(link.Hold):
            self.prepare()
        self.github.runs[501] = child
        self.github.children[link.DETECTION] = [child, dict(child, id=502)]
        with self.assertRaises(link.Hold):
            self.prepare()
        self.prior('deteccao', 803, receipt=link.UNCERTAIN)       # an uncertain one is looked up the same way
        self.github.children[link.DETECTION] = [child]
        with self.assertRaises(link.Hold):                       # its title has no child: unknown
            self.prepare()

    def test_two_requests_of_one_step_hold(self):
        self.child(500, self.prior('deteccao', 800, receipt=link.SENT, child=500))
        self.child(501, self.prior('deteccao', 801, receipt=link.SENT, child=501))
        with self.assertRaises(link.Hold) as hold:
            self.prepare()
        self.assertEqual(hold.exception.code, 'SELF_HEALING_HISTORY_AMBIGUOUS')

    def test_a_history_that_does_not_bind_holds(self):
        intent = self.prior('deteccao', 800, receipt=link.SENT, child=500)
        self.child(500, intent)
        # a receipt of another intent, with a child that would authenticate
        row = self.github.artifacts[800][1]
        raw = zipped('receipt.json', {'intencao': dict(intent, sha='c' * 40), 'estado': link.SENT,
                                      'filho': {'workflow': link.DETECTION, 'id': 500, 'attempt': 1, 'sha': SHA}})
        self.fetcher.zips[row['id']] = raw
        row['digest'] = 'sha256:' + hashlib.sha256(raw).hexdigest()
        with self.assertRaises(link.Hold) as hold:
            self.prepare()
        self.assertEqual(hold.exception.code, 'SELF_HEALING_HISTORY_NOT_READ')
        # an artifact of another run, and an unreadable listing
        self.github.artifacts[800][0]['workflow_run']['id'] = 1
        with self.assertRaises(link.Hold):
            self.prepare()
        self.github.fail.add(f'/repos/{R}/actions/workflows/cycle-schedule.yml')
        with self.assertRaises(link.Hold):
            self.prepare()


class Send(Base):
    def prepared(self, **env):
        out = self.link(**env).prepare(self.dir / 'intent.json')
        intent = json.loads((self.dir / 'intent.json').read_text())
        row = self.artifact(RUN, link.intent_name(DAY, intent['passo'], RUN, ATTEMPT), 'intent.json', intent)
        return out, intent, row

    def send(self, row, transport, settle):
        with mock.patch.object(link.adapter, '_settle', settle):
            return self.link().send(row['name'], row['id'], row['digest'][7:], self.dir / 'receipt.json', transport, lambda _: None)

    def test_the_one_request_is_the_intent_and_the_receipt_names_its_child(self):
        _, intent, row = self.prepared()
        transport = mock.Mock()
        transport.dispatch.return_value = {'status': 204, 'body': None}
        observed = {'state': 'IN_FLIGHT', 'run': {'id': 777}}
        settle = mock.Mock(return_value=('RECONCILED_BY_LISTING', None, 'by listing', observed, [777]))
        out = self.send(row, transport, settle)
        self.assertEqual(out, {'estado': 'ENVIADO', 'motivo': '', 'receipt_written': 'true'})
        request = transport.dispatch.call_args.args[0]
        self.assertEqual(request, {'method': 'POST', 'path': f'/repos/{R}/actions/workflows/self-healing-detection-dev.yml/dispatches',
                                   'body': {'ref': 'develop', 'inputs': intent['inputs']}})
        dispatch = settle.call_args.args[0]
        self.assertEqual((dispatch['workflow_path'], dispatch['workflow_sha'], dispatch['correlation']['expected_display_title']),
                         ('.github/workflows/self-healing-detection-dev.yml', SHA, intent['titulo']))
        receipt = json.loads((self.dir / 'receipt.json').read_text())
        self.assertEqual((receipt['estado'], receipt['intencao'], receipt['filho']),
                         ('ENVIADO', intent, {'workflow': 'self-healing-detection-dev.yml', 'id': 777, 'attempt': 1, 'sha': SHA}))
        # the journal of this attempt refuses a second request
        with self.assertRaises(link.Hold) as hold:
            (self.dir / 'receipt.json').unlink()
            self.send(row, transport, settle)
        self.assertEqual(hold.exception.code, 'SELF_HEALING_PRIOR_UNKNOWN')
        self.assertEqual(transport.dispatch.call_count, 1)

    def test_an_operation_that_started_after_the_intent_stops_the_request(self):
        _, intent, row = self.prepared()
        self.github.active = {'queued': [{'id': 9, 'path': '.github/workflows/cycle-dev.yml', 'status': 'queued'}]}
        transport = mock.Mock()
        out = self.send(row, transport, mock.Mock())
        self.assertEqual(out, {'estado': 'NAO_ENVIADO', 'motivo': 'OPERACAO_ATIVA', 'receipt_written': 'true'})
        transport.dispatch.assert_not_called()
        self.assertEqual(json.loads((self.dir / 'receipt.json').read_text())['intencao'], intent)

    def test_an_intent_taken_meanwhile_is_not_sent(self):
        _, _, row = self.prepared()
        # taken by another attempt whose detection is still running: superseded, never deferred
        self.child(500, self.prior('deteccao', 805, receipt=link.SENT, child=500), status='in_progress')
        transport = mock.Mock()
        out = self.send(row, transport, mock.Mock())
        self.assertEqual((out['estado'], out['motivo']), ('NAO_ENVIADO', 'INTENCAO_SUPERADA'))
        transport.dispatch.assert_not_called()

    def test_a_hold_before_the_request_writes_a_receipt_that_frees_the_step(self):
        _, _, row = self.prepared()
        self.prior('deteccao', 806)                       # an intent with no receipt and no child: unknown
        transport = mock.Mock()
        with self.assertRaises(link.Hold) as hold:
            self.send(row, transport, mock.Mock())
        self.assertEqual((hold.exception.code, hold.exception.outputs['estado']), ('SELF_HEALING_PRIOR_UNKNOWN', 'NAO_ENVIADO'))
        receipt = json.loads((self.dir / 'receipt.json').read_text())
        self.assertEqual((receipt['estado'], receipt['motivo']), ('NAO_ENVIADO', 'SELF_HEALING_PRIOR_UNKNOWN'))
        transport.dispatch.assert_not_called()

    def test_a_source_that_changed_after_the_intent_holds_without_a_request(self):
        # review 7423688078: the artifact of the admitted attempt is another one at the request: HOLD, NAO_ENVIADO, no POST
        intent = self.prior('deteccao', 800, receipt=link.SENT, child=500)
        self.child(500, intent)
        artifact = self.detection_artifact(500)
        self.now = at(10, 20)
        _, saved, row = self.prepared()
        self.assertEqual(saved['inputs']['detection_digest'], artifact['digest'])
        artifact['digest'] = 'sha256:' + '0' * 64
        transport = mock.Mock()
        with self.assertRaises(link.Hold) as hold:
            self.send(row, transport, mock.Mock())
        self.assertEqual((hold.exception.code, hold.exception.outputs['estado']), ('SELF_HEALING_INTENT_DIVERGED', 'NAO_ENVIADO'))
        transport.dispatch.assert_not_called()

    def test_an_unconfirmed_request_writes_an_uncertain_receipt_and_holds(self):
        _, _, row = self.prepared()
        transport = mock.Mock()
        transport.dispatch.return_value = {'status': None, 'body': None}
        settle = mock.Mock(return_value=('AMBIGUOUS', 'no answer', None, None, []))
        with self.assertRaises(link.Hold) as hold:
            self.send(row, transport, settle)
        self.assertEqual((hold.exception.code, hold.exception.outputs['estado']), ('SELF_HEALING_POST_UNCONFIRMED', 'INCERTO'))
        self.assertEqual(json.loads((self.dir / 'receipt.json').read_text())['estado'], 'INCERTO')

    def test_only_the_intent_this_attempt_uploaded_is_sent(self):
        _, _, row = self.prepared()
        transport = mock.Mock()
        for name, artifact_id, digest in ((row['name'].replace(f'r{RUN}', 'r1'), row['id'], row['digest'][7:]),
                                          (row['name'], row['id'] + 1, row['digest'][7:]),
                                          (row['name'], row['id'], '0' * 64)):
            with self.subTest(name=name, artifact_id=artifact_id):
                with self.assertRaises(link.Hold) as hold:
                    self.link().send(name, artifact_id, digest, self.dir / 'r.json', transport, lambda _: None)
                self.assertEqual(hold.exception.code, 'SELF_HEALING_INTENT_MISMATCH')
        transport.dispatch.assert_not_called()


class SlotAdmission(Base):
    """Two opportunities per logical slot, one step per slot (#179/7429412689): only the attempt that holds the admission of
    its slot reads the chain, so the other opportunity of a consumed slot never advances a daily step again."""

    SECOND = '32 */2 * * *'

    def prepare(self, **env):
        return self.link(**env).prepare(self.dir / 'intent.json')

    def admissions_asked(self):
        return [query['name'] for path, query in self.github.asked if path == f'/repos/{R}/actions/artifacts']

    def own_listing_read(self):
        return any(path == f'/repos/{R}/actions/runs/{RUN}/artifacts' for path, _ in self.github.asked)

    def completed_detection(self, run=800):
        """The 08:17Z slot already took the detection (run ``run``) and the detection concluded: the summary is due next."""
        intent = self.prior('deteccao', run, receipt=link.SENT, child=500)
        self.github.runs[500] = run_body(500, link.DETECTION, intent['titulo'])
        self.detection_artifact(500)

    def test_the_slot_of_both_opportunities_is_the_one_of_the_evaluator(self):
        schedule = link.runner._sibling('cycle_schedule')
        self.assertEqual(link.SCHEDULE_CRONS, schedule.SCHEDULE_CRONS)
        self.assertEqual({cron: offset for cron, offset in link.SLOT_OFFSETS.items() if offset}, schedule.SECOND_OPPORTUNITY)
        self.assertEqual(set(link.SLOT_OFFSETS), set(schedule.SCHEDULE_CRONS))
        self.assertEqual(link.ADMISSION_PREFIX, schedule.ADMISSION_PREFIX)
        start = at(0) - 86400
        for cron in link.SCHEDULE_CRONS:
            for seconds in range(0, 3 * 86400, 7 * 60 + 13):
                now = start + seconds
                with self.subTest(cron=cron, now=now):
                    slot = link.slot_of(cron, now)
                    self.assertEqual(slot, schedule.slot_of({'event': 'schedule', 'cron': cron}, now))
                    self.assertEqual(link.admission_name(slot), schedule.admission_name(slot))
        self.assertEqual(link.admission_name(link.slot_of(self.SECOND, at(8, 40))), 'cycle-schedule-admission-20261205T0817Z')
        self.assertEqual(link.admission_name(link.slot_of(self.SECOND, at(8, 31))), 'cycle-schedule-admission-20261205T0617Z')
        self.assertEqual(link.admission_name(link.slot_of('17 */2 * * *', at(0, 5))), 'cycle-schedule-admission-20261204T2217Z')

    def test_the_second_opportunity_takes_the_step_of_a_slot_only_it_delivered(self):
        self.now = at(8, 40)
        self.assertEqual(self.prepare(SCHEDULE_CRON=self.SECOND), {'action': 'DETECCAO', 'motivo': '', 'intent_key': f'{DAY}-deteccao'})
        self.assertEqual(self.admissions_asked(), ['cycle-schedule-admission-20261205T0817Z'])

    def test_the_other_opportunity_of_a_consumed_slot_never_advances_the_chain_again(self):
        self.completed_detection()
        self.now = at(8, 47)
        name = 'cycle-schedule-admission-20261205T0817Z'
        # The control: the attempt that holds the admission would take the summary, the next step of the day.
        self.github.admissions = [admission(self.fetcher, name)]
        self.assertEqual(self.prepare(SCHEDULE_CRON=self.SECOND)['action'], 'RESUMO')
        (self.dir / 'intent.json').unlink()
        rerun = {'GITHUB_RUN_ATTEMPT': str(ATTEMPT + 1)}
        held = {'another run (the first opportunity)': ([admission(self.fetcher, name, run=801)], {}),
                'a re-run of the admitted run (its attempt 1 holds the slot)': ([admission(self.fetcher, name)], rerun),
                'this run on another commit': ([admission(self.fetcher, name, sha='b' * 40)], {}),
                'a document of another attempt': ([admission(self.fetcher, name, attempt=ATTEMPT + 1)], {}),
                'a document of another slot': ([admission(self.fetcher, name, name='cycle-schedule-admission-20261205T1017Z')], {}),
                'a document that is not an admission': ([admission(self.fetcher, name, state='DUPLICATE')], {}),
                'an expired admission': ([dict(admission(self.fetcher, name), expired=True)], {}),
                'no admission (its admission was a HOLD)': ([], {})}
        for case, (rows, env) in held.items():
            for cron in (self.SECOND, '17 */2 * * *'):
                with self.subTest(case, cron=cron):
                    self.github.admissions, self.github.asked = rows, []
                    self.assertEqual(self.prepare(SCHEDULE_CRON=cron, **env),
                                     {'action': 'NOTHING_DUE', 'motivo': 'SLOT_NAO_ADMITIDO', 'intent_key': ''})
                    self.assertTrue(self.own_listing_read())
                    self.assertIn(self.admissions_asked(), ([], [name]))
                    self.assertFalse(any('/actions/workflows/' in path or path.endswith('/actions/runs')
                                         for path, _ in self.github.asked))     # the chain is not even read
                    self.assertFalse((self.dir / 'intent.json').exists())

    def test_an_unread_or_ambiguous_admission_never_takes_a_step(self):
        name = 'cycle-schedule-admission-20261205T0817Z'
        for failing in (f'/repos/{R}/actions/runs/{RUN}/artifacts', f'/repos/{R}/actions/artifacts'):
            with self.subTest(failing=failing):
                self.github.fail = {failing}
                with self.assertRaises(link.Deferred) as deferred:
                    self.prepare()
                self.assertEqual((deferred.exception.code, deferred.exception.detail), ('LEITURA_DA_ADMISSAO_FALHOU', [name]))
        self.github.fail = set()
        self.github.admissions = [admission(self.fetcher, name), admission(self.fetcher, name, artifact_id=8999)]
        for lag in (False, True):                                    # this run lists two admissions of the slot
            with self.subTest(global_lag=lag):
                self.github.global_lag = lag
                with self.assertRaises(link.Hold) as hold:
                    self.prepare()
                self.assertEqual(hold.exception.code, 'SELF_HEALING_SLOT_AMBIGUOUS')
        self.github.global_lag = False
        self.github.admissions = [admission(self.fetcher, name), admission(self.fetcher, name, run=801)]
        with self.assertRaises(link.Hold) as hold:
            self.prepare()
        self.assertEqual(hold.exception.code, 'SELF_HEALING_SLOT_AMBIGUOUS')
        self.assertFalse((self.dir / 'intent.json').exists())

    def test_a_row_of_this_listing_that_names_another_run_is_not_its_admission(self):
        name = 'cycle-schedule-admission-20261205T0817Z'
        row = admission(self.fetcher, name)                         # its document names this run and attempt
        row['workflow_run'] = {'id': 801, 'head_sha': SHA}
        self.github.admissions, self.github.artifacts[RUN] = [], [row]
        self.assertEqual(self.prepare(), {'action': 'NOTHING_DUE', 'motivo': 'SLOT_NAO_ADMITIDO', 'intent_key': ''})

    def test_a_listing_by_name_that_lags_does_not_hide_the_admission_of_this_run(self):
        # #179/7432045159: the listing of the repository by name answers 0/0 while the run lists its own admission.
        self.github.global_lag = True
        self.now = at(8, 40)
        self.assertEqual(self.prepare(SCHEDULE_CRON=self.SECOND)['action'], 'DETECCAO')
        self.assertTrue(self.own_listing_read())
        self.assertEqual(self.admissions_asked(), ['cycle-schedule-admission-20261205T0817Z'])

    def test_a_manual_proof_reads_no_admission(self):
        out = self.prepare(GITHUB_EVENT_NAME='workflow_dispatch', SELF_HEALING_STEP='true')
        self.assertEqual(out['action'], 'DETECCAO')
        self.assertEqual(self.admissions_asked(), [])


class CommandLine(Base):
    def test_outputs_and_exit_codes(self):
        reader = self.github
        code = link.main(['prepare', '--intent-out', str(self.dir / 'intent.json')], self.env, reader=reader,
                         fetcher=self.fetcher, clock=lambda: self.now)
        self.assertEqual(code, 0)
        self.assertIn(f'action=DETECCAO\nmotivo=\nintent_key={DAY}-deteccao\n', (self.dir / 'out').read_text())
        self.github.develop = 'b' * 40
        code = link.main(['prepare', '--intent-out', str(self.dir / 'other.json')], self.env, reader=reader,
                         fetcher=self.fetcher, clock=lambda: self.now)
        self.assertEqual(code, 0)
        self.assertIn('action=DEFERRED\nmotivo=DEVELOP_MOVEU\n', (self.dir / 'out').read_text())
        code = link.main(['prepare', '--intent-out', str(self.dir / 'x.json')], {**self.env, 'SELF_HEALING_SCHEDULE_ENABLED': ''},
                         reader=reader, fetcher=self.fetcher, clock=lambda: self.now)
        self.assertEqual(code, 3)
        self.assertIn('HOLD: SELF_HEALING_NOT_AUTHORIZED', (self.dir / 'summary').read_text())


if __name__ == '__main__':
    unittest.main()
