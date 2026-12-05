"""Tests for pipeline/scripts/resumo_diario_publicacao.py (#220, D49): the reading of the state, the detection,
the chain and the origins, the body that is built, and the post with its read-back.

GitHub is replaced by an object that answers what the REST API answers in form (shapes of the documented
responses); nothing here reaches the network, and the first real run is the coordination's. The state of the
count passes through the published body each time, as it does in the workflow. Run, without network:

    <python> -m unittest discover -s build_tests -t build_tests -p 'test_resumo_diario_publicacao.py' -v
"""
from datetime import datetime, timedelta, timezone
import hashlib
import io
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import urllib.error
import zipfile

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'pipeline' / 'scripts' / 'resumo_diario_publicacao.py'
spec = importlib.util.spec_from_file_location('resumo_diario_publicacao', SCRIPT)
pub = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pub)
rd = pub.rd

NOW = datetime(2026, 11, 24, 12, 0, 0, tzinfo=timezone.utc)
NOW_TEXT = '2026-11-24T12:00:00Z'
SEEN = '2026-11-24T10:00:00Z'
YESTERDAY_SEEN, YESTERDAY_NOW = '2026-11-23T10:00:00Z', '2026-11-23T11:00:00Z'
BOT = {'login': 'github-actions[bot]', 'type': 'Bot'}


def unit(name, action='NENHUMA', findings=()):
    return {'unidade': name, 'release': 'r1-a1', 'acao': action, 'achados': list(findings), 'gatilhos_seletor': [],
            'acoes': {}}


def finding(cve, action='REGISTRAR'):
    return {'id': cve, 'acao': action, 'severidade': 'HIGH'}


def detection(*units, seen=SEEN, number=500, attempt=1, state='DISPONIVEL', missing=None):
    document = {'esquema': 1, 'ferramenta': rd.DETECTION_TOOL, 'agora': seen,
                'disponibilidade': {'estado': state, 'run': str(number), 'tentativa': str(attempt),
                                    'source_sha': 'a' * 40, 'unidades': missing or {}}}
    if state == 'INDISPONIVEL':
        document['disponibilidade']['codigo'] = 'SEM_EVIDENCIA_STABLE_AUTENTICADA'
    else:
        document['unidades'] = list(units)
    return document


def zipped(document, name='deteccao.json'):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, 'w', zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(name, document if isinstance(document, (bytes, str)) else json.dumps(document))
        archive.writestr('deteccao.md', '# x\n')
    return stream.getvalue()


def comment(number, body, *, user=BOT, updated=None):
    return {'id': number, 'user': user, 'body': body, 'created_at': '2026-11-23T11:00:00Z',
            'updated_at': updated or '2026-11-23T11:00:00Z'}


def published_yesterday(*units, number=1000):
    """The comment the workflow posted yesterday: the body of a summary carried to today by its marker."""
    summary = rd.summarize(detection(*units, seen=YESTERDAY_SEEN), now=YESTERDAY_NOW)
    return comment(number, rd.compose(summary)), summary


def run_of(number, *, conclusion='success', branch='develop', event='workflow_dispatch',
           created='2026-11-24T09:00:00Z', title=None, updated=None, attempt=1, workflow=pub.DETECTION_WORKFLOW):
    repo = {'full_name': pub.schedule.REPOSITORY, 'id': 1424800881}
    return {'id': number, 'conclusion': conclusion, 'head_branch': branch, 'event': event, 'created_at': created,
            'updated_at': updated or created, 'display_title': title, 'run_started_at': created,
            'status': 'completed' if conclusion is not None else 'in_progress', 'head_sha': 'a' * 40,
            'run_attempt': attempt, 'repository': repo, 'head_repository': repo, 'path': f'.github/workflows/{workflow}'}


def scheduled(number=601, *, at='2026-11-24T10:18:00Z', cron='17 */2 * * *',
              crons=pub.schedule.SCHEDULE_CRONS, holds=()):
    tick = rd._instant(at, 'fixture instant')
    result = 'HOLD' if holds else 'NO_CHANGE'
    row = run_of(number, event='schedule', workflow=pub.SCHEDULE_WORKFLOW, created=at,
                 conclusion='failure' if holds else 'success', updated=rd._text(tick + timedelta(minutes=1)))
    document = {'record': pub.schedule.RECORD, 'schema_version': pub.schedule.SCHEMA, 'mode': pub.schedule.MODE,
                'repository': pub.schedule.REPOSITORY,
                'evaluation': {'run_id': str(number), 'attempt': '1', 'sha': row['head_sha'], 'evaluated_at': at},
                'trigger': pub.schedule.trigger_of({'event': row['event'], 'cron': cron}, tick.timestamp(), crons=crons),
                'verdict': {'decision': result, 'indeterminate': list(holds)}}
    return row, document


def artifact_metadata(row, item, raw):
    return {'created_at': row['updated_at'], 'size_in_bytes': len(raw),
            'digest': 'sha256:' + hashlib.sha256(raw).hexdigest(), 'workflow_run': {
                'id': row['id'], 'head_sha': row['head_sha'], 'head_branch': row['head_branch'],
                'repository_id': row['repository']['id'], 'head_repository_id': row['head_repository']['id'],
            }, **item}


class FakeGitHub:
    """Answers by path, in the form of the REST API; records every call."""

    def __init__(self, comments=(), producer_runs=None, chain_runs=(), artifacts=None, archive=None,
                 post_echo=None, fail=None, cycle_artifacts=None, cycle_zips=None, schedule_cases=None):
        self.cycle_artifacts = cycle_artifacts or {}      # cycle run id -> its artifact list
        self.cycle_zips = cycle_zips or {}                # artifact id -> zip bytes
        self.comments = list(comments)
        self.producer_runs = producer_runs
        self.chain_runs = list(chain_runs)
        self.artifacts = artifacts
        self.archive = archive
        self.schedule_rows, self.schedule_documents, self.schedule_zips = [], {}, {}
        for row, decision in [scheduled()] if schedule_cases is None else schedule_cases:
            self.schedule_rows.append(row)
            if decision is not None:
                raw = zipped(decision, name=pub.SCHEDULE_MEMBER)
                identifier = row['id'] + 7000
                self.schedule_zips[identifier] = raw
                item = {'id': identifier, 'name': f'{pub.SCHEDULE_ARTIFACT}{row["id"]}-a1', 'expired': False}
                self.schedule_documents[row['id']] = [artifact_metadata(row, item, raw)]
        self.post_echo = post_echo
        self.fail = fail or {}
        self.calls = []
        self.posted = []

    def json(self, method, path, query=None, body=None, absent=None):
        self.calls.append((method, path))
        if path in self.fail:
            raise pub.ReadFailed('GITHUB', self.fail[path])
        if method == 'POST' and path == f'/issues/{pub.ISSUE}/comments':
            number = max([item['id'] for item in self.comments] + [2000]) + 1
            self.posted.append(body['body'])
            self.comments.append(comment(number, body['body']))
            return {'id': number}
        if path.startswith('/issues/comments/'):
            number = int(path.rsplit('/', 1)[1])
            found = next(item for item in self.comments if item['id'] == number)
            return {'id': number, 'body': self.post_echo if self.post_echo is not None else found['body']}
        if path == f'/actions/workflows/{pub.DETECTION_WORKFLOW}/runs':
            return absent if self.producer_runs is None else {'workflow_runs': self.producer_runs}
        if path == f'/actions/workflows/{pub.CHAIN_WORKFLOW}/runs':
            return {'workflow_runs': self.chain_runs}
        if path == f'/actions/workflows/{pub.SCHEDULE_WORKFLOW}/runs':
            return {'workflow_runs': self.schedule_rows, 'total_count': len(self.schedule_rows)}
        if path.startswith('/actions/runs/') and not path.endswith('/artifacts'):
            parts = path.split('/')
            number = int(parts[3])
            rows = list(self.producer_runs or []) + self.schedule_rows
            return next((row for row in rows if row['id'] == number), {})
        if path.endswith('/artifacts'):
            run = int(path.split('/')[3])
            if run in self.cycle_artifacts:
                return {'artifacts': self.cycle_artifacts[run]}
            schedule_ids = {row['id'] for row in self.schedule_rows}
            if run in schedule_ids:
                artifacts = self.schedule_documents.get(run, [])
            else:
                row = next((item for item in self.producer_runs or [] if isinstance(item, dict) and item['id'] == run), None)
                raw = self.archive or b''
                artifacts = [artifact_metadata(row, item, raw) for item in self.artifacts or []] if row else []
            return {'artifacts': artifacts, 'total_count': len(artifacts)}
        raise AssertionError(f'unexpected {method} {path}')

    def pages(self, path, query, key=None):
        self.calls.append(('GET', path))
        if path in self.fail:
            raise pub.ReadFailed('GITHUB', self.fail[path])
        assert path == f'/issues/{pub.ISSUE}/comments'
        return list(self.comments)

    def download(self, path):
        self.calls.append(('GET', path))
        if path in self.fail:
            raise pub.ReadFailed('CADEIA', self.fail[path])
        number = int(path.split('/')[3])
        return self.schedule_zips.get(number, self.cycle_zips.get(number, self.archive))


def producer(number=500, **options):
    options.setdefault('updated', '2026-11-24T10:01:00Z')
    return [run_of(number, **options)], [{'id': 9000, 'name': f'{pub.DETECTION_ARTIFACT}{number}-a1', 'expired': False}]


def world(*, previous_units=(unit('go1-25'),), today_units=None, **options):
    """A GitHub with yesterday's published summary, today's detection and an empty chain."""
    comments = list(options.pop('comments', ()))
    if previous_units is not None and previous_units != 'none':
        comments.append(published_yesterday(*previous_units)[0])
    runs, artifacts = producer()
    return FakeGitHub(comments, runs, options.pop('chain_runs', ()), artifacts,
                      zipped(detection(*(today_units if today_units is not None else (unit('go1-25'),)))),
                      **options)


class TransportTests(unittest.TestCase):
    def github(self, answers):
        class Transport:
            def __init__(self):
                self.calls = []

            def request(self, method, url, body=None, authorized=True):
                self.calls.append((method, url, body, authorized))
                return answers.pop(0)
        transport = Transport()
        return pub.GitHub(transport, 'owner/name'), transport

    def test_the_repository_must_be_owner_and_name(self):
        for bad in ('', 'name', 'a/b/c', 'a b/c', None, 'a/../b'):
            with self.subTest(bad=bad), self.assertRaises(pub.Refused):
                pub.GitHub(object(), bad)

    def test_paging_reads_until_a_short_page_and_refuses_to_run_without_end(self):
        full = [{'id': n} for n in range(100)]
        github, transport = self.github([(200, {}, json.dumps(full).encode()), (200, {}, json.dumps(full).encode()),
                                         (200, {}, b'[{"id": 1}]')])
        self.assertEqual(len(github.pages('/issues/214/comments', {})), 201)
        self.assertEqual([call[1].rsplit('=', 1)[1] for call in transport.calls], ['1', '2', '3'])
        endless = [(200, {}, json.dumps(full).encode())] * pub.PAGE_LIMIT
        github, _ = self.github(list(endless))
        with self.assertRaises(pub.ReadFailed) as raised:
            github.pages('/issues/214/comments', {})
        self.assertEqual(raised.exception.code, 'LISTA_LONGA')

    def test_a_page_that_is_not_a_list_is_a_failed_reading(self):
        github, _ = self.github([(200, {}, b'{"message": "x"}')])
        with self.assertRaises(pub.ReadFailed):
            github.pages('/issues/214/comments', {})

    def test_status_codes_and_unreadable_answers(self):
        github, _ = self.github([(404, {}, b'{}')])
        self.assertEqual(github.json('GET', '/actions/workflows/x/runs', absent={'a': 1}), {'a': 1})
        for status, data in ((404, b'{}'), (500, b'{}'), (403, b'{}'), (200, b'not json'), (200, b'\xff')):
            with self.subTest(status=status), self.assertRaises(pub.ReadFailed):
                self.github([(status, {}, data)])[0].json('GET', '/issues/214/comments')

    def test_the_download_follows_the_redirect_without_the_token_and_only_to_a_known_host(self):
        good = 'https://pipelines.blob.core.windows.net/x?sig=1'
        github, transport = self.github([(302, {'Location': good}, b''), (200, {}, b'ZIP')])
        self.assertEqual(github.download('/actions/artifacts/1/zip'), b'ZIP')
        self.assertEqual([call[3] for call in transport.calls], [True, False])      # the token does not follow
        for location in ('http://pipelines.blob.core.windows.net/x', 'https://evil.example/x',
                         'https://blob.core.windows.net.evil.example/x', ''):
            with self.subTest(location=location):
                github, transport = self.github([(302, {'location': location}, b'')])
                with self.assertRaises(pub.ReadFailed):
                    github.download('/actions/artifacts/1/zip')
                self.assertEqual(len(transport.calls), 1)
        for status in (404, 500):
            with self.subTest(status=status), self.assertRaises(pub.ReadFailed):
                self.github([(status, {}, b'')])[0].download('/actions/artifacts/1/zip')

    def test_the_real_transport_sends_the_token_only_when_asked_and_never_follows_a_redirect(self):
        transport = pub.Transport('TOKEN-VALUE')
        seen = []

        class Answer:
            status = 200
            headers = {}

            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

            def read(self, _):
                return b'{}'

        class Opener:
            def open(self, request, timeout):
                seen.append((request.full_url, dict(request.header_items()), request.get_method(), request.data, timeout))
                return Answer()
        transport.opener = Opener()
        transport.request('GET', 'https://api.github.com/repos/a/b/x')
        transport.request('POST', 'https://api.github.com/repos/a/b/x', {'body': 'é'})
        transport.request('GET', 'https://pipelines.blob.core.windows.net/x', authorized=False)
        self.assertEqual(seen[0][1]['Authorization'], 'Bearer TOKEN-VALUE')
        self.assertEqual(seen[1][3], json.dumps({'body': 'é'}).encode('utf-8'))
        self.assertNotIn('Authorization', seen[2][1])
        self.assertEqual({item[4] for item in seen}, {pub.TIMEOUT})
        self.assertIsNone(pub._NoRedirect().redirect_request(None, None, 302, 'x', {}, 'https://elsewhere'))

        class Failing:
            def open(self, request, timeout):
                raise urllib.error.URLError('down')
        transport.opener = Failing()
        with self.assertRaises(pub.ReadFailed):
            transport.request('GET', 'https://api.github.com/repos/a/b/x')


class StateTests(unittest.TestCase):
    def body(self, *units, now=YESTERDAY_NOW, seen=YESTERDAY_SEEN):
        return rd.compose(rd.summarize(detection(*units, seen=seen), now=now))

    def test_the_newest_valid_marker_of_the_bot_is_the_state(self):
        old = comment(10, self.body(unit('a'), now='2026-11-22T11:00:00Z', seen='2026-11-22T10:00:00Z'))
        new = comment(20, self.body(unit('b')))
        state, newest, invalid = pub.read_state([old, comment(15, 'a person wrote this'), new])
        self.assertEqual((state['agora'], newest, invalid), (YESTERDAY_NOW, 20, []))

    def test_what_is_not_the_bots_valid_marker_is_not_state(self):
        good = self.body(unit('a'))
        forged = good.replace(YESTERDAY_SEEN, '2026-10-01T10:00:00Z', 1)
        cases = {
            'a person with the marker': ([comment(5, good, user={'login': 'someone', 'type': 'User'})], (None, None, [])),
            'the bot name on a user': ([comment(5, good, user={'login': 'github-actions[bot]', 'type': 'User'})],
                                       (None, None, [])),
            'another bot with a correct digest': ([comment(5, good, user={'login': 'dependabot[bot]', 'type': 'Bot'})],
                                                  (None, None, [])),
            'an app that spells the name alike': ([comment(5, good, user={'login': 'github-actions', 'type': 'Bot'})],
                                                  (None, None, [])),
            'no user': ([dict(comment(5, good), user=None)], (None, None, [])),
            'marker not on the first line': ([comment(5, 'x\n' + good)], (None, None, [])),
            'no body': ([dict(comment(5, good), body=None)], (None, None, [])),
            'an id that is not a number': ([dict(comment(5, good), id='5')], (None, None, [])),
            'edited after it was posted': ([comment(5, good, updated='2026-11-23T12:00:00Z')], (None, 5, [5])),
            'edited a minute and a second later': ([comment(5, good, updated='2026-11-23T11:01:01Z')], (None, 5, [5])),
            'no creation instant': ([dict(comment(5, good), created_at=None)], (None, 5, [5])),
            'no update instant': ([dict(comment(5, good), updated_at='soon')], (None, 5, [5])),
            'forged state': ([comment(5, forged)], (None, 5, [5])),
        }
        for name, (comments, expected) in cases.items():
            with self.subTest(case=name):
                self.assertEqual(pub.read_state(comments), expected)

    def test_a_stamp_a_moment_after_the_creation_is_not_an_edit(self):
        good = self.body(unit('a'))
        for updated in ('2026-11-23T11:00:00Z', '2026-11-23T11:00:01Z', '2026-11-23T11:01:00Z'):
            with self.subTest(updated=updated):
                self.assertEqual(pub.read_state([comment(5, good, updated=updated)])[2], [])

    def test_a_newer_invalid_marker_falls_back_to_the_older_valid_one_and_is_reported(self):
        good = comment(10, self.body(unit('a')))
        broken = comment(20, self.body(unit('a')).replace(YESTERDAY_SEEN, '2026-10-01T10:00:00Z', 1))
        state, newest, invalid = pub.read_state([good, broken])
        self.assertEqual((state['agora'], newest, invalid), (YESTERDAY_NOW, 20, [20]))


class DetectionTests(unittest.TestCase):
    def test_which_run_of_the_producer_is_read(self):
        runs = [run_of(1, created='2026-11-20T00:00:00Z'), run_of(2, created='2026-11-22T00:00:00Z'),
                run_of(3, created='2026-11-23T00:00:00Z', conclusion='failure'),
                run_of(4, created='2026-11-23T00:00:00Z', branch='v2-1/feature'),
                run_of(5, created='2026-11-23T00:00:00Z', event='pull_request'),
                run_of(6, created='2026-11-23T00:00:00Z', event='push'),
                run_of(7, created='2026-11-23T00:00:00Z', conclusion=None), 'x', {'id': 'q'}]
        self.assertEqual(pub.pick_detection_run(runs)['id'], 3)
        self.assertEqual(pub.pick_detection_run(runs + [run_of(8, event='schedule', created='2026-11-23T05:00:00Z')])['id'], 8)
        self.assertEqual(pub.pick_detection_run(runs, 1)['id'], 1)
        self.assertEqual(pub.pick_detection_run(runs, 3)['id'], 3)
        for override in (4, 5, 6, 7, 99):          # a run that is not accepted cannot be named either
            with self.subTest(override=override), self.assertRaises(pub.ReadFailed) as raised:
                pub.pick_detection_run(runs, override)
            self.assertEqual(raised.exception.code, 'EXECUCAO_NAO_ACEITA')
        with self.assertRaises(pub.ReadFailed) as raised:
            pub.pick_detection_run([runs[3], runs[5]])
        self.assertEqual(raised.exception.code, 'SEM_EXECUCAO_DO_PRODUTOR')

    def test_which_artifact_of_the_run_is_read(self):
        good = {'id': 1, 'name': 'self-healing-detection-r500-a1', 'expired': False}
        other = dict(good, id=2, name='self-healing-detection-r500-a2')
        self.assertEqual(pub.pick_artifact([good, other], good['name'], 'DETECCAO')['id'], 1)
        for name, artifacts, code in (
                ('none', [], 'SEM_ARTIFACT'),
                ('expired', [dict(good, expired=True)], 'ARTIFACT_EXPIRADO'),
                ('another run', [dict(good, name='self-healing-detection-r501-a1')], 'SEM_ARTIFACT'),
                ('a longer run id', [dict(good, name='self-healing-detection-r5000-a1')], 'SEM_ARTIFACT'),
                ('another name', [dict(good, name='other-r500-a1')], 'SEM_ARTIFACT'),
                ('no attempt', [dict(good, name='self-healing-detection-r500-a')], 'SEM_ARTIFACT'),
                ('expired unknown', [{k: v for k, v in good.items() if k != 'expired'}], 'ARTIFACT_EXPIRADO'),
                ('two of the same attempt', [good, dict(good, id=2)], 'ARTIFACT_AMBIGUO')):
            with self.subTest(case=name), self.assertRaises(pub.ReadFailed) as raised:
                pub.pick_artifact(artifacts, good['name'], 'DETECCAO')
            self.assertEqual(raised.exception.code, code)

    def test_the_zip_is_read_as_bounded_strict_json(self):
        self.assertEqual(pub.read_member(zipped({'a': 1}), pub.DETECTION_MEMBER, 'DETECCAO'), {'a': 1})
        cases = {'not a zip': b'PK nothing', 'no member': zipped({}, name='other.json'),
                 'duplicate key': zipped('{"a": 1, "a": 2}'), 'NaN': zipped('{"a": NaN}'),
                 'not utf-8': zipped(b'\xff\xfe'), 'not JSON': zipped('{x'),
                 'too big': zipped(b'[' + b'0,' * pub.DETECTION_LIMIT + b'0]')}
        for name, data in cases.items():
            with self.subTest(case=name), self.assertRaises(pub.ReadFailed):
                pub.read_member(data, pub.DETECTION_MEMBER, 'DETECCAO')
        with self.assertRaises(pub.ReadFailed) as raised:
            pub.read_member(cases['too big'], pub.DETECTION_MEMBER, 'DETECCAO')
        self.assertEqual(raised.exception.code, 'MEMBRO_GRANDE')

    def test_a_member_far_over_the_limit_is_never_read_whole(self):
        """40 MB of zeros is a few KB of zip: the read is bounded, so the memory it takes is bounded too."""
        import tracemalloc
        data = zipped(b'0' * (40 * 1024 * 1024))
        tracemalloc.start()
        try:
            with self.assertRaises(pub.ReadFailed) as raised:
                pub.read_member(data, pub.DETECTION_MEMBER, 'DETECCAO')
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertEqual(raised.exception.code, 'MEMBRO_GRANDE')
        self.assertLess(peak, 20 * 1024 * 1024)

    def test_the_detection_read_end_to_end_and_the_absent_producer(self):
        github = world()
        found, proof = pub.read_detection(github, NOW)
        self.assertEqual((found['agora'], proof['run'], proof['tentativa'], proof['artifact_id']),
                         (SEEN, 500, 1, 9000))
        self.assertIn(('GET', '/actions/artifacts/9000/zip'), github.calls)
        absent = FakeGitHub(producer_runs=None)
        with self.assertRaises(pub.ReadFailed) as raised:
            pub.read_detection(absent, NOW)
        self.assertEqual(raised.exception.code, 'PRODUTOR_AUSENTE')


class AttemptsGitHub(FakeGitHub):
    """One detection run with several attempts: each has its own row, artifact and ZIP (the API names them by attempt)."""

    def __init__(self, attempts, current):
        rows = {n: row for n, (row, _, _) in attempts.items()}
        super().__init__(producer_runs=[rows[current]])
        self.attempt_rows, self.attempt_items = rows, {n: item for n, (_, item, _) in attempts.items() if item}
        self.attempt_zips = {item['id']: raw for n, (_, item, raw) in attempts.items() if item}

    def json(self, method, path, query=None, body=None, absent=None):
        if '/attempts/' in path:
            self.calls.append((method, path))
            return self.attempt_rows.get(int(path.rsplit('/', 1)[1]), {})
        if path.endswith('/artifacts') and int(path.split('/')[3]) == self.producer_runs[0]['id']:
            self.calls.append((method, path))
            listed = list(self.attempt_items.values())
            return {'artifacts': listed, 'total_count': len(listed)}
        return super().json(method, path, query, body, absent)

    def download(self, path):
        self.calls.append(('GET', path))
        return self.attempt_zips[int(path.split('/')[3])]


def attempt(number, *, conclusion, created, updated, seen, state='DISPONIVEL', artifact=True):
    row = run_of(500, conclusion=conclusion, created=created, updated=updated, attempt=number)
    if not artifact:
        return row, None, None
    raw = zipped(detection(unit('go1-25'), seen=seen, attempt=number, state=state))
    item = artifact_metadata(row, {'id': 9000 + number, 'name': f'{pub.DETECTION_ARTIFACT}500-a{number}', 'expired': False}, raw)
    return row, item, raw


class PinnedDetectionTests(unittest.TestCase):
    """The scheduled link names the attempt it authenticated (#215, review 7423688078): that attempt, never the current."""

    def world(self, *, a1_conclusion='failure', a1_artifact=True, current=2, a2_conclusion='success'):
        attempts = {1: attempt(1, conclusion=a1_conclusion, created='2026-11-24T09:00:00Z', updated='2026-11-24T10:01:00Z',
                               seen=SEEN, state='INDISPONIVEL' if a1_conclusion == 'failure' else 'DISPONIVEL',
                               artifact=a1_artifact)}
        if current == 2:
            attempts[2] = attempt(2, conclusion=a2_conclusion, created='2026-11-24T10:30:00Z',
                                  updated='2026-11-24T11:01:00Z', seen='2026-11-24T11:00:00Z')
        return AttemptsGitHub(attempts, current)

    def test_a_failed_first_attempt_is_consumed_and_not_the_manual_second_that_passed(self):
        github = self.world()
        digest = github.attempt_items[1]['digest']
        document, proof = pub.read_detection(github, NOW, 500, 1, digest)
        self.assertEqual((proof['run'], proof['tentativa'], proof['artifact_id'], proof['zip_digest']), (500, 1, 9001, digest))
        self.assertEqual((proof['estado'], document['disponibilidade']['tentativa']), ('INDISPONIVEL', '1'))
        self.assertIn(('GET', '/actions/artifacts/9001/zip'), github.calls)
        self.assertNotIn(('GET', '/actions/artifacts/9002/zip'), github.calls)
        self.assertNotIn(('GET', '/actions/runs/500/attempts/2'), github.calls)

    def test_a_current_attempt_other_than_the_admitted_one_never_changes_what_is_read(self):
        # the swap of attempts between the link's read and this consumption: running, or concluded either way
        for conclusion in (None, 'success', 'failure'):
            with self.subTest(a2=conclusion):
                github = self.world(a1_conclusion='success', a2_conclusion=conclusion)
                _, proof = pub.read_detection(github, NOW, 500, 1, github.attempt_items[1]['digest'])
                self.assertEqual((proof['tentativa'], proof['artifact_id']), (1, 9001))

    def test_an_artifact_that_is_not_the_admitted_one_refuses_the_build(self):
        github = self.world()
        with self.assertRaises(pub.Refused) as refused:
            pub.read_detection(github, NOW, 500, 1, 'sha256:' + '0' * 64)
        self.assertEqual(refused.exception.code, pub.EXIT_REFUSED)
        github = self.world(a1_artifact=False)
        with self.assertRaises(pub.Refused):
            pub.read_detection(github, NOW, 500, 1, 'sha256:' + '0' * 64)
        # no digest admitted (the attempt left no artifact when the link read it): a reading failure, as today
        with self.assertRaises(pub.ReadFailed) as failed:
            pub.read_detection(github, NOW, 500, 1, None)
        self.assertEqual((failed.exception.code, failed.exception.reference['tentativa']), ('SEM_ARTIFACT', 1))

    def test_an_attempt_the_run_does_not_have_or_that_did_not_end_is_never_read(self):
        github = self.world(current=1)
        with self.assertRaises(pub.Refused):
            pub.read_detection(github, NOW, 500, 2, None)
        github = self.world(a1_conclusion=None, current=1)
        with self.assertRaises(pub.ReadFailed) as failed:
            pub.read_detection(github, NOW, 500, 1, None)
        self.assertEqual(failed.exception.code, 'TENTATIVA_NAO_CONCLUIDA')

    def test_the_manual_path_reads_the_current_attempt_as_before(self):
        github = self.world(a2_conclusion='success')
        _, proof = pub.read_detection(github, NOW, 500)
        self.assertEqual((proof['tentativa'], proof['artifact_id']), (2, 9002))

    def test_the_command_line_takes_an_attempt_only_of_a_named_run(self):
        out = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__('shutil').rmtree(out))
        for argv in (['--detection-attempt', '1'], ['--detection-run', '500', '--detection-digest', 'sha256:' + 'd' * 64],
                     ['--detection-run', '500', '--detection-attempt', '0'],
                     ['--detection-run', '500', '--detection-attempt', '1', '--detection-digest', 'd' * 64]):
            with self.subTest(argv=argv), mock.patch.object(pub, 'build') as build:
                self.assertEqual(pub.main(['build', '--out', out, *argv], github=self.world(), clock=lambda: NOW), pub.EXIT_REFUSED)
                build.assert_not_called()
        with mock.patch.object(pub, 'build', return_value={'publicar': False, 'comentario_anterior': None}) as build:
            self.assertEqual(pub.main(['build', '--out', out, '--detection-run', '500', '--detection-attempt', '1',
                                       '--detection-digest', 'sha256:' + 'd' * 64], github=self.world(), clock=lambda: NOW), 0)
        self.assertEqual((build.call_args.kwargs['detection_run'], build.call_args.kwargs['detection_attempt'],
                          build.call_args.kwargs['detection_digest']), (500, 1, 'sha256:' + 'd' * 64))


class ChainTests(unittest.TestCase):
    TITLE = 'cycle DEV go1-25 python3-13 at ' + '0' * 40

    def failing(self, number, **options):
        options.setdefault('conclusion', 'failure')
        options.setdefault('title', self.TITLE)
        options.setdefault('created', '2026-11-24T05:00:00Z')
        return run_of(number, **options)

    def test_a_failed_run_of_the_window_is_one_failure_per_unit_of_its_title(self):
        runs = [self.failing(1), self.failing(2, conclusion='timed_out', title='cycle DEV nodejs24 at ' + 'a' * 40 + ' resume 123-a2'),
                self.failing(3, conclusion='success'), self.failing(4, conclusion='cancelled'),
                self.failing(5, created='2026-11-23T11:59:59Z')]
        failures, reads = pub.chain_failures(runs, NOW)
        self.assertEqual(reads, [])
        self.assertEqual([(item['unidade'], item['tipo'], item['detalhe']) for item in failures],
                         [('go1-25', 'CADEIA_PARADA', 'run r1 terminou em failure'),
                          ('python3-13', 'CADEIA_PARADA', 'run r1 terminou em failure'),
                          ('nodejs24', 'CADEIA_PARADA', 'run r2 terminou em timed_out')])
        rd.summarize(detection(unit('go1-25'), unit('python3-13'), unit('nodejs24')), now=NOW_TEXT, failures=failures)

    def test_a_title_it_cannot_read_is_a_failed_reading_never_a_failure_of_a_guessed_unit(self):
        for title in (None, 'cycle DEV', 'cycle DEV UPPER at ' + '0' * 40, 'cycle DEV a;b at ' + '0' * 40,
                      'cycle DEV go1-25 at short', 'something else'):
            with self.subTest(title=title):
                failures, reads = pub.chain_failures([self.failing(1, title=title)], NOW)
                self.assertEqual((failures, reads), ([], [{'fonte': 'CADEIA', 'codigo': 'TITULO_ILEGIVEL'}]))

    def test_a_run_without_a_usable_instant_is_a_failed_reading(self):
        failures, reads = pub.chain_failures([dict(self.failing(1), updated_at=None)], NOW)
        self.assertEqual((failures, reads), ([], [{'fonte': 'CADEIA', 'codigo': 'EXECUCAO_SEM_INSTANTE'}]))

    def test_a_full_page_that_may_not_reach_the_start_of_the_window_is_incomplete(self):
        inside = [self.failing(n, conclusion='success') for n in range(100)]
        self.assertEqual(pub.chain_failures(inside, NOW)[1], [{'fonte': 'CADEIA', 'codigo': 'LISTAGEM_INCOMPLETA'}])
        reached = inside[:99] + [self.failing(100, conclusion='success', created='2026-11-20T00:00:00Z')]
        self.assertEqual(pub.chain_failures(reached, NOW)[1], [])
        self.assertEqual(pub.chain_failures(inside[:99], NOW)[1], [])         # a short page is the whole listing

    def test_a_listing_that_is_not_a_list_fails(self):
        class Github:
            def json(self, *_arguments, **_options):
                return {'workflow_runs': None}
        with self.assertRaises(pub.ReadFailed):
            pub.read_chain(Github(), NOW)


# The record of a cycle as the cycle runner writes it (#238: finops.alert, schema 1), the example of the guide of the
# FinOps of the autonomy (finops-autonomia.md, 9.3); only the keys this reading uses are kept.
def cycle_record(units=('go1-25',), alert='default'):
    alert = {'schema': 1, 'level': 75, 'percent_of_budget': {'value': '80.0', 'origin': 'COBRANCA_REAL'},
             'thresholds': [{'percent': 50, 'reached': True}, {'percent': 75, 'reached': True},
                            {'percent': 90, 'reached': False}],
             'basis_origin': 'COBRANCA_REAL', 'observed_at': '2026-11-24T08:00:00Z', 'destination': 'log',
             'emitted_levels': [75]} if alert == 'default' else alert
    return {'record': 'cycle-record', 'schema_version': 1, 'outcome': 'COMPLETE', 'cycle': {'units': list(units)},
            'finops': {'configured': True, 'financial': True, 'preflights': [], 'alert': alert, 'measurement': None}}


def record_artifact(run, attempt=1, number=None, expired=False):
    return {'id': number or run * 10 + attempt, 'name': f'cycle-dev-record-r{run}-a{attempt}', 'expired': expired}


class ConsumptionReadingTests(unittest.TestCase):
    """D60 section 8: the alert of the cycle record, read tolerantly; a missing figure is never zero."""

    def test_the_alert_of_the_record_becomes_one_row_per_unit(self):
        rows = pub.alert_row(cycle_record(('go1-25', 'python3-13')), ['go1-25', 'python3-13'], 77)
        self.assertEqual(rows, [{'unidade': unit_name, 'run': 77, 'estado': 'LIDO', 'nivel': 75,
                                 'observado_em': '2026-11-24T08:00:00Z', 'base': 'COBRANCA_REAL', 'codigo': None}
                                for unit_name in ('go1-25', 'python3-13')])
        below = pub.alert_row(cycle_record(alert=dict(cycle_record()['finops']['alert'], level=None)), ['go1-25'], 77)
        self.assertEqual((below[0]['estado'], below[0]['nivel']), ('LIDO', None))     # read, and below the first threshold

    def test_everything_the_record_does_not_say_exactly_is_no_data_with_its_code(self):
        good = cycle_record()['finops']['alert']
        cases = {
            'CAMPO_AUSENTE': [cycle_record(alert=None), {'cycle': {'units': ['go1-25']}},
                              dict(cycle_record(), finops=None), dict(cycle_record(), finops={'alert': 'x'})],
            'ESQUEMA_DESCONHECIDO': [cycle_record(alert=dict(good, schema=2)), cycle_record(alert=dict(good, schema=True)),
                                     cycle_record(alert={k: v for k, v in good.items() if k != 'schema'})],
            'NIVEL_INVALIDO': [cycle_record(alert=dict(good, level=v)) for v in (0, 101, '75', True, 75.0, [])],
            'INSTANTE_INVALIDO': [cycle_record(alert=dict(good, observed_at=v)) for v in (None, 'ontem', 5)],
            'BASE_DESCONHECIDA': [cycle_record(alert=dict(good, basis_origin=v)) for v in (None, 'FATURA', 'estimado')],
            'UNIDADES_DIVERGEM': [cycle_record(('other',)), {'cycle': None}, [], None, {'cycle': {'units': 'go1-25'}}],
        }
        for code, documents in cases.items():
            for document in documents:
                with self.subTest(code=code, document=str(document)[:60]):
                    rows = pub.alert_row(document, ['go1-25'], 5)
                    self.assertEqual([(row['estado'], row['nivel'], row['codigo']) for row in rows],
                                     [('SEM_DADO', None, code)])

    def read(self, github, runs=None, now=NOW):
        return pub.read_consumption(github, runs if runs is not None else github.chain_runs, now)

    def cycle_run(self, number, units='go1-25', updated='2026-11-24T09:00:00Z', conclusion='success'):
        return run_of(number, conclusion=conclusion, title=f'cycle DEV {units} at ' + '0' * 40, created=updated)

    def test_the_record_of_a_cycle_run_is_read_from_its_artifact(self):
        github = FakeGitHub(chain_runs=[self.cycle_run(77, 'go1-25 python3-13')],
                            cycle_artifacts={77: [record_artifact(77)]},
                            cycle_zips={771: zipped(cycle_record(('go1-25', 'python3-13')), name='cycle-record.json')})
        rows, note = self.read(github)
        self.assertEqual([(row['unidade'], row['run'], row['estado'], row['nivel']) for row in rows],
                         [('go1-25', 77, 'LIDO', 75), ('python3-13', 77, 'LIDO', 75)])
        self.assertEqual(note, {'execucoes_sem_titulo': 0, 'execucoes_lidas': 1})
        self.assertEqual([call for call in github.calls if call[0] == 'GET'],
                         [('GET', '/actions/runs/77/artifacts'), ('GET', '/actions/artifacts/771/zip')])

    def test_a_scheduled_cycle_supplies_chain_failures_and_finops_to_the_daily_summary(self):
        run = self.cycle_run(77, conclusion='failure')
        run['display_title'] += ' decision r42-a1.51.' + '1' * 64 + '.' + '2' * 64
        github = FakeGitHub(chain_runs=[run], cycle_artifacts={77: [record_artifact(77)]},
                            cycle_zips={771: zipped(cycle_record(), name='cycle-record.json')})
        failures, reads = pub.chain_failures([run], NOW)
        self.assertEqual(reads, [])
        self.assertEqual([(row['unidade'], row['tipo']) for row in failures], [('go1-25', 'CADEIA_PARADA')])
        rows, note = self.read(github)
        self.assertEqual([(row['unidade'], row['nivel']) for row in rows], [('go1-25', 75)])
        self.assertEqual(note['execucoes_sem_titulo'], 0)
        run['display_title'] = run['display_title'][:-1]
        self.assertEqual(pub.chain_failures([run], NOW)[1], [{'fonte': 'CADEIA', 'codigo': 'TITULO_ILEGIVEL'}])

    def test_the_latest_attempt_of_the_record_is_the_one_read(self):
        github = FakeGitHub(chain_runs=[self.cycle_run(77)],
                            cycle_artifacts={77: [record_artifact(77, 1), record_artifact(77, 2),
                                                  {'id': 9, 'name': 'cycle-dev-record-r78-a9', 'expired': False}]},
                            cycle_zips={772: zipped(cycle_record(alert=dict(cycle_record()['finops']['alert'], level=90)),
                                                    name='cycle-record.json')})
        self.assertEqual(self.read(github)[0][0]['nivel'], 90)

    def test_a_record_that_cannot_be_read_still_has_its_rows_with_the_reason(self):
        good = zipped(cycle_record(), name='cycle-record.json')
        cases = {
            'SEM_ARTIFACT': ({}, {}), 'ARTIFACT_EXPIRADO': ({77: [record_artifact(77, expired=True)]}, {}),
            'MEMBRO_AUSENTE': ({77: [record_artifact(77)]}, {771: zipped({}, name='other.json')}),
            'ZIP_ILEGIVEL': ({77: [record_artifact(77)]}, {771: b'PK nothing'}),
            'JSON_ILEGIVEL': ({77: [record_artifact(77)]}, {771: zipped('{x', name='cycle-record.json')}),
            'CAMPO_AUSENTE': ({77: [record_artifact(77)]}, {771: zipped(cycle_record(alert=None), name='cycle-record.json')}),
        }
        for code, (artifacts, zips) in cases.items():
            with self.subTest(code=code):
                github = FakeGitHub(chain_runs=[self.cycle_run(77)], cycle_artifacts=artifacts, cycle_zips=zips, archive=good if not zips and artifacts else None)
                rows, _ = self.read(github)
                self.assertEqual([(row['estado'], row['nivel'], row['codigo']) for row in rows], [('SEM_DADO', None, code)])

    def test_a_listing_or_a_download_that_fails_is_no_data_for_that_run_and_the_others_go_on(self):
        github = FakeGitHub(chain_runs=[self.cycle_run(77), self.cycle_run(78, 'python3-13')],
                            cycle_artifacts={77: [record_artifact(77)], 78: [record_artifact(78)]},
                            cycle_zips={781: zipped(cycle_record(('python3-13',)), name='cycle-record.json')},
                            fail={'/actions/artifacts/771/zip': 'DOWNLOAD_HTTP_500'})
        rows, _ = self.read(github)
        self.assertEqual([(row['unidade'], row['estado'], row['codigo']) for row in rows],
                         [('go1-25', 'SEM_DADO', 'DOWNLOAD_HTTP_500'), ('python3-13', 'LIDO', None)])

    def test_an_answer_that_says_the_quota_is_used_up_stops_the_reading_without_another_request(self):
        runs = [self.cycle_run(n) for n in (80, 79, 78)]
        github = FakeGitHub(chain_runs=runs, fail={'/actions/runs/79/artifacts': 'HTTP_403'},
                            cycle_artifacts={80: [record_artifact(80)]},
                            cycle_zips={801: zipped(cycle_record(), name='cycle-record.json')})
        rows, _ = self.read(github)
        self.assertEqual([(row['run'], row['codigo']) for row in rows], [(80, None), (79, 'HTTP_403'), (78, 'LIMITE_DE_USO')])
        self.assertNotIn(('GET', '/actions/runs/78/artifacts'), github.calls)

    def test_only_the_newest_runs_of_the_window_are_read_and_a_run_outside_it_is_not(self):
        runs = [self.cycle_run(n) for n in range(100, 100 - pub.CONSUMPTION_RUNS - 3, -1)]
        runs.insert(2, self.cycle_run(5, updated='2026-11-23T11:59:59Z'))
        github = FakeGitHub(chain_runs=runs)
        rows, note = self.read(github)
        self.assertEqual(len(rows), pub.CONSUMPTION_RUNS)
        self.assertEqual(len([call for call in github.calls if call[1].endswith('/artifacts')]), pub.CONSUMPTION_RUNS)
        self.assertNotIn(('GET', '/actions/runs/5/artifacts'), github.calls)
        self.assertEqual(note['execucoes_lidas'], pub.CONSUMPTION_RUNS)

    def test_a_run_whose_title_cannot_be_read_has_no_rows_and_is_counted(self):
        github = FakeGitHub(chain_runs=[run_of(9, title='something else', updated='2026-11-24T09:00:00Z'),
                                        dict(self.cycle_run(10), id='x')])
        rows, note = self.read(github)
        self.assertEqual((rows, note['execucoes_sem_titulo']), ([], 2))
        self.assertEqual(github.calls, [])

    def test_the_artifact_zip_must_hold_the_record(self):
        self.assertEqual(pub.read_member(zipped({'a': 1}, name='cycle-record.json'), 'cycle-record.json', 'CADEIA'), {'a': 1})
        with self.assertRaises(pub.ReadFailed) as raised:
            pub.read_member(zipped({'a': 1}), 'cycle-record.json', 'CADEIA')
        self.assertEqual((raised.exception.source, raised.exception.code), ('CADEIA', 'MEMBRO_AUSENTE'))


class OriginTests(unittest.TestCase):
    def test_each_unit_goes_to_the_selector_with_its_two_members(self):
        calls = []

        def classify(members, declaration):
            calls.append((members, declaration))
            if members[0] == 'refused':
                raise pub.route.Refused('x' * 500)
            return [{'origin': 'rota-alternativa' if members[0] == 'route' else 'wolfi'}]
        with mock.patch.object(pub.route, 'classify', classify):
            found, refused = pub.origins_of(['plain', 'route', 'refused'], {'d': 1})
        self.assertEqual(found, {'plain': 'WOLFI', 'route': 'ROTA_ALTERNATIVA'})
        self.assertEqual(list(refused), ['refused'])
        self.assertEqual(len(refused['refused']), 200)
        self.assertEqual(calls[0], (['plain', 'plain-dev'], {'d': 1}))

    def test_with_the_real_selector_a_declared_route_and_an_unknown_unit(self):
        declaration = {'go1-25': (pub.route.ROTA, frozenset({'image-base-nodejs-22'}))}
        found, refused = pub.origins_of(['go1-25', 'no-such-unit'], declaration)
        self.assertEqual(found, {})                      # the declared route does not match the recipes, the unit is unknown
        self.assertEqual(sorted(refused), ['go1-25', 'no-such-unit'])
        found, _ = pub.origins_of(['go1-25'], {})
        self.assertEqual(found, {'go1-25': 'WOLFI'})


class BuildTests(unittest.TestCase):
    def build(self, github, **options):
        directory = tempfile.mkdtemp(prefix='resumo-')
        self.addCleanup(lambda: __import__('shutil').rmtree(directory, ignore_errors=True))
        out = os.path.join(directory, 'out')
        return pub.build(github, NOW, out_dir=out, **options), Path(out)

    def test_a_normal_day_carries_the_count_through_the_published_marker(self):
        github = world(previous_units=[unit('go1-25', 'REGISTRAR', [finding('CVE-1')])],
                       today_units=[unit('go1-25', 'REGISTRAR', [finding('CVE-1')])])
        plan, out = self.build(github)
        self.assertEqual((plan['publicar'], plan['comentario_anterior'], plan['primeira_execucao'], plan['avisar']),
                         (True, 1000, False, False))
        body = (out / 'body.md').read_text()
        state = rd.read_marker(body)
        self.assertEqual([(item['desde'], item['confirmado_em']) for item in state['contagens']],
                         [(YESTERDAY_SEEN, SEEN)])
        self.assertEqual(plan['body_sha256'], pub._digest(body))
        self.assertEqual(json.loads((out / 'plan.json').read_text()), plan)
        self.assertFalse([call for call in github.calls if call[0] == 'POST'])         # build writes nothing

    def test_healthy_day_names_both_receipts_and_does_not_alert(self):
        github = world()
        plan, out = self.build(github)
        body = (out / 'body.md').read_text()
        self.assertFalse(plan['avisar'])
        self.assertIn('Detecção **DISPONIVEL** · `r500-a1` · ZIP `artifact#9000`', body)
        self.assertIn('**OBSERVADO** · slot `2026-11-24T10:17:00Z`', body)
        self.assertIn('| `r601-a1` | 2026-11-24T10:17:00Z | NO_CHANGE |', body)
        posted = pub.publish(github, out)
        self.assertEqual((posted, github.posted), (2001, [body]))

    def test_replays_the_sanitized_hosted_hold_and_d54_without_inventing_finops(self):
        source = ROOT / 'build_tests' / 'fixtures' / 'resumo_diario_receipts_20261202.json'
        samples = json.loads(source.read_text(encoding='utf-8'))
        cron, cycle = samples['schedule'], samples['cycle']
        cycle_id = cycle['run']['id']
        artifact_id = cycle['source_artifact']['id']
        name = f'cycle-dev-record-r{cycle_id}-a1'
        github = FakeGitHub(producer_runs=None, chain_runs=[cycle['run']],
                            schedule_cases=[(cron['run'], cron['payload'])],
                            cycle_artifacts={cycle_id: [{'id': artifact_id, 'name': name, 'expired': False}]},
                            cycle_zips={artifact_id: zipped(cycle['payload'], name=pub.CHAIN_RECORD_MEMBER)})
        with tempfile.TemporaryDirectory() as temporary:
            out = Path(temporary) / 'summary'
            plan = pub.build(github, rd._instant(samples['seen_at'], 'replay clock'), first_run=True, out_dir=out)
            record = json.loads((out / 'record.json').read_text())
            body = (out / 'body.md').read_text()
        self.assertTrue(plan['avisar'])
        self.assertEqual(record['agendamento']['estado'], 'CRON_AUSENTE')
        [observed] = record['agendamento']['avaliacoes']
        self.assertEqual((observed['run'], observed['resultado'], observed['atraso_segundos']),
                         (46847404589, 'HOLD', 78499))
        [consumption] = record['resumo']['consumo']
        self.assertEqual((consumption['run'], consumption['estado'], consumption['codigo'], consumption['nivel']),
                         (46795777125, 'SEM_DADO', 'CAMPO_AUSENTE', None))
        self.assertIn('Detecção **INDISPONIVEL**', body)
        self.assertIn('GATE_REPROVADO', body)
        self.assertIn('CADEIA_PARADA', body)

    def test_newer_unavailable_detector_run_is_not_replaced_by_an_older_success(self):
        github = world(previous_units=[unit('go1-25', 'REGISTRAR', [finding('CVE-1')])])
        github.producer_runs[0]['conclusion'] = 'failure'
        github.producer_runs.append(run_of(499, created='2026-11-24T08:00:00Z'))
        github.archive = zipped(detection(state='INDISPONIVEL', missing={'go1-25': 'SEM_LEITURA_STABLE_ADMITIDA'}))
        plan, out = self.build(github)
        body = (out / 'body.md').read_text()
        self.assertTrue(plan['avisar'])
        self.assertIn('**INDISPONIVEL** · `r500-a1`', body)
        self.assertIn('SEM_EVIDENCIA_STABLE_AUTENTICADA', body)
        self.assertNotIn(('GET', '/actions/runs/499/artifacts'), github.calls)
        self.assertEqual(rd.read_marker(body)['contagens'][0]['confirmado_em'], YESTERDAY_SEEN)
        self.assertIn('INDETERMINADA (DETECCAO_INDISPONIVEL)', body)

    def test_exact_attempt_and_zip_digest_are_required(self):
        github = world()
        github.producer_runs[0]['run_attempt'] = 2
        github.artifacts.append({'id': 9001, 'name': 'self-healing-detection-r500-a2', 'expired': False})
        github.archive = zipped(detection(unit('go1-25'), attempt=2))
        _, out = self.build(github)
        self.assertIn('`r500-a2` · ZIP `artifact#9001`', (out / 'body.md').read_text())
        self.assertNotIn(('GET', '/actions/artifacts/9000/zip'), github.calls)
        github.artifacts[1]['digest'] = 'sha256:' + '0' * 64
        plan, out = self.build(github)
        self.assertTrue(plan['avisar'])
        self.assertIn('ZIP_DIVERGENTE', (out / 'body.md').read_text())

    def test_partial_missing_unit_cannot_be_marked_healthy(self):
        github = world(previous_units=[unit('go1-25', 'REGISTRAR', [finding('CVE-1')])])
        missing = {'go1-25': 'SEM_LEITURA_STABLE_ADMITIDA'}
        github.archive = zipped(detection(unit('go1-25', 'INDETERMINADO'), unit('nodejs24'),
                                        state='PARCIAL', missing=missing))
        plan, out = self.build(github)
        self.assertTrue(plan['avisar'])
        self.assertIn('Detecção **PARCIAL**', (out / 'body.md').read_text())
        self.assertIn('| go1-25 | WOLFI | INDETERMINADO | INDETERMINADO |', (out / 'body.md').read_text())
        github.archive = zipped(detection(unit('go1-25'), state='PARCIAL', missing=missing))
        _, out = self.build(github)
        body = (out / 'body.md').read_text()
        self.assertIn('UNIDADE_SEM_EVIDENCIA', body)
        self.assertNotIn('SEM_PENDENCIA', body)

    def test_missing_slot_and_late_hold_are_separate_observations(self):
        hold = scheduled(at='2026-11-24T09:05:19Z', cron='17 11 * * *', crons=pub.schedule.LEGACY_SCHEDULE_CRONS,
                         holds=[{'unit': 'nodejs24', 'code': 'UNIT_OPEN_HOLD'}])
        github = world(schedule_cases=[hold])
        plan, out = self.build(github)
        record = json.loads((out / 'record.json').read_text())
        body = (out / 'body.md').read_text()
        self.assertTrue(plan['avisar'])
        self.assertEqual(record['agendamento']['estado'], 'CRON_AUSENTE')
        self.assertEqual(record['agendamento']['slot_devido'], '2026-11-24T10:17:00Z')
        self.assertIn('leitura falhou: AGENDAMENTO, CRON_AUSENTE', body)
        self.assertIn('| `r601-a1` | 2026-11-23T11:17:00Z | HOLD | 78499 s |', body)
        self.assertIn('nodejs24: GATE_REPROVADO em `avaliação do cron DEV`', body)
        self.assertNotIn('CADEIA_PARADA', body)

    def test_a_late_hold_of_the_due_slot_does_not_count_as_a_missing_cron(self):
        hold = scheduled(at='2026-11-24T10:58:00Z', holds=[{'unit': 'nodejs24', 'code': 'UNIT_OPEN_HOLD'}])
        plan, out = self.build(world(schedule_cases=[hold]))
        body = (out / 'body.md').read_text()
        self.assertTrue(plan['avisar'])
        self.assertIn('**ATRASADO**', body)
        self.assertIn('GATE_REPROVADO', body)
        self.assertNotIn('CRON_AUSENTE', body)

    def test_unreadable_artifact_and_pending_run_do_not_prove_absence(self):
        path = f'/actions/runs/{scheduled()[0]["id"]}/artifacts'
        for github, status in ((world(fail={path: 'HTTP_503'}), 'INDISPONIVEL'),
                               (world(schedule_cases=[(dict(scheduled()[0], status='in_progress',
                                                            conclusion=None), None)]), 'AGUARDANDO_DECISAO')):
            with self.subTest(status=status):
                _, out = self.build(github)
                body = (out / 'body.md').read_text()
                self.assertIn(f'Cadência da avaliação DEV **{status}**', body)
                self.assertNotIn('CRON_AUSENTE', body)

    def duplicate_world(self, **changes):
        """The 10:17 slot delivered by both opportunities (#179/7429412689): run 601 was admitted and evaluated, run 602 (the
        second opportunity) left only the receipt of the duplicate, whose document ``changes`` alter."""
        row = run_of(602, event='schedule', workflow=pub.SCHEDULE_WORKFLOW, created='2026-11-24T10:33:00Z',
                     updated='2026-11-24T10:34:00Z')
        github = world(schedule_cases=[scheduled(601, at='2026-11-24T10:18:00Z'), (row, None)])
        document = {'record': pub.schedule.DUPLICATE_RECORD, 'schema_version': pub.schedule.SCHEMA,
                    'repository': pub.schedule.REPOSITORY, 'state': 'DUPLICATE', 'code': None, 'slot': '2026-11-24T10:17:00Z',
                    'slot_key': '20261124T1017Z', 'cron': '32 */2 * * *', 'opportunity': 2,
                    'name': 'cycle-schedule-admission-20261124T1017Z', 'run_id': 602, 'attempt': 1, 'sha': row['head_sha'],
                    'admission': {'artifact_id': 7601, 'run_id': 601}, 'reads': 3, **changes}
        raw = zipped(document, name='duplicate.json')
        github.schedule_zips[7602] = raw
        item = {'id': 7602, 'name': 'cycle-schedule-duplicate-20261124T1017Z-r602-a1', 'expired': False}
        github.schedule_documents[602] = [artifact_metadata(row, item, raw)]
        return github

    def test_a_duplicate_of_an_admitted_slot_is_not_a_failed_reading(self):
        _, out = self.build(self.duplicate_world())
        record = json.loads((out / 'record.json').read_text())
        body = (out / 'body.md').read_text()
        cadence = record['agendamento']
        self.assertEqual((cadence['estado'], cadence['slot_devido']), ('OBSERVADO', '2026-11-24T10:17:00Z'))
        self.assertEqual([item['run'] for item in cadence['avaliacoes']], [601])          # the slot was evaluated once
        self.assertEqual([(item['run'], item['tentativa'], item['artifact_id'], item['slot'], item['admitido_por'])
                          for item in cadence['duplicatas']], [(602, 1, 7602, '2026-11-24T10:17:00Z', 601)])
        self.assertNotIn('leitura falhou: AGENDAMENTO', body)

    def test_a_receipt_of_a_duplicate_that_does_not_bind_its_run_is_a_failed_reading(self):
        for changes in ({'run_id': 603}, {'attempt': 2}, {'sha': 'b' * 40}, {'cron': '17 11 * * *'}, {'slot_key': '20261124T0817Z'},
                        {'record': pub.schedule.ADMISSION_RECORD}, {'state': 'ADMITTED'}, {'admission': None},
                        {'admission': {'run_id': '601'}}, {'schema_version': 2}):
            with self.subTest(changes=changes):
                _, out = self.build(self.duplicate_world(**changes))
                record = json.loads((out / 'record.json').read_text())
                self.assertEqual(record['agendamento']['duplicatas'], [])
                self.assertIn('DECISAO_RECUSADA', (out / 'body.md').read_text())
        github = world(schedule_cases=[scheduled(601, at='2026-11-24T10:18:00Z'),
                                       (run_of(602, event='schedule', workflow=pub.SCHEDULE_WORKFLOW,
                                               created='2026-11-24T10:33:00Z'), None)])
        _, out = self.build(github)                 # no decision and no receipt of a duplicate: a reading that failed, as before
        self.assertIn('SEM_ARTIFACT', (out / 'body.md').read_text())

    def test_a_receipt_of_the_cadence_before_the_second_opportunity_still_reads_as_its_slot(self):
        before = scheduled(601, at='2026-11-24T10:18:00Z', crons=pub.schedule.SINGLE_SCHEDULE_CRONS)
        self.assertEqual(before[1]['trigger']['declared_crons'], ['17 */2 * * *'])
        _, out = self.build(world(schedule_cases=[before]))
        cadence = json.loads((out / 'record.json').read_text())['agendamento']
        self.assertEqual((cadence['estado'], [item['slot'] for item in cadence['avaliacoes']], cadence['duplicatas']),
                         ('OBSERVADO', ['2026-11-24T10:17:00Z'], []))
        second = scheduled(602, at='2026-11-24T10:40:00Z', cron='32 */2 * * *')
        _, out = self.build(world(schedule_cases=[second]))
        cadence = json.loads((out / 'record.json').read_text())['agendamento']
        self.assertEqual((cadence['estado'], [(item['slot'], item['atraso_segundos']) for item in cadence['avaliacoes']]),
                         ('OBSERVADO', [('2026-11-24T10:17:00Z', 1380)]))     # the second opportunity observes the 10:17 slot

    def test_the_due_slot_is_a_logical_slot_never_the_second_opportunity(self):
        start = rd._instant('2026-11-24T00:00:00Z', 'day')
        for minutes in range(0, 24 * 60, 7):
            due = pub.latest_slot(start + timedelta(minutes=minutes))
            self.assertRegex(due, r'T(0[02468]|1[02468]|2[02]):17:00Z$')

    def test_a_slot_only_becomes_due_after_the_evaluators_late_start_limit(self):
        early = rd._instant('2026-11-24T10:46:59Z', 'before deadline')
        boundary = early + timedelta(seconds=1)
        self.assertEqual(pub.latest_slot(early), '2026-11-24T08:17:00Z')
        self.assertEqual(pub.latest_slot(boundary), '2026-11-24T10:17:00Z')

    def test_the_origin_of_each_unit_comes_from_the_selector_into_the_summary(self):
        github = world(previous_units=[unit('go1-25')], today_units=[unit('go1-25'), unit('python3-13')])
        asked = []

        def classify(members, declaration):
            asked.append(members)
            if members[0] == 'python3-13':
                raise pub.route.Refused('declared wolfi but the recipes use a Factory package')
            return [{'origin': 'rota-alternativa'}]
        with mock.patch.object(pub.route, 'classify', classify):
            plan, out = self.build(github)
        body = (out / 'body.md').read_text()
        self.assertIn('| go1-25 | ROTA_ALTERNATIVA |', body)
        self.assertIn('| python3-13 | NAO_INFORMADA |', body)
        self.assertEqual(asked, [['go1-25', 'go1-25-dev'], ['python3-13', 'python3-13-dev']])
        self.assertIn('python3-13', json.loads((out / 'record.json').read_text())['origens_recusadas'])
        self.assertFalse(plan['avisar'])                # a refused route is a known block, not a notice

    def test_the_consumption_of_the_cycles_of_the_day_is_in_the_body_and_is_not_a_notice(self):
        ran = run_of(77, conclusion='success', title='cycle DEV go1-25 at ' + '0' * 40, created='2026-11-24T05:00:00Z')
        noisy = run_of(78, conclusion='success', title='cycle DEV python3-13 at ' + '0' * 40, created='2026-11-24T06:00:00Z')
        github = world(previous_units=[unit('go1-25')], chain_runs=[ran, noisy])
        github.cycle_artifacts = {77: [record_artifact(77)]}
        github.cycle_zips = {771: zipped(cycle_record(), name='cycle-record.json')}
        plan, out = self.build(github)
        body = (out / 'body.md').read_text()
        self.assertIn('| go1-25 | r77 | 75% | 2026-11-24T08:00:00Z | COBRANCA_REAL |', body)
        self.assertIn('| python3-13 | r78 | sem dado de consumo (SEM_ARTIFACT) | — | — |', body)
        self.assertFalse(plan['avisar'])                              # the consumption is information
        self.assertNotIn('consumo', rd.read_marker(body))
        self.assertEqual(len(json.loads((out / 'record.json').read_text())['resumo']['consumo']), 2)

    def test_the_consumption_is_reported_even_when_the_detection_is_unavailable(self):
        ran = run_of(77, conclusion='success', title='cycle DEV go1-25 at ' + '0' * 40, created='2026-11-24T05:00:00Z')
        github = FakeGitHub([published_yesterday(unit('go1-25'))[0]], None, [ran],
                            cycle_artifacts={77: [record_artifact(77)]},
                            cycle_zips={771: zipped(cycle_record(), name='cycle-record.json')})
        plan, out = self.build(github)
        self.assertIn('| go1-25 | r77 | 75% |', (out / 'body.md').read_text())

    def test_the_detection_already_published_is_not_published_twice(self):
        github = world(previous_units=[unit('go1-25')], today_units=[unit('go1-25')])
        github.comments[0] = comment(1000, rd.compose(rd.summarize(detection(unit('go1-25'), seen=SEEN), now='2026-11-24T10:30:00Z')))
        plan, out = self.build(github)
        self.assertEqual((plan['publicar'], plan['motivo']), (False, 'DETECCAO_JA_PUBLICADA'))
        self.assertFalse((out / 'body.md').exists())
        self.assertIsNone(pub.publish(github, out))
        self.assertFalse([call for call in github.calls if call[0] == 'POST'])

    def test_no_producer_publishes_the_day_as_unavailable_and_holds_every_count(self):
        github = FakeGitHub([published_yesterday(unit('go1-25', 'REGISTRAR', [finding('CVE-1')]))[0]], None)
        plan, out = self.build(github)
        self.assertEqual((plan['publicar'], plan['avisar']), (True, True))
        body = (out / 'body.md').read_text()
        self.assertIn('leitura falhou: DETECCAO, PRODUTOR_AUSENTE', body)
        state = rd.read_marker(body)
        self.assertEqual([(item['estado'], item['desde'], item['confirmado_em']) for item in state['contagens']],
                         [('INDETERMINADA', YESTERDAY_SEEN, YESTERDAY_SEEN)])
        self.assertEqual(state['deteccao_agora'], YESTERDAY_SEEN)

    def test_every_reading_that_fails_is_a_notice_and_none_of_them_is_a_clean_day(self):
        for name, fail, expected in (('artifact list', {'/actions/runs/500/artifacts': 'HTTP_500'}, 'GITHUB'),
                                     ('chain', {f'/actions/workflows/{pub.CHAIN_WORKFLOW}/runs': 'HTTP_502'}, 'CADEIA')):
            with self.subTest(case=name):
                github = world(previous_units=[unit('go1-25')], fail=fail)
                plan, out = self.build(github)
                body = (out / 'body.md').read_text()
                self.assertTrue(plan['avisar'])
                self.assertIn('leitura falhou:', body)

    def test_a_detection_that_the_rule_refuses_is_a_notice_and_the_state_is_still_carried(self):
        old = detection(unit('go1-25', 'REGISTRAR', [finding('CVE-1')]), seen='2026-11-22T10:00:00Z')
        github = world(previous_units=[unit('go1-25', 'REGISTRAR', [finding('CVE-1')])])
        github.archive = zipped(old)
        plan, out = self.build(github)
        body = (out / 'body.md').read_text()
        self.assertIn('leitura falhou: DETECCAO, DETECCAO_FORA_DA_JANELA', body)
        self.assertEqual(rd.read_marker(body)['contagens'][0]['estado'], 'INDETERMINADA')
        self.assertEqual(json.loads((out / 'record.json').read_text())['deteccao']['estado'], 'INDISPONIVEL')

    def test_a_detection_that_is_not_an_object_is_refused_like_any_other(self):
        github = world(previous_units=[unit('go1-25')])
        for document in ('[]', '{"unidades": 7}', 'null'):
            with self.subTest(document=document):
                github.archive = zipped(document)
                plan, out = self.build(github)
                self.assertIn('DETECCAO_RECUSADA', (out / 'body.md').read_text())

    def test_the_chain_failures_of_the_day_are_notices(self):
        failing = run_of(77, conclusion='failure', title='cycle DEV go1-25 at ' + '0' * 40, created='2026-11-24T05:00:00Z')
        github = world(previous_units=[unit('go1-25')], chain_runs=[failing])
        plan, out = self.build(github)
        self.assertTrue(plan['avisar'])
        self.assertIn('go1-25: CADEIA_PARADA em `ciclo DEV`. `run r77 terminou em failure`', (out / 'body.md').read_text())

    def test_a_body_over_what_one_comment_holds_is_refused_before_any_post(self):
        many = [finding(f'CVE-2026-{n}') for n in range(400)]
        github = world(previous_units=[unit('go1-25')], today_units=[unit('go1-25', 'REGISTRAR', many)])
        with self.assertRaises(pub.Refused) as raised:
            self.build(github)
        self.assertIn('over what one comment holds', str(raised.exception))
        self.assertFalse([call for call in github.calls if call[0] == 'POST'])
        few = world(previous_units=[unit('go1-25')], today_units=[unit('go1-25', 'REGISTRAR', many[:50])])
        self.assertLess(self.build(few)[0]['bytes'], pub.COMMENT_LIMIT)

    def test_without_a_valid_state_nothing_is_built_unless_it_is_the_first_run(self):
        for comments in ([], [comment(5, 'a person wrote this')]):
            github = world(previous_units='none', comments=comments)
            with self.assertRaises(pub.Refused) as raised:
                self.build(github)
            self.assertEqual(raised.exception.code, pub.EXIT_NO_STATE)
        github = world(previous_units='none')
        plan, out = self.build(github, first_run=True)
        self.assertEqual((plan['publicar'], plan['primeira_execucao'], plan['comentario_anterior']), (True, True, None))
        self.assertEqual(rd.read_marker((out / 'body.md').read_text())['contagens'], [])

    def test_the_first_run_is_refused_when_any_marker_exists_even_a_broken_one(self):
        good = published_yesterday(unit('go1-25'))[0]
        broken = dict(good, body=good['body'].replace(YESTERDAY_SEEN, '2026-10-01T10:00:00Z', 1))
        for comments in ([good], [broken]):
            github = world(previous_units='none', comments=comments)
            with self.assertRaises(pub.Refused) as raised:
                self.build(github, first_run=True)
            self.assertEqual(raised.exception.code, pub.EXIT_REFUSED)

    def test_a_broken_newest_marker_uses_the_older_state_and_says_so(self):
        good = published_yesterday(unit('go1-25', 'REGISTRAR', [finding('CVE-1')]))[0]
        broken = dict(good, id=1500, body=good['body'].replace(YESTERDAY_SEEN, '2026-10-01T10:00:00Z', 1))
        github = world(previous_units='none', comments=[good, broken], today_units=[unit('go1-25', 'REGISTRAR', [finding('CVE-1')])])
        plan, out = self.build(github)
        body = (out / 'body.md').read_text()
        self.assertIn('leitura falhou: ESTADO, MARCADOR_INVALIDO', body)
        self.assertEqual(rd.read_marker(body)['contagens'][0]['desde'], YESTERDAY_SEEN)
        self.assertEqual(plan['comentario_anterior'], 1500)

    def test_a_failed_reading_of_the_comments_stops_everything(self):
        github = world(fail={f'/issues/{pub.ISSUE}/comments': 'HTTP_500'})
        with self.assertRaises(pub.ReadFailed):
            self.build(github)

    def test_a_state_that_cannot_be_carried_is_refused_never_replaced(self):
        future = published_yesterday(unit('go1-25'))[0]
        later = rd.compose(rd.summarize(detection(unit('go1-25'), seen='2026-11-24T11:00:00Z'), now='2026-11-24T13:00:00Z'))
        github = world(previous_units='none', comments=[dict(future, body=later)])
        github.archive = zipped(detection(unit('go1-25')))
        with self.assertRaises(pub.Refused):
            self.build(github)


class PublishTests(unittest.TestCase):
    def built(self, github, **options):
        directory = tempfile.mkdtemp(prefix='resumo-')
        self.addCleanup(lambda: __import__('shutil').rmtree(directory, ignore_errors=True))
        out = os.path.join(directory, 'out')
        return pub.build(github, NOW, out_dir=out, **options), Path(out)

    def test_the_body_is_posted_and_read_back_by_its_id_byte_for_byte(self):
        github = world(previous_units=[unit('go1-25')])
        _, out = self.built(github)
        number = pub.publish(github, out)
        self.assertEqual(github.posted, [(out / 'body.md').read_text()])
        self.assertEqual(github.calls[-1], ('GET', f'/issues/comments/{number}'))
        # the published comment is now the newest state: a second publish of the same build is refused
        with self.assertRaises(pub.Refused) as raised:
            pub.publish(github, out)
        self.assertEqual(raised.exception.code, pub.EXIT_NEWER)
        self.assertEqual(len(github.posted), 1)

    def test_a_newer_marker_since_the_build_stops_the_post(self):
        github = world(previous_units=[unit('go1-25')])
        _, out = self.built(github)
        github.comments.append(comment(1200, rd.compose(rd.summarize(detection(unit('go1-25'), seen=SEEN), now='2026-11-24T11:00:00Z'))))
        with self.assertRaises(pub.Refused) as raised:
            pub.publish(github, out)
        self.assertEqual(raised.exception.code, pub.EXIT_NEWER)
        self.assertEqual(github.posted, [])

    def test_a_comment_without_a_marker_since_the_build_does_not_stop_the_post(self):
        github = world(previous_units=[unit('go1-25')])
        _, out = self.built(github)
        github.comments.append(comment(1200, 'a person wrote this', user={'login': 'someone', 'type': 'User'}))
        self.assertIsInstance(pub.publish(github, out), int)

    def test_a_read_back_that_differs_is_refused(self):
        github = world(previous_units=[unit('go1-25')], post_echo='something else')
        _, out = self.built(github)
        with self.assertRaises(pub.Refused) as raised:
            pub.publish(github, out)
        self.assertEqual(raised.exception.code, pub.EXIT_READBACK)

    def test_a_body_that_is_not_the_one_built_is_refused_before_any_call(self):
        github = world(previous_units=[unit('go1-25')])
        _, out = self.built(github)
        (out / 'body.md').write_text((out / 'body.md').read_text() + 'x')
        calls = len(github.calls)
        with self.assertRaises(pub.Refused):
            pub.publish(github, out)
        self.assertEqual(len(github.calls), calls)

    def test_the_first_publish_expects_no_marker_at_all(self):
        github = world(previous_units='none')
        _, out = self.built(github, first_run=True)
        self.assertIsInstance(pub.publish(github, out), int)
        github = world(previous_units='none')
        _, out = self.built(github, first_run=True)
        github.comments.append(published_yesterday(unit('go1-25'), number=1300)[0])
        with self.assertRaises(pub.Refused):
            pub.publish(github, out)


class CommandLineTests(unittest.TestCase):
    def run_main(self, arguments, github, environment=None):
        output = tempfile.mkdtemp(prefix='resumo-')
        self.addCleanup(lambda: __import__('shutil').rmtree(output, ignore_errors=True))
        out_file = os.path.join(output, 'github-output')
        env = {'GITHUB_OUTPUT': out_file, **(environment or {})}
        with mock.patch.dict(os.environ, env, clear=False):
            code = pub.main(arguments(output) if callable(arguments) else arguments, github=github, clock=lambda: NOW)
        return code, (Path(out_file).read_text() if os.path.exists(out_file) else ''), output

    def test_build_then_publish_and_the_step_outputs(self):
        github = world(previous_units=[unit('go1-25')])
        code, outputs, directory = self.run_main(lambda base: ['build', '--out', os.path.join(base, 'p')], github)
        self.assertEqual(code, 0)
        self.assertIn('publicar=true', outputs)
        self.assertIn('comentario_anterior=1000', outputs)
        code, _, _ = self.run_main(['publish', '--plan', os.path.join(directory, 'p')], github)
        self.assertEqual(code, 0)
        self.assertEqual(len(github.posted), 1)

    def test_the_exit_codes(self):
        github = world(previous_units='none')
        self.assertEqual(self.run_main(lambda base: ['build', '--out', os.path.join(base, 'p')], github)[0], pub.EXIT_NO_STATE)
        github = world(fail={f'/issues/{pub.ISSUE}/comments': 'HTTP_500'})
        self.assertEqual(self.run_main(lambda base: ['build', '--out', os.path.join(base, 'p')], github)[0], pub.EXIT_READ)
        for value in ('abc', '0', '-1', '1e3', ' 5'):
            with self.subTest(run=value):
                self.assertEqual(self.run_main(lambda base: ['build', '--out', os.path.join(base, 'p'),
                                                             '--detection-run', value], world())[0], pub.EXIT_REFUSED)
        self.assertEqual(self.run_main(lambda base: ['build', '--out', os.path.join(base, 'p'),
                                                     '--origins', os.path.join(base, 'absent.json')], world())[0], pub.EXIT_READ)

    def test_a_named_detection_run_and_the_first_run_flag_reach_the_build(self):
        github = world(previous_units='none')
        code, outputs, _ = self.run_main(lambda base: ['build', '--out', os.path.join(base, 'p'), '--first-run', 'true',
                                                       '--detection-run', '500'], github)
        self.assertEqual(code, 0)
        self.assertIn('publicar=true', outputs)

    def test_no_token_is_refused(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(pub.main(['publish', '--plan', '/nowhere']), pub.EXIT_REFUSED)


class SourceTests(unittest.TestCase):
    def test_the_module_names_no_aws_and_no_account_and_reads_only_the_token_and_the_repository(self):
        text = SCRIPT.read_text()
        for word in ('boto', 'sts.', 'AWS_', 'assume', 'role-to-assume', 'amazonaws', 'secrets.'):
            self.assertNotIn(word, text, word)
        self.assertEqual(sorted(set(__import__('re').findall(r"environ(?:\.get)?\(?\[?'([A-Z_]+)'", text))),
                         ['GITHUB_OUTPUT', 'GITHUB_REPOSITORY', 'GITHUB_TOKEN'])


if __name__ == '__main__':
    unittest.main()
