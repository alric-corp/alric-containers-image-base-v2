"""Contraprovas do abridor do PR mecânico (#218): API injetada, sem rede e sem Git."""
import base64
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'pipeline' / 'scripts'))
sys.path.insert(0, str(ROOT / 'build_tests'))
import mechanical_update_eligibility as elig  # noqa: E402
import mechanical_update_open as opener  # noqa: E402
from test_mechanical_update_eligibility import BASE, POLICY, recipe, release_files  # noqa: E402

OLD, NEW = '24.1.0', '24.1.1'  # the version of a unit starts with its major: the opener refuses another line

TREE, COMMIT = 'e' * 40, 'f' * 40
CTX = {'repository': 'owner/repo', 'run_id': '1', 'run_attempt': '1', 'workflow_ref': 'owner/repo/.github/workflows/x.yml@refs/heads/develop',
       'trusted_sha': BASE}


def b64(data):
    return base64.b64encode(data if isinstance(data, bytes) else data.encode()).decode()


def make_package(unit='nodejs24', old=None, new=None, apko=None):
    major = unit[-2:]
    new = new or f'{major}.1.1'
    apko = (unit == 'nodejs22') if apko is None else apko
    raw = {f'pipeline/melange/image-base-nodejs-{major}.yaml': recipe(new, major).encode(), **release_files(unit, new)}
    if apko:
        for suffix in ('.yaml', '-dev.yaml'):
            raw[f'pipeline/frameworks/{unit}{suffix}'] = f'apko {unit}{suffix}\n'.encode()
    files = [{'path': p, 'sha256': hashlib.sha256(d).hexdigest(), 'content_b64': b64(d)} for p, d in sorted(raw.items())]
    return {'unit': unit, 'version': new, 'base_sha': BASE, 'files': files}


def digest(package):
    return hashlib.sha256(json.dumps(package, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


class FakeApi:
    """One develop, no branch, no PR; records every call and builds deterministic object ids."""

    def __init__(self, unit='nodejs24', current=None):
        self.unit, self.current = unit, current or f'{unit[-2:]}.1.0'
        self.on_call = {}
        self.develop = BASE
        self.refs, self.commits, self.pulls = {}, {}, []
        self.calls = []
        self.fail = {}

    def _maybe(self, name):
        if name in self.fail:
            raise self.fail[name]

    def develop_sha(self):
        self.calls.append(('develop',))
        hook = self.on_call.pop('develop', None)
        if hook:
            hook()
        return self.develop

    def file_at(self, sha, path):
        self.calls.append(('file_at', sha, path))
        return recipe(self.current, self.unit[-2:])

    def create_blob(self, content):
        self.calls.append(('blob',))
        return hashlib.sha1(content.encode()).hexdigest()

    def create_tree(self, base, entries):
        self.calls.append(('tree', base, tuple(e['path'] for e in entries)))
        return hashlib.sha1(json.dumps(entries, sort_keys=True).encode()).hexdigest()

    def create_commit(self, message, tree, parent):
        self._maybe('create_commit')
        self.calls.append(('commit', message, tree, parent))
        sha = hashlib.sha1((message + tree + parent).encode()).hexdigest()
        self.commits[sha] = {'tree': tree, 'parents': [parent]}
        return sha

    def commit_tree(self, sha):
        self.calls.append(('commit_tree', sha))
        return copy.deepcopy(self.commits[sha])

    def get_ref(self, name):
        self.calls.append(('get_ref', name))
        return self.refs.get(name)

    def create_ref(self, name, sha):
        self.calls.append(('create_ref', name, sha))
        self.refs[name] = sha
        self._maybe('create_ref')  # a failure here is a lost answer: the ref was persisted

    def pulls_for(self, branch):
        self.calls.append(('pulls_for', branch))
        return copy.deepcopy([p for p in self.pulls if p['head_ref'] == branch])

    def create_pull(self, branch, base_ref, title, body):
        self._maybe('create_pull')
        self.calls.append(('pull', branch, base_ref, title))
        pull = {'number': 400 + len(self.pulls), 'state': 'open', 'head_sha': self.refs[branch], 'base_ref': base_ref, 'base_sha': self.develop,
                'head_ref': branch, 'draft': False}
        self.pulls.append(pull)
        return dict(pull)

    def writes(self):
        return [c for c in self.calls if c[0] in ('commit', 'create_ref', 'pull')]


def run(api, package=None, policy=POLICY, sha=None, context=None):
    package = make_package() if package is None else package
    return opener.execute_open(package, policy, api, expected_package_sha256=sha or digest(package), run_context=CTX if context is None else context)


class OpenTests(unittest.TestCase):
    def held(self, api, code, **kwargs):
        out = run(api, **kwargs)
        self.assertEqual((out['result'], [r['code'] for r in out['reasons']]), ('HOLD', [code]), out)
        self.assertEqual(api.writes(), [])
        return out

    def test_a_package_is_opened_as_one_commit_on_the_base_with_the_fixed_branch(self):
        api = FakeApi()
        out = run(api)
        self.assertEqual((out['result'], out['pr'], out['branch'], out['base_sha']), ('OPENED', 400, 'mechanical/nodejs24-24.1.1', BASE), out)
        self.assertEqual(api.refs, {'mechanical/nodejs24-24.1.1': out['head_sha']})
        commit = next(c for c in api.calls if c[0] == 'commit')
        self.assertEqual(commit[3], BASE)
        self.assertNotIn('Co-authored-by', commit[1])
        self.assertEqual(api.commits[out['head_sha']]['parents'], [BASE])
        self.assertEqual([c[0] for c in api.writes()], ['commit', 'create_ref', 'pull'])
        self.assertEqual(next(c for c in api.calls if c[0] == 'pull')[2], 'develop')

    def test_the_tree_holds_exactly_the_files_of_the_package(self):
        api = FakeApi('nodejs22')
        run(api, make_package('nodejs22', apko=True))
        tree = next(c for c in api.calls if c[0] == 'tree')
        self.assertEqual(tree[1], BASE)
        self.assertEqual(len(tree[2]), 6)
        self.assertEqual(list(tree[2]), sorted(tree[2]))

    def test_a_repeated_run_returns_the_existing_pull_and_writes_nothing_more(self):
        api = FakeApi()
        first = run(api)
        writes = len(api.writes())
        second = run(api)
        self.assertEqual((second['result'], second['pr'], second['head_sha']), ('EXISTING', first['pr'], first['head_sha']), second)
        self.assertEqual(len(api.writes()), writes)

    def test_the_version_the_base_already_pins_is_a_noop_and_an_older_one_a_hold(self):
        api = FakeApi(current=NEW)
        out = run(api)
        self.assertEqual((out['result'], out['reasons'], out.get('current_version')), ('NOOP', [], NEW), out)
        self.assertEqual(api.writes(), [])
        self.assertEqual(opener.EXIT['NOOP'], 0)
        self.held(FakeApi(current='24.1.9'), 'VERSION_NOT_NEWER')
        self.held(FakeApi(current='24.10.0'), 'VERSION_NOT_NEWER')  # numbers, not text
        out = run(FakeApi(current='24.1.9'), make_package(new='24.10.0'))
        self.assertEqual(out['result'], 'OPENED', out)

    def test_a_branch_that_exists_with_another_tree_or_base_is_a_hold_and_is_not_rewritten(self):
        tree = run(FakeApi())['tree']
        branch, other = 'mechanical/nodejs24-24.1.1', 'c' * 40
        for label, commit in (('another tree', {'tree': '1' * 40, 'parents': [BASE]}), ('another base', {'tree': tree, 'parents': ['d' * 40]}),
                              ('two parents', {'tree': tree, 'parents': [BASE, 'd' * 40]}), ('no parent', {'tree': tree, 'parents': []})):
            with self.subTest(case=label):
                api = FakeApi()
                api.refs[branch] = other
                api.commits[other] = commit
                out = run(api)
                self.assertEqual((out['result'], out['reasons'][0]['code']), ('HOLD', 'BRANCH_EXISTS_DIFFERENTLY'), out)
                self.assertEqual(api.refs[branch], other)
                self.assertEqual(api.writes(), [])
        api = FakeApi()  # the same commit as the one this package would create is the existing one
        api.refs[branch] = other
        api.commits[other] = {'tree': tree, 'parents': [BASE]}
        self.assertEqual(run(api)['result'], 'OPENED')  # the branch is right and the pull request is missing: it is opened

    def test_a_ref_without_a_pull_is_completed_not_rewritten(self):
        api = FakeApi()
        api.fail['create_pull'] = elig.Hold('API_TIMEOUT', 'POST pulls')
        out = run(api)
        self.assertEqual((out['result'], out['reasons'][0]['code']), ('OPEN_INCOMPLETE', 'API_TIMEOUT'), out)
        head = api.refs['mechanical/nodejs24-24.1.1']
        api.fail.clear()
        again = run(api)
        self.assertEqual((again['result'], again['head_sha']), ('OPENED', head), again)
        self.assertEqual([c for c in api.calls if c[0] == 'create_ref'].__len__(), 1)

    def test_a_failure_before_the_ref_is_a_hold_and_one_after_it_is_incomplete(self):
        api = FakeApi()
        api.fail['create_commit'] = elig.Hold('API_SERVER_ERROR', 'POST commits')
        self.assertEqual(run(api)['result'], 'HOLD')
        api = FakeApi()
        api.create_ref = lambda name, sha: (_ for _ in ()).throw(elig.Hold('API_REFUSED', 'POST refs'))  # refused: nothing persisted
        self.assertEqual(run(api)['result'], 'HOLD')
        self.assertEqual(api.refs, {})

    def test_the_package_is_the_one_the_produce_job_published(self):
        package = make_package()
        for sha in (None, '', 'x', '0' * 64, 'F' * 64, 7):
            with self.subTest(sha=sha):
                out = opener.execute_open(package, POLICY, FakeApi(), expected_package_sha256=sha, run_context=CTX)
                self.assertEqual((out['result'], out['reasons'][0]['code']), ('HOLD', 'PACKAGE_INVALID' if not isinstance(sha, str) or len(sha) != 64 or sha != sha.lower() else 'PACKAGE_TAMPERED'), out)
        tampered = copy.deepcopy(package)
        tampered['files'][0]['content_b64'] = b64('x')
        api = FakeApi()
        out = opener.execute_open(tampered, POLICY, api, expected_package_sha256=digest(package), run_context=CTX)
        self.assertEqual(out['reasons'][0]['code'], 'PACKAGE_TAMPERED')
        self.assertEqual(api.calls, [])

    def test_the_package_must_fit_the_policy_exactly(self):
        base = make_package()
        def mutate(change):
            p = copy.deepcopy(base)
            change(p)
            return p
        cases = {
            'a unit outside the contract': (lambda p: p.update(unit='go1-26'), 'PACKAGE_OUTSIDE_POLICY'),
            'a version with a leading zero': (lambda p: p.update(version='24.2.04'), 'PACKAGE_INVALID'),
            'a version of another line of Node': (lambda p: p.update(version='25.1.1'), 'VERSION_NOT_OF_THE_UNIT'),
            'a version that only starts with the major': (lambda p: p.update(version='240.1.1'), 'VERSION_NOT_OF_THE_UNIT'),
            'a base that is not a sha': (lambda p: p.update(base_sha='short'), 'PACKAGE_INVALID'),
            'an extra key': (lambda p: p.update(extra=1), 'PACKAGE_INVALID'),
            'no files': (lambda p: p.update(files=[]), 'PACKAGE_INVALID'),
            'a file outside the update': (lambda p: p['files'].append({'path': '.github/workflows/ci.yml', 'sha256': hashlib.sha256(b'x').hexdigest(), 'content_b64': b64('x')}), 'PACKAGE_OUTSIDE_POLICY'),
            'the apko pair of a unit whose route is not active': (lambda p: p['files'].append({'path': 'pipeline/frameworks/nodejs24.yaml', 'sha256': hashlib.sha256(b'x').hexdigest(), 'content_b64': b64('x')}), 'PACKAGE_OUTSIDE_POLICY'),
            'a missing file': (lambda p: p['files'].pop(), 'PACKAGE_OUTSIDE_POLICY'),
            'a repeated file': (lambda p: p['files'].append(dict(p['files'][0])), 'PACKAGE_INVALID'),
            'a hash that is not the content': (lambda p: p['files'][0].update(sha256='0' * 64), 'PACKAGE_INVALID'),
            'content that is not base64': (lambda p: p['files'][0].update(content_b64='***'), 'PACKAGE_INVALID'),
            'empty content': (lambda p: p['files'][0].update(content_b64='', sha256=hashlib.sha256(b'').hexdigest()), 'PACKAGE_INVALID'),
            'a file too large': (lambda p: p['files'][0].update(content_b64=b64(b'x' * 300000), sha256=hashlib.sha256(b'x' * 300000).hexdigest()), 'PACKAGE_INVALID'),
            'a file entry with an extra key': (lambda p: p['files'][0].update(mode='100755'), 'PACKAGE_INVALID'),
            'a path that is not text': (lambda p: p['files'][0].update(path=7), 'PACKAGE_INVALID'),
        }
        for label, (change, code) in cases.items():
            with self.subTest(case=label):
                package = mutate(change)
                api = FakeApi()
                out = opener.execute_open(package, POLICY, api, expected_package_sha256=digest(package), run_context=CTX)
                self.assertEqual((out['result'], out['reasons'][0]['code']), ('HOLD', code), out)
                self.assertEqual(api.writes(), [])
        out = opener.execute_open('x', POLICY, FakeApi(), expected_package_sha256='0' * 64, run_context=CTX)
        self.assertEqual(out['result'], 'HOLD')

    def test_an_active_route_needs_the_whole_set_including_both_apko_files(self):
        api = FakeApi('nodejs22')
        self.assertEqual(run(api, make_package('nodejs22', apko=True))['result'], 'OPENED')
        pair = ['pipeline/frameworks/nodejs22.yaml', 'pipeline/frameworks/nodejs22-dev.yaml']
        for label, drop in (('no apko file', pair), ('only the dev one', pair[:1]), ('only the base one', pair[1:])):
            with self.subTest(case=label):
                package = make_package('nodejs22', apko=True)
                package['files'] = [f for f in package['files'] if f['path'] not in drop]
                api = FakeApi('nodejs22')
                out = run(api, package)
                self.assertEqual((out['result'], out['reasons'][0]['code']), ('HOLD', 'PACKAGE_OUTSIDE_POLICY'), out)
                self.assertEqual(api.calls, [])  # before the first call of any kind

    def test_a_version_of_another_line_is_a_hold_before_any_call(self):
        for unit, version in (('nodejs24', '22.23.5'), ('nodejs22', '24.22.3'), ('nodejs24', '25.0.0')):
            with self.subTest(unit=unit, version=version):
                api = FakeApi(unit)
                out = run(api, make_package(unit, new=version))
                self.assertEqual((out['result'], out['reasons'][0]['code']), ('HOLD', 'VERSION_NOT_OF_THE_UNIT'), out)
                self.assertEqual(api.calls, [])

    def test_a_closed_pull_for_the_branch_is_a_hold_and_never_a_second_pull(self):
        api = FakeApi()
        first = run(api)
        api.pulls[0]['state'] = 'closed'
        writes = len(api.writes())
        out = run(api)
        self.assertEqual((out['result'], out['reasons'][0]['code']), ('HOLD', 'PULL_CLOSED_FOR_BRANCH'), out)
        self.assertEqual((len(api.writes()), len(api.pulls), api.refs), (writes, 1, {first['branch']: first['head_sha']}))
        api.refs.clear()  # the branch was deleted after the close: still not a new pull for the same update
        self.assertEqual(run(api)['reasons'][0]['code'], 'PULL_CLOSED_FOR_BRANCH')
        self.assertEqual((len(api.pulls), api.refs), (1, {}))
        api.pulls.append(dict(api.pulls[0], number=999, state='open'))  # a closed one and an open one: the closed one decides
        self.assertEqual(run(api)['reasons'][0]['code'], 'PULL_CLOSED_FOR_BRANCH')

    def test_a_pull_closed_between_the_check_and_the_ref_is_not_followed_by_a_second_one(self):
        api = FakeApi()
        real, seen = api.pulls_for, []
        def pulls_for(branch):
            seen.append(1)
            if len(seen) == 2:  # somebody opened and closed a pull while this run was writing
                api.pulls.append({'number': 9, 'state': 'closed', 'head_sha': api.refs[branch], 'base_ref': 'develop', 'base_sha': BASE,
                                  'head_ref': branch, 'draft': False})
            return real(branch)
        api.pulls_for = pulls_for
        out = run(api)
        self.assertEqual((out['result'], out['reasons'][0]['code'], len(api.pulls)), ('OPEN_INCOMPLETE', 'PULL_CLOSED_FOR_BRANCH', 1), out)

    def test_a_resumed_run_with_a_legitimate_ref_and_no_pull_rereads_the_base_before_the_post(self):
        branch = 'mechanical/nodejs24-24.1.1'
        api = FakeApi()
        api.fail['create_pull'] = elig.Hold('API_TIMEOUT', 'POST pulls')
        self.assertEqual(run(api)['result'], 'OPEN_INCOMPLETE')
        head = api.refs[branch]
        api.fail.clear()
        original = api.commit_tree  # the develop moves while the resumed run reads the commit it already has
        api.commit_tree = lambda sha: (setattr(api, 'develop', 'c' * 40), original(sha))[1]
        out = run(api)
        self.assertEqual((out['result'], out['reasons'][0]['code'], out['head_sha']), ('HOLD', 'BASE_CHANGED', head), out)
        self.assertEqual((api.pulls, api.refs), ([], {branch: head}))  # zero pulls created in this attempt, ref preserved
        self.assertNotIn('pull', [c[0] for c in api.calls[-12:]])
        self.assertEqual(opener.EXIT['HOLD'], 2)

    def test_a_lost_answer_to_the_ref_creation_is_reconciled(self):
        branch = 'mechanical/nodejs24-24.1.1'
        api = FakeApi()
        api.fail['create_ref'] = elig.Hold('API_TIMEOUT', 'POST refs')  # persisted, answer lost
        out = run(api)
        self.assertEqual((out['result'], out['reasons'][0]['code'], bool(api.refs.get(branch))), ('OPEN_INCOMPLETE', 'API_TIMEOUT', True), out)
        self.assertEqual(opener.EXIT['OPEN_INCOMPLETE'], 3)
        api.fail.clear()
        self.assertEqual(run(api)['result'], 'OPENED')  # repeating completes it
        api = FakeApi()  # the same timeout, but the ref was not persisted: nothing visible, a plain HOLD
        api.fail['create_ref'] = elig.Hold('API_TIMEOUT', 'POST refs')
        api.create_ref = lambda name, sha: (_ for _ in ()).throw(api.fail['create_ref'])
        out = run(api)
        self.assertEqual((out['result'], api.refs), ('HOLD', {}), out)
        api = FakeApi()  # the answer is lost and the read-back fails too: the state is reported as unknown
        api.fail['create_ref'] = elig.Hold('API_TIMEOUT', 'POST refs')
        real_get = api.get_ref
        calls = []
        def get_ref(name):
            calls.append(name)
            if len(calls) > 1:
                raise elig.Hold('API_TIMEOUT', 'GET ref')
            return real_get(name)
        api.get_ref = get_ref
        out = run(api)
        self.assertEqual(out['result'], 'OPEN_INCOMPLETE', out)
        self.assertIn('REF_STATE_UNKNOWN', [r['code'] for r in out['reasons']])
        api = FakeApi()  # the answer is an unreadable one
        api.fail['create_ref'] = elig.Hold('API_INVALID_RESPONSE', 'POST refs')
        self.assertEqual(run(api)['result'], 'OPEN_INCOMPLETE')
        api = FakeApi()  # a 4xx refusal that persisted nothing stays a HOLD
        api.fail['create_ref'] = elig.Hold('API_REFUSED', 'POST refs')
        api.create_ref = lambda name, sha: (_ for _ in ()).throw(api.fail['create_ref'])
        self.assertEqual((run(api)['result'], api.refs), ('HOLD', {}))

    def test_a_develop_that_advances_during_the_open_is_never_announced_as_opened(self):
        api = FakeApi()  # before the first visible write: HOLD, no ref, no pull
        original = api.create_commit
        api.create_commit = lambda *a: (setattr(api, 'develop', 'c' * 40), original(*a))[1]
        out = run(api)
        self.assertEqual((out['result'], out['reasons'][0]['code'], api.refs, api.pulls), ('HOLD', 'BASE_CHANGED', {}, []), out)
        self.assertEqual(api.writes(), [('commit',) + api.writes()[0][1:]])  # the commit object has no ref: invisible
        api = FakeApi()  # after the pull: the effects exist and the result says so
        original = api.create_pull
        api.create_pull = lambda *a: (lambda pull: (setattr(api, 'develop', 'c' * 40), pull)[1])(original(*a))
        out = run(api)
        self.assertEqual((out['result'], out['reasons'][0]['code'], out['pr']), ('OPEN_INCOMPLETE', 'BASE_ADVANCED_AFTER_WRITE', 400), out)
        api = FakeApi()  # the pull of an earlier run on a base that is not the develop's any more
        run(api)
        api.pulls[0]['base_sha'] = 'a' * 40
        out = run(api)
        self.assertEqual((out['result'], out['reasons'][0]['code']), ('OPEN_INCOMPLETE', 'BASE_ADVANCED_AFTER_WRITE'), out)
        api = FakeApi()  # the base moves while an existing pull is read back: not EXISTING
        run(api)
        seen = []
        original_develop = api.develop_sha
        def develop():
            seen.append(1)
            if len(seen) == 2:
                api.develop = 'c' * 40
            return original_develop()
        api.develop_sha = develop
        out = run(api)
        self.assertEqual((out['result'], out['reasons'][0]['code']), ('OPEN_INCOMPLETE', 'BASE_ADVANCED_AFTER_WRITE'), out)

    def test_the_code_must_have_been_fetched_at_the_base_of_the_package(self):
        api = FakeApi()
        out = run(api, context={**CTX, 'trusted_sha': 'c' * 40})
        self.assertEqual((out['result'], out['reasons'][0]['code']), ('HOLD', 'FETCHED_CODE_IS_NOT_THE_BASE'), out)
        self.assertEqual(api.calls, [])
        for context in (None, {}, {**CTX, 'extra': 1}, {k: v for k, v in CTX.items() if k != 'trusted_sha'}):
            api = FakeApi()
            out = opener.execute_open(make_package(), POLICY, api, expected_package_sha256=digest(make_package()), run_context=context)
            self.assertEqual((out['result'], out['reasons'][0]['code']), ('HOLD', 'RUN_CONTEXT_MISSING'), out)

    def test_a_develop_that_moved_is_a_hold(self):
        api = FakeApi()
        api.develop = 'c' * 40
        self.held(api, 'BASE_CHANGED')

    def test_a_pull_that_is_not_this_update_is_a_hold(self):
        for change in ({'head_sha': 'c' * 40}, {'base_ref': 'main'}, {'draft': True}):
            with self.subTest(change=change):
                api = FakeApi()
                first = run(api)
                api.pulls[0].update(change)
                before = len(api.writes())
                out = run(api)
                self.assertEqual((out['result'], out['reasons'][0]['code']), ('HOLD', 'PULL_EXISTS_DIFFERENTLY'), out)
                self.assertEqual(len(api.writes()), before)
        api = FakeApi()
        run(api)
        api.pulls.append(dict(api.pulls[0], number=999))
        out = run(api)
        self.assertEqual((out['result'], out['reasons'][0]['code']), ('HOLD', 'PULL_AMBIGUOUS'), out)

    def test_the_pull_read_back_must_be_the_decided_one(self):
        api = FakeApi()
        original = api.create_pull
        api.create_pull = lambda *a: {**original(*a), 'draft': True}
        out = run(api)
        self.assertEqual((out['result'], out['reasons'][0]['code']), ('OPEN_INCOMPLETE', 'OPEN_READBACK_DIFFERS'), out)
        api = FakeApi()
        original = api.create_pull
        api.create_pull = lambda *a: {**original(*a), 'head_ref': 'mechanical/other'}
        self.assertEqual(run(api)['reasons'][0]['code'], 'OPEN_READBACK_DIFFERS')

    def test_a_ref_read_back_that_differs_is_incomplete(self):
        api = FakeApi()
        original = api.create_ref
        api.create_ref = lambda name, sha: (original(name, sha), api.refs.__setitem__(name, 'c' * 40))[0]
        out = run(api)
        self.assertEqual((out['result'], out['reasons'][0]['code']), ('OPEN_INCOMPLETE', 'OPEN_READBACK_DIFFERS'), out)


class Proc:
    def __init__(self, stdout=b'{}', stderr=b'', returncode=0):
        self.stdout, self.stderr, self.returncode = stdout, stderr, returncode


class Runner:
    def __init__(self, *answers):
        self.answers, self.calls = list(answers), []

    def __call__(self, argv, **kwargs):
        self.calls.append((argv, kwargs))
        answer = self.answers.pop(0)
        if isinstance(answer, BaseException):
            raise answer
        return answer


def jp(value):
    return Proc(json.dumps(value).encode())


class TransportTests(unittest.TestCase):
    def api(self, *answers):
        runner = Runner(*answers)
        return opener.OpenApi('owner/repo', 'ghp_token', runner=runner), runner

    def test_a_write_sends_its_json_on_stdin_with_the_token_and_no_other_one(self):
        api, runner = self.api(jp({'sha': 'a' * 40}))
        self.assertEqual(api.create_blob('QQ=='), 'a' * 40)
        argv, kwargs = runner.calls[0]
        self.assertEqual(argv[:8], ['gh', 'api', '--hostname', 'github.com', '-X', 'POST', 'repos/owner/repo/git/blobs', '--input'])
        self.assertEqual(json.loads(kwargs['input']), {'content': 'QQ==', 'encoding': 'base64'})
        self.assertEqual(kwargs['env']['GH_TOKEN'], 'ghp_token')
        self.assertNotIn('GITHUB_TOKEN', kwargs['env'])
        self.assertEqual((kwargs['timeout'], kwargs['check']), (opener.TIMEOUT, False))

    def test_a_missing_ref_is_none_and_any_other_failure_is_not(self):
        api, _ = self.api(Proc(stderr=b'gh: Not Found (HTTP 404)', returncode=1))
        self.assertIsNone(api.get_ref('mechanical/x-1.0.0'))
        api, _ = self.api(Proc(stderr=b'gh: Bad credentials (HTTP 401)', returncode=1))
        with self.assertRaises(elig.Hold) as caught:
            api.get_ref('mechanical/x-1.0.0')
        self.assertEqual(caught.exception.code, 'CREDENTIAL_REJECTED')
        api, _ = self.api(Proc(stderr=b'gh: Server Error (HTTP 502)', returncode=1))
        with self.assertRaises(elig.Hold) as caught:
            api.get_ref('mechanical/x-1.0.0')
        self.assertEqual(caught.exception.code, 'API_SERVER_ERROR')
        api, _ = self.api(jp({'object': {'type': 'tag', 'sha': 'a' * 40}}))
        with self.assertRaises(elig.Hold):
            api.get_ref('mechanical/x-1.0.0')

    def test_failures_of_a_write_are_classified(self):
        for stderr, code in ((b'gh: API rate limit exceeded (HTTP 403)', 'API_RATE_LIMITED'), (b'(HTTP 401)', 'CREDENTIAL_REJECTED'),
                             (b'(HTTP 422)', 'API_REFUSED'), (b'(HTTP 504)', 'API_SERVER_ERROR'), (b'', 'API_REFUSED')):
            with self.subTest(stderr=stderr):
                api, _ = self.api(Proc(stderr=stderr, returncode=1))
                with self.assertRaises(elig.Hold) as caught:
                    api.create_ref('mechanical/x-1.0.0', 'a' * 40)
                self.assertEqual(caught.exception.code, code)
        api, _ = self.api(subprocess.TimeoutExpired(['gh'], 60))
        with self.assertRaises(elig.Hold) as caught:
            api.create_commit('m', 'a' * 40, 'b' * 40)
        self.assertEqual(caught.exception.code, 'API_TIMEOUT')
        api, _ = self.api(Proc(stdout=b'not json'))
        with self.assertRaises(elig.Hold) as caught:
            api.create_blob('QQ==')
        self.assertEqual(caught.exception.code, 'API_INVALID_RESPONSE')

    def test_the_pull_is_opened_not_as_a_draft_into_the_given_branch(self):
        api, runner = self.api(jp({'number': 7, 'state': 'open', 'head': {'sha': 'a' * 40, 'ref': 'mechanical/u-1.0.0'}, 'base': {'ref': 'develop', 'sha': 'b' * 40}, 'draft': False}))
        self.assertEqual(api.create_pull('mechanical/u-1.0.0', 'develop', 't', 'b'), {'number': 7, 'state': 'open', 'head_sha': 'a' * 40, 'base_ref': 'develop',
                                                                                    'base_sha': 'b' * 40, 'head_ref': 'mechanical/u-1.0.0', 'draft': False})
        self.assertEqual(json.loads(runner.calls[0][1]['input']), {'title': 't', 'head': 'mechanical/u-1.0.0', 'base': 'develop', 'body': 'b', 'draft': False})

    def test_the_pulls_of_a_branch_are_listed_in_every_state_with_their_base(self):
        api, runner = self.api(jp([{'number': 3, 'state': 'closed', 'head': {'sha': 'a' * 40, 'ref': 'mechanical/u-1.0.0'},
                                    'base': {'ref': 'develop', 'sha': 'b' * 40}, 'draft': False}]))
        found = api.pulls_for('mechanical/u-1.0.0')
        self.assertEqual((found[0]['state'], found[0]['base_sha']), ('closed', 'b' * 40))
        self.assertIn('state=all', ' '.join(runner.calls[0][0]))

    def test_the_file_of_the_base_is_read_as_base64_text(self):
        api, runner = self.api(jp({'type': 'file', 'encoding': 'base64', 'content': b64('hello\n')}))
        self.assertEqual(api.file_at('a' * 40, 'x/y.yaml'), 'hello\n')
        self.assertEqual(runner.calls[0][0][5:7], ['GET', f'repos/owner/repo/contents/x/y.yaml?ref={"a" * 40}'])
        for answer in ({'type': 'dir'}, {'type': 'file', 'encoding': 'none', 'content': ''}, {'type': 'file', 'encoding': 'base64', 'content': b64(b'\xff\xfe')}):
            api, _ = self.api(jp(answer))
            with self.assertRaises(elig.Hold):
                api.file_at('a' * 40, 'x')


class MainTests(unittest.TestCase):
    def test_main_runs_the_open_with_the_credential_of_the_environment_only(self):
        import io
        import tempfile
        from contextlib import redirect_stdout
        package = make_package()
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / 'package.json').write_text(json.dumps(package))
            (root / 'policy.json').write_bytes(POLICY)
            seen = []
            def factory(repository, token):
                seen.append((repository, token))
                return FakeApi()
            args = ['--package', str(root / 'package.json'), '--package-sha256', digest(package), '--policy', str(root / 'policy.json'),
                    '--repository', 'owner/repo', '--run-id', '1', '--run-attempt', '1', '--workflow-ref', CTX['workflow_ref'], '--trusted-sha', BASE]
            buffer = io.StringIO()
            with redirect_stdout(buffer):
                code = opener.main(args, environ={'FACTORY_MECHANICAL_UPDATE_PAT': 'pat', 'GH_TOKEN': 'other'}, api_factory=factory)
            self.assertEqual((code, json.loads(buffer.getvalue())['result'], seen), (0, 'OPENED', [('owner/repo', 'pat')]))
            buffer = io.StringIO()
            with redirect_stdout(buffer):
                code = opener.main(args[:2] + ['--package-sha256', '0' * 64] + args[4:], environ={'FACTORY_MECHANICAL_UPDATE_PAT': 'pat'}, api_factory=factory)
            self.assertEqual((code, json.loads(buffer.getvalue())['reasons'][0]['code']), (2, 'PACKAGE_TAMPERED'))
            buffer = io.StringIO()
            with redirect_stdout(buffer):
                code = opener.main(args, environ={}, api_factory=opener.OpenApi)
            self.assertEqual((code, json.loads(buffer.getvalue())['reasons'][0]['code']), (2, 'CREDENTIAL_ABSENT'))
            (root / 'package.json').write_text('{"a": 1, "a": 2}')
            buffer = io.StringIO()
            with redirect_stdout(buffer):
                code = opener.main(args, environ={'FACTORY_MECHANICAL_UPDATE_PAT': 'pat'}, api_factory=factory)
            self.assertEqual(code, 2)


if __name__ == '__main__':
    unittest.main()
