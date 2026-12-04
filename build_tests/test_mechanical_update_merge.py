"""Contraprovas do executor de merge do PR mecânico (#218): API injetada, ``subprocess`` simulado, sem rede e sem Git."""
import copy
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'pipeline' / 'scripts'))
sys.path.insert(0, str(ROOT / 'build_tests'))
import mechanical_update_eligibility as elig  # noqa: E402
import mechanical_update_merge as merge  # noqa: E402
import mechanical_update_coverage as cov  # noqa: E402
from test_mechanical_update_eligibility import APP, BASE, CHECK, HEAD, POLICY, update  # noqa: E402

MERGED = 'e' * 40
merge.SLEEP = lambda seconds: None  # the tests never wait; the one that counts the waits swaps it and puts it back
TOKEN = 'ghp_fixture-token'


class FakeApi:
    """A repository with one develop and one PR; records every call."""

    def __init__(self, head=HEAD, base=BASE):
        self.pr = {'state': 'open', 'merged': False, 'draft': False, 'head_sha': head, 'base_sha': base,
                   'base_ref': 'develop', 'merge_commit_sha': None, 'mergeable_state': 'clean'}
        self.position = {'status': 'ahead', 'ahead_by': 1, 'behind_by': 0}
        self.develop = base
        self.checks = [{'name': CHECK, 'head_sha': head, 'status': 'completed', 'conclusion': 'success', 'app_slug': APP}]
        self.calls, self.answer, self.merge_parents = [], {'merged': True, 'sha': MERGED}, [BASE, HEAD]

    def pull(self, number):
        self.calls.append(('pull', number))
        return copy.deepcopy(self.pr)

    def develop_sha(self):
        self.calls.append(('develop',))
        return self.develop

    def check_runs(self, sha):
        self.calls.append(('checks', sha))
        return copy.deepcopy(self.checks)

    def compare(self, base, head):
        self.calls.append(('compare', base, head))
        return dict(self.position)

    def merge(self, number, sha):
        self.calls.append(('merge', number, sha))
        if self.answer.get('merged') is True:
            self.pr.update(merged=True, state='closed', merge_commit_sha=self.answer.get('sha'))
        return dict(self.answer)

    def parents(self, sha):
        self.calls.append(('parents', sha))
        return list(self.merge_parents)

    def merges(self):
        return [c for c in self.calls if c[0] == 'merge']


RUN = {'repository': 'owner/repo', 'run_id': '4242', 'run_attempt': '1', 'workflow_ref': 'owner/repo/.github/workflows/mechanical-update.yml@refs/heads/develop',
       'trusted_sha': BASE}
CONTEXT = dict(RUN)


def refusal(code, status):
    """A Hold of the API with the HTTP status the call got, as ``GitHubApi._call`` raises it."""
    hold = elig.Hold(code, f'PUT pulls/301/merge: HTTP {status}')
    hold.http_status = status
    return hold


def decision(facts=None):
    out = elig.decide(POLICY, json.dumps(facts or update()).encode())
    if out['decision'] == 'ELIGIBLE':
        out['expected_head_sha'] = out['observed_head_sha'] = out['head_sha']
        out['run'] = dict(RUN)
        out['trust_binding'] = {'gate': 'TRUST_BINDING', 'satisfied_by': 'mechanical-update-verify', 'trust_commit': BASE, 'base_sha': BASE}
    return out


def run(api, dec=None, policy=POLICY, sha=None, context=None):
    dec = decision() if dec is None else dec
    return merge.execute(dec, policy, api, expected_decision_sha256=sha or merge.decision_sha256(dec),
                         run_context=CONTEXT if context is None else context)


class ExecuteTests(unittest.TestCase):
    def held(self, api, code, dec=None, policy=POLICY, sha=None):
        out = run(api, dec, policy, sha)
        self.assertEqual((out['result'], [r['code'] for r in out['reasons']]), ('HOLD', [code]), out)
        self.assertEqual(api.merges(), [])

    def test_a_decision_whose_expected_or_observed_head_is_not_the_decided_head_is_never_executed(self):
        for key in ('expected_head_sha', 'observed_head_sha'):
            for value in ('c' * 40, None, 'abc'):
                with self.subTest(key=key, value=value):
                    dec = {**decision(), key: value}
                    self.held(FakeApi(), 'DECISION_INVALID', dec)
        dec = decision()
        del dec['expected_head_sha']
        self.held(FakeApi(), 'DECISION_INVALID', dec)

    def test_an_eligible_decision_is_merged_with_the_decided_head_and_read_back(self):
        api = FakeApi()
        out = run(api)
        self.assertEqual((out['result'], out['merge_commit_sha'], out['reasons']), ('MERGED', MERGED, []), out)
        self.assertEqual(api.merges(), [('merge', 301, HEAD)])
        self.assertEqual((out['pr'], out['head_sha'], out['base_sha']), (301, HEAD, BASE))

    def test_a_repeated_run_does_not_merge_twice(self):
        api = FakeApi()
        first, second = run(api), run(api)
        self.assertEqual((first['result'], second['result']), ('MERGED', 'ALREADY_MERGED'))
        self.assertEqual(second['merge_commit_sha'], MERGED)
        self.assertEqual(len(api.merges()), 1)

    def test_a_pr_merged_at_another_head_or_over_another_base_is_held(self):
        api = FakeApi()
        api.pr.update(merged=True, state='closed', head_sha='c' * 40)
        self.held(api, 'HEAD_CHANGED')
        api = FakeApi()
        api.pr.update(merged=True, state='closed', merge_commit_sha=MERGED)
        api.merge_parents = ['c' * 40, HEAD]
        self.held(api, 'ALREADY_MERGED_DIFFERENTLY')

    def test_the_old_decision_never_covers_a_changed_head_or_base(self):
        api = FakeApi()
        api.pr['head_sha'] = 'c' * 40
        self.held(api, 'HEAD_CHANGED')
        api = FakeApi()
        api.pr['base_sha'] = 'c' * 40
        self.held(api, 'BASE_CHANGED')
        api = FakeApi()
        api.develop = 'c' * 40  # another mechanical PR was merged first
        self.held(api, 'BASE_CHANGED')

    def test_two_prs_race_for_develop_and_only_the_first_is_merged(self):
        first, second = FakeApi(), FakeApi()
        self.assertEqual(run(first)['result'], 'MERGED')
        second.develop = MERGED
        self.held(second, 'BASE_CHANGED')

    def test_a_decision_that_is_not_eligible_is_never_merged(self):
        facts = update()
        facts['checks'][0]['conclusion'] = 'failure'
        for dec in (decision(facts), {}, None, {'decision': 'ELIGIBLE'}, {'decision': 'eligible'}, [], 'ELIGIBLE'):
            with self.subTest(dec=str(dec)[:40]):
                api = FakeApi()
                out = merge.execute(dec, POLICY, api, expected_decision_sha256=merge.decision_sha256(dec) if isinstance(dec, (dict, list)) else '0' * 64,
                                    run_context=CONTEXT)
                self.assertEqual(out['result'], 'HOLD')
                self.assertEqual(api.merges(), [])
                self.assertEqual(api.calls, [])

    def test_a_forged_decision_is_refused_before_any_call(self):
        """The executor validates the shape: text, decimals, booleans and path-like values are not a PR number."""
        base = decision()
        forged = []
        for pr in ('301', 301.0, True, '301/../../x', 0, -1, None, [301]):
            forged.append({**base, 'pr': pr})
        forged += [{**base, 'decision': 'HOLD'}, {**base, 'decision': 'eligible'}, {**base, 'head_sha': 'short'}, {**base, 'base_sha': 'B' * 40}, {**base, 'policy_sha256': 'x'},
                   {**base, 'facts_sha256': None}, {**base, 'files': []}, {**base, 'files': 'a'}, {**base, 'files': [1]},
                   {**base, 'reasons': ['x']}, {**base, 'unit': ''}, {**base, 'author_id': True}, {**base, 'extra': 1},
                   {k: v for k, v in base.items() if k != 'checks'}, {**base, 'checks': 'x'}]
        for dec in forged:
            with self.subTest(dec={k: v for k, v in dec.items() if k in ('pr', 'head_sha', 'files', 'extra')}):
                api = FakeApi()
                out = merge.execute(dec, POLICY, api, expected_decision_sha256=merge.decision_sha256(dec), run_context=CONTEXT)
                self.assertEqual((out['result'], out['reasons'][0]['code']), ('HOLD', 'DECISION_INVALID'), out)
                self.assertEqual(api.calls, [])

    def test_a_decision_that_is_not_the_one_the_verify_job_published_is_held(self):
        base = decision()
        for tampered in ({**base, 'head_sha': 'c' * 40}, {**base, 'pr': 302}, {**base, 'files': ['x']}):
            with self.subTest(pr=tampered['pr']):
                api = FakeApi()
                out = merge.execute(tampered, POLICY, api, expected_decision_sha256=merge.decision_sha256(base), run_context=CONTEXT)
                self.assertEqual((out['result'], out['reasons'][0]['code']), ('HOLD', 'DECISION_TAMPERED'))
                self.assertEqual(api.calls, [])
        for bad in (None, '', 'x', 'F' * 64, 7):
            with self.subTest(sha=bad):
                api = FakeApi()
                out = merge.execute(base, POLICY, api, expected_decision_sha256=bad, run_context=CONTEXT)
                self.assertEqual((out['result'], out['reasons'][0]['code']), ('HOLD', 'DECISION_INVALID'))
                self.assertEqual(api.calls, [])

    def test_a_decision_of_another_pr_is_read_against_that_pr_and_never_merges_this_one(self):
        """A decision re-signed for PR 999 is checked against the live PR 999, whose head is not the decided one."""
        dec = {**decision(), 'pr': 999}
        api = FakeApi(head='c' * 40)
        out = merge.execute(dec, POLICY, api, expected_decision_sha256=merge.decision_sha256(dec), run_context=CONTEXT)
        self.assertEqual((out['result'], out['reasons'][0]['code']), ('HOLD', 'HEAD_CHANGED'), out)
        self.assertEqual(api.calls, [('pull', 999)])
        self.assertEqual(api.merges(), [])

    def test_a_decision_made_under_another_policy_is_held(self):
        self.held(FakeApi(), 'POLICY_CHANGED', policy=POLICY.replace(b'"max_files": 8', b'"max_files": 9'))
        self.held(FakeApi(), 'POLICY_INVALID', policy=b'{}')

    def test_a_pr_that_is_not_open_is_held(self):
        for change in ({'state': 'closed'}, {'draft': True}, {'base_ref': 'main'}):
            with self.subTest(change=change):
                api = FakeApi()
                api.pr.update(change)
                self.held(api, 'PR_NOT_OPEN')

    def test_ci_is_read_again_on_the_live_head_and_from_the_right_identity(self):
        ok = {'name': CHECK, 'head_sha': HEAD, 'status': 'completed', 'conclusion': 'success', 'app_slug': APP}
        for checks, code in (([{**ok, 'conclusion': 'failure'}], 'CI_FAILED'),
                             ([{**ok, 'status': 'in_progress', 'conclusion': None}], 'CI_INCONCLUSIVE'),
                             ([{**ok, 'app_slug': 'another-app'}], 'CI_INCONCLUSIVE'),
                             ([{**ok, 'app_slug': None}], 'CI_INCONCLUSIVE'), ([], 'CI_INCONCLUSIVE')):
            with self.subTest(code=code):
                api = FakeApi()
                api.checks = checks
                self.held(api, code)

    def test_a_merge_that_was_written_without_the_commit_is_unverified_not_a_hold(self):
        api = FakeApi()
        api.answer = {'merged': True}
        out = run(api)
        self.assertEqual((out['result'], out['reasons'][0]['code']), ('MERGED_UNVERIFIED', 'MERGE_NOT_CONFIRMED'), out)
        self.assertEqual(len(api.merges()), 1)

    def test_a_2xx_that_does_not_say_merged_true_is_an_unknown_outcome(self):
        """P3 of 7188206761: the API answered, so "nothing written" is not known."""
        for answer in ({'merged': False, 'sha': MERGED}, {'merged': 'true', 'sha': MERGED}, {'merged': None}, {}, {'message': 'ok'},
                       {'merged': 1, 'sha': MERGED}, {'sha': MERGED}):
            with self.subTest(answer=answer):
                api = FakeApi()
                api.answer = answer
                out = run(api)
                self.assertEqual((out['result'], out['reasons'][0]['code']), ('MERGE_OUTCOME_UNKNOWN', 'MERGE_OUTCOME_UNKNOWN'), out)

    def test_a_failure_after_the_write_is_not_a_hold_and_is_never_retried(self):
        """A merge that happened and was not read back is MERGED_UNVERIFIED: the next step is reconciliation."""
        for parents in ([BASE], [BASE, 'c' * 40], ['c' * 40, HEAD], []):
            with self.subTest(parents=parents):
                api = FakeApi()
                api.merge_parents = parents
                out = run(api)
                self.assertEqual((out['result'], out['reasons'][0]['code']), ('MERGED_UNVERIFIED', 'MERGE_READBACK_DIFFERS'), out)
                self.assertEqual(len(api.merges()), 1)
        api = FakeApi()
        original = api.merge
        def lagging(number, sha):
            out = original(number, sha)
            api.pr.update(merged=False, state='open')
            return out
        api.merge = lagging
        out = run(api)
        self.assertEqual((out['result'], out['reasons'][0]['code']), ('MERGED_UNVERIFIED', 'MERGE_READBACK_DIFFERS'))
        api = FakeApi()
        original = api.merge
        def other_commit(number, sha):
            out = original(number, sha)
            api.pr['merge_commit_sha'] = 'c' * 40
            return out
        api.merge = other_commit
        self.assertEqual(run(api)['result'], 'MERGED_UNVERIFIED')
        api = FakeApi()
        api.parents = lambda sha: (_ for _ in ()).throw(RuntimeError())
        out = run(api)
        self.assertEqual((out['result'], out['reasons'][0]['code']), ('MERGED_UNVERIFIED', 'UNEXPECTED_STATE'))

    def test_a_lost_answer_to_the_merge_is_read_before_saying_anything(self):
        api = FakeApi()
        original = api.merge
        def lost(number, sha):
            original(number, sha)  # the write happened
            raise elig.Hold('API_TIMEOUT', 'PUT pulls/301/merge')
        api.merge = lost
        out = run(api)
        self.assertEqual((out['result'], out['reasons'][0]['code']), ('MERGED_UNVERIFIED', 'MERGED_UNVERIFIED'), out)
        api = FakeApi()
        api.merge = lambda number, sha: (_ for _ in ()).throw(refusal('API_REFUSED', 405))
        out = run(api)
        self.assertEqual((out['result'], out['reasons'][0]['code']), ('HOLD', 'API_REFUSED'), out)
        api = FakeApi()
        calls = []
        def broken_read(number):
            calls.append(number)
            if len(calls) > 1:
                raise elig.Hold('API_TIMEOUT', 'GET pulls/301')
            return copy.deepcopy(api.pr)
        api.pull = broken_read
        api.merge = lambda number, sha: (_ for _ in ()).throw(elig.Hold('API_TIMEOUT', 'PUT'))
        out = run(api)
        self.assertEqual((out['result'], out['reasons'][0]['code']), ('MERGE_OUTCOME_UNKNOWN', 'MERGE_OUTCOME_UNKNOWN'), out)

    def failing_put(self, hold, reread=None):
        """An API whose PUT fails with ``hold``; the re-read answers ``reread``: a PR dict, or an exception to raise."""
        api = FakeApi()
        calls = []
        def pull(number):
            calls.append(number)
            if len(calls) == 1 or reread is None:
                return copy.deepcopy(api.pr)
            if isinstance(reread, BaseException):
                raise reread
            return copy.deepcopy(reread)
        api.pull = pull
        api.merge = lambda number, sha: (_ for _ in ()).throw(hold)
        return api

    def test_a_put_that_may_have_been_accepted_is_an_unknown_outcome_never_a_hold(self):
        """P3 of the first cut: timeout, 5xx, an unreadable answer, no status. The PR may still be merged in a moment."""
        cases = {
            'timeout': elig.Hold('API_TIMEOUT', 'PUT pulls/301/merge'),
            'unreadable answer': elig.Hold('API_INVALID_RESPONSE', 'PUT pulls/301/merge'),
            'gh missing': elig.Hold('API_UNAVAILABLE', 'PUT: FileNotFoundError'),
            '502': refusal('API_SERVER_ERROR', 502),
            '504': refusal('API_SERVER_ERROR', 504),
            '500': refusal('API_SERVER_ERROR', 500),
            'no status at all': elig.Hold('API_REFUSED', 'PUT: gh failed'),
        }
        for label, hold in cases.items():
            for reread in (None, elig.Hold('API_TIMEOUT', 'GET')):
                with self.subTest(case=label, reread='unreadable' if reread else 'not merged'):
                    api = self.failing_put(hold, reread)
                    out = run(api)
                    self.assertEqual((out['result'], out['reasons'][0]['code']), ('MERGE_OUTCOME_UNKNOWN', 'MERGE_OUTCOME_UNKNOWN'), out)
                    self.assertEqual(len(api.merges()), 0)  # the fake never wrote: the executor still does not call it a hold
            with self.subTest(case=label, reread='merged'):
                api = self.failing_put(hold, {**FakeApi().pr, 'merged': True, 'state': 'closed'})
                self.assertEqual(run(api)['result'], 'MERGED_UNVERIFIED')

    def test_an_unreadable_answer_is_unknown_whatever_status_the_transport_noted(self):
        for status in (200, 201, 404):
            with self.subTest(status=status):
                api = self.failing_put(refusal('API_INVALID_RESPONSE', status))
                out = run(api)
                self.assertEqual((out['result'], out['reasons'][0]['code']), ('MERGE_OUTCOME_UNKNOWN', 'MERGE_OUTCOME_UNKNOWN'), out)

    def test_a_put_the_api_refused_is_a_hold_even_when_the_reread_fails(self):
        """A 4xx the API answered means nothing was written; a 401 whose re-read is also a 401 is not an unknown outcome."""
        for status, code in ((401, 'CREDENTIAL_REJECTED'), (403, 'CREDENTIAL_REJECTED'), (403, 'API_RATE_LIMITED'), (404, 'API_REFUSED'),
                             (405, 'API_REFUSED'), (409, 'API_REFUSED'), (422, 'API_REFUSED'), (429, 'API_RATE_LIMITED')):
            for reread in (None, refusal(code, status)):
                with self.subTest(status=status, code=code, reread=bool(reread)):
                    api = self.failing_put(refusal(code, status), reread)
                    out = run(api)
                    self.assertEqual((out['result'], out['reasons'][0]['code']), ('HOLD', code), out)

    def test_a_pr_that_is_not_clean_or_not_on_the_decided_base_is_held_before_the_write(self):
        for state in (None, 'behind', 'blocked', 'dirty', 'unstable', 'unknown', 'has_hooks', 'draft', 'CLEAN', ''):
            with self.subTest(state=state):
                api = FakeApi()
                api.pr['mergeable_state'] = state
                self.held(api, 'PR_NOT_CLEAN')
        for position in ({'status': 'behind', 'ahead_by': 0, 'behind_by': 2}, {'status': 'diverged', 'ahead_by': 1, 'behind_by': 1},
                         {'status': 'ahead', 'ahead_by': 1, 'behind_by': 1}, {'status': 'ahead', 'ahead_by': 1, 'behind_by': None},
                         {'status': 'unknown', 'ahead_by': 0, 'behind_by': 0}):
            with self.subTest(position=position):
                api = FakeApi()
                api.position = position
                self.held(api, 'HEAD_NOT_ON_THE_BASE')
        api = FakeApi()
        self.assertEqual(run(api)['result'], 'MERGED')
        self.assertIn(('compare', BASE, HEAD), api.calls)
        api = FakeApi()
        api.position = {'status': 'identical', 'ahead_by': 0, 'behind_by': 0}
        self.assertEqual(run(api)['result'], 'MERGED')

    def test_an_unknown_mergeable_state_is_read_again_a_bounded_number_of_times(self):
        """P3: GitHub computes the state after a push; unknown is "not yet"."""
        slept = []
        original = merge.SLEEP
        merge.SLEEP = slept.append
        try:
            api = FakeApi()
            states = iter(['unknown', None, 'clean'])
            real = api.pull
            def pull(number):
                got = real(number)
                if not got['merged']:
                    got['mergeable_state'] = next(states, 'clean')
                return got
            api.pull = pull
            self.assertEqual(run(api)['result'], 'MERGED')
            self.assertEqual(slept, [merge.MERGEABLE_WAIT] * 2)
            slept.clear()
            api = FakeApi()
            api.pr['mergeable_state'] = 'unknown'
            self.held(api, 'PR_NOT_CLEAN')
            self.assertEqual(len(slept), merge.MERGEABLE_RETRIES)
            slept.clear()
            api = FakeApi()
            api.pr['mergeable_state'] = 'blocked'
            self.held(api, 'PR_NOT_CLEAN')
            self.assertEqual(slept, [])  # a definite state is not waited for
            # the PR that moved while waiting is not merged on the old reading
            api = FakeApi()
            real = api.pull
            seen = []
            def moving(number):
                got = real(number)
                seen.append(1)
                if len(seen) > 1:
                    got.update(mergeable_state='unknown', head_sha='c' * 40)
                else:
                    got['mergeable_state'] = 'unknown'
                return got
            api.pull = moving
            self.held(api, 'HEAD_CHANGED')
        finally:
            merge.SLEEP = original

    def test_every_reading_gets_the_whole_validation_not_only_the_shas(self):
        """Second review of #302: a target renamed to the same commit, or a draft, seen while the state is awaited."""
        for change, code in (({'base_ref': 'main'}, 'PR_NOT_OPEN'), ({'draft': True}, 'PR_NOT_OPEN'), ({'state': 'closed'}, 'PR_NOT_OPEN'),
                             ({'base_ref': 'develop2'}, 'PR_NOT_OPEN'), ({'base_sha': 'c' * 40}, 'BASE_CHANGED'), ({'head_sha': 'c' * 40}, 'HEAD_CHANGED')):
            with self.subTest(change=change):
                api = FakeApi()
                real = api.pull
                reads = []
                def moving(number, real=real, change=change, reads=reads):
                    got = real(number)
                    reads.append(1)
                    got['mergeable_state'] = 'unknown' if len(reads) == 1 else 'clean'
                    if len(reads) > 1:
                        got.update(change)
                    return got
                api.pull = moving
                self.held(api, code)

    def test_the_merge_is_confirmed_only_into_the_branch_of_the_policy(self):
        api = FakeApi()
        original = api.pull
        calls = []
        def pull(number):
            got = original(number)
            calls.append(1)
            if got['merged']:
                got['base_ref'] = 'main'
            return got
        api.pull = pull
        out = run(api)
        self.assertEqual((out['result'], out['reasons'][0]['code']), ('MERGED_UNVERIFIED', 'MERGE_READBACK_DIFFERS'), out)

    def test_the_new_version_must_be_greater_in_the_decision_the_executor_reads(self):
        base = decision()
        for old, new in (('1.2.4', '1.2.3'), ('1.2.4', '1.2.4'), ('1.9.0', '1.10.0x'), ('2.0.0', '1.99.99')):
            with self.subTest(old=old, new=new):
                dec = {**base, 'old_version': old, 'new_version': new}
                api = FakeApi()
                out = merge.execute(dec, POLICY, api, expected_decision_sha256=merge.decision_sha256(dec), run_context=CONTEXT)
                self.assertEqual((out['result'], out['reasons'][0]['code']), ('HOLD', 'DECISION_OUTSIDE_POLICY'), out)
        facts = update('nodejs24', old='1.9.0', new='1.10.0')  # 1.10.0 is greater than 1.9.0, as numbers and not as text
        dec = decision(facts)
        self.assertEqual(dec['decision'], 'ELIGIBLE', dec)
        self.assertEqual(run(FakeApi(), dec)['result'], 'MERGED')

    def test_the_executor_rereads_the_content_of_the_decision_against_the_policy(self):
        """The document promised more than the code did: a decision no verifier would write is refused even with a valid hash."""
        base = decision()
        apko = ['pipeline/frameworks/nodejs24.yaml', 'pipeline/frameworks/nodejs24-dev.yaml']
        cases = {
            'a unit outside the contract': {'unit': 'go1-26'},
            'a version with a leading zero': {'new_version': '1.2.04'},
            'a version that is not newer': {'new_version': '1.2.3', 'old_version': '1.2.3'},
            'an older version': {'new_version': '1.2.2'},
            'a file outside the update': {'files': sorted(base['files'] + ['.github/workflows/ci.yml'])},
            'the recipe of another unit': {'files': sorted(base['files'][1:] + ['pipeline/melange/image-base-nodejs-22.yaml'])},
            'a missing release file': {'files': base['files'][:-1]},
            'files out of order': {'files': list(reversed(base['files']))},
            'a repeated file': {'files': sorted(base['files'] + base['files'][:1])},
            'the apko pair of a unit whose route is not active': {'files': sorted(base['files'] + apko)},
            'an author the policy does not list': {'author_id': 1},
            'no check': {'checks': []},
            'a failed check': {'checks': [[CHECK, 'failure']]},
            'another check only': {'checks': [['other', 'success']]},
            'a check that is not a pair': {'checks': [CHECK]},
        }
        for label, change in cases.items():
            with self.subTest(case=label):
                dec = {**base, **change}
                api = FakeApi()
                out = merge.execute(dec, POLICY, api, expected_decision_sha256=merge.decision_sha256(dec), run_context=CONTEXT)
                self.assertEqual((out['result'], [r['code'] for r in out['reasons']]), ('HOLD', ['DECISION_OUTSIDE_POLICY']), out)
                self.assertEqual(api.calls, [])

    def test_the_apko_pair_of_a_route_active_unit_is_part_of_a_decision(self):
        from test_mechanical_update_eligibility import release_entry
        facts = update('nodejs22')
        names = ['pipeline/frameworks/nodejs22.yaml', 'pipeline/frameworks/nodejs22-dev.yaml']
        for name in names:
            facts['contract_optional'].append(name)
            facts['contract_files'][name] = '0' * 64
        dec = decision(facts)
        self.assertEqual(dec['decision'], 'ELIGIBLE', dec)
        api = FakeApi()
        self.assertEqual(run(api, dec)['result'], 'MERGED')
        dec = {**dec, 'files': sorted(dec['files'] + names)}
        api = FakeApi()
        self.assertEqual(run(api, dec)['result'], 'MERGED')  # the pair may be named (changed in the PR) for a route-active unit

    def test_the_run_context_is_required_and_has_exactly_its_five_keys(self):
        dec = decision()
        for context in (None, {}, {k: v for k, v in CONTEXT.items() if k != 'trusted_sha'}, {**CONTEXT, 'extra': 1}, 'x', []):
            with self.subTest(context=context):
                api = FakeApi()
                out = merge.execute(dec, POLICY, api, expected_decision_sha256=merge.decision_sha256(dec), run_context=context)
                self.assertEqual((out['result'], out['reasons'][0]['code']), ('HOLD', 'RUN_CONTEXT_MISSING'), out)
                self.assertEqual(api.calls, [])
        with self.assertRaises(TypeError):
            merge.execute(dec, POLICY, FakeApi(), expected_decision_sha256=merge.decision_sha256(dec))

    def test_the_sha_the_code_was_fetched_at_must_be_the_trusted_sha_of_the_decision(self):
        dec = decision()
        api = FakeApi()
        out = run(api, dec, context={**CONTEXT, 'trusted_sha': 'c' * 40})
        self.assertEqual((out['result'], out['reasons'][0]['code']), ('HOLD', 'FETCHED_CODE_IS_NOT_THE_TRUSTED_SHA'), out)
        self.assertEqual(api.calls, [])

    def test_the_decision_records_the_trust_binding(self):
        base = decision()
        bad = {'absent': None, 'empty': {}, 'another gate': {**base['trust_binding'], 'gate': 'TRUST'},
               'another satisfier': {**base['trust_binding'], 'satisfied_by': 'somebody'},
               'a trust commit that is not the base': {**base['trust_binding'], 'trust_commit': 'c' * 40},
               'a base that is not the decided base': {**base['trust_binding'], 'base_sha': 'c' * 40},
               'an extra key': {**base['trust_binding'], 'extra': 1}, 'not a mapping': 'TRUST_BINDING'}
        for label, binding in bad.items():
            with self.subTest(case=label):
                dec = {**base, 'trust_binding': binding}
                api = FakeApi()
                out = merge.execute(dec, POLICY, api, expected_decision_sha256=merge.decision_sha256(dec), run_context=CONTEXT)
                self.assertEqual((out['result'], out['reasons'][0]['code']), ('HOLD', 'TRUST_BINDING_NOT_RECORDED'), out)
                self.assertEqual(api.calls, [])
        dec = {k: v for k, v in base.items() if k != 'trust_binding'}
        out = merge.execute(dec, POLICY, FakeApi(), expected_decision_sha256=merge.decision_sha256(dec), run_context=CONTEXT)
        self.assertEqual(out['reasons'][0]['code'], 'DECISION_INVALID')

    def test_a_pr_merged_into_another_branch_is_not_already_merged(self):
        api = FakeApi()
        api.pr.update(merged=True, state='closed', merge_commit_sha=MERGED, base_ref='main')
        self.held(api, 'ALREADY_MERGED_DIFFERENTLY')

    def test_an_api_failure_before_the_write_is_a_hold(self):
        for failing in ('pull', 'develop_sha', 'check_runs'):
            with self.subTest(failing=failing):
                api = FakeApi()
                setattr(api, failing, lambda *a: (_ for _ in ()).throw(elig.Hold('API_REFUSED', 'GET: 404')))
                out = run(api)
                self.assertEqual((out['result'], out['reasons'][0]['code']), ('HOLD', 'API_REFUSED'))
                self.assertEqual(api.merges(), [])
        api = FakeApi()
        api.pull = lambda number: (_ for _ in ()).throw(RuntimeError())
        out = run(api)
        self.assertEqual((out['result'], out['reasons'][0]['code']), ('HOLD', 'UNEXPECTED_STATE'))

    def test_the_merge_is_the_last_call_after_every_check(self):
        api = FakeApi()
        run(api)
        names = [c[0] for c in api.calls]
        self.assertLess(max(names.index(n) for n in ('pull', 'develop', 'checks')), names.index('merge'))


class RunBindingTests(unittest.TestCase):
    """The decision names the run, attempt, workflow, repository and trusted code that wrote it."""

    def test_the_decision_of_this_run_is_accepted(self):
        api = FakeApi()
        out = merge.execute(decision(), POLICY, api, expected_decision_sha256=merge.decision_sha256(decision()), run_context=CONTEXT)
        self.assertEqual(out['result'], 'MERGED')

    def test_another_run_attempt_workflow_or_repository_is_refused_before_any_call(self):
        for key, value in (('run_id', '9'), ('run_attempt', '2'), ('workflow_ref', 'owner/repo/.github/workflows/x.yml@refs/heads/develop'),
                           ('repository', 'other/repo')):
            with self.subTest(key=key):
                api = FakeApi()
                dec = decision()
                out = merge.execute(dec, POLICY, api, expected_decision_sha256=merge.decision_sha256(dec), run_context={**CONTEXT, key: value})
                self.assertEqual((out['result'], out['reasons'][0]['code']), ('HOLD', 'DECISION_OF_ANOTHER_RUN'))
                self.assertEqual(api.calls, [])

    def test_the_trusted_code_must_be_the_decided_base(self):
        dec = decision()
        dec['run'] = {**RUN, 'trusted_sha': 'c' * 40}
        api = FakeApi()
        out = merge.execute(dec, POLICY, api, expected_decision_sha256=merge.decision_sha256(dec), run_context=CONTEXT)
        self.assertEqual((out['result'], out['reasons'][0]['code']), ('HOLD', 'TRUSTED_CODE_IS_NOT_THE_BASE'))
        self.assertEqual(api.calls, [])

    def test_a_decision_without_a_well_formed_run_block_is_invalid(self):
        for run in (None, {}, {**RUN, 'extra': 1}, {**RUN, 'run_id': 'abc'}, {**RUN, 'run_attempt': 'abc'}, {**RUN, 'run_attempt': ''}, {**RUN, 'trusted_sha': 'short'},
                    {k: v for k, v in RUN.items() if k != 'workflow_ref'}, {**RUN, 'repository': 7}):
            with self.subTest(run=run):
                dec = {**decision(), 'run': run}
                api = FakeApi()
                out = merge.execute(dec, POLICY, api, expected_decision_sha256=merge.decision_sha256(dec), run_context=CONTEXT)
                self.assertEqual((out['result'], out['reasons'][0]['code']), ('HOLD', 'DECISION_INVALID'))
                self.assertEqual(api.calls, [])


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


def json_proc(value):
    return Proc(json.dumps(value).encode())


class TransportTests(unittest.TestCase):
    """The ``gh api`` transport: argv, verb, timeout, credential, pagination, and what it refuses."""

    def api(self, *answers):
        runner = Runner(*answers)
        return merge.GitHubApi('owner/repo', TOKEN, runner=runner), runner

    def test_the_merge_is_a_put_pinned_to_the_decided_head_with_a_merge_commit(self):
        api, runner = self.api(json_proc({'merged': True, 'sha': MERGED}))
        self.assertEqual(api.merge(301, HEAD), {'merged': True, 'sha': MERGED})
        argv, kwargs = runner.calls[0]
        self.assertEqual(argv, ['gh', 'api', '--hostname', 'github.com', '-X', 'PUT', 'repos/owner/repo/pulls/301/merge',
                                '-f', f'sha={HEAD}', '-f', 'merge_method=merge'])
        self.assertEqual(kwargs['timeout'], 60)
        self.assertIs(kwargs['check'], False)
        self.assertIs(kwargs['capture_output'], True)

    def test_each_read_is_a_get_with_its_own_path(self):
        pull = {'state': 'open', 'merged': False, 'draft': False, 'head': {'sha': HEAD}, 'base': {'sha': BASE, 'ref': 'develop'},
                'merge_commit_sha': None, 'mergeable_state': 'clean'}
        api, runner = self.api(json_proc(pull), json_proc({'object': {'type': 'commit', 'sha': BASE}}),
                               json_proc({'parents': [{'sha': BASE}, {'sha': HEAD}]}))
        self.assertEqual(api.pull(301), {'state': 'open', 'merged': False, 'draft': False, 'head_sha': HEAD,
                                         'base_sha': BASE, 'base_ref': 'develop', 'merge_commit_sha': None,
                                         'mergeable_state': 'clean'})
        self.assertEqual(api.develop_sha(), BASE)
        self.assertEqual(api.parents(MERGED), [BASE, HEAD])
        paths = [(c[0][5], c[0][6]) for c in runner.calls]
        self.assertEqual(paths, [('GET', 'repos/owner/repo/pulls/301'), ('GET', 'repos/owner/repo/git/ref/heads/develop'),
                                 ('GET', f'repos/owner/repo/commits/{MERGED}')])
        self.assertTrue(all(c[0][:4] == ['gh', 'api', '--hostname', 'github.com'] and '-f' not in c[0] for c in runner.calls))

    def test_the_develop_ref_must_be_a_commit(self):
        api, _ = self.api(json_proc({'object': {'type': 'tag', 'sha': BASE}}))
        with self.assertRaises(elig.Hold) as caught:
            api.develop_sha()
        self.assertEqual(caught.exception.code, 'API_INVALID_RESPONSE')

    def run_of(self, name, sha=HEAD, app='github-actions', status='completed', conclusion='success'):
        return {'name': name, 'head_sha': sha, 'status': status, 'conclusion': conclusion, 'app': {'slug': app}}

    def test_check_runs_are_read_page_by_page_until_the_total_and_keep_the_identity(self):
        page1 = {'total_count': 3, 'check_runs': [self.run_of('a'), self.run_of('b')]}
        page2 = {'total_count': 3, 'check_runs': [self.run_of('c', app='other')]}
        api, runner = self.api(json_proc(page1), json_proc(page2))
        runs = api.check_runs(HEAD)
        self.assertEqual([(r['name'], r['app_slug']) for r in runs], [('a', 'github-actions'), ('b', 'github-actions'), ('c', 'other')])
        self.assertEqual([c[0][6] for c in runner.calls], [f'repos/owner/repo/commits/{HEAD}/check-runs?per_page=100&page=1',
                                                            f'repos/owner/repo/commits/{HEAD}/check-runs?per_page=100&page=2'])

    def test_an_incomplete_listing_is_a_hold_not_a_green_ci(self):
        api, _ = self.api(json_proc({'total_count': 5, 'check_runs': [self.run_of('a')]}), json_proc({'total_count': 5, 'check_runs': []}))
        with self.assertRaises(elig.Hold) as caught:
            api.check_runs(HEAD)
        self.assertEqual(caught.exception.code, 'CHECKS_INCOMPLETE')

    def test_pagination_is_bounded(self):
        full = json_proc({'total_count': 100000, 'check_runs': [self.run_of('x')]})
        api, runner = self.api(*[full] * 40)
        with self.assertRaises(elig.Hold) as caught:
            api.check_runs(HEAD)
        self.assertEqual(caught.exception.code, 'CHECKS_INCOMPLETE')
        self.assertEqual((merge.MAX_PAGES, len(runner.calls)), (20, 20))

    def test_a_check_run_without_an_app_has_no_identity(self):
        run = self.run_of('a')
        del run['app']
        api, _ = self.api(json_proc({'total_count': 1, 'check_runs': [run]}))
        self.assertIsNone(api.check_runs(HEAD)[0]['app_slug'])

    def test_the_credential_is_the_given_token_and_never_the_job_token(self):
        api, runner = self.api(json_proc({'merged': True, 'sha': MERGED}))
        import os
        saved = os.environ.get('GITHUB_TOKEN')
        os.environ['GITHUB_TOKEN'] = 'job-token-that-must-not-leak'
        try:
            api.merge(301, HEAD)
        finally:
            os.environ.pop('GITHUB_TOKEN', None)
            if saved is not None:
                os.environ['GITHUB_TOKEN'] = saved
        env = runner.calls[0][1]['env']
        self.assertEqual(env['GH_TOKEN'], TOKEN)
        self.assertNotIn('GITHUB_TOKEN', env)

    def test_an_absent_or_blank_credential_is_refused_before_any_call(self):
        for token in (None, '', '   ', 7):
            with self.subTest(token=token):
                with self.assertRaises(elig.Hold) as caught:
                    merge.GitHubApi('owner/repo', token, runner=Runner())
                self.assertEqual(caught.exception.code, 'CREDENTIAL_ABSENT')

    def test_the_repository_must_be_owner_slash_name(self):
        for repo in ('', 'owner', 'a/b/c', 'owner/repo --flag', None, 'o w/r'):
            with self.subTest(repo=repo):
                with self.assertRaises(elig.Hold) as caught:
                    merge.GitHubApi(repo, TOKEN, runner=Runner())
                self.assertEqual(caught.exception.code, 'API_CONFIGURATION')

    def test_a_rejected_or_expired_credential_is_told_apart_from_other_refusals(self):
        for stderr, code in ((b'gh: Bad credentials (HTTP 401)', 'CREDENTIAL_REJECTED'),
                             (b'gh: Resource not accessible by personal access token (HTTP 403)', 'CREDENTIAL_REJECTED'),
                             (b'gh: Not Found (HTTP 404)', 'API_REFUSED'), (b'gh: Merge conflict (HTTP 409)', 'API_REFUSED'),
                             (b'gh: Base branch was modified (HTTP 405)', 'API_REFUSED'), (b'gh: Unprocessable (HTTP 422)', 'API_REFUSED'),
                             (b'', 'API_REFUSED')):
            with self.subTest(stderr=stderr):
                api, _ = self.api(Proc(stderr=stderr, returncode=1))
                with self.assertRaises(elig.Hold) as caught:
                    api.merge(301, HEAD)
                self.assertEqual(caught.exception.code, code)

    def test_a_rate_limit_is_a_failure_with_its_own_code_and_the_status_is_kept(self):
        """P3: a 403 or 429 for the rate limit is neither a rejected credential nor an empty answer."""
        for stderr, code, status in ((b'gh: API rate limit exceeded for user (HTTP 403)', 'API_RATE_LIMITED', 403),
                                     (b'gh: You have exceeded a secondary rate limit (HTTP 403)', 'API_RATE_LIMITED', 403),
                                     (b'gh: rate limit (HTTP 429)', 'API_RATE_LIMITED', 429),
                                     (b'gh: Bad credentials (HTTP 401)', 'CREDENTIAL_REJECTED', 401),
                                     (b'gh: Server Error (HTTP 502)', 'API_SERVER_ERROR', 502),
                                     (b'gh: Gateway Timeout (HTTP 504)', 'API_SERVER_ERROR', 504),
                                     (b'gh: Not Found (HTTP 404)', 'API_REFUSED', 404), (b'', 'API_REFUSED', None)):
            with self.subTest(stderr=stderr):
                api, _ = self.api(Proc(stderr=stderr, returncode=1))
                with self.assertRaises(elig.Hold) as caught:
                    api.pull(301)
                self.assertEqual((caught.exception.code, getattr(caught.exception, 'http_status', None)), (code, status))
        for call in (lambda a: a.check_runs(HEAD), lambda a: a.develop_sha(), lambda a: a.parents(HEAD), lambda a: a.compare(BASE, HEAD)):
            api, _ = self.api(Proc(stderr=b'gh: API rate limit exceeded (HTTP 403)', returncode=1))
            with self.assertRaises(elig.Hold) as caught:
                call(api)
            self.assertEqual(caught.exception.code, 'API_RATE_LIMITED')

    def test_gh_missing_is_an_unavailable_api(self):
        api, _ = self.api(FileNotFoundError('gh'))
        with self.assertRaises(elig.Hold) as caught:
            api.pull(301)
        self.assertEqual(caught.exception.code, 'API_UNAVAILABLE')

    def test_compare_reads_the_position_of_the_head_against_the_base(self):
        api, runner = self.api(json_proc({'status': 'ahead', 'ahead_by': 2, 'behind_by': 0, 'files': []}))
        self.assertEqual(api.compare(BASE, HEAD), {'status': 'ahead', 'ahead_by': 2, 'behind_by': 0})
        self.assertEqual((runner.calls[0][0][5], runner.calls[0][0][6]), ('GET', f'repos/owner/repo/compare/{BASE}...{HEAD}'))
        for base, head in (('short', HEAD), (BASE, 'x/../y')):
            with self.assertRaises(elig.Hold):
                api.compare(base, head)

    def test_a_timeout_and_an_unreadable_answer_are_holds(self):
        api, _ = self.api(subprocess.TimeoutExpired(['gh'], 60))
        with self.assertRaises(elig.Hold) as caught:
            api.pull(301)
        self.assertEqual(caught.exception.code, 'API_TIMEOUT')
        for raw in (b'not json', b'\xff', b'{'):
            with self.subTest(raw=raw):
                api, _ = self.api(Proc(stdout=raw))
                with self.assertRaises(elig.Hold) as caught:
                    api.pull(301)
                self.assertEqual(caught.exception.code, 'API_INVALID_RESPONSE')

    def test_a_number_or_a_sha_that_could_change_the_path_is_refused(self):
        api, runner = self.api()
        for call in (lambda: api.pull('301'), lambda: api.pull(True), lambda: api.pull(0), lambda: api.merge(301, 'short'),
                     lambda: api.merge(301, HEAD + '/../x'), lambda: api.parents('x'), lambda: api.check_runs('x?y=1'),
                     lambda: api.merge('301/../../x', HEAD)):
            with self.subTest(call=call):
                with self.assertRaises(elig.Hold) as caught:
                    call()
                self.assertEqual(caught.exception.code, 'API_CONFIGURATION')
        self.assertEqual(runner.calls, [])

    def test_the_default_runner_is_subprocess_run(self):
        self.assertIs(merge.GitHubApi('owner/repo', TOKEN).runner, subprocess.run)



class MainTests(unittest.TestCase):
    """The ``merge`` job entry point: where the credential comes from and what each exit code means."""

    def setUp(self):
        import tempfile
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        root = Path(self.dir.name)
        self.decision = decision()
        (root / 'decision.json').write_text(json.dumps(self.decision))
        (root / 'policy.json').write_bytes(POLICY)
        self.args = ['--decision', str(root / 'decision.json'), '--decision-sha256', merge.decision_sha256(self.decision),
                     '--policy', str(root / 'policy.json'), '--repository', 'owner/repo', '--run-id', '4242', '--run-attempt', '1',
                     '--workflow-ref', RUN['workflow_ref'], '--trusted-sha', RUN['trusted_sha']]
        self.root = root

    def run_main(self, environ, api=None):
        import io
        from contextlib import redirect_stdout
        seen = []
        def factory(repository, token):
            seen.append((repository, token))
            if token is None or not str(token).strip():
                raise elig.Hold('CREDENTIAL_ABSENT', 'x')
            return api or FakeApi()
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = merge.main(self.args, environ=environ, api_factory=factory)
        return code, json.loads(buffer.getvalue()), seen

    def test_the_credential_comes_only_from_the_named_variable(self):
        code, out, seen = self.run_main({'FACTORY_MECHANICAL_UPDATE_PAT': TOKEN, 'GITHUB_TOKEN': 'job', 'GH_TOKEN': 'other'})
        self.assertEqual((code, out['result']), (0, 'MERGED'))
        self.assertEqual(seen, [('owner/repo', TOKEN)])

    def test_an_absent_or_blank_credential_is_a_hold_with_no_other_credential_tried(self):
        for environ in ({}, {'FACTORY_MECHANICAL_UPDATE_PAT': ''}, {'FACTORY_MECHANICAL_UPDATE_PAT': '  '},
                        {'GITHUB_TOKEN': 'job', 'GH_TOKEN': 'other', 'PAT': 'x'}):
            with self.subTest(environ=sorted(environ)):
                code, out, seen = self.run_main(environ)
                self.assertEqual((code, out['result'], out['reasons'][0]['code']), (2, 'HOLD', 'CREDENTIAL_ABSENT'))
                self.assertTrue(all(token in (None, '', '  ') for _, token in seen))

    def test_each_result_has_its_own_exit_code(self):
        self.assertEqual(merge.EXIT, {'MERGED': 0, 'ALREADY_MERGED': 0, 'HOLD': 2, 'MERGED_UNVERIFIED': 3, 'MERGE_OUTCOME_UNKNOWN': 4})
        api = FakeApi()
        api.merge_parents = [BASE]
        code, out, _ = self.run_main({'FACTORY_MECHANICAL_UPDATE_PAT': TOKEN}, api)
        self.assertEqual((code, out['result']), (3, 'MERGED_UNVERIFIED'))
        api = FakeApi()
        api.pr['head_sha'] = 'c' * 40
        code, out, _ = self.run_main({'FACTORY_MECHANICAL_UPDATE_PAT': TOKEN}, api)
        self.assertEqual((code, out['result'], api.merges()), (2, 'HOLD', []))

    def test_an_unreadable_decision_or_policy_is_a_hold_not_a_crash(self):
        (self.root / 'decision.json').write_bytes(b'\xff')
        code, out, _ = self.run_main({'FACTORY_MECHANICAL_UPDATE_PAT': TOKEN})
        self.assertEqual((code, out['result']), (2, 'HOLD'))
        (self.root / 'decision.json').write_text('{"a": 1, "a": 2}')
        code, out, _ = self.run_main({'FACTORY_MECHANICAL_UPDATE_PAT': TOKEN})
        self.assertEqual((code, out['result']), (2, 'HOLD'))
        (self.root / 'decision.json').unlink()
        code, out, _ = self.run_main({'FACTORY_MECHANICAL_UPDATE_PAT': TOKEN})
        self.assertEqual((code, out['result'], out['reasons'][0]['code']), (2, 'HOLD', 'INPUT_UNREADABLE'))

    def test_an_unforeseen_error_in_the_job_is_a_hold_with_its_own_code(self):
        import io
        from contextlib import redirect_stdout
        def factory(repository, token):
            raise RuntimeError('boom')
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = merge.main(self.args, environ={'FACTORY_MECHANICAL_UPDATE_PAT': TOKEN}, api_factory=factory)
        out = json.loads(buffer.getvalue())
        self.assertEqual((code, out['result'], out['reasons'][0]['code']), (2, 'HOLD', 'UNEXPECTED_STATE'))

    def test_a_decision_written_by_another_run_attempt_or_workflow_is_a_hold(self):
        for flag, value in (('--run-id', '4243'), ('--run-attempt', '2'), ('--workflow-ref', 'owner/repo/.github/workflows/other.yml@refs/heads/develop'),
                            ('--repository', 'other/repo')):
            with self.subTest(flag=flag):
                args = list(self.args)
                args[args.index(flag) + 1] = value
                self.args = args
                code, out, _ = self.run_main({'FACTORY_MECHANICAL_UPDATE_PAT': TOKEN})
                self.assertEqual((code, out['result'], out['reasons'][0]['code']), (2, 'HOLD', 'DECISION_OF_ANOTHER_RUN'))
                self.setUp()

    def test_the_run_arguments_are_required(self):
        for flag in ('--run-id', '--run-attempt', '--workflow-ref'):
            with self.subTest(flag=flag):
                args = [a for i, a in enumerate(self.args) if not (a == flag or (i and self.args[i - 1] == flag))]
                with self.assertRaises(SystemExit):
                    merge.main(args, environ={}, api_factory=lambda r, t: FakeApi())

    def test_a_decision_that_is_not_the_one_the_verify_job_published_is_a_hold(self):
        self.args[3] = '0' * 64
        code, out, _ = self.run_main({'FACTORY_MECHANICAL_UPDATE_PAT': TOKEN})
        self.assertEqual((code, out['result'], out['reasons'][0]['code']), (2, 'HOLD', 'DECISION_TAMPERED'))


class CoverageExecutorTests(unittest.TestCase):
    """The executor and the class coverage_evidence (#218): the decision names the capture; the PR must still name it, at the decided head, when it merges."""

    IDENT = {'run_id': 777, 'attempt': 2, 'digest': 'sha256:' + 'a' * 64, 'trusted_sha': BASE}

    def setUp(self):
        from unittest import mock
        patcher = mock.patch.object(elig, 'COVERAGE_CLASS_ENABLED', True)
        patcher.start()
        self.addCleanup(patcher.stop)

    def coverage_decision(self, **over):
        dec = decision()
        unit, new = dec['unit'], dec['new_version']
        base = f'pipeline/release/{unit}/'
        files = sorted([base + 'coverage/assessment.json', base + 'coverage/non-regression.json', base + 'coverage/d46-sources/MANIFEST.json',
                        *(base + f'v{new}/{name}' for name in cov.RELEASE_FILES)])
        return {**dec, 'files': files, 'capture': dict(self.IDENT), **over}

    def api(self, **over):
        dec = self.coverage_decision()
        api = FakeApi()
        api.binding = {'head_sha': HEAD, 'head_ref': cov.head_ref(dec['unit'], dec['new_version']),
                       'body': f'Coverage evidence.\n\n{cov.binding_line(self.IDENT)}\n', **over}

        def pull_binding(number):
            api.calls.append(('binding', number))
            return dict(api.binding)
        api.pull_binding = pull_binding
        return api

    def held(self, api, code, dec=None):
        out = run(api, self.coverage_decision() if dec is None else dec)
        self.assertEqual((out['result'], [r['code'] for r in out['reasons']]), ('HOLD', [code]), out)
        self.assertEqual(api.merges(), [])

    def test_a_coverage_decision_naming_the_capture_the_pr_names_is_merged(self):
        api = self.api()
        out = run(api, self.coverage_decision())
        self.assertEqual((out['result'], out['reasons']), ('MERGED', []), out)
        self.assertEqual(api.merges(), [('merge', 301, HEAD)])
        self.assertIn(('binding', 301), api.calls)

    def test_the_line_of_the_pr_that_is_not_the_decisions_never_reaches_the_put(self):
        # the line swapped between the decision and the execution, the line removed, the line doubled, another head or branch
        other = {**self.IDENT, 'attempt': 3}
        for label, body in (('another capture', f'x\n{cov.binding_line(other)}\n'), ('no line', 'Refs #218\n'),
                            ('two lines', f'{cov.binding_line(self.IDENT)}\n{cov.binding_line(other)}\n')):
            with self.subTest(case=label):
                self.held(self.api(body=body), 'CAPTURE_BINDING_MISSING' if label != 'another capture' else 'CAPTURE_NOT_THE_PRS')
        self.held(self.api(head_sha='c' * 40), 'HEAD_CHANGED')
        self.held(self.api(head_ref='mechanical/nodejs24-22.9.9'), 'HEAD_REF_NOT_THE_OPENER')

    def test_the_key_is_accepted_only_with_its_exact_form_and_the_class_on(self):
        for label, dec, code in (('empty identity', self.coverage_decision(capture={}), 'CAPTURE_IDENTITY_INVALID'),
                                 ('extra field', self.coverage_decision(capture={**self.IDENT, 'x': 1}), 'CAPTURE_IDENTITY_INVALID'),
                                 ('capture of another protected commit', self.coverage_decision(capture={**self.IDENT, 'trusted_sha': 'c' * 40}), 'DECISION_INVALID')):
            with self.subTest(case=label):
                out = run(self.api(), dec)
                self.assertEqual((out['result'], out['reasons'][0]['code']), ('HOLD', code), out)
        # a recipe file in a decision of the class is not of the class
        dec = self.coverage_decision()
        dec['files'] = sorted(dec['files'] + ['pipeline/melange/image-base-nodejs-24.yaml'])
        self.held(self.api(), 'DECISION_OUTSIDE_POLICY', dec)
        from unittest import mock
        with mock.patch.object(elig, 'COVERAGE_CLASS_ENABLED', False):
            self.held(self.api(), 'CLASS_NOT_ENABLED')

    def test_the_rules_the_executor_carries_are_the_ones_of_the_module_of_the_class(self):
        # the executor job fetches no other module of the class, so it carries copies; they must never drift from ``mechanical_update_coverage.py``
        self.assertEqual(merge.COVERAGE_RELEASE_FILES, cov.RELEASE_FILES)
        self.assertEqual(merge.COVERAGE_MAX_FILES, cov.MAX_FILES)
        self.assertEqual(merge.COVERAGE_IDENTITY_KEYS, cov.IDENTITY_KEYS)
        self.assertEqual(merge.COVERAGE_BINDING.pattern, cov.BINDING.pattern)
        self.assertEqual(merge.COVERAGE_UNIT.pattern, cov.UNIT.pattern)
        self.assertEqual(merge.coverage_head_ref('nodejs22', '22.1.2'), cov.head_ref('nodejs22', '22.1.2'))
        base = 'pipeline/release/nodejs22/'
        paths = [base + 'coverage/assessment.json', base + 'coverage/non-regression.json', base + 'coverage/d41-closure/' + 'a' * 64 + '.json', base + 'coverage/d41-closure/x.json',
                 base + 'coverage/d46-sources/cna/CVE-1.json', base + 'coverage/d46-sources/../x', base + 'v22.1.2/PINS', base + 'v22.1.2/SHASUMS256.txt.sig', base + 'v22.1.3/PINS',
                 base + 'v22.1.2/other', 'pipeline/release/nodejs24x/v22.1.2/PINS', '.github/workflows/x.yml', base + ' coverage/assessment.json', 'pipeline/melange/x.yaml']
        for unit in ('nodejs22', 'nodejs24x', 'go1-26'):
            for path in paths:
                self.assertEqual(merge.coverage_allowed_path(unit, '22.1.2', path), cov.allowed_path(unit, '22.1.2', path), (unit, path))
        body = cov.binding_line(self.IDENT)
        for text in (body, 'x', body + '\n' + body, body.replace('777', '0'), body.replace('a' * 64, 'a' * 63), None):
            try:
                expected = cov.parse_binding(text)
            except Exception as exc:
                expected = exc.code
            try:
                got = merge.coverage_binding(text)
            except Exception as exc:
                got = exc.code
            self.assertEqual(got, expected, text)
        for identity in (self.IDENT, {}, {**self.IDENT, 'attempt': True}, {**self.IDENT, 'digest': 'a' * 64}):
            try:
                cov.check_identity(identity)
                expected = 'ok'
            except Exception as exc:
                expected = exc.code
            try:
                merge.coverage_identity(identity)
                got = 'ok'
            except Exception as exc:
                got = exc.code
            self.assertEqual(got, expected, identity)

    def test_the_other_classes_are_unchanged_and_never_read_the_body(self):
        api = FakeApi()  # no pull_binding at all: the recipe update never asks for it
        self.assertEqual(run(api)['result'], 'MERGED')
        dec = {**decision(), 'capture': dict(self.IDENT)}  # a recipe decision (recipe files) that carries the key is not accepted
        self.held(self.api(), 'DECISION_OUTSIDE_POLICY', dec)
        self.held(FakeApi(), 'DECISION_INVALID', {k: v for k, v in decision().items() if k != 'trust_binding'})


if __name__ == '__main__':
    unittest.main()
