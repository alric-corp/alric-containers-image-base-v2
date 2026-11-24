"""Contraprovas do executor de merge do PR mecânico (#218): API injetada, sem rede e sem Git."""
import copy
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'pipeline' / 'scripts'))
sys.path.insert(0, str(ROOT / 'build_tests'))
import mechanical_update_eligibility as elig  # noqa: E402
import mechanical_update_merge as merge  # noqa: E402
from test_mechanical_update_eligibility import BASE, CHECK, HEAD, POLICY, update  # noqa: E402

MERGED = 'e' * 40


class FakeApi:
    """A repository with one develop and one PR; records every call."""

    def __init__(self, head=HEAD, base=BASE):
        self.pr = {'state': 'open', 'merged': False, 'draft': False, 'head_sha': head, 'base_sha': base,
                   'base_ref': 'develop', 'merge_commit_sha': None}
        self.develop = base
        self.checks = [{'name': CHECK, 'head_sha': head, 'status': 'completed', 'conclusion': 'success'}]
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


def decision(facts=None):
    return elig.decide(POLICY, json.dumps(facts or update()).encode())


class ExecuteTests(unittest.TestCase):
    def run_it(self, api, dec=None, policy=POLICY):
        return merge.execute(dec if dec is not None else decision(), policy, api)

    def held(self, api, code, dec=None, policy=POLICY):
        out = self.run_it(api, dec, policy)
        self.assertEqual((out['result'], [r['code'] for r in out['reasons']]), ('HOLD', [code]), out)
        self.assertEqual(api.merges(), [])

    def test_an_eligible_decision_is_merged_with_the_decided_head_and_read_back(self):
        api = FakeApi()
        out = self.run_it(api)
        self.assertEqual((out['result'], out['merge_commit_sha'], out['reasons']), ('MERGED', MERGED, []), out)
        self.assertEqual(api.merges(), [('merge', 301, HEAD)])
        self.assertEqual((out['pr'], out['head_sha'], out['base_sha']), (301, HEAD, BASE))

    def test_a_repeated_run_does_not_merge_twice(self):
        api = FakeApi()
        first, second = self.run_it(api), self.run_it(api)
        self.assertEqual((first['result'], second['result']), ('MERGED', 'ALREADY_MERGED'))
        self.assertEqual(second['merge_commit_sha'], MERGED)
        self.assertEqual(len(api.merges()), 1)

    def test_a_pr_already_merged_at_another_head_is_held(self):
        api = FakeApi()
        api.pr.update(merged=True, state='closed', head_sha='c' * 40)
        self.held(api, 'HEAD_CHANGED')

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
        self.assertEqual(self.run_it(first)['result'], 'MERGED')
        second.develop = MERGED
        self.held(second, 'BASE_CHANGED')

    def test_a_decision_that_is_not_eligible_is_never_merged(self):
        facts = update()
        facts['checks'][0]['conclusion'] = 'failure'
        for dec in (decision(facts), {}, None, {'decision': 'ELIGIBLE'}, {'decision': 'eligible'}):
            with self.subTest(dec=str(dec)[:40]):
                api = FakeApi()
                out = merge.execute(dec, POLICY, api)
                self.assertEqual(out['result'], 'HOLD')
                self.assertEqual(api.merges(), [])

    def test_a_decision_made_under_another_policy_is_held(self):
        self.held(FakeApi(), 'POLICY_CHANGED', policy=POLICY.replace(b'"max_files": 4', b'"max_files": 5'))
        self.held(FakeApi(), 'POLICY_INVALID', policy=b'{}')

    def test_a_pr_that_is_not_open_is_held(self):
        for change in ({'state': 'closed'}, {'draft': True}, {'base_ref': 'main'}):
            with self.subTest(change=change):
                api = FakeApi()
                api.pr.update(change)
                self.held(api, 'PR_NOT_OPEN')

    def test_ci_is_read_again_on_the_live_head(self):
        for checks, code in (([{'name': CHECK, 'head_sha': HEAD, 'status': 'completed', 'conclusion': 'failure'}], 'CI_FAILED'),
                             ([{'name': CHECK, 'head_sha': HEAD, 'status': 'in_progress', 'conclusion': None}], 'CI_INCONCLUSIVE'),
                             ([], 'CI_INCONCLUSIVE')):
            with self.subTest(code=code):
                api = FakeApi()
                api.checks = checks
                self.held(api, code)

    def test_a_merge_the_api_does_not_confirm_or_reads_back_wrong_is_held(self):
        for answer, parents, code in (({'merged': False, 'sha': MERGED}, [BASE, HEAD], 'MERGE_NOT_CONFIRMED'),
                                      ({'merged': True}, [BASE, HEAD], 'MERGE_NOT_CONFIRMED'),
                                      ({'merged': 'true', 'sha': MERGED}, [BASE, HEAD], 'MERGE_NOT_CONFIRMED'),
                                      ({'merged': True, 'sha': MERGED}, [BASE], 'MERGE_READBACK_DIFFERS'),
                                      ({'merged': True, 'sha': MERGED}, [BASE, 'c' * 40], 'MERGE_READBACK_DIFFERS')):
            with self.subTest(code=code, parents=parents):
                api = FakeApi()
                api.answer, api.merge_parents = answer, parents
                out = self.run_it(api)
                self.assertEqual((out['result'], out['reasons'][0]['code']), ('HOLD', code), out)

    def test_the_merge_read_back_must_name_the_merge_commit(self):
        api = FakeApi()
        original = api.merge
        def merge_other(number, sha):
            out = original(number, sha)
            api.pr['merge_commit_sha'] = 'c' * 40
            return out
        api.merge = merge_other
        out = self.run_it(api)
        self.assertEqual((out['result'], out['reasons'][0]['code']), ('HOLD', 'MERGE_READBACK_DIFFERS'))

    def test_a_pr_the_api_still_reports_as_open_after_the_merge_is_held(self):
        api = FakeApi()
        original = api.merge
        def merge_lagging(number, sha):
            out = original(number, sha)
            api.pr.update(merged=False, state='open')
            return out
        api.merge = merge_lagging
        out = self.run_it(api)
        self.assertEqual((out['result'], out['reasons'][0]['code']), ('HOLD', 'MERGE_READBACK_DIFFERS'))

    def test_an_api_failure_or_unforeseen_error_is_a_hold(self):
        api = FakeApi()
        api.pull = lambda number: (_ for _ in ()).throw(elig.Hold('API_REFUSED', 'GET pulls/301: 404'))
        out = self.run_it(api)
        self.assertEqual((out['result'], out['reasons'][0]['code']), ('HOLD', 'API_REFUSED'))
        api = FakeApi()
        api.pull = lambda number: (_ for _ in ()).throw(RuntimeError())
        out = self.run_it(api)
        self.assertEqual((out['result'], out['reasons'][0]['code']), ('HOLD', 'UNEXPECTED_STATE'))

    def test_the_merge_is_the_last_call_after_every_check(self):
        api = FakeApi()
        self.run_it(api)
        names = [c[0] for c in api.calls]
        self.assertLess(max(names.index(n) for n in ('pull', 'develop', 'checks')), names.index('merge'))


if __name__ == '__main__':
    unittest.main()
