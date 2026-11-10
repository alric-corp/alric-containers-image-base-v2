"""CL-10 §9.2, the inventory before the first apply: every line, its absences, findings and errors."""

import copy
import unittest

import botocore.exceptions

from tools.aws_dev_inventory import (ABSENT_REPOSITORY, ACCOUNT, CONFORMANCE_ROLE, OPERATOR_ROLE, RECORDS_BUCKET,
                                     STATE_BUCKET, V1_BUCKETS_USE1, V1_POLICY_ARN, V1_ROLES, V1_TFSTATE_BUCKET)
from tools.aws_dev_inventory.canonical import document_sha256
from tools.aws_dev_inventory.phases import FAIL, NOT_PROVEN, OBSERVED, PASS, load_checks, verdict
from tools.aws_dev_inventory.tests.world import CALLER, Answer, World, b1_trust, full_inline, run_phase

GITHUB_TRUST = {'Version': '2012-10-17', 'Statement': [{
    'Sid': 'Other', 'Effect': 'Allow', 'Action': 'sts:AssumeRoleWithWebIdentity',
    'Principal': {'Federated': f'arn:aws:iam::{ACCOUNT}:oidc-provider/token.actions.githubusercontent.com'},
    'Condition': {'StringEquals': {'token.actions.githubusercontent.com:aud': 'sts.amazonaws.com',
                                   'token.actions.githubusercontent.com:sub': 'repo:alric-corp/other:ref:refs/heads/main'}}}]}
ONLY_AUD = {'Version': '2012-10-17', 'Statement': [{
    'Sid': 'Loose', 'Effect': 'Allow', 'Action': 'sts:AssumeRoleWithWebIdentity',
    'Principal': {'Federated': f'arn:aws:iam::{ACCOUNT}:oidc-provider/token.actions.githubusercontent.com'},
    'Condition': {'StringEquals': {'token.actions.githubusercontent.com:aud': 'sts.amazonaws.com'}}}]}
ALRICDEV = {'Version': '2012-10-17', 'Statement': [{'Sid': 'Old', 'Effect': 'Allow', 'Action': 'sts:AssumeRole',
                                                    'Principal': {'AWS': 'arn:aws:iam::111122223333:root'},
                                                    'Condition': {'StringLike': {'aws:PrincipalTag/org': 'AlricDev*'}}}]}


class CleanInventoryTests(unittest.TestCase):

    def test_every_line_of_92_is_evaluated(self):
        checks, _ = load_checks()
        outcome, lines, _ = run_phase(self, 'inventory', World())
        self.assertEqual(set(lines), {i for i, c in checks.items() if c['phase'] == 'inventory'})
        self.assertIsNone(outcome.stopped)

    def test_a_clean_account_with_the_empty_table_is_no_go_only_by_the_amendment_lines(self):
        outcome, lines, _ = run_phase(self, 'inventory', World())
        checks, _ = load_checks()
        not_pass = {i for i, line in lines.items() if line.result not in (PASS, OBSERVED)}
        self.assertEqual(not_pass, {'I-04-operator', 'I-06-operator', 'I-07'})
        for line in ('I-04-operator', 'I-06-operator', 'I-07'):
            self.assertEqual(lines[line].result, NOT_PROVEN)
            self.assertIn('table ships empty', lines[line].detail)
        self.assertEqual(verdict('inventory', outcome.lines, checks), 'NO_GO')
        for line in ('I-01', 'I-03-absent', 'I-04', 'I-10'):
            self.assertTrue(lines[line].absence_confirmed, line)
        self.assertEqual({i for i, l in lines.items() if l.result == OBSERVED}, {'I-04-list', 'I-08', 'I-09'})

    def test_with_the_synthetic_table_and_a_declared_principal_a_clean_account_is_go(self):
        world = World()
        world.roles[OPERATOR_ROLE]['inline'] = {OPERATOR_ROLE: full_inline()}
        outcome, lines, _ = run_phase(self, 'inventory', world, synthetic=True,
                                      principals=(f'arn:aws:iam::{ACCOUNT}:user/kiro-base',))
        checks, _ = load_checks()
        self.assertEqual(verdict('inventory', outcome.lines, checks), 'GO', {i: (l.result, l.detail) for i, l in lines.items()})
        self.assertTrue(all(r['result'] == PASS for r in lines['I-04-operator'].requirement_rows))

    def test_the_inline_the_b1_applied_misses_what_came_after_it_under_the_synthetic_table(self):
        # The B1 of 2026-11-04 had no test class, no releases/ nor approvals/, no layers and no X-1.
        lines = run_phase(self, 'inventory', World(), synthetic=True,
                          principals=(f'arn:aws:iam::{ACCOUNT}:user/kiro-base',))[1]
        failed = {r['row'] for r in lines['I-04-operator'].requirement_rows if r['result'] == FAIL}
        self.assertEqual(failed, {'RG-3-resources', 'TS-1-versioned', 'TS-1-unversioned', 'TS-2-versioned',
                                  'TS-2-unversioned', 'TE-1', 'TE-2', 'TE-3', 'PT-1', 'PT-2', 'PT-3', 'PT-4', 'PR-9',
                                  'P-3-releases', 'P-3-approvals', 'P-4', 'X-1', 'RG-3-star', 'PR-7-star'})

    def test_the_two_rounds_read_the_same_and_the_calls_are_reads(self):
        world = World()
        outcome, _, _ = run_phase(self, 'inventory', world)
        self.assertEqual(len(outcome.rounds), 2)
        self.assertEqual(outcome.rounds[0].order, outcome.rounds[1].order)
        self.assertEqual(world.identity_calls, 2)
        self.assertTrue(all(op.startswith(('Get', 'List', 'Describe', 'Head')) for _, op, _ in world.calls))
        regions = {read.region for read in outcome.rounds[0].reads.values()}
        self.assertEqual(regions, {'us-east-1', 'us-east-2', 'aws-global'})
        self.assertEqual(outcome.rounds[0].reads[f'I-02:{V1_TFSTATE_BUCKET}'].region, 'us-east-2')


class FindingTests(unittest.TestCase):

    def lines(self, world, **options):
        return run_phase(self, 'inventory', world, **options)[1]

    def test_i01_a_v2_bucket_that_exists_or_answers_403_blocks(self):
        world = World()
        world.buckets[RECORDS_BUCKET] = {}
        self.assertEqual(self.lines(world)['I-01'].result, FAIL)
        world = World()
        world.third_party.add(STATE_BUCKET)
        line = self.lines(world)['I-01']
        self.assertEqual(line.result, FAIL)
        self.assertIn('never an absence', line.detail)

    def test_i02_a_v1_bucket_alive_blocks_and_a_third_party_403_is_only_registered(self):
        world = World()
        world.v1_alive.add(V1_TFSTATE_BUCKET)
        self.assertEqual(self.lines(world)['I-02'].result, FAIL)
        world = World()
        world.third_party.add(V1_BUCKETS_USE1[1])
        line = self.lines(world)['I-02']
        self.assertEqual(line.result, PASS)
        self.assertTrue(any('third party' in note for note in line.notes))

    def test_i03_a_v2_repository_name_blocks_and_others_are_registered(self):
        world = World()
        world.repositories['image-base-go1-26'] = copy.deepcopy(World(applied=True).repositories['image-base-go1-26'])
        line = self.lines(world)['I-03']
        self.assertEqual(line.result, FAIL)
        self.assertIn('unrelated-repository', line.observed['repositories'])

    def test_i03_absent_exists_or_access_denied_blocks(self):
        world = World()
        world.repositories[ABSENT_REPOSITORY] = copy.deepcopy(World(applied=True).repositories['distroless-v2-conformance'])
        self.assertEqual(self.lines(world)['I-03-absent'].result, FAIL)
        world = World()
        world.fault('ecr', 'DescribeRepositories', Answer('AccessDeniedException', 400), Answer('AccessDeniedException', 400),
                    when=lambda p: p.get('repositoryNames') == [ABSENT_REPOSITORY])
        self.assertEqual(self.lines(world)['I-03-absent'].result, FAIL)

    def test_i04_a_v1_role_the_conformance_role_or_the_v1_policy_blocks(self):
        for mutate in (lambda w: w.roles.__setitem__(V1_ROLES[0], copy.deepcopy(w.roles[OPERATOR_ROLE])),
                       lambda w: w.roles.__setitem__(CONFORMANCE_ROLE, copy.deepcopy(w.roles[OPERATOR_ROLE])),
                       lambda w: w.policies.add(V1_POLICY_ARN)):
            world = World()
            mutate(world)
            self.assertEqual(self.lines(world)['I-04'].result, FAIL)

    def test_i04_access_denied_is_a_finding_never_absence(self):
        world = World()
        world.fault('iam', 'GetRole', Answer('AccessDenied', 403), Answer('AccessDenied', 403),
                    when=lambda p: p['RoleName'] == V1_ROLES[2])
        line = self.lines(world)['I-04']
        self.assertEqual(line.result, FAIL)
        self.assertFalse(line.absence_confirmed)

    def test_i05_replication_pull_through_or_templates_covering_the_prefixes_block(self):
        cases = (('replication_rules', [{'destinations': [{'region': 'sa-east-1', 'registryId': ACCOUNT}],
                                         'repositoryFilters': [{'filter': 'image-base', 'filterType': 'PREFIX_MATCH'}]}]),
                 ('replication_rules', [{'destinations': [{'region': 'sa-east-1', 'registryId': ACCOUNT}]}]),
                 ('pull_through', [{'ecrRepositoryPrefix': 'distroless-v2-mirror', 'upstreamRegistryUrl': 'public.ecr.aws'}]),
                 ('templates', [{'prefix': 'ROOT'}]),
                 ('templates', [{'prefix': 'image'}]))
        for attribute, value in cases:
            world = World()
            setattr(world, attribute, value)
            self.assertEqual(self.lines(world)['I-05'].result, FAIL, (attribute, value))
        world = World()
        world.templates = [{'prefix': 'unrelated'}]
        world.registry_policy = '{"Version": "2012-10-17", "Statement": []}'
        line = self.lines(world)['I-05']
        self.assertEqual(line.result, PASS)
        self.assertTrue(any('registry policy' in n for n in line.notes))

    def test_i06_other_roles_of_the_provider_need_an_accepted_trust_with_a_sub_binding(self):
        world = World()
        world.extra_listed_roles['other-github-role'] = GITHUB_TRUST
        self.assertEqual(self.lines(world)['I-06'].result, FAIL)
        accepted = {'other-github-role': document_sha256(GITHUB_TRUST)}
        self.assertEqual(self.lines(world, accepted_trusts=accepted)['I-06'].result, PASS)
        self.assertEqual(self.lines(world, accepted_trusts={'other-github-role': '0' * 64})['I-06'].result, FAIL)
        world = World()
        world.extra_listed_roles['loose'] = ONLY_AUD
        line = self.lines(world, accepted_trusts={'loose': document_sha256(ONLY_AUD)})['I-06']
        self.assertEqual(line.result, FAIL)
        self.assertIn('without an accepted sub binding', line.detail)
        world = World()
        world.extra_listed_roles['legacy'] = ALRICDEV
        self.assertEqual(self.lines(world)['I-06'].result, FAIL)

    def test_i06_the_provider_must_exist_with_the_sts_audience(self):
        world = World()
        world.oidc_present = False
        self.assertEqual(self.lines(world)['I-06'].result, FAIL)
        world = World()
        world.oidc_audiences = ['other']
        self.assertEqual(self.lines(world)['I-06'].result, FAIL)

    def test_i06_the_operator_goes_to_the_requirements_table_not_to_the_acceptance(self):
        line = self.lines(World())['I-06']
        self.assertEqual(line.result, PASS)
        self.assertEqual(line.observed['roles'], {OPERATOR_ROLE: document_sha256(b1_trust())})

    def test_i08_and_i09_are_registered_and_i10_never_blocks(self):
        world = World()
        world.account_pab = None
        world.glue_present = True
        outcome, lines, _ = run_phase(self, 'inventory', world, synthetic=True)
        self.assertEqual(lines['I-08'].result, OBSERVED)
        self.assertEqual(lines['I-08'].observed, {'configuration': 'absent'})
        self.assertEqual(lines['I-09'].observed['event_data_stores'], 3)
        self.assertEqual(lines['I-10'].result, FAIL)
        checks, _ = load_checks()
        self.assertFalse(checks['I-10']['blocking'])
        self.assertEqual(verdict('inventory', outcome.lines, checks), 'NO_GO')  # I-07: no principal declared
        self.assertEqual(lines['I-07'].result, NOT_PROVEN)

    def test_a_read_that_fails_twice_is_not_proven_and_once_is_repeated(self):
        world = World()
        failure = botocore.exceptions.EndpointConnectionError(endpoint_url='https://api.ecr.us-east-1.amazonaws.com')
        world.fault('ecr', 'DescribeRegistry', failure, copy.copy(failure))
        self.assertEqual(self.lines(world)['I-05'].result, NOT_PROVEN)
        world = World()
        world.fault('ecr', 'DescribeRegistry', failure)
        outcome, lines, _ = run_phase(self, 'inventory', world)
        self.assertEqual(lines['I-05'].result, PASS)
        self.assertEqual(len(outcome.rounds[0].reads['I-05:registry'].attempts), 2)


class IdentityAndRoundsTests(unittest.TestCase):

    def test_another_account_stops_the_phase_after_the_identity_read(self):
        world = World()
        world.account = '111122223333'
        outcome, lines, guard = run_phase(self, 'inventory', world)
        self.assertEqual(outcome.stopped['reason'], 'identity')
        self.assertEqual(len(world.calls), 1)
        self.assertEqual(lines['I-00'].result, FAIL)

    def test_another_arn_stops_the_phase_after_the_identity_read(self):
        world = World()
        outcome, lines, _ = run_phase(self, 'inventory', world, expected_arn=CALLER.replace('owner', 'someone'))
        self.assertEqual((outcome.stopped['reason'], len(world.calls)), ('identity', 1))

    def test_an_identity_read_that_does_not_conclude_stops_with_not_proven(self):
        world = World()
        world.fault('sts', 'GetCallerIdentity', Answer('Throttling'), Answer('Throttling'))
        outcome, lines, _ = run_phase(self, 'inventory', world)
        self.assertEqual(lines['I-00'].result, NOT_PROVEN)
        self.assertEqual(len(world.calls), 2)

    def test_a_divergent_identity_in_the_second_round_also_stops(self):
        world = World()
        world.round_hooks[2] = lambda w: setattr(w, 'account', '111122223333')
        outcome, _, _ = run_phase(self, 'inventory', world)
        self.assertEqual((outcome.stopped['reason'], outcome.stopped['round']), ('identity', 2))

    def test_a_read_that_changes_between_rounds_is_not_proven_never_pass_or_fail(self):
        world = World()
        world.round_hooks[2] = lambda w: w.extra_listed_roles.__setitem__('appeared', GITHUB_TRUST)
        outcome, lines, _ = run_phase(self, 'inventory', world)
        self.assertIn('I-04-list', outcome.changed_reads)
        for line in ('I-04-list', 'I-06'):
            self.assertEqual(lines[line].result, NOT_PROVEN, line)
            self.assertTrue(lines[line].changed)
        world = World()
        world.round_hooks[2] = lambda w: w.buckets.__setitem__(RECORDS_BUCKET, {})
        outcome, lines, _ = run_phase(self, 'inventory', world)
        self.assertEqual(lines['I-01'].result, NOT_PROVEN)
        self.assertIn('changed during the reading', lines['I-01'].detail)


if __name__ == '__main__':
    unittest.main()
