"""The ``role`` phase: the four reads of the single role, its hashes and the requirements table."""

import copy
import hashlib
import json
import unittest

from tools.aws_dev_inventory import ACCOUNT, OPERATOR_ROLE
from tools.aws_dev_inventory.canonical import document_sha256
from tools.aws_dev_inventory.phases import FAIL, NOT_PROVEN, OBSERVED, PASS, load_checks, verdict
from tools.aws_dev_inventory.tests.world import Answer, World, b1_inline, b1_trust, full_inline, run_phase


def world_with(inline=None, trust=None, **role):
    world = World()
    record = world.roles[OPERATOR_ROLE]
    record['inline'] = {OPERATOR_ROLE: inline if inline is not None else full_inline()}
    if trust is not None:
        record['trust'] = trust
    record.update(role)
    return world


class RolePhaseTests(unittest.TestCase):

    def test_the_phase_reads_only_identity_and_the_four_iam_reads(self):
        world = World()
        outcome, lines, _ = run_phase(self, 'role', world)
        operations = {op for _, op, _ in world.calls}
        self.assertEqual(operations, {'GetCallerIdentity', 'GetRole', 'ListRolePolicies', 'GetRolePolicy',
                                      'ListAttachedRolePolicies'})
        self.assertEqual(set(lines), {'ROLE-00', 'ROLE-REQ', 'ROLE-HASH-TRUST', 'ROLE-HASH-INLINE'})

    def test_with_the_empty_table_the_requirements_are_not_proven_and_the_verdict_fails(self):
        outcome, lines, _ = run_phase(self, 'role', World())
        self.assertEqual(lines['ROLE-REQ'].result, NOT_PROVEN)
        checks, _ = load_checks()
        self.assertEqual(verdict('role', outcome.lines, checks), 'FAIL')

    def test_the_hashes_of_the_b1_documents_are_recorded_without_a_reference(self):
        lines = run_phase(self, 'role', World())[1]
        self.assertEqual(lines['ROLE-HASH-TRUST'].result, OBSERVED)
        self.assertEqual(lines['ROLE-HASH-TRUST'].observed['sha256'], document_sha256(b1_trust()))
        self.assertEqual(lines['ROLE-HASH-INLINE'].observed['sha256'], document_sha256(b1_inline()))
        observed = lines['ROLE-REQ'].observed
        self.assertEqual((observed['path'], observed['max_session_duration'], observed['permissions_boundary'],
                          observed['inline_count'], observed['attached_count']), ('/', 3600, False, 1, 0))

    def test_the_documents_built_from_the_synthetic_table_give_the_published_hashes(self):
        # #20 comment 6731211911 (2026-11-09) published the trust and the inline in this form;
        # the B1 inline of 2026-11-04 keeps its historical hash in the §4.10 canonical form (#20 6670863031).
        def published_form(document):
            return hashlib.sha256(json.dumps(document, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        self.assertEqual(published_form(b1_trust()), 'f8deca0f5df62616340691ad3d5abb763096210b1de66324a77edbb291f3aabb')
        self.assertEqual(published_form(full_inline()), '0eaa5dbcfa69a4f330c8daef3278bafaf508d781fee1251d6766b56a78b2a84c')
        self.assertEqual(document_sha256(b1_inline()), 'e1d7beea221ee99bc88c8bc52553f84c94df051a732b3d280e0ec52db9a9bacb')

    def test_a_reference_hash_gives_pass_when_equal_and_not_proven_when_changed(self):
        trust, inline = document_sha256(b1_trust()), document_sha256(b1_inline())
        lines = run_phase(self, 'role', World(), expected_trust_sha256=trust, expected_inline_sha256=inline)[1]
        self.assertEqual((lines['ROLE-HASH-TRUST'].result, lines['ROLE-HASH-INLINE'].result), (PASS, PASS))
        lines = run_phase(self, 'role', World(), expected_trust_sha256=trust, expected_inline_sha256='0' * 64)[1]
        self.assertEqual(lines['ROLE-HASH-INLINE'].result, NOT_PROVEN)
        self.assertEqual(lines['ROLE-HASH-INLINE'].reason, 'differs-from-reference')
        self.assertIn('differs from the reference read', lines['ROLE-HASH-INLINE'].detail)

    def test_equal_hashes_are_stated_as_equal_documents_never_as_a_role_that_did_not_change(self):
        # Equal at the two reads does not exclude a change between them, even one reverted (A, B, A).
        trust = document_sha256(b1_trust())
        line = run_phase(self, 'role', World(), expected_trust_sha256=trust)[1]['ROLE-HASH-TRUST']
        self.assertEqual(line.result, PASS)
        self.assertIn('equal to the reference read', line.detail)
        self.assertIn('is not excluded', line.detail)
        self.assertNotIn('unchanged', line.detail)

    def test_each_hash_line_rests_only_on_the_reads_of_its_document(self):
        lines = run_phase(self, 'role', World())[1]
        self.assertEqual(lines['ROLE-HASH-TRUST'].reads, [f'role:{OPERATOR_ROLE}:GetRole'])
        self.assertEqual(lines['ROLE-HASH-INLINE'].reads, [f'role:{OPERATOR_ROLE}:ListRolePolicies',
                                                           f'role:{OPERATOR_ROLE}:GetRolePolicy:{OPERATOR_ROLE}'])

    def test_a_role_written_between_the_rounds_is_not_proven(self):
        world = World()
        changed = copy.deepcopy(b1_inline())
        changed['Statement'][0]['Action'].append('s3:GetBucketTagging')
        world.round_hooks[2] = lambda w: w.roles[OPERATOR_ROLE]['inline'].__setitem__(OPERATOR_ROLE, changed)
        outcome, lines, _ = run_phase(self, 'role', world, synthetic=True)
        self.assertTrue(outcome.changed_reads)
        for line in ('ROLE-REQ', 'ROLE-HASH-INLINE'):
            self.assertEqual(lines[line].result, NOT_PROVEN)

    def test_with_the_synthetic_table_the_full_inline_passes_every_row(self):
        outcome, lines, _ = run_phase(self, 'role', world_with(), synthetic=True)
        self.assertEqual(lines['ROLE-REQ'].result, PASS,
                         [r for r in lines['ROLE-REQ'].requirement_rows if r['result'] != PASS])
        checks, _ = load_checks()
        self.assertEqual(verdict('role', outcome.lines, checks), 'PASS')

    def test_a_read_denied_is_not_proven_never_pass(self):
        world = world_with()
        world.fault('iam', 'GetRolePolicy', Answer('AccessDenied', 403), Answer('AccessDenied', 403),
                    Answer('AccessDenied', 403), Answer('AccessDenied', 403))
        lines = run_phase(self, 'role', world, synthetic=True)[1]
        self.assertEqual(lines['ROLE-REQ'].result, NOT_PROVEN)
        inline_rows = [r for r in lines['ROLE-REQ'].requirement_rows if r['row'] in ('RG-3-sid', 'P-1', 'PR-8')]
        self.assertTrue(inline_rows and all(r['result'] == NOT_PROVEN for r in inline_rows))


S3 = 'arn:aws:s3:::'
ECR = f'arn:aws:ecr:us-east-1:{ACCOUNT}:repository/'


def failing_rows(test, world):
    lines = run_phase(test, 'role', world, synthetic=True)[1]
    return {r['row'] for r in lines['ROLE-REQ'].requirement_rows if r['result'] == FAIL}, lines


def statement(inline, sid):
    return next(s for s in inline['Statement'] if s['Sid'] == sid)


class MapMutationTests(unittest.TestCase):
    """At least one mutation of the role for each line of the amendment's §4.10 map."""

    def assert_fails(self, world, *rows):
        failed, lines = failing_rows(self, world)
        self.assertEqual(lines['ROLE-REQ'].result, FAIL)
        for row in rows:
            self.assertIn(row, failed)

    def test_trust_rows(self):
        def trust(mutate):
            document = copy.deepcopy(b1_trust())
            mutate(document['Statement'][0], document)
            return world_with(trust=document)
        self.assert_fails(trust(lambda s, d: s.update(Action=['sts:AssumeRoleWithWebIdentity', 'sts:AssumeRole'])), 'T-R1')
        self.assert_fails(trust(lambda s, d: d['Statement'].append(dict(s, Sid='Second'))), 'T-R1-statement')
        self.assert_fails(trust(lambda s, d: s['Principal'].update(AWS=f'arn:aws:iam::{ACCOUNT}:root')), 'T-R2')
        self.assert_fails(trust(lambda s, d: s['Condition']['StringEquals'].update(
            {'token.actions.githubusercontent.com:aud': 'other'})), 'T-R3')
        sub = 'token.actions.githubusercontent.com:sub'
        self.assert_fails(trust(lambda s, d: s['Condition']['StringLike'].update(
            {sub: 'repo:alric-corp@*/alric-containers-image-base-v2@1424800881:ref:refs/heads/*'})), 'T-R4', 'T-R4-wildcard')
        self.assert_fails(trust(lambda s, d: s['Condition']['StringLike'].update(
            {'token.actions.githubusercontent.com:job_workflow_ref': 'x'})), 'T-R5', 'T-R6')

    def test_general_requirements(self):
        self.assert_fails(world_with(path='/team/'), 'RG-1-path')
        self.assert_fails(world_with(max_session=7200), 'RG-1-duration')
        self.assert_fails(world_with(boundary=True), 'RG-1-boundary')
        world = world_with()
        world.roles[OPERATOR_ROLE]['attached'] = [{'PolicyName': 'p', 'PolicyArn': f'arn:aws:iam::{ACCOUNT}:policy/p'}]
        self.assert_fails(world, 'RG-2-managed')
        world = world_with()
        world.roles[OPERATOR_ROLE]['inline']['second'] = b1_inline()
        failed, lines = failing_rows(self, world)
        self.assertIn('RG-2-inline', failed)
        self.assertEqual({r['result'] for r in lines['ROLE-REQ'].requirement_rows if r['row'] == 'P-1'}, {NOT_PROVEN})

    def inline_world(self, mutate):
        inline = full_inline()
        mutate(inline)
        return world_with(inline=inline)

    def test_inline_shape_rows(self):
        self.assert_fails(self.inline_world(lambda d: statement(d, 'RecordsRead').update(Sid='RecordsBucket')), 'RG-3-sid')
        self.assert_fails(self.inline_world(lambda d: d['Statement'].append(
            {'Sid': 'D', 'Effect': 'Deny', 'Action': ['s3:GetObject'], 'Resource': [S3 + 'x']})), 'RG-3-allow')
        self.assert_fails(self.inline_world(lambda d: statement(d, 'RecordsRead')['Action'].append('s3:Get*')), 'RG-3-wildcard')
        self.assert_fails(self.inline_world(lambda d: statement(d, 'RecordsRead').update(NotResource=[S3 + 'x'])), 'RG-3-not')
        self.assert_fails(self.inline_world(lambda d: statement(d, 'ImageBaseRepositories')['Resource'].append('*')),
                          'RG-3-star', 'X-1', 'PR-7-star', 'RG-4')
        self.assert_fails(self.inline_world(lambda d: statement(d, 'RecordsRead')['Resource'].append(S3 + 'another-bucket/*')),
                          'RG-3-resources')
        self.assert_fails(self.inline_world(lambda d: statement(d, 'ImageBaseRepositories')['Resource'].append(
            'arn:aws:ecr:sa-east-1:111122223333:repository/image-base-*')), 'RG-4')
        self.assert_fails(self.inline_world(lambda d: statement(d, 'RecordsRead').update(
            Condition={'StringEquals': {'aws:RequestedRegion': 'us-east-1'}})), 'RG-5')
        self.assert_fails(self.inline_world(lambda d: d['Statement'].extend(
            {'Sid': f'Pad{n}', 'Effect': 'Allow', 'Action': ['s3:GetObject'], 'Resource': [S3 + 'x' * 200 + f'/{n}']}
            for n in range(60))), 'RG-6')

    def test_class_rows(self):
        cases = [(('P-1',), 'RecordsBucket', 's3:GetBucketTagging'), (('P-2',), 'RecordsRead', 's3:GetObjectTagging'),
                 (('P-3-receipts', 'P-3-evidence', 'P-3-state', 'P-3-releases', 'P-3-approvals'), 'RecordsWrite',
                  's3:PutObjectTagging'),
                 (('P-4',), 'ImageBaseRepositories', 'ecr:ListImages'), (('P-4',), 'ImageBasePublishLayers', 'ecr:ListImages'),
                 (('P-4',), 'SignVerifyReadLayers', 'ecr:ListImages'),
                 (('X-1', 'RG-3-star', 'PR-7-star'), 'SignVerifyAuthToken', 'ecr:DescribeImages'),
                 (('TS-1-versioned', 'TS-1-unversioned'), 'ConformanceTestBuckets', 's3:GetBucketTagging'),
                 (('TS-2-versioned', 'TS-2-unversioned'), 'ConformanceTestObjects', 's3:GetObjectTagging'),
                 (('TE-1',), 'Ki10ConformanceWrite', 'ecr:ListImages'), (('TE-1', 'TE-2'), 'Ki10ConformanceRead', 'ecr:ListImages'),
                 (('TE-3',), 'Ki11TestRepositories', 'ecr:TagResource')]
        for rows, sid, extra in cases:
            self.assert_fails(self.inline_world(lambda d, sid=sid, extra=extra: statement(d, sid)['Action'].append(extra)), *rows)
        for sid in ('ImageBasePublishLayers', 'SignVerifyReadLayers'):
            self.assert_fails(self.inline_world(lambda d, sid=sid: d['Statement'].remove(statement(d, sid))), 'P-4')
        self.assert_fails(self.inline_world(lambda d: statement(d, 'ImageBaseRepositories')['Action'].remove('ecr:PutImage')), 'P-4')
        self.assert_fails(self.inline_world(lambda d: d['Statement'].remove(statement(d, 'SignVerifyAuthToken'))),
                          'X-1', 'RG-3-star', 'PR-7-star')
        for space in ('releases', 'approvals'):
            self.assert_fails(self.inline_world(lambda d, space=space: statement(d, 'RecordsWrite')['Resource'].remove(
                S3 + f'{ACCOUNT}-distroless-v2-records-dev/v2/DEV/{space}/*')), f'P-3-{space}', 'RG-3-resources')

    def test_prohibition_rows(self):
        state = S3 + f'{ACCOUNT}-distroless-v2-tfstate'
        records = S3 + f'{ACCOUNT}-distroless-v2-records-dev'
        add = lambda sid, actions, resources: (lambda d: d['Statement'].append(
            {'Sid': sid, 'Effect': 'Allow', 'Action': actions, 'Resource': resources}))
        self.assert_fails(self.inline_world(add('X', ['s3:GetObject'], [state + '/*'])), 'PR-1')
        self.assert_fails(self.inline_world(add('X', ['s3:DeleteObject'], [records + '/v2/*'])), 'PR-2-delete', 'PR-8')
        self.assert_fails(self.inline_world(add('X', ['s3:DeleteObjectVersion'], [records + '/v2/DEV/approvals/*'])),
                          'PR-2-delete', 'PR-8')
        self.assert_fails(self.inline_world(add('X', ['s3:DeleteObject'], [records + '/v2/DEV/releases/*'])),
                          'PR-2-delete', 'PR-8')
        self.assert_fails(self.inline_world(add('X', ['s3:PutObject'], [records + '/v2/HOM/releases/*'])), 'PR-2-put')
        self.assert_fails(self.inline_world(add('X', ['s3:PutObject'], [records + '/v2/HOM/approvals/*'])), 'PR-2-put')
        self.assert_fails(self.inline_world(add('X', ['s3:PutObject'], [records + '/v2/DEV/releases-old/*'])), 'PR-2-put')
        self.assert_fails(self.inline_world(add('X', ['s3:PutObject'], [records + '/v2/HOM/*'])), 'PR-2-put')
        self.assert_fails(self.inline_world(add('X', ['s3:PutBucketVersioning'], [records])), 'PR-3')
        self.assert_fails(self.inline_world(add('X', ['ecr:CreateRepository'], [ECR + 'image-base-*'])), 'PR-4')
        self.assert_fails(self.inline_world(add('X', ['ecr:PutImage'], [ECR + 'distroless-v2-conformance-*'])), 'PR-5')
        self.assert_fails(self.inline_world(add('X', ['s3:GetObject'], [S3 + f'{ACCOUNT}-distroless-v2-conformance-dev/*'])), 'PR-6')
        self.assert_fails(self.inline_world(add('X', ['iam:GetRole'], [f'arn:aws:iam::{ACCOUNT}:role/x'])), 'PR-7')
        self.assert_fails(self.inline_world(add('X', ['ecr:GetAuthorizationToken'], [ECR + 'image-base-*'])), 'PR-7-token', 'P-4')
        self.assert_fails(self.inline_world(add('X', ['ecr:GetAuthorizationToken'], [S3 + f'{ACCOUNT}-distroless-v2-records-dev'])),
                          'PR-7-token', 'P-1')
        self.assert_fails(self.inline_world(add('X', ['s3:GetObject'], ['*'])),
                          'PR-7-star', 'RG-3-star', 'X-1', 'PR-1', 'PR-6', 'RG-4')
        self.assert_fails(self.inline_world(add('X', ['ecr:DescribeImages'], ['*'])), 'PR-7-star', 'RG-3-star', 'X-1', 'RG-4')
        self.assert_fails(self.inline_world(lambda d: statement(d, 'SignVerifyAuthToken')['Action'].append('kms:Decrypt')),
                          'PR-7', 'PR-7-star', 'X-1', 'RG-4')
        self.assert_fails(self.inline_world(add('X', ['ecr:DeleteRepository'], [ECR + 'distroless-v2-conformance'])), 'PR-8')
        self.assert_fails(self.inline_world(add('X', ['s3:PutObject'], [records + '/v2/DEV/conformance-ecr/*'])), 'PR-10')
        self.assert_fails(self.inline_world(add('X', ['ecr:SetRepositoryPolicy'], [ECR + 'distroless-v2-ki11-test-*'])), 'PR-11')
        self.assert_fails(self.inline_world(add('X', ['s3:Put*'], [records])), 'DEC-14(a)', 'DEC-14(a)-family')
        self.assert_fails(self.inline_world(add('X', ['s3:GetBucketPolicyStatus'], [records])), 'DEC-14(a)-family')

    def test_the_x1_star_is_the_only_one_rg4_accepts(self):
        """Owner decision of 2026-11-09 (#77): the X-1 is the only ``*`` of the role; any other fails RG-4.

        The exception is the statement's content (``Allow``, only the token, only ``*``), not its ``Sid``:
        a ``Sid`` with another name does not change the class (CL-10 §4.10, :591).
        """
        token = 'ecr:GetAuthorizationToken'
        second = lambda d: d['Statement'].append({'Sid': 'SignVerifyAuthTokenBis', 'Effect': 'Allow',
                                                  'Action': [token], 'Resource': ['*']})
        failed, lines = failing_rows(self, self.inline_world(second))
        self.assertEqual(failed, {'RG-4'})  # the token in a second statement (§4.10 RG-3 :588): only RG-4 sees it
        self.assertEqual([r['detail'] for r in lines['ROLE-REQ'].requirement_rows if r['row'] == 'RG-4'],
                         ['1 resources outside the account and region, 1 statement accepted as X-1'])
        failed, _ = failing_rows(self, self.inline_world(lambda d: statement(d, 'SignVerifyAuthToken')['Resource'].append('*')))
        self.assertEqual(failed, {'RG-4'})
        self.assert_fails(self.inline_world(lambda d: d['Statement'].append(
            {'Sid': 'D', 'Effect': 'Deny', 'Action': [token], 'Resource': ['*']})), 'RG-4', 'RG-3-allow')
        self.assert_fails(self.inline_world(lambda d: statement(d, 'SignVerifyAuthToken').update(Effect='Deny')),
                          'RG-4', 'RG-3-allow', 'X-1')
        self.assert_fails(self.inline_world(lambda d: statement(d, 'SignVerifyAuthToken')['Resource'].append(
            ECR + 'image-base-*')), 'RG-4', 'PR-7-token')
        same = (lambda d: statement(d, 'SignVerifyAuthToken').update(Sid='RegistryToken'),
                lambda d: statement(d, 'SignVerifyAuthToken').update(Action=token, Resource='*'),
                lambda d: statement(d, 'SignVerifyAuthToken').update(Action=[token.lower()]),
                lambda d: d['Statement'].insert(0, d['Statement'].pop(d['Statement'].index(statement(d, 'SignVerifyAuthToken')))))
        for mutate in same:
            outcome, lines, _ = run_phase(self, 'role', self.inline_world(mutate), synthetic=True)
            self.assertEqual(lines['ROLE-REQ'].result, PASS,
                             [r for r in lines['ROLE-REQ'].requirement_rows if r['result'] != PASS])

    def test_test_prefix_edges_of_the_amendment(self):
        expectations = {
            'i': {'PT-2', 'PR-9'}, 'image-': {'PT-2', 'PR-9'}, 'image-base-x': {'PT-2'},
            'distroless-v2-conformance': {'PT-3', 'PT-4', 'PR-9'},
            'distroless-v2-conformance-': {'PT-4', 'PR-9'},
            'distroless-v2-conformance-t-': set(),
            'distroless-v2-ki11-test-': set(),
            'ki*11-': {'PT-1'},
        }
        for prefix, expected in expectations.items():
            world = world_with(inline=full_inline(test_prefix=prefix))
            failed, _ = failing_rows(self, world)
            prefix_rows = failed & {'PT-1', 'PT-2', 'PT-3', 'PT-4', 'PR-9'}
            self.assertEqual(prefix_rows, expected, prefix)


if __name__ == '__main__':
    unittest.main()
