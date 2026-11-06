"""CL-10 §9.3, the read-back after the apply: every line, against the fixtures at the execution SHA."""

import copy
import json
import unittest

from tools.aws_dev_inventory import (ABSENT_REPOSITORY, CONFORMANCE_BUCKET, CONFORMANCE_REPOSITORY,
                                     CONFORMANCE_UNVERSIONED_BUCKET, OPERATOR_ROLE, RECORDS_BUCKET, STATE_BUCKET)
from tools.aws_dev_inventory.canonical import document_sha256
from tools.aws_dev_inventory.phases import FAIL, NOT_PROVEN, PASS, load_checks, verdict
from tools.aws_dev_inventory.tests.world import Answer, World, b1_trust, full_inline, run_phase


def applied():
    world = World(applied=True)
    world.roles[OPERATOR_ROLE]['inline'] = {OPERATOR_ROLE: full_inline()}
    return world


class ReadbackTests(unittest.TestCase):

    def run_lines(self, world, **options):
        options.setdefault('accepted_trusts', {OPERATOR_ROLE: document_sha256(b1_trust())})
        return run_phase(self, 'readback', world, **options)[1]

    def test_every_line_of_93_is_evaluated(self):
        checks, _ = load_checks()
        outcome, lines, _ = run_phase(self, 'readback', applied())
        self.assertEqual(set(lines), {i for i, c in checks.items() if c['phase'] == 'readback'})

    def test_the_foundation_as_contracted_with_the_empty_table_fails_only_by_r03(self):
        outcome, lines, _ = run_phase(self, 'readback', applied(),
                                      accepted_trusts={OPERATOR_ROLE: document_sha256(b1_trust())})
        not_pass = {i for i, line in lines.items() if line.result != PASS}
        self.assertEqual(not_pass, {'R-03-conformance', 'R-03-operator'}, {i: lines[i].detail for i in not_pass})
        checks, _ = load_checks()
        self.assertEqual(verdict('readback', outcome.lines, checks), 'FAIL')

    def test_with_the_synthetic_table_the_foundation_as_contracted_passes(self):
        outcome, lines, _ = run_phase(self, 'readback', applied(), synthetic=True,
                                      accepted_trusts={OPERATOR_ROLE: document_sha256(b1_trust())})
        checks, _ = load_checks()
        self.assertEqual(verdict('readback', outcome.lines, checks), 'PASS',
                         {i: l.detail for i, l in lines.items() if l.result != PASS})
        for line in ('R-01-lifecycle', 'R-01-objectlock', 'R-02-absent', 'R-02-policy'):
            self.assertTrue(lines[line].absence_confirmed, line)

    def test_each_bucket_divergence_fails_its_line(self):
        cases = {
            'R-01-head': lambda w: w.third_party.add(RECORDS_BUCKET),
            'R-01-versioning': lambda w: w.buckets[RECORDS_BUCKET].update(versioning={'Status': 'Suspended'}),
            'R-01-ownership': lambda w: w.buckets[STATE_BUCKET].update(ownership=[{'ObjectOwnership': 'ObjectWriter'}]),
            'R-01-pab': lambda w: w.buckets[CONFORMANCE_BUCKET]['pab'].update(BlockPublicPolicy=False),
            'R-01-encryption': lambda w: w.buckets[RECORDS_BUCKET]['encryption'][0].update(
                ApplyServerSideEncryptionByDefault={'SSEAlgorithm': 'aws:kms', 'KMSMasterKeyID': 'k'}),
            'R-01-policy': lambda w: w.buckets[RECORDS_BUCKET].update(policy=json.dumps({'Version': '2012-10-17', 'Statement': []})),
            'R-01-lifecycle': lambda w: w.buckets[RECORDS_BUCKET].update(lifecycle=[{'ID': 'x', 'Status': 'Enabled',
                                                                                  'Filter': {}, 'Expiration': {'Days': 7}}]),
            'R-01-objectlock': lambda w: w.buckets[STATE_BUCKET].update(object_lock={'ObjectLockEnabled': 'Enabled'}),
            'R-01-tags': lambda w: w.buckets[CONFORMANCE_UNVERSIONED_BUCKET]['tags'].update(Extra='x'),
        }
        for line, mutate in cases.items():
            world = applied()
            mutate(world)
            self.assertEqual(self.run_lines(world)[line].result, FAIL, line)

    def test_the_versioning_details_unversioned_status_and_mfa_delete(self):
        world = applied()
        world.buckets[CONFORMANCE_UNVERSIONED_BUCKET]['versioning'] = {'Status': 'Suspended'}
        self.assertEqual(self.run_lines(world)['R-01-versioning'].result, FAIL)
        world = applied()
        world.buckets[STATE_BUCKET]['versioning'] = {'Status': 'Enabled', 'MFADelete': 'Disabled'}
        self.assertEqual(self.run_lines(world)['R-01-versioning'].result, FAIL)

    def test_an_iam_equivalent_bucket_policy_passes_the_41_comparison(self):
        world = applied()
        policy = json.loads(world.buckets[RECORDS_BUCKET]['policy'])
        for statement in policy['Statement']:
            if len(statement['Action']) == 1:
                statement['Action'] = statement['Action'][0]
            statement['Resource'] = list(reversed(statement['Resource']))
        policy['Statement'].reverse()
        world.buckets[RECORDS_BUCKET]['policy'] = json.dumps(policy)
        self.assertEqual(self.run_lines(world)['R-01-policy'].result, PASS)

    def test_a_lifecycle_filter_with_an_empty_prefix_counts_as_the_whole_bucket(self):
        world = applied()
        for rule in world.buckets[CONFORMANCE_BUCKET]['lifecycle']:
            rule['Filter'] = {'Prefix': ''}
        self.assertEqual(self.run_lines(world)['R-01-lifecycle'].result, PASS)
        world = applied()
        world.buckets[CONFORMANCE_BUCKET]['lifecycle'] = world.buckets[CONFORMANCE_BUCKET]['lifecycle'][:1]
        self.assertEqual(self.run_lines(world)['R-01-lifecycle'].result, FAIL)

    def test_repository_divergences(self):
        cases = {
            'R-02': lambda w: w.repositories['image-base-go1-26'].update(imageTagMutability='MUTABLE'),
            'R-02-lifecycle': lambda w: w.repositories['image-base-java21'].update(lifecycle=json.dumps(
                {'rules': [{'rulePriority': 1, 'description': 'a different rule of at least one hundred characters',
                            'selection': {'tagStatus': 'any', 'countType': 'imageCountMoreThan', 'countNumber': 5},
                            'action': {'type': 'expire'}}]})),
            'R-02-policy': lambda w: w.repositories[CONFORMANCE_REPOSITORY].update(policy='{"Version": "2012-10-17"}'),
            'R-02-tags': lambda w: w.repositories['image-base-nodejs22']['tags'].update(Artifact='other'),
            'R-02-absent': lambda w: w.repositories.__setitem__(ABSENT_REPOSITORY, copy.deepcopy(w.repositories[CONFORMANCE_REPOSITORY])),
        }
        for line, mutate in cases.items():
            world = applied()
            mutate(world)
            self.assertEqual(self.run_lines(world)[line].result, FAIL, line)
        world = applied()
        del world.repositories['image-base-python3-14']
        self.assertEqual(self.run_lines(world)['R-02'].result, FAIL)

    def test_r04_the_state_objects_without_reading_them(self):
        world = applied()
        world.state_versions = [v for v in world.state_versions if v['Key'] != 'dev/terraform.tfstate']
        self.assertEqual(self.run_lines(world)['R-04'].result, FAIL)
        world = applied()
        world.state_versions.append({'Key': 'dev/terraform.tfstate.tflock', 'IsLatest': True, 'VersionId': 'l'})
        line = self.run_lines(world)['R-04']
        self.assertEqual(line.result, FAIL)
        self.assertIn('lock', line.detail)

    def test_r05_needs_the_set_accepted_in_i06_and_the_same_trusts(self):
        world = applied()
        line = run_phase(self, 'readback', world)[1]['R-05']
        self.assertEqual(line.result, NOT_PROVEN)
        world = applied()
        line = self.run_lines(world, accepted_trusts={OPERATOR_ROLE: '0' * 64})['R-05']
        self.assertEqual(line.result, FAIL)
        world = applied()
        line = self.run_lines(world, accepted_trusts={OPERATOR_ROLE: document_sha256(b1_trust()), 'gone': '1' * 64})['R-05']
        self.assertEqual(line.result, FAIL)
        world = applied()
        world.oidc_present = False
        self.assertEqual(self.run_lines(world)['R-05'].result, FAIL)

    def test_access_denied_on_a_bucket_read_is_a_finding(self):
        world = applied()
        world.fault('s3', 'GetObjectLockConfiguration', Answer('AccessDenied', 403), Answer('AccessDenied', 403),
                    when=lambda p: p['Bucket'] == STATE_BUCKET)
        line = self.run_lines(world)['R-01-objectlock']
        self.assertEqual(line.result, FAIL)
        self.assertFalse(line.absence_confirmed)

    def test_r03_with_the_synthetic_table_reads_the_conformance_role_absent_and_the_single_role(self):
        lines = run_phase(self, 'readback', applied(), synthetic=True,
                          accepted_trusts={OPERATOR_ROLE: document_sha256(b1_trust())})[1]
        self.assertEqual(lines['R-03-conformance'].result, PASS)
        self.assertEqual([r['row'] for r in lines['R-03-conformance'].requirement_rows], ['R-03-conformance-absent'])
        self.assertEqual(lines['R-03-operator'].result, PASS)


if __name__ == '__main__':
    unittest.main()
