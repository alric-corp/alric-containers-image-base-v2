"""CL-10 §9.1 with boto3: results, findings, the single repetition and the stops."""

import unittest

import botocore.exceptions

from tools.aws_dev_inventory import ACCOUNT, OPERATOR_ROLE
from tools.aws_dev_inventory.phases import ALLOWED, _keys_and_versions
from tools.aws_dev_inventory.reading import (ACCESS_DENIED, EXPECTED, NOT_PROVEN, OK, Executor, PhaseStopped,
                                             Reading)
from tools.aws_dev_inventory.session import Clients, Guard, open_session
from tools.aws_dev_inventory.tests.world import CREDENTIALS, Answer, Sandbox, World

ALL = set().union(*ALLOWED.values())


class _Clock:
    def __init__(self):
        self.n = 0

    def __call__(self):
        self.n += 1
        return f'2026-11-05T03:00:{self.n:02d}.000000Z'


class ReadingTests(unittest.TestCase):

    def setUp(self):
        self.sandbox = Sandbox(self)
        self.world = World(applied=True)
        self.clients, self.guard = self.sandbox.clients(ALL, self.world)
        self.executor = Executor(self.clients, _Clock())

    def read(self, reading):
        return self.executor.read(reading)

    def test_the_expected_not_found_code_is_a_result_after_one_attempt(self):
        read = self.read(Reading('x', 'I-04', 'iam', 'GetRole', {'RoleName': 'v1'}, frozenset({'NoSuchEntity'})))
        self.assertEqual((read.outcome, read.code, len(read.attempts)), (EXPECTED, 'NoSuchEntity', 1))

    def test_access_denied_is_a_finding_never_an_absence_and_is_not_repeated(self):
        for code, status in (('AccessDenied', 403), ('AccessDeniedException', 400), ('403', 403), ('Whatever', 401)):
            self.world.fault('iam', 'GetRole', Answer(code, status))
            read = self.read(Reading('x', 'I-04', 'iam', 'GetRole', {'RoleName': 'v1'}, frozenset({'NoSuchEntity'})))
            self.assertEqual((read.outcome, len(read.attempts)), (ACCESS_DENIED, 1), code)
        self.world.fault('s3', 'HeadBucket', Answer('403', 403))
        read = self.read(Reading('y', 'I-01', 's3', 'HeadBucket', {'Bucket': 'b', 'ExpectedBucketOwner': ACCOUNT},
                                 frozenset({'404', 'NoSuchBucket'})))
        self.assertEqual(read.outcome, ACCESS_DENIED)

    def test_a_401_or_403_with_the_expected_not_found_code_is_still_access_denied(self):
        # §9.1: "401/403 nunca é ausência": the status is decided before the expected code.
        for status in (403, 401):
            self.world.fault('iam', 'GetRole', Answer('NoSuchEntity', status))
            read = self.read(Reading('x', 'I-04', 'iam', 'GetRole', {'RoleName': 'v1'}, frozenset({'NoSuchEntity'})))
            self.assertEqual((read.outcome, read.code, len(read.attempts)), (ACCESS_DENIED, 'NoSuchEntity', 1), status)
        self.world.fault('iam', 'GetRole', Answer('NoSuchEntity', 404))
        read = self.read(Reading('y', 'I-04', 'iam', 'GetRole', {'RoleName': 'v1'}, frozenset({'NoSuchEntity'})))
        self.assertEqual(read.outcome, EXPECTED)

    def test_another_service_error_is_repeated_once(self):
        self.world.fault('iam', 'GetRole', Answer('Throttling', 400))
        read = self.read(Reading('x', 'I-04-operator', 'iam', 'GetRole', {'RoleName': OPERATOR_ROLE}))
        self.assertEqual((read.outcome, [a.outcome for a in read.attempts]), (OK, [NOT_PROVEN, OK]))
        self.world.fault('iam', 'GetRole', Answer('ServiceFailure', 500), Answer('Throttling', 400))
        read = self.read(Reading('y', 'I-04-operator', 'iam', 'GetRole', {'RoleName': OPERATOR_ROLE}))
        self.assertEqual((read.outcome, read.code, len(read.attempts)), (NOT_PROVEN, 'Throttling', 2))

    def test_a_connection_failure_is_repeated_once_then_not_proven(self):
        failure = botocore.exceptions.EndpointConnectionError(endpoint_url='https://iam.amazonaws.com')
        timeout = botocore.exceptions.ReadTimeoutError(endpoint_url='https://iam.amazonaws.com')
        self.world.fault('iam', 'GetRole', failure, timeout)
        read = self.read(Reading('x', 'I-04-operator', 'iam', 'GetRole', {'RoleName': OPERATOR_ROLE}))
        self.assertEqual(read.outcome, NOT_PROVEN)
        self.assertEqual([a.error_type for a in read.attempts], ['EndpointConnectionError', 'ReadTimeoutError'])
        self.assertTrue(all(a.started_at and a.finished_at for a in read.attempts))

    def test_an_invalid_command_and_a_credential_problem_stop_the_phase(self):
        # botocore validates the parameters before any send; a client of the tool without a Stubber
        # shows it (the Stubber answers earlier, at before-call, and would hide the validation).
        guard = Guard(ALL)
        bare = Clients(open_session(guard, credentials=CREDENTIALS, files=self.sandbox.files()), guard)
        with self.assertRaises(PhaseStopped) as stopped:
            Executor(bare, _Clock()).read(Reading('x', 'I-04', 'iam', 'GetRole', {}))
        self.assertEqual(stopped.exception.kind, 'invalid-command')
        self.assertEqual(guard.sends, [])
        self.world.fault('iam', 'GetRole', botocore.exceptions.ParamValidationError(report='synthetic'))
        with self.assertRaises(PhaseStopped) as stopped:
            self.read(Reading('w', 'I-04', 'iam', 'GetRole', {'RoleName': 'r'}))
        self.assertEqual(stopped.exception.kind, 'invalid-command')
        self.world.fault('sts', 'GetCallerIdentity', botocore.exceptions.NoCredentialsError())
        with self.assertRaises(PhaseStopped) as stopped:
            self.read(Reading('y', 'I-00', 'sts', 'GetCallerIdentity', {}))
        self.assertEqual(stopped.exception.kind, 'credentials-or-configuration')
        self.world.fault('iam', 'GetRole', Answer('ExpiredToken', 400))
        with self.assertRaises(PhaseStopped):
            self.read(Reading('z', 'I-04', 'iam', 'GetRole', {'RoleName': 'r'}))

    def test_pagination_with_several_pages_is_merged(self):
        self.world.page_size = 1
        read = self.read(Reading('x', 'I-04-list', 'iam', 'ListRoles', {}, paginate='paginator'))
        self.assertEqual(read.outcome, OK)
        self.assertEqual(read.pages, 2)
        self.assertEqual(len(read.data['Roles']), 2)
        self.assertEqual(read.region, 'aws-global')
        self.world.page_size = 2
        read = self.read(Reading('y', 'I-09', 'cloudtrail', 'ListEventDataStores', {}, paginate='token'))
        self.assertEqual((read.pages, len(read.data['EventDataStores'])), (2, 3))
        read = self.read(Reading('z', 'R-02', 'ecr', 'DescribeRepositories', {'registryId': ACCOUNT}, paginate='paginator'))
        self.assertEqual(len(read.data['repositories']), 26)
        self.assertEqual(read.pages, 13)

    def test_the_projection_keeps_only_keys_and_versions(self):
        read = self.read(Reading('x', 'R-04', 's3', 'ListObjectVersions', {'Bucket': self.world_state_bucket(),
                                 'ExpectedBucketOwner': ACCOUNT}, paginate='paginator', project=_keys_and_versions))
        self.assertEqual(set(read.data), {'Versions', 'DeleteMarkers'})
        self.assertEqual(set(read.data['Versions'][0]), {'Key', 'IsLatest'})
        self.assertNotIn('VersionId', str(read.sanitized))

    def world_state_bucket(self):
        from tools.aws_dev_inventory import STATE_BUCKET
        return STATE_BUCKET

    def test_the_evidence_of_a_read_has_its_hash_and_no_raw_response(self):
        read = self.read(Reading('x', 'I-04-operator', 'iam', 'GetRole', {'RoleName': OPERATOR_ROLE}))
        evidence = read.evidence()
        self.assertRegex(evidence['sha256'], r'^[0-9a-f]{64}$')
        self.assertNotIn('data', evidence)
        self.assertNotIn('AROA', str(read.sanitized))
        self.assertNotIn(ACCOUNT, str(read.sanitized))


if __name__ == '__main__':
    unittest.main()
