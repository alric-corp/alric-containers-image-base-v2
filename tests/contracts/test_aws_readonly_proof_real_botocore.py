"""The guard of the Prova A (#207) on the real botocore, without network (reviews of PR #248, P3-3).

``pipeline/scripts/aws_readonly_proof.py`` installs a ``before-call`` guard on every client of the process. The
stand-in tests of ``test_aws_readonly_proof_workflow.py`` cannot see a guard that is installed but not attached to
the clients that boto3 really builds. These tests use the botocore of the job (the pinned ``aws`` extra, which the
CI installs) and nothing else: every call that the guard refuses never builds a request, and every call that it
lets through is sent to a closed local port (127.0.0.1:9, nothing listens) and ends in a connection error, so no
request leaves the machine.

They hold, on the real SDK: a write of every service is refused before the wire; a read outside the closed list is
refused; ListObjectVersions only under v2/DEV/, also through the paginator; a waiter and a resource do not escape;
the guard is registered once per client; the clients that ``boto3_clients`` builds from a profile, and the ones
that ``main`` builds, carry it; a read of the list is not refused by the guard; ``install`` fails closed.

What they do not cover: the real answers of S3 and of the role, and the hosted run. Not skipped: a Python without
botocore fails here, as it would fail the hosted job.
"""
import importlib.util
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

import boto3
import botocore.exceptions
import botocore.session

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / 'pipeline' / 'scripts' / 'aws_readonly_proof.py'
_SPEC = importlib.util.spec_from_file_location('aws_readonly_proof_real', SCRIPT)
PROOF = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(PROOF)

ACCOUNT = '123456789012'
ROLE = 'fake-pipeline-role'
BUCKET = 'fake-records-bucket-dev'
ENDPOINT = 'http://127.0.0.1:9'
ENVIRON = {'FACTORY_V2_DEV_ACCOUNT': ACCOUNT, 'FACTORY_V2_DEV_OPERATOR_ROLE_ARN': f'arn:aws:iam::{ACCOUNT}:role/{ROLE}',
           'FACTORY_V2_DEV_RECORDS_BUCKET': BUCKET}
SERVICES = ('s3', 'sts', 'cloudtrail', 'config', 'ecr')


class RealBotocoreTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        config = Path(self.directory.name) / 'config'
        config.write_text('[profile p]\naws_access_key_id = FAKEKEYFORTEST\naws_secret_access_key = fake\nregion = us-east-1\n',
                          encoding='utf-8')
        patcher = mock.patch.dict(os.environ, {
            'AWS_CONFIG_FILE': str(config), 'AWS_SHARED_CREDENTIALS_FILE': str(Path(self.directory.name) / 'none'),
            'AWS_EC2_METADATA_DISABLED': 'true', 'AWS_MAX_ATTEMPTS': '1', 'AWS_ENDPOINT_URL': ENDPOINT,
            'AWS_ACCESS_KEY_ID': 'FAKEKEYFORTEST', 'AWS_SECRET_ACCESS_KEY': 'fake', 'AWS_DEFAULT_REGION': 'us-east-1'})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.original = botocore.session.Session.create_client
        self.addCleanup(setattr, botocore.session.Session, 'create_client', self.original)
        self.guard = PROOF.Guard()
        PROOF.install(self.guard)

    def client(self, service):
        return boto3.session.Session(region_name='us-east-1').client(service)

    def test_a_write_of_every_service_is_refused_before_the_wire(self):
        s3, sts, trail, config, ecr = (self.client(name) for name in SERVICES)
        calls = [lambda: s3.put_object(Bucket='b', Key='k', Body=b''), lambda: s3.delete_object(Bucket='b', Key='k'),
                 lambda: s3.put_bucket_versioning(Bucket='b', VersioningConfiguration={'Status': 'Suspended'}),
                 lambda: s3.put_bucket_policy(Bucket='b', Policy='{}'), lambda: s3.delete_bucket_policy(Bucket='b'),
                 lambda: s3.put_bucket_lifecycle_configuration(Bucket='b', LifecycleConfiguration={'Rules': []}),
                 lambda: s3.delete_bucket(Bucket='b'), lambda: s3.create_bucket(Bucket='b'),
                 lambda: ecr.put_image(repositoryName='rr', imageManifest='{}'),
                 lambda: ecr.batch_delete_image(repositoryName='rr', imageIds=[{'imageTag': 'tt'}]),
                 lambda: trail.stop_logging(Name='trail'),
                 lambda: config.put_configuration_recorder(ConfigurationRecorder={'name': 'n', 'roleARN': 'r'}),
                 lambda: sts.assume_role(RoleArn=f'arn:aws:iam::{ACCOUNT}:role/x', RoleSessionName='ss')]
        for call in calls:
            # Not refused would end in a connection error to the closed port, which is not a WriteRefused.
            with self.assertRaises(PROOF.WriteRefused):
                call()
        self.assertEqual(len(self.guard.refused), len(calls))
        self.assertEqual(self.guard.seen, [])

    def test_a_read_outside_the_closed_list_is_refused_too(self):
        s3 = self.client('s3')
        for call in (lambda: s3.get_object(Bucket='b', Key='k'), lambda: s3.list_objects_v2(Bucket='b'),
                     lambda: s3.get_bucket_lifecycle(Bucket='b'), lambda: s3.list_buckets(), lambda: s3.get_bucket_acl(Bucket='b')):
            with self.assertRaises(PROOF.WriteRefused):
                call()
        self.assertEqual(self.guard.seen, [])

    def test_list_object_versions_only_under_the_prefix_of_dev_also_through_the_paginator(self):
        s3 = self.client('s3')
        for kwargs in ({}, {'Prefix': ''}, {'Prefix': 'v2/HOM/'}, {'Prefix': 'v2/DEV'}, {'Prefix': 'v2/DEV/x'}):
            with self.assertRaises(PROOF.WriteRefused, msg=str(kwargs)):
                s3.list_object_versions(Bucket='b', **kwargs)
            with self.assertRaises(PROOF.WriteRefused, msg='paginator ' + str(kwargs)):
                list(s3.get_paginator('list_object_versions').paginate(Bucket='b', **kwargs))
        self.assertEqual(self.guard.seen, [])
        with self.assertRaises(botocore.exceptions.EndpointConnectionError):
            s3.list_object_versions(Bucket='b', Prefix='v2/DEV/')
        self.assertEqual(self.guard.seen, [('s3', 'ListObjectVersions')])

    def test_a_waiter_and_a_resource_call_do_not_escape(self):
        s3 = self.client('s3')
        with self.assertRaises(PROOF.WriteRefused):
            s3.get_waiter('object_exists').wait(Bucket='b', Key='k', WaiterConfig={'MaxAttempts': 1, 'Delay': 0})
        resource = boto3.session.Session(region_name='us-east-1').resource('s3')
        with self.assertRaises(PROOF.WriteRefused):
            resource.Object('b', 'k').put(Body=b'x')
        self.assertEqual(self.guard.seen, [])

    def test_the_guard_is_registered_exactly_once_on_the_client_and_before_the_signing_of_the_request(self):
        for service, operation in (('s3', 'PutObject'), ('sts', 'AssumeRole'), ('ecr', 'PutImage'), ('cloudtrail', 'StopLogging'),
                                   ('config', 'PutConfigurationRecorder')):
            client = self.client(service)
            handlers = client.meta.events._emitter._handlers.prefix_search(f'before-call.{service}.{operation}')
            names = [getattr(handler, '__qualname__', '') for handler in handlers]
            self.assertEqual(names.count('Guard.check'), 1, (service, names))
            # nothing that does I/O runs before it: only what botocore itself registers first (no network, no signing)
            self.assertLessEqual(names.index('Guard.check'), 2, (service, names))

    def test_the_clients_that_boto3_clients_builds_from_a_profile_all_carry_the_guard(self):
        clients = PROOF.boto3_clients('p')
        self.assertEqual(sorted(clients), sorted(SERVICES))
        writes = {'s3': lambda c: c.put_object(Bucket='b', Key='k', Body=b''), 'sts': lambda c: c.assume_role(
            RoleArn=f'arn:aws:iam::{ACCOUNT}:role/x', RoleSessionName='ss'), 'cloudtrail': lambda c: c.stop_logging(Name='trail'),
            'config': lambda c: c.delete_configuration_recorder(ConfigurationRecorderName='nn'),
            'ecr': lambda c: c.delete_repository(repositoryName='rr')}
        for name, write in writes.items():
            with self.assertRaises(PROOF.WriteRefused, msg=name):
                write(clients[name])
        self.assertEqual(len(self.guard.refused), len(SERVICES))

    def test_a_read_of_the_list_is_not_refused_by_the_guard(self):
        clients = PROOF.boto3_clients('p')
        reads = [('s3', 'HeadBucket', lambda: clients['s3'].head_bucket(Bucket='b')),
                 ('s3', 'GetBucketVersioning', lambda: clients['s3'].get_bucket_versioning(Bucket='b')),
                 ('s3', 'GetBucketLifecycleConfiguration', lambda: clients['s3'].get_bucket_lifecycle_configuration(Bucket='b')),
                 ('s3', 'GetBucketPolicy', lambda: clients['s3'].get_bucket_policy(Bucket='b')),
                 ('sts', 'GetCallerIdentity', lambda: clients['sts'].get_caller_identity()),
                 ('cloudtrail', 'LookupEvents', lambda: clients['cloudtrail'].lookup_events()),
                 ('config', 'DescribeConfigurationRecorders', lambda: clients['config'].describe_configuration_recorders()),
                 ('ecr', 'DescribeRepositories', lambda: clients['ecr'].describe_repositories())]
        for service, operation, read in reads:
            with self.assertRaises(botocore.exceptions.EndpointConnectionError, msg=operation):
                read()
        self.assertEqual(self.guard.seen, [(service, operation) for service, operation, _ in reads])
        self.assertEqual(self.guard.refused, [])

    def test_main_builds_its_clients_after_the_guard_and_reads_only_the_identity_when_it_is_unreachable(self):
        out = Path(self.directory.name) / 'out'
        # Without the guard of setUp: the one that main installs must be the one on the clients it builds (botocore
        # keeps the first handler registered under a unique id, so two guards would hide which one is attached).
        botocore.session.Session.create_client = self.original
        guard = PROOF.Guard()
        printed = io.StringIO()
        with redirect_stdout(printed):
            rc = PROOF.main(['--out', str(out), '--profile', 'p', '--proof-start', '2026-10-24T00:00:00Z',
                             '--window-start', '2026-11-19T14:00:00Z', '--window-end', '2026-11-19T14:20:00Z'],
                            environ=ENVIRON, guard=guard)
        report = json.loads((out / 'report.json').read_text(encoding='utf-8'))
        self.assertEqual(rc, 1)
        self.assertFalse(report['identity_matched'])
        self.assertEqual(guard.seen, [('sts', 'GetCallerIdentity')])
        self.assertEqual(guard.refused, [])
        # the identity could not be read (connection refused): a transient error, which authorizes nothing
        self.assertEqual((report['lifecycle_read']['verdict'], report['lifecycle_read']['reason'], report['lifecycle_read']['authorizes']),
                         ('TRANSIENT_ERROR', 'NETWORK_OR_TIMEOUT', 'INCONCLUSIVE'))
        text = json.dumps(report) + (out / 'summary.md').read_text(encoding='utf-8') + printed.getvalue()
        for literal in (ACCOUNT, ROLE, BUCKET, 'arn:aws', '127.0.0.1'):
            self.assertNotIn(literal, text)

    def test_install_fails_closed_without_create_client(self):
        botocore.session.Session.create_client = None
        with self.assertRaises(RuntimeError):
            PROOF.install(PROOF.Guard())
        out = Path(self.directory.name) / 'out2'
        with redirect_stdout(io.StringIO()):
            rc = PROOF.main(['--out', str(out), '--profile', 'p', '--proof-start', '2026-10-24T00:00:00Z',
                             '--window-start', '2026-11-19T14:00:00Z', '--window-end', '2026-11-19T14:20:00Z'], environ=ENVIRON)
        self.assertEqual(rc, 1)
        self.assertFalse(out.exists())


if __name__ == '__main__':
    unittest.main()
