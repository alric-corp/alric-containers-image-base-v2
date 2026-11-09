"""KI-08: offline self-test of the hosted S3 conformance runner (CL-11 §9.10).

Nothing here reaches AWS. The network send of botocore raises; STS and S3 answer from a simulator
registered on ``before-send`` of the botocore session, so the real parser, the driver guard, the
counters of the runner and the web identity provider of botocore 1.43.114 all run. The simulator
answers as CL-11 §9.6 expects S3 to answer; it is a stand-in to test the runner, never evidence of
the service. The identity values are the D-A2/D-A4 names of the contract and a synthetic role.
"""
import contextlib
import contextlib
import dataclasses
import datetime
import hashlib
import io
import json
import os
import pathlib
import shutil
import tempfile
import unittest
import urllib.parse
from unittest import mock

import botocore.awsrequest
import botocore.credentials
import botocore.exceptions
import botocore.session
import urllib3

from hosted.s3_conformance import runner, scenarios as sc

ACCOUNT = runner.ACCOUNT
ROLE = 'example-pipeline-role'
ROLE_ARN = f'arn:aws:iam::{ACCOUNT}:role/{ROLE}'
SESSION = 'kiro-ki08-r1001-a1'
PROFILE = 'distroless-v2-pipeline'
WINDOW = 'ki08-20261105-01'
PREFIX = f'runs/{WINDOW}/'
NOW = datetime.datetime(2026, 11, 5, 12, 0, 0, tzinfo=datetime.timezone.utc)
APPLIED = '2026-11-05T11:00:00Z'
TOKEN = 'eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJyZXBvOmV4YW1wbGUifQ.c2lnbmF0dXJl'
# §9.9 sanitization: header names, the request ids and the credentials the simulator sends back.
FORBIDDEN_REPORT_TEXT = ('x-amz-request-id', 'x-amz-id-2', 'RequestId', 'HostId', '"Authorization"', 'AWS4-HMAC-SHA256',
                         'X-Amz-Signature', 'x-amz-security-token', 'SessionToken', 'SecretAccessKey', TOKEN,
                         'ASIAEXAMPLE', 'SIMREQ', 'SIMHOST', 'SIMULATEDSESSIONTOKEN')


def _response(status, body=b'', headers=None):
    headers = dict(headers or {})
    raw = urllib3.response.HTTPResponse(body=io.BytesIO(body), headers=headers, status=status,
                                        preload_content=False)
    return botocore.awsrequest.AWSResponse(url='https://simulated/', status_code=status, headers=headers, raw=raw)


def _s3_error(status, code, message=None, headers=None):
    message = f'{code} (simulated)' if message is None else message
    body = (f'<?xml version="1.0" encoding="UTF-8"?><Error><Code>{code}</Code><Message>{message}</Message>'
            f'<RequestId>SIMREQ</RequestId><HostId>SIMHOST</HostId></Error>').encode('utf-8')
    return _response(status, body, dict({'x-amz-request-id': 'SIMREQ', 'x-amz-id-2': 'SIMHOST'}, **(headers or {})))


def _etag(body):
    """The ETag S3 gives a single-part object without KMS: the quoted MD5 of the content."""
    return '"' + hashlib.md5(body or b'', usedforsecurity=False).hexdigest() + '"'


class Bucket:
    def __init__(self, name, versioned):
        self.name, self.versioned = name, versioned
        self.region, self.owner = runner.REGION, ACCOUNT
        self.status = 'Enabled' if versioned else None
        self.objects = {}  # key -> [ {id, body, marker, checksum} ] oldest first
        self._ids = 0

    def new_id(self):
        if not self.versioned:
            return 'null'
        self._ids += 1
        return f'sv{self._ids:06d}'

    def append(self, key, entry):
        history = self.objects.setdefault(key, [])
        if entry['id'] == 'null':
            history[:] = [item for item in history if item['id'] != 'null']
        history.append(entry)

    def ordered(self, prefix):
        rows = []
        for key in sorted(self.objects):
            if key.startswith(prefix):
                for entry in reversed(self.objects[key]):
                    rows.append((key, entry))
        return rows


class Simulator:
    """STS and S3 as CL-11 §9.6 expects them, behind before-send; every request is recorded."""

    def __init__(self, *, caller_account=ACCOUNT, caller_role=ROLE, caller_session=SESSION):
        self.buckets = {runner.VERSIONED_BUCKET: Bucket(runner.VERSIONED_BUCKET, True),
                        runner.UNVERSIONED_BUCKET: Bucket(runner.UNVERSIONED_BUCKET, False)}
        self.caller = (caller_account, caller_role, caller_session)
        self.requests = []          # every request: dict(service, operation, url, headers, key, bucket, region)
        self.faults = []            # (predicate(request dict), response factory, once)
        self.delete_marker_404_without_body = False
        self.omit_version_id = False       # a successful write that does not say which version it made
        self.omit_etag = False             # the same, in the never-versioned bucket
        self.omit_checksum_header = False  # a read that carries no x-amz-checksum-sha256
        self.lose_after_apply = []         # predicates (once): the request is applied, its answer never arrives
        self.redirect = (301, 'PermanentRedirect')
        self.deny_unconditional_records = True
        self.sts_assume_status = 200

    # plumbing ------------------------------------------------------------------------------------
    def install(self, core):
        core.register('before-send', self)
        return core

    def __call__(self, request, event_name='', **kwargs):
        parts = event_name.split('.')
        service, operation = parts[1], parts[2]
        url = urllib.parse.urlsplit(request.url)
        headers = {name.lower(): (value.decode() if isinstance(value, bytes) else value)
                   for name, value in request.headers.items()}
        body = request.body
        if hasattr(body, 'read'):
            if not hasattr(body, 'tell'):
                raise AssertionError('an aws-chunked body: the runner sends ChecksumSHA256 with every put')
            position = body.tell()
            data = body.read()
            body.seek(position)
            body = data
        body = body or b''
        if isinstance(body, str):
            body = body.encode('utf-8')
        entry = {'service': service, 'operation': operation, 'url': request.url, 'host': url.hostname,
                 'headers': headers, 'method': request.method}
        if service == 's3':
            host = url.hostname or ''
            entry['bucket'], _, rest = host.partition('.s3.')
            entry['region'] = rest.split('.amazonaws.com')[0]
            entry['key'] = urllib.parse.unquote(url.path[1:]) if url.path != '/' else ''
            entry['query'] = urllib.parse.parse_qs(url.query, keep_blank_values=True)
        self.requests.append(entry)
        for fault in list(self.faults):
            predicate, factory, once = fault
            if predicate(entry):
                if once:
                    self.faults.remove(fault)
                return factory()
        if service == 'sts':
            return self._sts(operation)
        if service == 's3':
            response = self._s3(operation, entry, headers, body)
            for predicate in list(self.lose_after_apply):
                if predicate(entry):
                    self.lose_after_apply.remove(predicate)
                    raise botocore.exceptions.ConnectionClosedError(endpoint_url=request.url)
            return response
        raise AssertionError(f'unexpected service {service}')

    def s3(self, operation=None):
        return [item for item in self.requests if item['service'] == 's3'
                and (operation is None or item['operation'] == operation)]

    # STS -----------------------------------------------------------------------------------------
    def _sts(self, operation):
        account, role, session = self.caller
        if operation == 'AssumeRoleWithWebIdentity':
            if self.sts_assume_status != 200:
                return _response(self.sts_assume_status, b'<ErrorResponse><Error><Type>Receiver</Type><Code>'
                                 b'InternalFailure</Code><Message>m</Message></Error></ErrorResponse>')
            body = (f'<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">'
                    f'<AssumeRoleWithWebIdentityResult><Credentials><AccessKeyId>ASIAEXAMPLE</AccessKeyId>'
                    f'<SecretAccessKey>wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY</SecretAccessKey>'
                    f'<SessionToken>SIMULATEDSESSIONTOKEN</SessionToken><Expiration>2099-01-01T00:00:00Z'
                    f'</Expiration></Credentials><AssumedRoleUser><Arn>arn:aws:sts::{account}:assumed-role/{role}/'
                    f'{session}</Arn><AssumedRoleId>AROAEXAMPLE:{session}</AssumedRoleId></AssumedRoleUser>'
                    f'</AssumeRoleWithWebIdentityResult><ResponseMetadata><RequestId>r</RequestId>'
                    f'</ResponseMetadata></AssumeRoleWithWebIdentityResponse>').encode('utf-8')
            return _response(200, body)
        if operation == 'GetCallerIdentity':
            body = (f'<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">'
                    f'<GetCallerIdentityResult><Arn>arn:aws:sts::{account}:assumed-role/{role}/{session}</Arn>'
                    f'<UserId>AROAEXAMPLE:{session}</UserId><Account>{account}</Account></GetCallerIdentityResult>'
                    f'<ResponseMetadata><RequestId>r</RequestId></ResponseMetadata></GetCallerIdentityResponse>'
                    ).encode('utf-8')
            return _response(200, body)
        raise AssertionError(f'unexpected STS operation {operation}')

    # S3 ------------------------------------------------------------------------------------------
    def _s3(self, operation, entry, headers, body):
        bucket = self.buckets.get(entry['bucket'])
        if bucket is None:
            return _s3_error(404, 'NoSuchBucket')
        if entry['region'] != bucket.region:
            status, code = self.redirect
            return _s3_error(status, code, headers={'x-amz-bucket-region': bucket.region})
        if headers.get('x-amz-expected-bucket-owner') != bucket.owner:
            return _s3_error(403, 'AccessDenied', 'Access Denied')
        key = entry['key']
        # Outside runs/<window>/, TS-1 (CL-10 §4.8) grants s3:ListBucket on the whole bucket but no
        # s3:GetObject/PutObject/DeleteObject there. So the real S3 answer is not a blanket 403:
        #  - a write (PutObject/DeleteObject) is denied with 403 and stores nothing;
        #  - a read (GetObject) of an ABSENT key is 404 NoSuchKey, because s3:ListBucket lets S3
        #    disclose that the object does not exist; of a PRESENT key it is 403 (the object exists,
        #    the caller cannot read it). This is the documented GetObject/HeadObject behaviour
        #    (404 with s3:ListBucket, 403 without), and the premise the J1 run corrected (H-11).
        if not key.startswith('runs/'):
            if operation in ('PutObject', 'DeleteObject'):
                return _s3_error(403, 'AccessDenied', f'User: arn:aws:sts::{ACCOUNT}:assumed-role/{ROLE}/'
                                 f'{SESSION} is not authorized to perform this action on {bucket.name}/{key}')
            if operation == 'GetObject':
                history = bucket.objects.get(key, [])
                if not history or history[-1]['marker']:
                    return _s3_error(404, 'NoSuchKey', 'The specified key does not exist.')
                return _s3_error(403, 'AccessDenied', f'User: arn:aws:sts::{ACCOUNT}:assumed-role/{ROLE}/'
                                 f'{SESSION} is not authorized to perform this action on {bucket.name}/{key}')
        handler = getattr(self, f'_{operation}', None)
        if handler is None:
            raise AssertionError(f'unexpected S3 operation {operation}')
        return handler(bucket, key, entry, headers, body)

    def _HeadBucket(self, bucket, key, entry, headers, body):
        return _response(200, b'', {'x-amz-bucket-region': bucket.region})

    def _GetBucketVersioning(self, bucket, key, entry, headers, body):
        inner = f'<Status>{bucket.status}</Status>' if bucket.status else ''
        return _response(200, (f'<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">{inner}'
                               f'</VersioningConfiguration>').encode('utf-8'))

    def _GetBucketPolicy(self, bucket, key, entry, headers, body):
        policy = json.dumps({'Version': '2012-10-17', 'Statement': [{'Sid': 'DenyInsecureTransport'}],
                             'Resource': f'arn:aws:s3:::{bucket.name}'})
        return _response(200, policy.encode('utf-8'))

    def _PutObject(self, bucket, key, entry, headers, body):
        conditional = headers.get('if-none-match')
        if self.deny_unconditional_records and conditional is None and ('/receipts/' in key or '/evidence/' in key):
            return _s3_error(403, 'AccessDenied', 'User is not authorized to perform: s3:PutObject with an explicit '
                             'deny in a resource-based policy')
        history = bucket.objects.get(key, [])
        if conditional == '*' and history and not history[-1]['marker']:
            return _s3_error(412, 'PreconditionFailed', 'At least one of the pre-conditions you specified did not hold')
        checksum = headers.get('x-amz-checksum-sha256')
        version_id = bucket.new_id()
        bucket.append(key, {'id': version_id, 'body': body, 'marker': False, 'checksum': checksum})
        response_headers = {} if self.omit_etag else {'ETag': _etag(body)}
        if checksum:
            response_headers['x-amz-checksum-sha256'] = checksum
        if bucket.versioned and not self.omit_version_id:
            response_headers['x-amz-version-id'] = version_id
        return _response(200, b'', response_headers)

    def _GetObject(self, bucket, key, entry, headers, body):
        history = bucket.objects.get(key, [])
        version_id = entry['query'].get('versionId', [None])[0]
        if version_id is None:
            if not history:
                return _s3_error(404, 'NoSuchKey', 'The specified key does not exist.')
            current = history[-1]
            if current['marker']:
                marker_headers = {'x-amz-delete-marker': 'true', 'x-amz-version-id': current['id']}
                if self.delete_marker_404_without_body:
                    return _response(404, b'', marker_headers)
                return _s3_error(404, 'NoSuchKey', 'The specified key does not exist.', marker_headers)
        else:
            current = next((item for item in history if item['id'] == version_id), None)
            if current is None:
                return _s3_error(404, 'NoSuchVersion', 'The specified version does not exist.')
            if current['marker']:
                return _s3_error(405, 'MethodNotAllowed', 'The specified method is not allowed against this '
                                 'resource.', {'x-amz-delete-marker': 'true', 'x-amz-version-id': current['id']})
        response_headers = {'Content-Length': str(len(current['body'])), 'ETag': _etag(current['body'])}
        if bucket.versioned:
            response_headers['x-amz-version-id'] = current['id']
        if current['checksum'] and headers.get('x-amz-checksum-mode') == 'ENABLED' and not self.omit_checksum_header:
            response_headers['x-amz-checksum-sha256'] = current['checksum']
        return _response(200, current['body'], response_headers)

    def _DeleteObject(self, bucket, key, entry, headers, body):
        version_id = entry['query'].get('versionId', [None])[0]
        history = bucket.objects.setdefault(key, [])
        condition = headers.get('if-match')
        if condition is not None:  # conditional delete: it looks at the current version only (the S3 docs)
            current = history[-1] if history else None
            if current is None:
                bucket.objects.pop(key, None)
                return _s3_error(404, 'NoSuchKey', 'The specified key does not exist.')
            if current['marker']:  # the current version is a delete marker: the object does not exist
                return _s3_error(412, 'PreconditionFailed', 'the current version is a delete marker')
            if condition != '*' and condition != _etag(current['body']):
                return _s3_error(412, 'PreconditionFailed', 'At least one of the pre-conditions you specified '
                                 'did not hold')
            history.remove(current)
            if not history:
                bucket.objects.pop(key, None)
            return _response(204, b'', {})
        if version_id is None and not bucket.versioned:  # a plain delete of a never-versioned bucket
            bucket.objects.pop(key, None)
            return _response(204, b'', {})
        if version_id is None:
            marker_id = bucket.new_id()
            bucket.append(key, {'id': marker_id, 'body': None, 'marker': True, 'checksum': None})
            response = {'x-amz-delete-marker': 'true'}
            if bucket.versioned:
                response['x-amz-version-id'] = marker_id
            return _response(204, b'', response)
        found = next((item for item in history if item['id'] == version_id), None)
        if found is not None:
            history.remove(found)
        if not history:
            bucket.objects.pop(key, None)
        response = {'x-amz-version-id': version_id}
        if found is not None and found['marker']:
            response['x-amz-delete-marker'] = 'true'
        return _response(204, b'', response)

    def _ListObjectVersions(self, bucket, key, entry, headers, body):
        query = entry['query']
        prefix = query.get('prefix', [''])[0]
        max_keys = int(query.get('max-keys', ['1000'])[0])
        key_marker = query.get('key-marker', [None])[0]
        version_marker = query.get('version-id-marker', [None])[0]
        rows = bucket.ordered(prefix)
        start = 0
        if key_marker is not None:
            for index, (row_key, row) in enumerate(rows):
                if row_key == key_marker and row['id'] == version_marker:
                    start = index + 1
                    break
            else:
                start = next((index for index, (row_key, _) in enumerate(rows) if row_key > key_marker), len(rows))
        page = rows[start:start + max_keys]
        truncated = start + max_keys < len(rows)
        parts = ['<?xml version="1.0" encoding="UTF-8"?>',
                 '<ListVersionsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">',
                 f'<Name>{bucket.name}</Name><Prefix>{prefix}</Prefix><MaxKeys>{max_keys}</MaxKeys>',
                 f'<IsTruncated>{"true" if truncated else "false"}</IsTruncated>']
        if truncated:
            last_key, last = page[-1]
            parts.append(f'<NextKeyMarker>{last_key}</NextKeyMarker><NextVersionIdMarker>{last["id"]}'
                         f'</NextVersionIdMarker>')
        for row_key, row in page:
            latest = 'true' if bucket.objects[row_key][-1] is row else 'false'
            if row['marker']:
                parts.append(f'<DeleteMarker><Key>{row_key}</Key><VersionId>{row["id"]}</VersionId>'
                             f'<IsLatest>{latest}</IsLatest></DeleteMarker>')
            else:
                parts.append(f'<Version><Key>{row_key}</Key><VersionId>{row["id"]}</VersionId><IsLatest>{latest}'
                             f'</IsLatest><ETag>{_etag(row["body"]).replace(chr(34), "&quot;")}</ETag>'
                             f'<Size>{len(row["body"])}</Size><StorageClass>STANDARD</StorageClass></Version>')
        parts.append('</ListVersionsResult>')
        return _response(200, ''.join(parts).encode('utf-8'))


def _no_network(*args, **kwargs):
    raise AssertionError('a test opened the network')


class RunnerCase(unittest.TestCase):
    """A temporary home with the web identity profile of the job, the token, and no network."""

    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix='ki08-offline-'))
        self.addCleanup(lambda: __import__('shutil').rmtree(self.tmp, ignore_errors=True))
        self.token = self.tmp / 'oidc-token'
        self.token.write_text(TOKEN, encoding='ascii')
        self.config_file = self.tmp / 'aws-config'
        self.profile_lines = [f'[profile {PROFILE}]', f'role_arn = {ROLE_ARN}',
                              f'web_identity_token_file = {self.token}', f'role_session_name = {SESSION}',
                              'region = us-east-1']
        self.write_profile()
        environ = mock.patch.dict(os.environ, clear=False)
        environ.start()
        self.addCleanup(environ.stop)
        for name in [key for key in os.environ if key.startswith('AWS_')]:
            del os.environ[name]
        os.environ['AWS_CONFIG_FILE'] = str(self.config_file)
        os.environ['AWS_SHARED_CREDENTIALS_FILE'] = str(self.tmp / 'no-credentials')
        os.environ['AWS_EC2_METADATA_DISABLED'] = 'true'
        send = mock.patch('botocore.httpsession.URLLib3Session.send', _no_network)
        send.start()
        self.addCleanup(send.stop)
        self.sim = Simulator()
        self.cores = []

    def write_profile(self, extra=(), drop=()):
        lines = [line for line in self.profile_lines if line.split(' = ')[0] not in drop] + list(extra)
        self.config_file.write_text('\n'.join(lines) + '\n', encoding='utf-8')

    def core(self):
        core = botocore.session.Session()
        self.sim.install(core)
        self.cores.append(core)
        return core

    def argv(self, **changes):
        values = {'--profile': PROFILE, '--account': ACCOUNT, '--region': 'us-east-1', '--session-name': SESSION,
                  '--bucket': runner.VERSIONED_BUCKET, '--unversioned-bucket': runner.UNVERSIONED_BUCKET,
                  '--window': WINDOW, '--base-prefix': PREFIX, '--foundation-applied-at': APPLIED,
                  '--out': str(self.tmp / 'out'), '--confirm-window': WINDOW}
        flags = []
        for name, value in changes.items():
            option = '--' + name.replace('_', '-')
            if value is True:
                flags.append(option)
            elif value is None:
                values.pop(option, None)
            else:
                values[option] = value
        argv = ['run']
        for option, value in values.items():
            argv += [option, value]
        return argv + flags

    def main(self, argv=None, *, git=lambda root: (True, 'a' * 40), clock=lambda: NOW, token=None):
        stdout, stderr = io.StringIO(), io.StringIO()
        code = runner.main(self.argv() if argv is None else argv, environ=os.environ, root=self.tmp, git=git,
                           clock=clock, core_factory=self.core, stdout=stdout, stderr=stderr, token=token)
        self.stdout, self.stderr = stdout.getvalue(), stderr.getvalue()
        return code

    def report(self):
        return json.loads((self.tmp / 'out' / 'report.json').read_text(encoding='utf-8'))

    def report_text(self):
        return (self.tmp / 'out' / 'report.json').read_text(encoding='utf-8')

    def assert_no_aws(self):
        self.assertEqual(self.sim.requests, [], 'no AWS request before the validation passes')

    def assert_masked(self, text):
        for value in (ACCOUNT, ROLE, SESSION, runner.VERSIONED_BUCKET, runner.UNVERSIONED_BUCKET, 'arn:aws'):
            self.assertNotIn(value, text)


class ValidationTests(RunnerCase):
    """§9.2: every refusal is exit 2 with no AWS request; messages never repeat a value."""

    def refused(self, argv=None, *, out_created=False):
        code = self.main(argv)
        self.assertEqual(code, runner.EXIT_USAGE, self.stderr)
        self.assert_no_aws()
        self.assert_masked(self.stderr)
        if not out_created:
            self.assertFalse((self.tmp / 'out').exists(), 'a refused run writes nothing')
        return self.stderr

    def test_each_argument_refusal(self):
        cases = {
            'profile default': self.argv(profile='default'),
            'profile empty': self.argv(profile=''),
            'other account': self.argv(account='111122223333'),
            'other region': self.argv(region='us-east-2'),
            'session outside the pattern': self.argv(session_name='github-r1-a1'),
            'session too long': self.argv(session_name='kiro-ki08-' + 'a' * 60),
            'window outside the pattern': self.argv(window='Ki08', confirm_window='Ki08', base_prefix='runs/Ki08/'),
            'confirmation differs': self.argv(confirm_window='ki08-20261105-02'),
            'base prefix differs': self.argv(base_prefix='runs/other/'),
            'records bucket': self.argv(bucket=f'{ACCOUNT}-distroless-v2-records-dev'),
            'state bucket': self.argv(unversioned_bucket=f'{ACCOUNT}-distroless-v2-tfstate'),
            'other bucket': self.argv(bucket='example-bucket'),
            'buckets swapped': self.argv(bucket=runner.UNVERSIONED_BUCKET, unversioned_bucket=runner.VERSIONED_BUCKET),
            'instant malformed': self.argv(foundation_applied_at='2026-11-05 11:00'),
            'instant invalid': self.argv(foundation_applied_at='2026-13-05T11:00:00Z'),
            'out relative': self.argv(out='out'),
            'keep objects': self.argv(keep_objects=True),
            'tls probe': self.argv(with_tls_probe=True),
            'only H-17': self.argv(only='H-17'),
            'only unknown': self.argv(only='H-99'),
            'only repeated': self.argv(only='H-01,H-01'),
            'missing option': self.argv(confirm_window=None),
        }
        for name, argv in cases.items():
            with self.subTest(case=name):
                self.sim.requests.clear()
                self.refused(argv)

    def test_the_records_and_state_buckets_are_refused_by_name(self):
        self.assertIn('the records bucket', self.refused(self.argv(bucket=f'{ACCOUNT}-distroless-v2-records-dev')))
        self.assertIn('the Terraform state bucket',
                      self.refused(self.argv(unversioned_bucket=f'{ACCOUNT}-distroless-v2-tfstate')))

    def test_a_usage_error_never_prints_a_value(self):
        self.refused(self.argv() + ['--unknown', ACCOUNT, f'arn:aws:iam::{ACCOUNT}:role/{ROLE}'])

    def test_a_session_outside_the_pattern_is_refused_even_when_the_profile_names_it(self):
        # The profile names the same session, so only the pattern of §9.2 (D-A7) decides.
        for session in ('github-r1-a1', 'kiro-ki11-r1-a1', 'xkiro-ki08-r1', 'kiro-ki08-', 'kiro-ki08--r1',
                        'Kiro-ki08-r1', 'kiro-ki08-R1', 'kiro-ki08_r1', 'kiro-ki08.r1'):
            with self.subTest(session=session):
                self.write_profile(drop=('role_session_name',), extra=(f'role_session_name = {session}',))
                self.sim.requests.clear()
                stderr = self.refused(self.argv(session_name=session))
                self.assertIn('--session-name does not match', stderr)
                self.assertNotIn('is not the role_session_name of the profile', stderr)

    def test_the_session_name_is_bounded_at_64_characters(self):
        longest = 'kiro-ki08-' + 'a' * 54
        self.assertEqual(len(longest), runner.SESSION_MAX)
        too_long = longest + 'a'
        self.write_profile(drop=('role_session_name',), extra=(f'role_session_name = {too_long}',))
        self.assertIn('--session-name does not match', self.refused(self.argv(session_name=too_long)))
        self.write_profile(drop=('role_session_name',), extra=(f'role_session_name = {longest}',))
        self.sim = Simulator(caller_session=longest)
        self.assertEqual(self.main(self.argv(session_name=longest)), runner.EXIT_PASS, self.stdout + self.stderr)

    def test_the_out_directory_exists_or_is_inside_git(self):
        (self.tmp / 'out').mkdir()
        self.assertIn('--out already exists', self.refused(out_created=True))
        self.assertEqual(list((self.tmp / 'out').iterdir()), [])
        (self.tmp / 'out').rmdir()
        repository = self.tmp / 'repo'
        (repository / '.git').mkdir(parents=True)
        self.assertIn('inside a Git worktree', self.refused(self.argv(out=str(repository / 'deep' / 'out'))))

    def test_the_worktree_must_be_clean_with_a_commit(self):
        for git in (lambda root: (False, 'a' * 40), lambda root: (True, ''), lambda root: (True, 'HEAD')):
            with self.subTest(git=git):
                self.assertEqual(self.main(git=git), runner.EXIT_USAGE)
                self.assert_no_aws()

    def test_each_refused_environment_variable(self):
        names = ['AWS_ENDPOINT_URL', 'AWS_ENDPOINT_URL_S3', 'AWS_ENDPOINT_URL_STS', 'AWS_USE_FIPS_ENDPOINT',
                 'AWS_USE_DUALSTACK_ENDPOINT', *runner.REFUSED_IDENTITY_ENVIRONMENT]
        for name in names:
            with self.subTest(variable=name):
                os.environ[name] = 'false' if 'USE' in name else 'https://example.invalid'
                try:
                    self.assertIn(name, self.refused())
                finally:
                    del os.environ[name]

    def test_the_profile_is_the_web_identity_profile_of_the_job(self):
        cases = {
            'no role_arn': dict(drop=('role_arn',)),
            'no token file': dict(drop=('web_identity_token_file',)),
            'no session name': dict(drop=('role_session_name',)),
            'source_profile': dict(extra=('source_profile = base',)),
            'credential_source': dict(extra=('credential_source = Environment',)),
            'static key': dict(extra=('aws_access_key_id = AKIAIOSFODNN7EXAMPLE',)),
            'credential_process': dict(extra=('credential_process = /bin/true',)),
            'sso': dict(extra=('sso_session = s',)),
            'other region': dict(drop=('region',), extra=('region = eu-west-1',)),
            'role in another account': dict(drop=('role_arn',), extra=('role_arn = arn:aws:iam::111122223333:role/r',)),
            'role with a path': dict(drop=('role_arn',), extra=(f'role_arn = arn:aws:iam::{ACCOUNT}:role/p/r',)),
            'other session': dict(drop=('role_session_name',), extra=('role_session_name = kiro-ki08-other',)),
        }
        for name, change in cases.items():
            with self.subTest(case=name):
                self.write_profile(**change)
                self.sim.requests.clear()
                self.refused()
        self.write_profile()
        self.assertEqual(self.main(self.argv(profile='missing')), runner.EXIT_USAGE)
        self.token.unlink()
        self.assertIn('token file', self.refused())

    def test_static_credentials_for_the_profile_are_refused(self):
        (self.tmp / 'no-credentials').write_text(f'[{PROFILE}]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\n')
        self.assertIn('shared credentials file', self.refused())

    def test_plan_makes_no_aws_call_and_lists_the_keys_under_the_window(self):
        stdout = io.StringIO()
        code = runner.main(['plan', '--window', WINDOW, '--base-prefix', PREFIX], environ={}, stdout=stdout,
                           core_factory=self.core)
        self.assertEqual(code, runner.EXIT_PASS)
        self.assertEqual(self.cores, [], 'plan builds no session')
        plan = json.loads(stdout.getvalue())
        self.assertEqual([item['id'] for item in plan['scenarios']], [s.id for s in sc.SCENARIOS])
        for scenario in plan['scenarios']:
            for key in scenario['keys']:
                with self.subTest(scenario=scenario['id'], key=key['physical_key']):
                    if key['outside_runs']:
                        self.assertEqual(scenario['id'], 'H-11')
                        self.assertFalse(key['physical_key'].startswith('runs/'))
                    else:
                        self.assertTrue(key['physical_key'].startswith(PREFIX + 'v2/DEV/'))
        self.assertEqual(runner.main(['plan', '--window', WINDOW, '--base-prefix', 'runs/x/'], environ={},
                                     stdout=io.StringIO(), stderr=io.StringIO()), runner.EXIT_USAGE)


class SessionTests(RunnerCase):
    """§9.10: the recipe of CL-09 §4.4 before any client or credential, also for the internal STS."""

    def test_the_recipe_is_on_the_botocore_session_before_any_client(self):
        core = self.core()
        session = runner.open_session(core, PROFILE)
        self.assertEqual(runner.session_problems(core), [])
        for name, value in runner.SESSION_VARIABLES.items():
            self.assertEqual(core.get_config_variable(name), value)
        config = core.get_default_client_config()
        self.assertEqual((config.connect_timeout, config.read_timeout, config.retries, config.region_name),
                         (10, 30, {'mode': 'standard', 'total_max_attempts': 1}, 'us-east-1'))
        self.assertEqual(self.sim.requests, [])
        self.assertEqual(session.get_credentials().method, 'assume-role-with-web-identity')
        self.assertEqual(self.sim.requests, [], 'the web identity credentials are deferred')

    def internal_sts(self):
        created = []
        real = botocore.credentials.create_nested_client

        def record(*args, **kwargs):
            client = real(*args, **kwargs)
            created.append(client)
            return client
        patcher = mock.patch('botocore.credentials.create_nested_client', record)
        patcher.start()
        self.addCleanup(patcher.stop)
        return created

    def assert_internal_sts(self, created):
        assume = [item for item in self.sim.requests if item['operation'] == 'AssumeRoleWithWebIdentity']
        self.assertEqual(len(assume), 1, 'one AssumeRoleWithWebIdentity, never retried')
        self.assertEqual(assume[0]['url'], 'https://sts.us-east-1.amazonaws.com/')
        self.assertEqual(len(created), 1)
        config = created[0].meta.config
        self.assertEqual((config.connect_timeout, config.read_timeout), (10, 30))
        self.assertEqual(config.retries.get('total_max_attempts'), 1)
        self.assertEqual(created[0].meta.endpoint_url, 'https://sts.us-east-1.amazonaws.com')

    def test_the_internal_assume_role_with_web_identity_is_regional_with_one_attempt(self):
        created = self.internal_sts()
        self.assertEqual(self.main(), runner.EXIT_PASS, self.stdout + self.stderr)
        self.assert_internal_sts(created)

    def test_the_same_under_a_hostile_configuration_and_environment(self):
        created = self.internal_sts()
        self.write_profile(extra=('sts_regional_endpoints = legacy', 'retry_mode = adaptive', 'max_attempts = 9',
                                  'endpoint_url = https://evil.example', 'use_fips_endpoint = true',
                                  'connect_timeout = 1', 'read_timeout = 1'))
        os.environ.update({'AWS_MAX_ATTEMPTS': '9', 'AWS_RETRY_MODE': 'adaptive', 'AWS_STS_REGIONAL_ENDPOINTS':
                           'legacy', 'AWS_DEFAULT_REGION': 'eu-west-1', 'AWS_REGION': 'eu-west-1'})
        self.sim.sts_assume_status = 500
        self.assertEqual(self.main(), runner.EXIT_NO_GO, self.stdout + self.stderr)
        self.assert_internal_sts(created)
        self.assertEqual(self.sim.s3(), [], 'no S3 request after a NO_GO')


class NoGoTests(RunnerCase):
    """§9.3: each NO_GO is exit 3, before any write, and before any S3 request for the identity."""

    def no_go(self, *, s3_allowed=False):
        self.assertEqual(self.main(), runner.EXIT_NO_GO, self.stdout + self.stderr)
        writes = [item for item in self.sim.s3() if item['operation'] in ('PutObject', 'DeleteObject')]
        self.assertEqual(writes, [])
        if not s3_allowed:
            self.assertEqual(self.sim.s3(), [])
        report = self.report()
        self.assertEqual(report['preflight']['result'], 'NO_GO')
        self.assertTrue(all(item['result'] == sc.NAO_EXECUTADO for item in report['scenarios']))
        self.assert_masked(self.report_text())
        return report

    def test_wrong_account_role_or_session(self):
        for caller in (('111122223333', ROLE, SESSION), (ACCOUNT, 'other-role', SESSION),
                       (ACCOUNT, ROLE, 'kiro-ki08-other')):
            with self.subTest(caller=caller):
                self.sim = Simulator(caller_account=caller[0], caller_role=caller[1], caller_session=caller[2])
                report = self.no_go()
                failed = [item['check'] for item in report['preflight']['checks'] if item['result'] == 'FAIL']
                self.assertTrue(failed and all(name.startswith('identity') for name in failed), failed)
                __import__('shutil').rmtree(self.tmp / 'out')

    def test_an_account_that_differs_from_the_one_in_the_caller_arn(self):
        # GetCallerIdentity answers the expected ARN with another Account: only the account check decides.
        body = (f'<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">'
                f'<GetCallerIdentityResult><Arn>arn:aws:sts::{ACCOUNT}:assumed-role/{ROLE}/{SESSION}</Arn>'
                f'<UserId>AROAEXAMPLE:{SESSION}</UserId><Account>111122223333</Account></GetCallerIdentityResult>'
                f'<ResponseMetadata><RequestId>r</RequestId></ResponseMetadata></GetCallerIdentityResponse>'
                ).encode('utf-8')
        self.sim.faults.append((lambda item: item.get('operation') == 'GetCallerIdentity',
                                lambda: _response(200, body), False))
        report = self.no_go()
        failed = [item['check'] for item in report['preflight']['checks'] if item['result'] == 'FAIL']
        self.assertEqual(failed, ['identity: account'])

    def test_the_role_name_comes_from_the_configured_arn(self):
        self.write_profile(drop=('role_arn',), extra=(f'role_arn = arn:aws:iam::{ACCOUNT}:role/another-role',))
        self.sim = Simulator(caller_role='another-role')
        self.assertEqual(self.main(), runner.EXIT_PASS, self.stdout + self.stderr)
        __import__('shutil').rmtree(self.tmp / 'out')
        self.sim = Simulator(caller_role=ROLE)
        self.no_go()

    def test_an_sts_endpoint_that_is_not_regional(self):
        real = runner.sts_client

        def global_endpoint(session):
            return session.client('sts', endpoint_url='https://sts.amazonaws.com')
        with mock.patch.object(runner, 'sts_client', global_endpoint):
            report = self.no_go()
        self.assertEqual([item['check'] for item in report['preflight']['checks']][-1], 'sts endpoint')
        self.assertFalse([item for item in self.sim.requests if item['operation'] == 'GetCallerIdentity'])
        self.assertIs(runner.sts_client, real)

    def test_a_credential_that_is_not_the_web_identity_of_the_job(self):
        real = runner.open_session

        def static(core, profile):
            real(core, profile)
            return runner.boto3.session.Session(botocore_session=core, aws_access_key_id='AKIAIOSFODNN7EXAMPLE',
                                                aws_secret_access_key='wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY')
        with mock.patch.object(runner, 'open_session', static):
            report = self.no_go()
        self.assertEqual([item['check'] for item in report['preflight']['checks']][-1], 'credential source')
        self.assertEqual(self.sim.requests, [], 'no STS request either')

    def test_a_bucket_in_another_region(self):
        self.sim.buckets[runner.VERSIONED_BUCKET].region = 'us-west-2'
        self.sim.redirect = (301, 'PermanentRedirect')
        self.sim.faults.append((lambda item: item.get('operation') == 'HeadBucket',
                                lambda: _response(200, b'', {'x-amz-bucket-region': 'us-west-2'}), False))
        report = self.no_go(s3_allowed=True)
        self.assertEqual([item['check'] for item in report['preflight']['checks']][-1], 'versioned: HeadBucket')

    def test_wrong_versioning(self):
        for role, status in (('versioned', 'Suspended'), ('versioned', None), ('unversioned', 'Enabled')):
            with self.subTest(bucket=role, status=status):
                self.sim = Simulator()
                bucket = runner.VERSIONED_BUCKET if role == 'versioned' else runner.UNVERSIONED_BUCKET
                self.sim.buckets[bucket].status = status
                self.no_go(s3_allowed=True)
                __import__('shutil').rmtree(self.tmp / 'out')

    def test_a_reused_window(self):
        for bucket in (runner.VERSIONED_BUCKET, runner.UNVERSIONED_BUCKET):
            with self.subTest(bucket=bucket):
                self.sim = Simulator()
                self.sim.buckets[bucket].append(PREFIX + 'left/over.json',
                                                {'id': 'old', 'body': b'x', 'marker': True, 'checksum': None})
                report = self.no_go(s3_allowed=True)
                self.assertIn('runs/<window>/ is empty', [item['check'] for item in report['preflight']['checks']][-1])
                __import__('shutil').rmtree(self.tmp / 'out')

    def test_the_foundation_was_applied_less_than_15_minutes_ago(self):
        self.assertEqual(self.main(self.argv(foundation_applied_at='2026-11-05T11:46:00Z')), runner.EXIT_NO_GO)
        self.assertEqual([item for item in self.sim.s3() if item['operation'] in ('PutObject', 'DeleteObject')], [])

    def test_a_failed_bucket_read(self):
        self.sim.faults.append((lambda item: item.get('operation') == 'HeadBucket',
                                lambda: _s3_error(403, 'AccessDenied'), True))
        self.no_go(s3_allowed=True)


class RunTests(RunnerCase):
    """A whole run against the simulator: results, boundaries, cleanup and the masked report."""

    def run_ok(self, expected=runner.EXIT_PASS):
        code = self.main()
        self.assertEqual(code, expected, self.stdout + self.stderr)
        return self.report()

    def test_every_scenario_against_the_documented_answers(self):
        report = self.run_ok()
        results = {item['id']: item['result'] for item in report['scenarios']}
        # H-11 records what it observed (absence vs denial) rather than a binary pass: OBSERVADO.
        expected = dict({item: sc.PASS for item in sc.REQUIRED}, **{'H-11': sc.OBSERVADO, 'H-17': sc.NAO_EXECUTADO})
        self.assertEqual(results, expected,
                         json.dumps([item for item in report['scenarios']
                                     if item['result'] != expected[item['id']]], indent=1))
        self.assertEqual(report['preflight']['result'], 'GO')
        self.assertEqual(report['cleanup']['result'], 'PASS')
        self.assertEqual({item['id']: item['classification'] for item in report['hypotheses']}['KI-03 #1'],
                         sc.CONFIRMADA)
        self.assertEqual(report['exit_code'], 0)
        for row in report['unverified']:
            self.assertEqual(set(row), {'id', 'item', 'reason', 'offline_coverage', 'adapter_fallback', 'status',
                                        'scenarios'})

    def test_every_request_stays_within_the_boundaries_of_9_4(self):
        report = self.run_ok()
        driver_hosts = {}
        for item in self.sim.s3():
            with self.subTest(request=(item['operation'], item['key'])):
                self.assertIn(item['bucket'], (runner.VERSIONED_BUCKET, runner.UNVERSIONED_BUCKET))
                outside = not item['key'].startswith(PREFIX)
                bucket_read = item['operation'] in ('HeadBucket', 'GetBucketVersioning', 'GetBucketPolicy')
                listing = item['operation'] == 'ListObjectVersions'
                prefix = item['query'].get('prefix', [''])[0] if listing else None
                if bucket_read:
                    self.assertEqual(item['key'], '')
                elif listing:
                    self.assertTrue(prefix.startswith(PREFIX) or prefix == 'v2/', prefix)
                elif outside:
                    # H-11 outside runs/: a read of the absent key (observed absence) and a write of
                    # the same key (denied by the policy, the write-denial counterproof).
                    self.assertIn((item['operation'], item['key']),
                                  (('GetObject', 'v2/DEV/state/go1-26.json'),
                                   ('PutObject', 'v2/DEV/state/go1-26.json')))
                if item['region'] == 'us-east-2':
                    self.assertEqual((item['operation'], item['key']),
                                     ('GetObject', PREFIX + 'v2/DEV/state/nodejs22.json'))
                driver_hosts.setdefault(item['headers'].get('x-amz-expected-bucket-owner'), []).append(item)
        self.assertEqual(set(driver_hosts), {ACCOUNT, runner.WRONG_OWNER})
        self.assertEqual([(item['operation'], item['key']) for item in driver_hosts[runner.WRONG_OWNER]],
                         [('GetObject', PREFIX + 'v2/DEV/state/java25.json')])
        listings_outside = [item for item in self.sim.s3('ListObjectVersions')
                            if not item['query'].get('prefix', [''])[0].startswith(PREFIX)]
        self.assertEqual([item['query']['prefix'][0] for item in listings_outside], ['v2/'])

    def test_every_recorded_call_is_one_the_scenario_declares(self):
        report = self.run_ok()
        for record in report['scenarios']:
            declared = set(sc.BY_ID[record['id']].calls)
            for call in record['calls']:
                with self.subTest(scenario=record['id'], call=call):
                    self.assertIn(f"{call['actor']} {call['operation']}", declared)
        sent = sum(len(record['calls']) for record in report['scenarios'])
        sent += len(report['preflight']['calls']) + len(report['cleanup']['calls'])
        self.assertEqual(sent, len(self.sim.s3()), 'the report lists every S3 request (§14.2, item 6)')

    def test_every_key_a_scenario_touches_is_one_it_declares(self):
        report = self.run_ok()
        for record in report['scenarios']:
            scenario = sc.BY_ID[record['id']]
            declared = {(key.bucket, key.logical if key.outside else PREFIX + key.logical) for key in scenario.keys}
            for call in record['calls']:
                bucket = 'versioned' if call['host'].startswith('<bucket>.') else 'unversioned'
                target = call['query'].get('prefix') if call['operation'] == 'ListObjectVersions' else call['path'][1:]
                with self.subTest(scenario=record['id'], call=call['operation'], target=target):
                    self.assertIn((bucket, target), declared)

    def test_every_observer_request_carries_the_expected_owner(self):
        report = self.run_ok()
        observer = [call for record in report['scenarios'] for call in record['calls'] if call['actor'] == 'observer']
        observer += report['preflight']['calls'] + report['cleanup']['calls']
        self.assertTrue(observer)
        self.assertTrue(all(call['actor'] == 'observer' for call in report['preflight']['calls']))
        for item in self.sim.s3():
            self.assertIn(item['headers'].get('x-amz-expected-bucket-owner'), (ACCOUNT, runner.WRONG_OWNER))

    def test_each_transport_has_its_own_client_and_the_observer_another(self):
        built = []
        real = runner.build_transports

        def keep(*args, **kwargs):
            result = real(*args, **kwargs)
            built.append(result)
            return result
        with mock.patch.object(runner, 'build_transports', keep):
            self.run_ok()
        clients = [holder.client for holder in built[0].values()]
        self.assertEqual(len(clients), len(set(map(id, clients))), 'one client per S3Transport')
        self.assertEqual(set(built[0]), set(runner.TRANSPORTS))

    def test_the_cleanup_deletes_only_under_the_window_and_leaves_it_empty(self):
        outside = 'v2/DEV/state/go1-26.json'
        other_window = 'runs/ki08-20261104-09/v2/DEV/state/go1-26.json'
        for key in (outside, other_window):
            self.sim.buckets[runner.VERSIONED_BUCKET].append(key, {'id': 'keep', 'body': b'k', 'marker': False,
                                                                   'checksum': None})
        report = self.run_ok()
        versioned = self.sim.buckets[runner.VERSIONED_BUCKET].objects
        self.assertEqual(sorted(versioned), sorted([outside, other_window]))
        self.assertEqual(self.sim.buckets[runner.UNVERSIONED_BUCKET].objects, {})
        deletes = self.sim.s3('DeleteObject')
        self.assertTrue(all(item['key'].startswith(PREFIX) for item in deletes))
        cleanup = report['cleanup']
        self.assertEqual([entry['remaining'] for entry in cleanup['buckets']], [0, 0])
        self.assertGreater(sum(entry['deleted_versions'] for entry in cleanup['buckets']), 0)

    def test_the_cleanup_runs_after_a_stop_and_its_failure_is_exit_4(self):
        self.sim.faults.append((lambda item: item.get('operation') == 'DeleteObject'
                                and 'versionId' in item.get('query', {}), lambda: _s3_error(500, 'InternalError'),
                                True))
        report = self.run_ok(runner.EXIT_CLEANUP)
        self.assertEqual(report['cleanup']['result'], 'FAIL')

    def test_the_report_is_masked_and_sanitized(self):
        self.run_ok()
        text = self.report_text()
        self.assert_masked(text)
        for value in FORBIDDEN_REPORT_TEXT:
            self.assertNotIn(value, text)
        # §9.9: no profile content (the name of the profile is part of the command line).
        for value in (str(self.token), 'web_identity_token_file', 'role_session_name', 'role_arn ='):
            self.assertNotIn(value, text)
        self.assert_masked(self.stdout)
        report = json.loads(text)
        for record in report['scenarios']:
            for step in record['steps']:
                self.assertLessEqual(set(step['headers']), set(runner.ALLOWED_HEADERS))
        self.assertEqual(report['identity'], {'account': runner.ACCOUNT_MASK, 'arn': runner.ARN_MASK})
        self.assertEqual({entry['name'] for entry in report['buckets']}, {'<bucket>', '<unversioned-bucket>'})
        markdown = (self.tmp / 'out' / 'report.md').read_text(encoding='utf-8')
        self.assert_masked(markdown)
        digest = hashlib.sha256(text.encode('utf-8')).hexdigest()
        self.assertIn(f'report.json sha256 {digest}', self.stdout)

    def test_the_report_records_what_9_9_asks(self):
        report = self.run_ok()
        self.assertEqual(report['schema_version'], 1)
        self.assertEqual(report['contract'], 'CL-11')
        self.assertEqual(report['runner']['git_sha'], 'a' * 40)
        self.assertEqual(set(report['runner']) >= {'python', 'boto3', 'botocore', 'urllib3', 'sts_endpoint',
                                                  'command_line', 'clean'}, True)
        self.assertEqual(report['runner']['sts_endpoint'], runner.STS_ENDPOINT)
        steps = [step for record in report['scenarios'] for step in record['steps']]
        self.assertTrue(all({'actor', 'call', 'key', 'status', 'code', 'message', 'headers', 'adapter_result',
                             'driver_sends', 'duration_ms'} <= set(step) for step in steps))
        self.assertTrue(report['pagination'])
        self.assertTrue(all({'pages', 'duration_ms', 'sizes'} <= set(item) for item in report['pagination']))

    def test_only_runs_a_subset_and_the_others_are_not_executed(self):
        self.assertEqual(self.main(self.argv(only='H-12,H-14')), runner.EXIT_INCONCLUSIVE)
        results = {item['id']: item['result'] for item in self.report()['scenarios']}
        self.assertEqual({k for k, v in results.items() if v == sc.PASS}, {'H-12', 'H-14'})
        self.assertEqual(results['H-01'], sc.NAO_EXECUTADO)


class JudgementTests(RunnerCase):
    """The other answers CL-11 §9.6 names: each decides the scenario as the contract says."""

    def results(self, code):
        self.assertEqual(self.main(), code, self.stdout + self.stderr)
        report = self.report()
        return {item['id']: item for item in report['scenarios']}, report

    def test_h08_a_404_without_body_is_observed(self):
        self.sim.delete_marker_404_without_body = True
        results, report = self.results(runner.EXIT_PASS)
        self.assertEqual(results['H-08']['result'], sc.OBSERVADO)
        self.assertEqual(results['H-08']['facts']['code'], '404')
        hypotheses = {item['id']: item['classification'] for item in report['hypotheses']}
        self.assertEqual(hypotheses['GET-02 [P]'], sc.DIVERGENTE)

    def test_h06_without_the_deny_of_the_policy_is_a_failure(self):
        self.sim.deny_unconditional_records = False
        results, _ = self.results(runner.EXIT_FAIL)
        self.assertEqual(results['H-06']['result'], sc.FAIL)

    def test_h12_a_403_on_an_absent_key_is_a_failure(self):
        self.sim.faults.append((lambda item: item.get('key', '').endswith('state/java21-dev.json'),
                                lambda: _s3_error(403, 'AccessDenied'), False))
        results, _ = self.results(runner.EXIT_FAIL)
        self.assertEqual(results['H-12']['result'], sc.FAIL)

    def test_h16_alternatives(self):
        for answer, result, code in (((400, 'AuthorizationHeaderMalformed'), sc.PASS, runner.EXIT_PASS),
                                     ((403, 'AccessDenied'), sc.FAIL, runner.EXIT_FAIL)):
            with self.subTest(answer=answer):
                self.sim = Simulator()
                self.sim.redirect = answer
                results, _ = self.results(code)
                self.assertEqual(results['H-16']['result'], result)
                self.assertEqual(results['H-16']['steps'][0]['driver_sends'], 1)
                __import__('shutil').rmtree(self.tmp / 'out')

    def test_h16_two_sends_are_a_failure_even_if_the_driver_let_each_one_out(self):
        # Two gets of the driver, one send each, inside the one step of H-16: the scenario counts the sends
        # itself instead of relying on the guard of the driver alone.
        real = runner.S3Transport

        class Twice(real):
            def get(self, key):
                if self._client.meta.region_name == runner.OTHER_REGION:
                    try:
                        super().get(key)
                    except runner.StorageError:
                        pass
                return super().get(key)
        with mock.patch.object(runner, 'S3Transport', Twice):
            results, _ = self.results(runner.EXIT_FAIL)
        self.assertEqual(results['H-16']['result'], sc.FAIL)
        self.assertEqual(results['H-16']['steps'][0]['driver_sends'], 2)
        self.assertEqual([item['check'] for item in results['H-16']['checks'] if not item['ok']], ['exactly one send'])

    def test_a_5xx_makes_the_scenario_inconclusive_and_is_never_repeated(self):
        # A 5xx on a read stores nothing: the scenario is INCONCLUSIVO (exit 5) and the cleanup is complete.
        self.sim.faults.append((lambda item: item.get('key', '').endswith('state/go1-26.json')
                                and item.get('key', '').startswith(PREFIX) and item['operation'] == 'GetObject',
                                lambda: _s3_error(503, 'SlowDown'), True))
        results, report = self.results(runner.EXIT_INCONCLUSIVE)
        self.assertEqual(results['H-14']['result'], sc.INCONCLUSIVO)
        gets = [item for item in self.sim.s3('GetObject') if item['key'] == PREFIX + 'v2/DEV/state/go1-26.json']
        self.assertEqual(len(gets), 1, 'the step is not repeated')
        self.assertEqual(results['H-15']['result'], sc.PASS, 'the run goes on after an inconclusive scenario')
        self.assertEqual(report['cleanup']['result'], 'PASS')

    def test_a_5xx_on_a_write_is_a_possible_leftover_and_the_cleanup_is_not_complete(self):
        # The same answer on a write may have stored the object: exit 4 (F3), the scenario stays INCONCLUSIVO.
        self.sim.faults.append((lambda item: item.get('key', '').endswith('state/go1-26.json')
                                and item.get('key', '').startswith(PREFIX) and item['operation'] == 'PutObject',
                                lambda: _s3_error(503, 'SlowDown'), True))
        results, report = self.results(runner.EXIT_CLEANUP)
        self.assertEqual(results['H-14']['result'], sc.INCONCLUSIVO)
        puts = [item for item in self.sim.s3('PutObject') if item['key'] == PREFIX + 'v2/DEV/state/go1-26.json']
        self.assertEqual(len(puts), 1, 'the step is not repeated')
        leftovers = report['cleanup']['buckets'][0]['possible_leftovers']
        self.assertEqual([(item['key'], item['why']) for item in leftovers],
                         [(PREFIX + 'v2/DEV/state/go1-26.json', '503 SlowDown')])
        self.assertIn('H-14', leftovers[0]['where'])

    def test_a_transport_defect_stops_the_run_and_the_cleanup_still_runs(self):
        real = runner.S3Transport

        class Defective(real):
            def get(self, key):
                if key.endswith('java21-dev.json'):
                    raise runner.TransportDefect('get: second send of GetObject')
                return super().get(key)
        with mock.patch.object(runner, 'S3Transport', Defective):
            results, report = self.results(runner.EXIT_FAIL)
        self.assertEqual(results['H-12']['result'], sc.FAIL)
        self.assertTrue(all(results[item]['result'] == sc.NAO_EXECUTADO for item in ('H-13', 'H-14', 'H-15', 'H-16')))
        self.assertEqual(report['cleanup']['result'], 'PASS')

    def test_an_interruption_stops_the_run_and_the_cleanup_and_the_report_still_run(self):
        real = sc.BY_ID['H-05'].run

        def interrupted(ctx):
            raise runner.Interrupted('signal 15')
        scenarios = tuple(dataclasses.replace(item, run=interrupted) if item.id == 'H-05' else item
                          for item in sc.SCENARIOS)
        with mock.patch.object(sc, 'SCENARIOS', scenarios):
            results, report = self.results(runner.EXIT_INCONCLUSIVE)
        self.assertEqual(results['H-05']['result'], sc.INCONCLUSIVO)
        self.assertTrue(all(results[item]['result'] == sc.NAO_EXECUTADO for item in sc.REQUIRED[5:]))
        self.assertEqual(report['cleanup']['result'], 'PASS')
        self.assertEqual(self.sim.buckets[runner.VERSIONED_BUCKET].objects, {})
        self.assertIs(sc.BY_ID['H-05'].run, real)
        import signal
        self.assertIs(signal.getsignal(signal.SIGTERM), signal.SIG_DFL)

    def test_a_masking_residue_withholds_the_report(self):
        with mock.patch.object(runner.Masker, 'residue', lambda self, text: ['a 12-digit number']):
            code = self.main()
        self.assertEqual(code, runner.EXIT_FAIL)
        self.assertFalse((self.tmp / 'out' / 'report.json').exists())
        self.assertIn('withheld', (self.tmp / 'out' / 'report-withheld.txt').read_text())

    def test_a_masking_residue_after_a_cleanup_failure_keeps_exit_4(self):
        self.sim.faults.append((lambda item: item.get('operation') == 'DeleteObject'
                                and 'versionId' in item.get('query', {}), lambda: _s3_error(500, 'InternalError'),
                                True))
        with mock.patch.object(runner.Masker, 'residue', lambda self, text: ['a 12-digit number']):
            self.assertEqual(self.main(), runner.EXIT_CLEANUP)


class H11Tests(RunnerCase):
    """J2 (owner 2026-11-07): outside runs/, absence of the object is kept apart from access denial.

    The real role has s3:ListBucket on the whole bucket (TS-1, CL-10 §4.8), so a read of an absent
    key outside runs/ answers 404 (absence observed), never a 403 that would prove read denial. A
    write outside runs/ is denied (403) and stores nothing (the write-denial counterproof). The
    read-denial guarantee stays not demonstrated unless a preexisting object outside runs/ is read.
    """

    OUTSIDE = 'v2/DEV/state/go1-26.json'

    def results(self, code=runner.EXIT_PASS):
        self.assertEqual(self.main(), code, self.stdout + self.stderr)
        report = self.report()
        return {item['id']: item for item in report['scenarios']}

    def test_a_404_with_list_bucket_is_recorded_as_observed_absence_not_denial(self):
        results = self.results()
        h11 = results['H-11']
        self.assertEqual(h11['result'], sc.OBSERVADO)
        self.assertEqual(h11['facts']['read_status'], 404)
        self.assertEqual(h11['facts']['read_result'], 'absence_observed')
        self.assertEqual(h11['facts']['read_denial'], 'not_demonstrated')
        self.assertIn('read_denial_reason', h11['facts'])
        self.assertTrue(any('absence of the object observed' in note for note in h11['notes']))
        # The adapter read gave None (absence), not AccessDenied.
        read = next(step for step in h11['steps'] if step['call'] == 'S3UnitStates.read')
        self.assertEqual(read['adapter_result'], 'None')
        self.assertEqual(read['status'], 404)

    def test_a_write_outside_runs_is_denied_and_stores_nothing(self):
        results = self.results()
        h11 = results['H-11']
        self.assertEqual(h11['facts']['write_status'], 403)
        self.assertEqual(h11['facts']['write_denial'], 'demonstrated')
        put = next(step for step in h11['steps'] if step['call'] == 'put_if_absent')
        self.assertEqual(put['status'], 403)
        self.assertEqual(put['code'], 'AccessDenied')
        # Nothing was created outside runs/: the write stored no object.
        self.assertNotIn(self.OUTSIDE, self.sim.buckets[runner.VERSIONED_BUCKET].objects)

    def test_a_403_on_a_present_object_outside_runs_is_demonstrated_denial(self):
        # A preexisting object outside runs/ makes the read a 403 (object exists, no read permission),
        # which the scenario records as read denial demonstrated. This run never creates such an object.
        self.sim.buckets[runner.VERSIONED_BUCKET].append(
            self.OUTSIDE, {'id': 'foreign', 'body': b'{}', 'marker': False, 'checksum': None})
        results = self.results()
        h11 = results['H-11']
        # A demonstrated denial is a clean positive result, so the scenario is PASS, not OBSERVADO.
        self.assertEqual(h11['result'], sc.PASS)
        self.assertEqual(h11['facts']['read_status'], 403)
        self.assertEqual(h11['facts']['read_code'], 'AccessDenied')
        self.assertEqual(h11['facts']['read_result'], 'denial_demonstrated')
        self.assertEqual(h11['facts']['read_denial'], 'demonstrated')
        read = next(step for step in h11['steps'] if step['call'] == 'S3UnitStates.read')
        self.assertEqual(read['adapter_result'], 'AccessDenied')

    def test_a_third_outcome_on_the_read_is_a_failure(self):
        # Neither 404 (absence) nor 403 AccessDenied (denial): a 500 is a third outcome, so H-11 fails.
        self.sim.faults.append((lambda item: item.get('key') == self.OUTSIDE
                                and item['operation'] == 'GetObject', lambda: _s3_error(500, 'InternalError'), False))
        results = self.results(runner.EXIT_INCONCLUSIVE)
        # A 5xx stops the step as INCONCLUSIVO before the checks (the contract stops on an unusable answer).
        self.assertEqual(results['H-11']['result'], sc.INCONCLUSIVO)

    def test_a_write_allowed_outside_runs_would_be_a_finding(self):
        # If the policy ever allowed a write outside runs/, the counterproof check fails (a finding) and
        # the accepted write becomes a creation the cleanup cannot clear, so exit 4 takes precedence.
        self.sim.faults.append((lambda item: item.get('key') == self.OUTSIDE
                                and item['operation'] == 'PutObject',
                                lambda: _response(200, b'', {'x-amz-version-id': 'allowed'}), False))
        results = self.results(runner.EXIT_CLEANUP)
        h11 = results['H-11']
        self.assertEqual(h11['result'], sc.FAIL)
        self.assertIn('a write outside runs/ is denied by the policy (403 AccessDenied) and stores nothing; '
                      'a success would be a finding',
                      [item['check'] for item in h11['checks'] if not item['ok']])

    def test_h12_inside_runs_is_unchanged_and_stays_pass(self):
        # The H-12 guarantee (an absent key under runs/ reads as None, 404 NoSuchKey) is untouched.
        results = self.results()
        self.assertEqual(results['H-12']['result'], sc.PASS)
        self.assertEqual(results['H-12']['steps'][0]['adapter_result'], 'None')
        self.assertEqual(results['H-12']['steps'][0]['status'], 404)
        # The KI-03 #3 hypothesis (404 only with ListBucket, 403 is never absence) is confirmed by H-11+H-12.
        report = self.report()
        hypotheses = {item['id']: item['classification'] for item in report['hypotheses']}
        self.assertEqual(hypotheses['KI-03 #3'], sc.CONFIRMADA)


class ObserverTests(RunnerCase):
    """KI-11 F2: the boundary holds for every form of each observer call, before the send."""

    def observer(self):
        core = self.core()
        session = runner.open_session(core, PROFILE)
        wire = runner.Wire()
        names = {'versioned': runner.VERSIONED_BUCKET, 'unversioned': runner.UNVERSIONED_BUCKET}
        return runner.Observer(runner.new_s3_client(session, 'us-east-1'), wire=wire, base_prefix=PREFIX,
                               buckets=names, creations=runner.Creations(names))

    def test_every_form_outside_the_boundary_is_refused_before_the_send(self):
        observer = self.observer()
        client = observer.holder.client
        bucket = runner.VERSIONED_BUCKET
        attempts = {
            'listing without a prefix': lambda: client.list_object_versions(Bucket=bucket, ExpectedBucketOwner=ACCOUNT),
            'listing with only a continuation': lambda: client.list_object_versions(
                Bucket=bucket, ExpectedBucketOwner=ACCOUNT, Prefix=PREFIX, KeyMarker='v2/', VersionIdMarker='x'),
            'listing outside the window': lambda: client.list_object_versions(
                Bucket=bucket, ExpectedBucketOwner=ACCOUNT, Prefix='runs/'),
            'listing with a delimiter': lambda: client.list_object_versions(
                Bucket=bucket, ExpectedBucketOwner=ACCOUNT, Prefix=PREFIX, Delimiter='/'),
            'delete outside the window': lambda: client.delete_object(Bucket=bucket, ExpectedBucketOwner=ACCOUNT,
                                                                      Key='v2/DEV/state/go1-26.json'),
            'delete without the owner': lambda: client.delete_object(Bucket=bucket, Key=PREFIX + 'k'),
            'put without the condition': lambda: client.put_object(Bucket=bucket, ExpectedBucketOwner=ACCOUNT,
                                                                   Key=PREFIX + 'k', Body=b'x'),
            'the records bucket': lambda: client.get_bucket_policy(Bucket=f'{ACCOUNT}-distroless-v2-records-dev',
                                                                   ExpectedBucketOwner=ACCOUNT),
            'another operation': lambda: client.put_bucket_versioning(
                Bucket=bucket, ExpectedBucketOwner=ACCOUNT, VersioningConfiguration={'Status': 'Suspended'}),
            'wrong owner': lambda: client.head_bucket(Bucket=bucket, ExpectedBucketOwner='111122223333'),
        }
        for name, attempt in attempts.items():
            with self.subTest(case=name):
                with self.assertRaises(runner.Refused) as caught:
                    attempt()
                if name in ('delete without the owner', 'wrong owner'):  # the parameter layer, before signing
                    self.assertIn('ExpectedBucketOwner is missing or wrong', str(caught.exception))
        self.assertEqual(self.sim.s3(), [])
        self.assertEqual(observer.holder._sends, 0)

    def test_the_wire_check_refuses_a_request_that_lost_the_owner(self):
        observer = self.observer()
        client = observer.holder.client

        def drop(request=None, **kwargs):
            del request.headers['x-amz-expected-bucket-owner']
        client.meta.events.register_first('before-sign.s3', drop)
        with self.assertRaises(runner.Refused):
            observer.head_bucket('versioned')
        self.assertEqual(self.sim.s3(), [])

    def test_the_parameter_layer_refuses_a_bucket_that_is_not_a_conformance_bucket(self):
        observer = self.observer()
        client = observer.holder.client
        for bucket in (f'{ACCOUNT}-distroless-v2-records-dev', f'{ACCOUNT}-distroless-v2-tfstate', 'example-bucket'):
            with self.subTest(bucket=bucket):
                with self.assertRaises(runner.Refused) as caught:
                    client.head_bucket(Bucket=bucket, ExpectedBucketOwner=ACCOUNT)
                self.assertIn('the bucket is not a conformance bucket', str(caught.exception))
        self.assertEqual(self.sim.s3(), [])
        self.assertEqual(observer.holder._sends, 0)

    def test_the_wire_layer_refuses_another_host_and_plain_http(self):
        # The parameters are within the boundary; the URL is changed after them, so only the wire check decides.
        rewrites = {
            'another bucket': lambda url: url.replace(runner.VERSIONED_BUCKET, 'example-bucket', 1),
            'another region': lambda url: url.replace('.s3.us-east-1.', '.s3.us-east-2.', 1),
            'plain http': lambda url: url.replace('https://', 'http://', 1),
        }
        for name, rewrite in rewrites.items():
            with self.subTest(case=name):
                observer = self.observer()

                def redirect(request=None, rewrite=rewrite, **kwargs):
                    request.url = rewrite(request.url)
                observer.holder.client.meta.events.register_first('before-sign.s3', redirect)
                with self.assertRaises(runner.Refused) as caught:
                    observer.head_bucket('versioned')
                self.assertIn('only to the two conformance buckets', str(caught.exception))
                self.assertEqual(observer.holder._sends, 0)
        self.assertEqual(self.sim.s3(), [])

    def test_the_cleanup_never_deletes_outside_the_prefix(self):
        observer = self.observer()
        with mock.patch.object(observer, 'list_versions', lambda role, logical: [
                {'Versions': [{'Key': 'v2/DEV/state/go1-26.json', 'VersionId': 'v'}], 'DeleteMarkers': []}]):
            report = runner.cleanup(observer, PREFIX, runner.Masker())
        self.assertEqual(report['result'], 'FAIL')
        self.assertEqual([entry['refused_outside_prefix'] for entry in report['buckets']], [1, 1])
        self.assertEqual(self.sim.s3('DeleteObject'), [])


class MaskingTests(unittest.TestCase):
    def test_markers(self):
        masker = runner.Masker(role_arn=ROLE_ARN, role_name=ROLE, session_name=SESSION)
        text = (f'{runner.VERSIONED_BUCKET} {runner.UNVERSIONED_BUCKET} arn:aws:sts::{ACCOUNT}:assumed-role/{ROLE}/'
                f'{SESSION} {ROLE} {SESSION} {ACCOUNT} 000000000000 {ACCOUNT}-distroless-v2-records-dev')
        masked = masker(text)
        self.assertEqual(masked, '<bucket> <unversioned-bucket> arn:*** <role> <session> ************ ************ '
                                 '<records-bucket>')
        self.assertEqual(masker.residue(masked), [])
        self.assertEqual(set(masker.residue(text)) >= {'account', 'role', 'session', 'a bucket name', 'an ARN'}, True)

    def test_a_session_with_a_long_run_number_is_masked_whole(self):
        session = 'kiro-ki08-r123456789012-a1'
        masker = runner.Masker(role_arn=ROLE_ARN, role_name=ROLE, session_name=session)
        self.assertEqual(masker(f'session {session}'), 'session <session>')


class ExitTests(unittest.TestCase):
    def test_precedence_after_the_first_write(self):
        all_pass = {item: sc.PASS for item in sc.REQUIRED}
        self.assertEqual(runner.exit_code(all_pass, {'result': 'PASS'}), runner.EXIT_PASS)
        observed = dict(all_pass, **{'H-08': sc.OBSERVADO})
        self.assertEqual(runner.exit_code(observed, {'result': 'PASS'}), runner.EXIT_PASS)
        inconclusive = dict(all_pass, **{'H-02': sc.INCONCLUSIVO})
        self.assertEqual(runner.exit_code(inconclusive, {'result': 'PASS'}), runner.EXIT_INCONCLUSIVE)
        failed = dict(inconclusive, **{'H-03': sc.FAIL})
        self.assertEqual(runner.exit_code(failed, {'result': 'PASS'}), runner.EXIT_FAIL)
        self.assertEqual(runner.exit_code(failed, {'result': 'FAIL'}), runner.EXIT_CLEANUP)
        self.assertEqual(runner.exit_code(dict(all_pass, **{'H-17': sc.NAO_EXECUTADO}), {'result': 'PASS'}),
                         runner.EXIT_PASS, 'H-17 never counts (§9.9: H-01 to H-16)')


class VectorTests(unittest.TestCase):
    def test_the_vectors_are_the_ones_of_g2_and_cl07(self):
        from distroless_factory.adapters.receipt_codec import encode_receipt
        from distroless_factory.adapters.state_codec import encode_state
        self.assertEqual(hashlib.sha256(encode_receipt(sc.V1)).hexdigest(), sc.V1_SHA256)
        self.assertEqual(hashlib.sha256(encode_state(sc.state_s1('go1-26'))).hexdigest(), sc.S1_SHA256)
        self.assertEqual(hashlib.sha256(encode_state(sc.state_s2('go1-26'))).hexdigest(), sc.S2_SHA256)

    def test_each_scenario_has_its_own_keys(self):
        seen = {}
        for scenario in sc.SCENARIOS:
            for key in scenario.keys:
                if key.prefix:
                    continue
                owner = seen.setdefault((key.bucket, key.logical, key.outside), scenario.id)
                shared = {('H-02', 'H-03')}  # H-03 writes on the key of H-02 (§9.6)
                self.assertTrue(owner == scenario.id or (owner, scenario.id) in shared, (key, owner, scenario.id))

    def test_the_hypotheses_name_existing_scenarios(self):
        for item in sc.HYPOTHESES:
            for scenario in item.get('scenarios', (item.get('fact', ('',))[0],)):
                self.assertIn(scenario, sc.BY_ID)



# -- the corrections of the BLOCKED review of 1bfd06a (F1 to F4) ---------------------------------------

def _entry(version_id, body=b'not created by this run'):
    return {'id': version_id, 'body': body, 'marker': False, 'checksum': None}


def _state_path(artifact):
    return PREFIX + sc.state_key(artifact)


class CorrectionCase(RunnerCase):
    """Helpers shared by the tests of the corrections: faults on the observer and foreign writers."""

    def fresh(self):
        self.sim = Simulator()
        shutil.rmtree(self.tmp / 'out', ignore_errors=True)

    @contextlib.contextmanager
    def observer_refused(self, method, logical, status=403, code='AccessDenied'):
        """The first S3 request of the observer method on ``logical`` gets an error answer."""
        real = getattr(runner.Observer, method)
        armed = []

        def arm(observer, role, key, *args, **kwargs):
            if key == logical and not armed:
                armed.append(True)
                self.sim.faults.append((lambda item: item['service'] == 's3',
                                        lambda: _s3_error(status, code), True))
            return real(observer, role, key, *args, **kwargs)
        with mock.patch.object(runner.Observer, method, arm):
            yield
        self.assertTrue(armed, 'the observation was never made')

    @contextlib.contextmanager
    def foreign_after_preflight(self, *writes):
        """Writes of another writer, after the preflight said GO and before any scenario."""
        real = runner.build_transports

        def after(*args, **kwargs):
            for bucket, key, entry in writes:
                self.sim.buckets[bucket].append(key, entry)
            return real(*args, **kwargs)
        with mock.patch.object(runner, 'build_transports', after):
            yield

    @contextlib.contextmanager
    def foreign_before_cleanup(self, *writes):
        """Writes of another writer after the last write of the run and before its cleanup."""
        real = runner.cleanup

        def before(*args, **kwargs):
            for bucket, key, entry in writes:
                self.sim.buckets[bucket].append(key, entry)
            return real(*args, **kwargs)
        with mock.patch.object(runner, 'cleanup', before):
            yield

    def run_report(self, code):
        self.assertEqual(self.main(), code, self.stdout + self.stderr)
        return self.report()

    def scenarios(self, report):
        return {item['id']: item['result'] for item in report['scenarios']}

    def deletes(self, bucket=None):
        return [item for item in self.sim.s3('DeleteObject') if bucket is None or item['bucket'] == bucket]


class RequiredObservationTests(CorrectionCase):
    """F1: a required observation that is refused is never skipped nor read as a valid observation."""

    CASES = (('H-01', 'list_versions', sc.state_key('dotnet10')),
             ('H-03', 'list_versions', sc.receipt_key('go1-26', sc.V1_OP)),
             ('H-05', 'list_versions', sc.receipt_key('java21', sc.op(501))),
             ('H-06', 'list_versions', sc.receipt_key('java25', sc.op(601))),
             ('H-08', 'get', sc.state_key('go1-25-dev')),
             ('H-14', 'list_versions', sc.state_key('go1-26')),
             ('H-15', 'get', sc.state_key('java25-dev')))

    def test_a_403_on_a_required_observation_fails_the_scenario_and_the_run(self):
        for scenario, method, logical in self.CASES:
            with self.subTest(scenario=scenario):
                self.fresh()
                with self.observer_refused(method, logical):
                    report = self.run_report(runner.EXIT_FAIL)
                self.assertEqual(self.scenarios(report)[scenario], sc.FAIL)
                self.assertEqual(report['cleanup']['result'], 'PASS')
                for row in report['hypotheses']:
                    if scenario in row['decided_by']:
                        self.assertNotEqual(row['classification'], sc.CONFIRMADA, row['id'])

    def test_a_403_on_the_interleaved_write_of_h04_fails_the_scenario(self):
        with self.observer_refused('put_if_absent', sc.receipt_key('go1-25', sc.op(401))):
            report = self.run_report(runner.EXIT_FAIL)
        self.assertEqual(self.scenarios(report)['H-04'], sc.FAIL)
        # The adapter's own checks fail as well; the observation itself must be judged too.
        failed = [item['check'] for item in next(s for s in report['scenarios'] if s['id'] == 'H-04')['checks']
                  if not item['ok']]
        self.assertIn('same bytes: the interleaved observer write is accepted', failed)

    def test_h15_a_valid_read_without_the_checksum_header_stays_observed(self):
        self.sim.omit_checksum_header = True
        report = self.run_report(runner.EXIT_PASS)
        self.assertEqual(self.scenarios(report)['H-15'], sc.OBSERVADO)

    def test_h08_both_formats_of_the_404_stay_correct(self):
        for without_body in (False, True):
            with self.subTest(without_body=without_body):
                self.fresh()
                self.sim.delete_marker_404_without_body = without_body
                report = self.run_report(runner.EXIT_PASS)
                self.assertEqual(self.scenarios(report)['H-08'], sc.OBSERVADO if without_body else sc.PASS)

    def test_a_503_on_an_observation_is_still_exit_5(self):
        with self.observer_refused('list_versions', sc.state_key('go1-26'), 503, 'SlowDown'):
            report = self.run_report(runner.EXIT_INCONCLUSIVE)
        self.assertEqual(self.scenarios(report)['H-14'], sc.INCONCLUSIVO)
        self.assertEqual(report['cleanup']['result'], 'PASS')


class UnverifiedEvidenceTests(CorrectionCase):
    """F2: U-05 follows the case H-08 observed; the null premises are limited to what H-10 shows."""

    def u05(self, report):
        return {row['id']: row['status'] for row in report['unverified']}['U-05']

    def test_u05_is_observed_only_for_an_error_without_a_body(self):
        report = self.run_report(runner.EXIT_PASS)  # 404 with an XML body and NoSuchKey
        self.assertEqual(self.scenarios(report)['H-08'], sc.PASS)
        self.assertEqual(self.u05(report), 'NAO_EXERCITADO')
        self.fresh()
        self.sim.delete_marker_404_without_body = True
        self.assertEqual(self.u05(self.run_report(runner.EXIT_PASS)), 'OBSERVADO')

    def test_u05_stays_not_exercised_when_h08_did_not_conclude_or_did_not_run(self):
        self.assertEqual(self.main(self.argv(only='H-12')), runner.EXIT_INCONCLUSIVE)
        self.assertEqual(self.u05(self.report()), 'NAO_EXERCITADO')
        self.fresh()
        self.sim.delete_marker_404_without_body = True
        self.sim.faults.append((lambda item: item.get('key', '').endswith('state/go1-25-dev.json')
                                and item['operation'] == 'GetObject', lambda: _s3_error(503, 'SlowDown'), True))
        report = self.run_report(runner.EXIT_INCONCLUSIVE)
        self.assertEqual(self.scenarios(report)['H-08'], sc.INCONCLUSIVO)
        self.assertEqual(self.u05(report), 'NAO_EXERCITADO')

    def test_the_nine_ids_and_the_schema_stay(self):
        report = self.run_report(runner.EXIT_PASS)
        self.assertEqual([row['id'] for row in report['unverified']], [f'U-0{n}' for n in range(1, 10)])
        self.assertEqual(report['schema_version'], 1)

    def test_the_null_hypotheses_say_what_h10_shows_and_what_it_does_not(self):
        report = self.run_report(runner.EXIT_PASS)
        rows = {row['id']: row for row in report['hypotheses']}
        for ident in ('KI-03 #5', 'KI-04 §5 null'):
            row = rows[ident]
            self.assertEqual(row['classification'], sc.CONFIRMADA)
            self.assertIn('five different keys', row['observed'])
            self.assertIn('never-versioned', row['observed'])
            self.assertEqual(len(row['not_observed']), 3)
            self.assertTrue(any('suspended' in item for item in row['not_observed']))
            self.assertTrue(any('second write' in item for item in row['not_observed']))
            self.assertNotIn('replaced', row['statement'])
        h10 = next(item for item in report['scenarios'] if item['id'] == 'H-10')
        puts = [call['path'] for call in h10['calls'] if call['operation'] == 'PutObject']
        self.assertEqual(len(puts), 5)
        self.assertEqual(len(set(puts)), 5, 'no key is written twice')


class CreationRecordTests(CorrectionCase):
    """F3: the cleanup deletes only what the responses of this run proved it created."""

    def own_version_ids(self):
        return {item['query']['versionId'][0] for item in self.deletes(runner.VERSIONED_BUCKET)
                if 'versionId' in item['query']}

    def test_every_delete_of_the_cleanup_is_a_creation_of_the_run(self):
        report = self.run_report(runner.EXIT_PASS)
        cleanup = report['cleanup']
        self.assertEqual(cleanup['result'], 'PASS')
        versioned, unversioned = cleanup['buckets']
        self.assertEqual(versioned['preserved'], [])
        self.assertEqual(unversioned['preserved'], [])
        self.assertGreater(versioned['deleted_markers'], 0)
        deleted = {(item['key'], item['version_id']) for item in versioned['deleted']}
        self.assertEqual(len(deleted), versioned['deleted_versions'] + versioned['deleted_markers'])
        # The versioned deletes name a VersionId; the others are conditional on the recorded ETag.
        own = self.deletes(runner.UNVERSIONED_BUCKET)
        self.assertEqual(len(own), 5)
        for item in own:
            self.assertNotIn('versionId', item['query'])
            self.assertTrue(item['headers']['if-match'].startswith('"'), item['headers'])
        self.assertEqual(self.sim.buckets[runner.UNVERSIONED_BUCKET].objects, {})

    def test_a_version_of_another_writer_after_the_preflight_is_preserved_and_reported(self):
        foreign = PREFIX + 'external-writer.txt'
        with self.foreign_after_preflight((runner.VERSIONED_BUCKET, foreign, _entry('foreign-writer-version-1'))):
            report = self.run_report(runner.EXIT_CLEANUP)
        versioned = report['cleanup']['buckets'][0]
        self.assertEqual([(item['key'], item['version_id']) for item in versioned['preserved']],
                         [(foreign, 'foreign-writer-version-1')])
        self.assertEqual(versioned['remaining'], 1)
        self.assertIn(foreign, self.sim.buckets[runner.VERSIONED_BUCKET].objects)
        self.assertNotIn('foreign-writer-version-1', self.own_version_ids())
        # H-11 records its observations (OBSERVADO); every other executed scenario is PASS.
        self.assertEqual(set(self.scenarios(report).values()) - {sc.NAO_EXECUTADO}, {sc.PASS, sc.OBSERVADO})

    def test_a_null_version_in_the_versioned_bucket_is_not_ours(self):
        foreign = PREFIX + 'external-null.txt'
        with self.foreign_after_preflight((runner.VERSIONED_BUCKET, foreign, _entry('null'))):
            report = self.run_report(runner.EXIT_CLEANUP)
        self.assertEqual([item['version_id'] for item in report['cleanup']['buckets'][0]['preserved']], ['null'])
        self.assertIn(foreign, self.sim.buckets[runner.VERSIONED_BUCKET].objects)

    def test_a_version_before_the_preflight_or_in_another_window_is_untouched(self):
        other = 'runs/another-window/external-writer.txt'
        with self.foreign_after_preflight((runner.VERSIONED_BUCKET, other, _entry('x'))):
            self.run_report(runner.EXIT_PASS)
        self.assertIn(other, self.sim.buckets[runner.VERSIONED_BUCKET].objects)
        self.fresh()
        self.sim.buckets[runner.VERSIONED_BUCKET].append(PREFIX + 'early.txt', _entry('early'))
        self.assertEqual(self.main(), runner.EXIT_NO_GO)
        self.assertEqual(self.deletes(), [])

    def test_a_later_version_on_a_key_the_run_wrote_is_preserved_in_the_versioned_bucket(self):
        key = _state_path('go1-26')
        with self.foreign_before_cleanup((runner.VERSIONED_BUCKET, key, _entry('foreign-over-own'))):
            report = self.run_report(runner.EXIT_CLEANUP)
        versioned = report['cleanup']['buckets'][0]
        self.assertEqual([(item['key'], item['version_id']) for item in versioned['preserved']],
                         [(key, 'foreign-over-own')])
        self.assertEqual([entry['id'] for entry in self.sim.buckets[runner.VERSIONED_BUCKET].objects[key]],
                         ['foreign-over-own'])

    def test_an_object_of_another_writer_in_the_never_versioned_bucket_is_preserved(self):
        foreign = PREFIX + 'external-writer.txt'
        with self.foreign_after_preflight((runner.UNVERSIONED_BUCKET, foreign, _entry('null'))):
            report = self.run_report(runner.EXIT_CLEANUP)
        unversioned = report['cleanup']['buckets'][1]
        self.assertEqual([item['key'] for item in unversioned['preserved']], [foreign])
        self.assertEqual(list(self.sim.buckets[runner.UNVERSIONED_BUCKET].objects), [foreign])

    def test_an_overwrite_by_another_writer_makes_the_conditional_delete_fail_and_preserves_it(self):
        key = _state_path('nodejs24')
        with self.foreign_before_cleanup((runner.UNVERSIONED_BUCKET, key, _entry('null', b'replaced by another'))):
            report = self.run_report(runner.EXIT_CLEANUP)
        unversioned = report['cleanup']['buckets'][1]
        self.assertEqual([item['key'] for item in unversioned['preserved']], [key])
        self.assertEqual(self.sim.buckets[runner.UNVERSIONED_BUCKET].objects[key][-1]['body'],
                         b'replaced by another')
        attempts = [item for item in self.deletes(runner.UNVERSIONED_BUCKET) if item['key'] == key]
        self.assertEqual(len(attempts), 1, 'one conditional delete, answered 412')
        self.assertEqual(unversioned['deleted_versions'], 4)


class IndeterminateWriteTests(CorrectionCase):
    """F3: a write whose answer does not prove what was stored, and a delete whose answer is lost."""

    def test_a_write_with_a_lost_response_is_a_possible_leftover_and_is_never_attributed_by_listing(self):
        for bucket, artifact, scenario in ((runner.VERSIONED_BUCKET, 'dotnet10', 'H-01'),
                                           (runner.UNVERSIONED_BUCKET, 'nodejs22-dev', 'H-10')):
            with self.subTest(bucket=bucket):
                self.fresh()
                key = _state_path(artifact)
                self.sim.lose_after_apply.append(lambda item, k=key: item['operation'] == 'PutObject'
                                                 and item['key'] == k)
                report = self.run_report(runner.EXIT_CLEANUP)
                self.assertEqual(self.scenarios(report)[scenario], sc.INCONCLUSIVO)
                entry = report['cleanup']['buckets'][0 if bucket == runner.VERSIONED_BUCKET else 1]
                self.assertEqual([item['key'] for item in entry['possible_leftovers']], [key])
                self.assertIn(scenario, entry['possible_leftovers'][0]['where'])
                self.assertIn(key, self.sim.buckets[bucket].objects, 'the applied write was not attributed')
                self.assertEqual([item['key'] for item in entry['preserved']], [key])
                self.assertEqual(report['cleanup']['result'], 'FAIL')

    def test_a_success_that_does_not_prove_what_was_stored_is_a_possible_leftover(self):
        for flag, index, why in (('omit_version_id', 0, 'success without a VersionId'),
                                 ('omit_etag', 1, 'success without an ETag')):
            with self.subTest(flag=flag):
                self.fresh()
                setattr(self.sim, flag, True)
                self.assertEqual(self.main(), runner.EXIT_CLEANUP, self.stdout)
                entry = self.report()['cleanup']['buckets'][index]
                self.assertTrue(entry['possible_leftovers'])
                self.assertEqual({item['why'] for item in entry['possible_leftovers']}, {why})

    def test_a_delete_marker_answer_without_a_version_id_is_a_possible_leftover(self):
        self.sim.faults.append((lambda item: item.get('operation') == 'DeleteObject'
                                and item['key'].endswith('state/go1-25-dev.json'),
                                lambda: _response(204, b'', {'x-amz-delete-marker': 'true'}), True))
        report = self.run_report(runner.EXIT_CLEANUP)
        reasons = {item['why'] for item in report['cleanup']['buckets'][0]['possible_leftovers']}
        self.assertEqual(reasons, {'success without the VersionId of the delete marker'})

    def test_an_own_delete_with_a_lost_response_is_decided_by_the_read_back(self):
        for versioned in (True, False):
            for applied in (True, False):
                with self.subTest(versioned=versioned, applied=applied):
                    self.fresh()
                    bucket = runner.VERSIONED_BUCKET if versioned else runner.UNVERSIONED_BUCKET

                    def lost(item, bucket=bucket, versioned=versioned):
                        return (item['operation'] == 'DeleteObject' and item['bucket'] == bucket
                                and item['key'].startswith(PREFIX)
                                and (('versionId' in item['query']) if versioned
                                     else 'if-match' in item['headers']))

                    def raise_lost():
                        raise botocore.exceptions.ConnectionClosedError(endpoint_url='https://simulated/')
                    if applied:
                        self.sim.lose_after_apply.append(lost)
                    else:
                        self.sim.faults.append((lost, raise_lost, True))
                    code = self.main()
                    entry = self.report()['cleanup']['buckets'][0 if versioned else 1]
                    self.assertTrue(entry['delete_errors'], 'the lost answer is recorded, not decisive')
                    if applied:
                        self.assertEqual(code, runner.EXIT_PASS, self.stdout)
                        self.assertEqual(entry['remaining'], 0)
                    else:
                        self.assertEqual(code, runner.EXIT_CLEANUP, self.stdout)
                        self.assertEqual(entry['remaining'], 1)

    def test_the_content_of_every_write_to_the_never_versioned_bucket_carries_the_token(self):
        token = bytes(range(1, 17))
        bodies = []
        original = Simulator._PutObject

        def keep(sim, bucket, key, entry, headers, body):
            if bucket.name == runner.UNVERSIONED_BUCKET:
                bodies.append(body)
            return original(sim, bucket, key, entry, headers, body)
        with mock.patch.object(Simulator, '_PutObject', keep):
            self.assertEqual(self.main(token=token), runner.EXIT_PASS, self.stdout)
        self.assertEqual(len(bodies), 5)
        run_number = str(int.from_bytes(token, 'big') + 1).encode('ascii')
        states = [body for body in bodies if b'artifact-state' in body]
        self.assertEqual(len(states), 4)
        self.assertTrue(all(run_number in body for body in states))
        members = sc.UnitId('python3-13').unit.members
        receipts = [body for body in bodies if b'artifact-state' not in body]
        self.assertEqual(len(receipts), 1)
        for member in members:
            self.assertIn(hashlib.sha256(token + member.encode('utf-8')).hexdigest().encode('ascii'), receipts[0])
        self.assertGreaterEqual(len(token) * 8, 128)

    def test_the_default_token_is_random_per_run_and_at_least_128_bits(self):
        sizes = []
        real = runner.secrets.token_bytes

        def record(count):
            sizes.append(count)
            return real(count)
        with mock.patch.object(runner.secrets, 'token_bytes', record):
            self.assertEqual(self.main(), runner.EXIT_PASS, self.stdout)
        self.assertEqual(sizes, [runner.TOKEN_BYTES])
        self.assertGreaterEqual(runner.TOKEN_BYTES * 8, 128)


class DeleteGuardTests(CorrectionCase):
    """F3: the observer refuses, before the send, a cleanup delete that names no creation of the run."""

    def setUp(self):
        super().setUp()
        core = self.core()
        session = runner.open_session(core, PROFILE)
        names = {'versioned': runner.VERSIONED_BUCKET, 'unversioned': runner.UNVERSIONED_BUCKET}
        self.observer = runner.Observer(runner.new_s3_client(session, 'us-east-1'), wire=runner.Wire(),
                                        base_prefix=PREFIX, buckets=names, creations=runner.Creations(names))
        self.key = PREFIX + 'k'
        self.observer.creations.versions.append(('versioned', self.key, 'v-own', 'version'))
        self.observer.creations.etags[('unversioned', self.key)] = '"own-etag"'
        self.sim.buckets[runner.UNVERSIONED_BUCKET].append(self.key, _entry('null', b'x'))

    def refused(self, role, **kwargs):
        with self.assertRaises(runner.Refused):
            self.observer.delete_physical(role, self.key, **kwargs)
        self.assertEqual(self.sim.s3(), [], 'refused before the send')

    def test_the_versioned_bucket_takes_only_a_recorded_version_id_or_a_marker_delete(self):
        self.refused('versioned', version_id='v-foreign')
        self.refused('versioned', version_id='v-own', if_match='"x"')
        self.observer.delete_physical('versioned', self.key, 'v-own')
        self.observer.delete_physical('versioned', self.key)  # a scenario's marker: names no version
        self.assertEqual(len(self.sim.s3('DeleteObject')), 2)

    def test_even_a_recorded_null_version_cannot_authorize_a_cleanup_delete(self):
        # Admission must refuse this response, but the destructive guard must also stand on its own.
        self.observer.creations.versions.append(('versioned', self.key, 'null', 'version'))
        self.refused('versioned', version_id='null')

    def test_the_cleanup_never_deletes_a_recorded_creation_outside_the_window_prefix(self):
        # Unreachable through the observer (it refuses the write), so the record is forged: defence in depth.
        outside = 'v2/DEV/state/go1-26.json'
        self.observer.creations.versions.append(('versioned', outside, 'v-outside', 'version'))
        report = runner.cleanup(self.observer, PREFIX, runner.Masker())
        self.assertEqual(report['result'], 'FAIL')
        self.assertEqual(report['buckets'][0]['refused_outside_prefix'], 1)
        self.assertNotIn(outside, [item['key'] for item in self.sim.s3('DeleteObject')])

    def test_the_never_versioned_bucket_takes_only_if_match_with_the_recorded_etag(self):
        self.refused('unversioned')
        self.refused('unversioned', if_match='*')
        self.refused('unversioned', if_match='"other-etag"')
        self.refused('unversioned', version_id='null')
        self.refused('unversioned', version_id='null', if_match='"own-etag"')
        with self.assertRaises(runner.Refused):
            self.observer.delete_physical('unversioned', PREFIX + 'other-key', if_match='"own-etag"')
        self.assertEqual(self.sim.s3(), [])


class OutDestinationTests(CorrectionCase):
    """F4: --out is checked where it really lands, links resolved, and so are all its ancestors."""

    def alias_to(self, target):
        link = self.tmp / 'alias'
        link.symlink_to(target, target_is_directory=True)
        return link

    def refused_out(self, out):
        self.assertEqual(self.main(self.argv(out=str(out))), runner.EXIT_USAGE, self.stderr)
        self.assert_no_aws()
        self.assertIn('inside a Git worktree', self.stderr)

    def test_a_direct_path_inside_git_is_refused(self):
        (self.tmp / 'repo' / '.git').mkdir(parents=True)
        self.refused_out(self.tmp / 'repo' / 'deep' / 'out')

    def test_an_alias_to_a_directory_inside_git_is_refused_and_nothing_is_written(self):
        (self.tmp / 'repo' / '.git').mkdir(parents=True)
        (self.tmp / 'repo' / 'inner').mkdir()
        link = self.alias_to(self.tmp / 'repo' / 'inner')
        self.refused_out(link / 'report')
        self.assertEqual(list((self.tmp / 'repo' / 'inner').iterdir()), [])

    def test_a_dot_dot_path_that_reaches_git_is_refused(self):
        (self.tmp / 'repo' / '.git').mkdir(parents=True)
        (self.tmp / 'other').mkdir()
        self.refused_out(self.tmp / 'other' / '..' / 'repo' / 'out')

    def test_an_alias_whose_target_is_outside_git_works_and_writes_at_the_target(self):
        target = self.tmp / 'real'
        target.mkdir()
        link = self.alias_to(target)
        self.assertEqual(self.main(self.argv(out=str(link / 'report'))), runner.EXIT_PASS, self.stdout + self.stderr)
        self.assertTrue((target / 'report' / 'report.json').is_file())

    def test_a_dangling_link_as_the_destination_exists_for_this_purpose(self):
        link = self.tmp / 'dangling'
        link.symlink_to(self.tmp / 'nowhere')
        self.assertEqual(self.main(self.argv(out=str(link))), runner.EXIT_USAGE)
        self.assertIn('--out already exists', self.stderr)
        self.assert_no_aws()


class NullVersionResponseTests(CorrectionCase):
    """F3-R1: a literal null from a successful write is not immutable ownership evidence."""

    @contextlib.contextmanager
    def null_response(self, marker):
        target = _state_path('go1-25-dev' if marker else 'dotnet10')
        method = '_DeleteObject' if marker else '_PutObject'
        original = getattr(Simulator, method)

        def response(sim, bucket, key, entry, headers, body):
            answer = original(sim, bucket, key, entry, headers, body)
            if (bucket.name == runner.VERSIONED_BUCKET and key == target
                    and 200 <= answer.status_code < 300 and 'versionId' not in entry['query']):
                bucket.objects[key][-1]['id'] = 'null'
                answer.headers['x-amz-version-id'] = 'null'
            return answer
        with mock.patch.object(Simulator, method, response):
            yield target

    def assert_null_preserved(self, report, target, scenario):
        bucket = report['cleanup']['buckets'][0]
        self.assertEqual(report['cleanup']['result'], 'FAIL')
        self.assertEqual(bucket['remaining'], 1)
        self.assertEqual([(x['key'], x['version_id']) for x in bucket['preserved']], [(target, 'null')])
        self.assertEqual([x['key'] for x in bucket['possible_leftovers']], [target])
        self.assertIn(scenario, bucket['possible_leftovers'][0]['where'])
        self.assertIn('null', bucket['possible_leftovers'][0]['why'])
        self.assertFalse(any(x['bucket'] == runner.VERSIONED_BUCKET and x['query'].get('versionId') == ['null']
                             for x in self.sim.s3('DeleteObject')), 'a null version must never be deleted')
        self.assertIn(target, self.sim.buckets[runner.VERSIONED_BUCKET].objects)

    def test_put_and_marker_null_responses_remain_unproven_and_preserved(self):
        for marker, scenario in ((False, 'H-01'), (True, 'H-08')):
            with self.subTest(marker=marker):
                self.fresh()
                with self.null_response(marker) as target:
                    report = self.run_report(runner.EXIT_CLEANUP)
                self.assert_null_preserved(report, target, scenario)

    def test_a_foreign_overwrite_of_either_null_creation_survives_cleanup(self):
        for marker, scenario in ((False, 'H-01'), (True, 'H-08')):
            with self.subTest(marker=marker):
                self.fresh()
                with self.null_response(marker) as target:
                    with self.foreign_before_cleanup((runner.VERSIONED_BUCKET, target,
                                                       _entry('null', b'foreign bytes after the observation'))):
                        report = self.run_report(runner.EXIT_CLEANUP)
                self.assert_null_preserved(report, target, scenario)
                self.assertEqual(self.sim.buckets[runner.VERSIONED_BUCKET].objects[target][-1]['body'],
                                 b'foreign bytes after the observation')


class H10HypothesisFactsTests(unittest.TestCase):
    """F2-R1: the two narrowed hypotheses require both observed facts, not a scenario success alone."""

    def rows(self, result, facts):
        return [row for row in sc.classify({'H-10': result}, {'H-10': facts})
                if row['id'] in ('KI-03 #5', 'KI-04 §5 null')]

    def assert_classification(self, result, facts, expected):
        rows = self.rows(result, facts)
        self.assertEqual(len(rows), 2)
        for row in rows:
            self.assertEqual(row['classification'], expected, row)
            self.assertEqual(row['decided_by'], ['H-10'])
            self.assertEqual(len(row['not_observed']), 3)
        return rows

    def test_confirmation_requires_both_matching_facts(self):
        for result in (sc.PASS, sc.OBSERVADO):
            with self.subTest(result=result):
                self.assert_classification(result, {'a_version_id': None, 'c_next_version_id_marker': 'null'},
                                           'CONFIRMADA_HOSPEDADA')

    def test_put_or_marker_divergence_is_reported_as_the_actual_observation(self):
        for fact, value in (('a_version_id', 'observed-put-id'),
                            ('c_next_version_id_marker', 'observed-page-marker'),
                            ('c_next_version_id_marker', None)):
            with self.subTest(fact=fact, value=value):
                facts = dict(a_version_id=None, c_next_version_id_marker='null')
                facts[fact] = value
                rows = self.assert_classification(sc.OBSERVADO, facts, 'DIVERGENTE')
                for row in rows:
                    self.assertIn(f'{fact}={value!r}', row['observed'])
                    self.assertNotIn('no VersionId on the put', row['observed'])

    def test_missing_evidence_is_not_the_same_as_an_observed_none(self):
        for facts, missing in (({}, 'a_version_id'), ({'a_version_id': None}, 'c_next_version_id_marker'),
                                ({'c_next_version_id_marker': 'null'}, 'a_version_id')):
            with self.subTest(facts=facts):
                rows = self.assert_classification(sc.OBSERVADO, facts, 'NAO_EXERCITADA')
                for row in rows:
                    self.assertIn(f'{missing}: not observed', row['observed'])

    def test_unexecuted_or_inconclusive_h10_cannot_confirm_even_with_matching_facts(self):
        for result in (sc.NAO_EXECUTADO, sc.INCONCLUSIVO):
            with self.subTest(result=result):
                rows = self.assert_classification(result,
                                                  {'a_version_id': None, 'c_next_version_id_marker': 'null'},
                                                  'NAO_EXERCITADA')
                for row in rows:
                    self.assertIn(result, row['observed'])
                    self.assertNotIn('each written once', row['observed'])

    def test_a_failed_h10_retains_the_contracted_divergent_classification(self):
        self.assert_classification(sc.FAIL, {'a_version_id': None, 'c_next_version_id_marker': 'null'},
                                   'DIVERGENTE')


class H10DivergentObservationTests(CorrectionCase):
    """A divergent premise changes its hypothesis, not the contracted global OBSERVADO semantics."""

    def test_a_divergent_put_version_is_observed_without_global_failure(self):
        target = _state_path('nodejs22-dev')
        original = Simulator._PutObject

        def response(sim, bucket, key, entry, headers, body):
            answer = original(sim, bucket, key, entry, headers, body)
            if bucket.name == runner.UNVERSIONED_BUCKET and key == target:
                answer.headers['x-amz-version-id'] = 'unexpected-version-id'
            return answer
        with mock.patch.object(Simulator, '_PutObject', response):
            report = self.run_report(runner.EXIT_PASS)
        self.assertEqual(self.scenarios(report)['H-10'], sc.OBSERVADO)
        self.assertEqual(report['cleanup']['result'], 'PASS')
        hypotheses = {x['id']: x for x in report['hypotheses']}
        for ident in ('KI-03 #5', 'KI-04 §5 null', 'PUT-03 [P]'):
            self.assertEqual(hypotheses[ident]['classification'], 'DIVERGENTE')
        self.assertIn('unexpected-version-id', hypotheses['KI-03 #5']['observed'])

    def test_a_divergent_page_marker_is_observed_without_global_failure(self):
        original = Simulator._ListObjectVersions
        changed = []

        def response(sim, bucket, key, entry, headers, body):
            answer = original(sim, bucket, key, entry, headers, body)
            if (bucket.name == runner.UNVERSIONED_BUCKET and not changed
                    and entry['query'].get('prefix') == [PREFIX + 'v2/DEV/state/nodejs24']):
                old = b'<NextVersionIdMarker>null</NextVersionIdMarker>'
                data = answer.content
                self.assertEqual(data.count(old), 1)
                changed.append(True)
                return _response(answer.status_code,
                                 data.replace(old, b'<NextVersionIdMarker>observed-marker</NextVersionIdMarker>'),
                                 answer.headers)
            return answer
        with mock.patch.object(Simulator, '_ListObjectVersions', response):
            report = self.run_report(runner.EXIT_PASS)
        self.assertTrue(changed)
        self.assertEqual(self.scenarios(report)['H-10'], sc.OBSERVADO)
        self.assertEqual(report['cleanup']['result'], 'PASS')
        hypotheses = {x['id']: x for x in report['hypotheses']}
        for ident in ('KI-03 #5', 'KI-04 §5 null', 'LST-04 [P]'):
            self.assertEqual(hypotheses[ident]['classification'], 'DIVERGENTE')
        self.assertIn('observed-marker', hypotheses['KI-04 §5 null']['observed'])


if __name__ == '__main__':
    unittest.main()
