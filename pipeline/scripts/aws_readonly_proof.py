"""Hosted read-only proof of the single pipeline role against the DEV records bucket (#207, #242).

Usage, run by .github/workflows/aws-readonly-proof.yml with the hash-locked AWS SDK of the job:
  aws_readonly_proof.py --out DIR --profile NAME --proof-start UTC --window-start UTC --window-end UTC
    (reads FACTORY_V2_DEV_ACCOUNT, FACTORY_V2_DEV_OPERATOR_ROLE_ARN and FACTORY_V2_DEV_RECORDS_BUCKET
     from the environment; region us-east-1, the one of the records bucket and of the registry)

What it does. One probe per read, in a fixed order, each recorded as ALLOWED, DENIED (the effective
AWS error, with the identifiers replaced), ERROR (anything else) or NOT_RUN (with the reason):
  identity       sts GetCallerIdentity: account and role of the assumed session must be the expected ones
  bucket         s3 HeadBucket, GetBucketVersioning, GetBucketLifecycleConfiguration, GetBucketPolicy
  versions       s3 ListObjectVersions, prefix v2/DEV/ only, the VersionId of the objects of the window
  cloudtrail     LookupEvents of CreateBucket, PutBucketVersioning, PutBucketPolicy, DeleteBucketPolicy
  config         AWS Config recorder, its status and, only if one records, the S3 bucket history
  registry       ecr DescribeRepositories and DescribeImages of the stable tag of each image repository
A DENIED probe is a result, not a failure: it is what the role is allowed to do, observed.

The lifecycle read (G-6 of #234, D59 section 2) is also stated on its own, in ``lifecycle_read`` of the report
and in a line of the summary, as exactly one of: ALLOWED_WITH_CONFIGURATION (the read worked and returned a
configuration), ALLOWED_NO_CONFIGURATION (the read worked and the bucket has none: NoSuchLifecycleConfiguration),
DENIED (AccessDenied or its equivalents: the role does not hold s3:GetLifecycleConfiguration, the IAM action of
the GetBucketLifecycleConfiguration API), or ERROR / NOT_RUN. Only a NoSuchLifecycleConfiguration answer is an
absence: S3 sends it only to a caller that is allowed to read, so it is evidence of the permission.

Read only, by construction. ``install()`` replaces ``botocore.session.Session.create_client`` so that
every client of the process, the credential provider included, gets a ``before-call`` handler, first
among its handlers, that refuses any (service, operation) outside READ_OPERATIONS before the request
is built, signed or sent; ListObjectVersions is also refused for any prefix but v2/DEV/. Nothing here
tries a write to learn that it is denied: the denied reads are the evidence, a write is never sent.
The role can write (the owner's single role, D-KI33-5); nothing in IAM makes this read only.
What it does not cover: a client made outside Session.create_client, a child process, code that
removes the handler, and what the role is allowed to write.

Output. ``report.json`` and ``summary.md`` in --out: closed values, counts, instants, SHA-256 digests
and the sanitized AWS error. Never an account, ARN, role, bucket, session, address, key name or the
text of an exception. The writer refuses to write a file in which one of those literals remains.
Exit status: 0 every probe has an outcome and the identity matched; 1 a probe ERROR, a refusal of the
guard, an identity that does not match, or a report that could not be sanitized; 2 a usage error.
"""
import argparse
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone

REGION = 'us-east-1'
PREFIX = 'v2/DEV/'
REPOSITORY_PREFIX = 'image-base-'
MAX_PAGES = 200
MAX_REPOSITORIES = 40
EVENT_NAMES = ('CreateBucket', 'PutBucketVersioning', 'PutBucketPolicy', 'DeleteBucketPolicy')
READ_OPERATIONS = {
    'sts': frozenset({'GetCallerIdentity', 'AssumeRoleWithWebIdentity'}),
    's3': frozenset({'HeadBucket', 'GetBucketVersioning', 'GetBucketLifecycleConfiguration',
                     'GetBucketPolicy', 'ListObjectVersions'}),
    'cloudtrail': frozenset({'LookupEvents'}),
    'config': frozenset({'DescribeConfigurationRecorders', 'DescribeConfigurationRecorderStatus',
                         'GetResourceConfigHistory'}),
    'ecr': frozenset({'DescribeRepositories', 'DescribeImages'}),
}
INSTANT = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z')
PROFILE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]{0,63}')
ROLE_ARN = re.compile(r'arn:aws:iam::([0-9]{12}):role/([A-Za-z0-9+=,.@_-]{1,64})')


class WriteRefused(Exception):
    """An AWS operation outside READ_OPERATIONS was attempted; it was not signed nor sent."""


# --- the guard ----------------------------------------------------------------------------------

class Guard:
    """The list of allowed reads and what the handler saw, in order."""

    def __init__(self, allowed=READ_OPERATIONS):
        self.allowed = {service: frozenset(names) for service, names in allowed.items()}
        self.seen, self.refused = [], []

    def check(self, model=None, params=None, **_):
        service = getattr(getattr(model, 'service_model', None), 'service_name', None)
        operation = getattr(model, 'name', None)
        if not (isinstance(service, str) and isinstance(operation, str)):
            self.refused.append(('?', '?'))
            raise WriteRefused('an AWS call whose service or operation cannot be read is refused')
        if operation not in self.allowed.get(service, frozenset()):
            self.refused.append((service, operation))
            raise WriteRefused(f'{service} {operation} is not a read of this proof')
        if (service, operation) == ('s3', 'ListObjectVersions'):
            # `params` of before-call is the request dict: the S3 prefix is in its query string.
            query = params.get('query_string') if isinstance(params, dict) else None
            if not (isinstance(query, dict) and query.get('prefix') == PREFIX):
                self.refused.append((service, operation))
                raise WriteRefused(f's3 ListObjectVersions outside the prefix {PREFIX}')
        self.seen.append((service, operation))

    def attach(self, client):
        client.meta.events.register_first('before-call', self.check, unique_id='aws-readonly-proof-guard')
        return client


def install(guard):
    """Install the guard for the whole process; fails closed when botocore lacks the method."""
    import botocore.session   # the pinned SDK of the job
    original = getattr(botocore.session.Session, 'create_client', None)
    if not callable(original):
        raise RuntimeError('botocore.session.Session.create_client is missing; the guard cannot be installed')

    def create_client(self, *args, **kwargs):
        return guard.attach(original(self, *args, **kwargs))

    botocore.session.Session.create_client = create_client


# --- the sanitizer ------------------------------------------------------------------------------

class Sanitizer:
    """Replace the identifiers of the run; refuse to write a text in which one remains."""

    def __init__(self, account, role_arn, bucket):
        match = ROLE_ARN.fullmatch(role_arn)
        self.role = match.group(2) if match else ''
        self.literals = [(role_arn, '<ARN>'), (bucket, '<BUCKET>'), (self.role, '<ROLE>')]
        # The account only as a whole run of digits: 12 digits inside a 64-hex digest are not an account.
        self.rules = [(re.compile(f'(?<![0-9A-Za-z]){re.escape(account)}(?![0-9A-Za-z])'), '<ACCOUNT>'), (re.compile(r'arn:aws[a-z-]*:[^\s"\',;]*'), '<ARN>'), (re.compile(r'\bARO[A-Z0-9]{12,}'), '<ROLE-ID>'),
                      (re.compile(r'(?<![0-9A-Za-z])[0-9]{12}(?![0-9A-Za-z])'), '<ACCOUNT>'),
                      (re.compile(r'\b[0-9]{1,3}(?:\.[0-9]{1,3}){3}\b'), '<ADDRESS>')]

    def text(self, value):
        for literal, placeholder in self.literals:
            if literal:
                value = value.replace(literal, placeholder)
        for pattern, placeholder in self.rules:
            value = pattern.sub(placeholder, value)
        return value

    def clean(self, value):
        """The sanitized copy of a JSON value, text by text."""
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, list):
            return [self.clean(item) for item in value]
        if isinstance(value, dict):
            return {self.text(str(key)): self.clean(item) for key, item in value.items()}
        return value

    def remains(self, value):
        return any(literal and literal in value for literal, _ in self.literals) or 'arn:aws' in value \
            or self.rules[0][0].search(value) is not None


# --- the probes ---------------------------------------------------------------------------------

def _instant(text):
    return datetime.strptime(text, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)


def _iso(value):
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    return None


def _digest(lines):
    return hashlib.sha256('\n'.join(sorted(lines)).encode('utf-8')).hexdigest()


def _error(error, sanitizer):
    """The effective AWS error of a denied or failed read: code, status, request id, sanitized message."""
    response = getattr(error, 'response', None)
    response = response if isinstance(response, dict) else {}
    detail = response.get('Error') if isinstance(response.get('Error'), dict) else {}
    meta = response.get('ResponseMetadata') if isinstance(response.get('ResponseMetadata'), dict) else {}
    code, message = detail.get('Code'), detail.get('Message')
    request_id = meta.get('RequestId')
    action = DENIED_ACTION.search(message) if isinstance(message, str) else None
    return {
        'exception': type(error).__name__,
        'code': code if isinstance(code, str) and re.fullmatch(r'[A-Za-z0-9._:-]{1,64}', code) else None,
        'http_status': meta.get('HTTPStatusCode') if isinstance(meta.get('HTTPStatusCode'), int) else None,
        'request_id': request_id if isinstance(request_id, str) and re.fullmatch(r'[A-Za-z0-9=+/_.-]{1,64}', request_id) else None,
        'message': sanitizer.text(message)[:600] if isinstance(message, str) else None,
        # The IAM action the service says was not allowed, when its message names one in the closed form.
        'denied_action': action.group(1) if action else None,
    }


DENIED_ACTION = re.compile(r'is not authorized to perform: ([A-Za-z0-9-]{1,32}:[A-Za-z0-9*]{1,64})(?![A-Za-z0-9*])')
LIFECYCLE_IAM_ACTION = 's3:GetLifecycleConfiguration'   # the IAM action of the GetBucketLifecycleConfiguration API
DENIED_CODES = frozenset({'AccessDenied', 'AccessDeniedException', 'UnauthorizedOperation', 'Forbidden', '403',
                          'AuthorizationError', 'UnrecognizedClientException'})
ABSENT_CODES = frozenset({'NoSuchLifecycleConfiguration', 'NoSuchBucketPolicy', 'ImageNotFoundException'})


class Probe:
    """Run one read and record its outcome; the guard's refusal is never swallowed."""

    def __init__(self, sanitizer):
        self.sanitizer = sanitizer
        self.results = []
        self.last_value = None

    def run(self, name, service, operation, function, facts=None):
        entry = {'probe': name, 'service': service, 'operation': operation}
        try:
            value = function()
        except WriteRefused:
            raise
        except Exception as error:   # noqa: BLE001 -- recorded as closed data, never re-raised
            detail = _error(error, self.sanitizer)
            code = detail['code']
            if code in ABSENT_CODES:
                entry.update(outcome='ALLOWED', absent=True, error=detail)
            elif code in DENIED_CODES or detail['http_status'] == 403:
                entry.update(outcome='DENIED', error=detail)
            else:
                entry.update(outcome='ERROR', error=detail)
        else:
            self.last_value = value
            entry.update(outcome='ALLOWED', facts=facts(value) if facts else {})
        self.results.append(entry)
        return entry

    def skip(self, name, service, operation, reason):
        entry = {'probe': name, 'service': service, 'operation': operation, 'outcome': 'NOT_RUN', 'reason': reason}
        self.results.append(entry)
        return entry


def _paginate(call, token_in, token_out, items, maximum=MAX_PAGES, **params):
    """All items of a paginated read; (items, complete) with complete False when the page cap is hit."""
    found, token = [], None
    for _ in range(maximum):
        page = call(**params, **({token_in: token} if token else {}))
        found.extend(page.get(items) or [])
        token = page.get(token_out)
        if not token:
            return found, True
    return found, False


def _identity(probe, sts, account, role):
    def facts(response):
        arn = response.get('Arn') if isinstance(response.get('Arn'), str) else ''
        match = re.fullmatch(r'arn:aws:sts::([0-9]{12}):assumed-role/([^/]+)/[^/]+', arn)
        return {'account_matches': response.get('Account') == account, 'assumed_role': bool(match),
                'role_matches': bool(match) and match.group(2) == role and match.group(1) == account}
    return probe.run('identity', 'sts', 'GetCallerIdentity', sts.get_caller_identity, facts)


def _versioning(response):
    status = response.get('Status')
    return {'status': status if status in ('Enabled', 'Suspended') else None, 'status_present': 'Status' in response,
            'mfa_delete': response.get('MFADelete') if response.get('MFADelete') in ('Enabled', 'Disabled') else None}


def _lifecycle(response):
    rules = [rule for rule in response.get('Rules') or [] if isinstance(rule, dict)]
    active = [rule for rule in rules if rule.get('Status') == 'Enabled']
    expiring = [rule for rule in active if 'Expiration' in rule or 'NoncurrentVersionExpiration' in rule]
    return {'rules': len(rules), 'enabled_rules': len(active), 'enabled_rules_with_expiration': len(expiring)}


def _policy(response):
    text = response.get('Policy')
    try:
        document = json.loads(text)
    except (TypeError, ValueError):
        return {'parsed': False}
    statements = document.get('Statement') if isinstance(document, dict) else None
    statements = statements if isinstance(statements, list) else []

    def values(statement, key):
        value = statement.get(key)
        return [value] if isinstance(value, str) else [item for item in value or [] if isinstance(item, str)]

    guard = [item for item in statements if isinstance(item, dict) and item.get('Effect') == 'Deny'
             and 's3:PutBucketVersioning' in values(item, 'Action')]
    wildcard = [item for item in guard if item.get('Principal') == '*' or item.get('Principal') == {'AWS': '*'}]
    canonical = json.dumps(document, sort_keys=True, separators=(',', ':'))
    return {'parsed': True, 'statements': len(statements),
            'sids': sorted(item['Sid'] for item in statements if isinstance(item, dict) and isinstance(item.get('Sid'), str)),
            'deny_put_bucket_versioning': len(guard), 'deny_put_bucket_versioning_wildcard_principal': len(wildcard),
            'policy_sha256': hashlib.sha256(canonical.encode('utf-8')).hexdigest()}


def _versions(s3, bucket, account, window_start, window_end):
    """The ListObjectVersions probe: a function and its facts, over the pages of one listing."""
    box = {}

    def call():
        items, token = [], {}
        for _ in range(MAX_PAGES):
            page = s3.list_object_versions(Bucket=bucket, Prefix=PREFIX, ExpectedBucketOwner=account, **token)
            items.extend(dict(item, _kind='version') for item in page.get('Versions') or [])
            items.extend(dict(item, _kind='marker') for item in page.get('DeleteMarkers') or [])
            if not page.get('IsTruncated'):
                box['complete'] = True
                return items
            token = {'KeyMarker': page.get('NextKeyMarker'), 'VersionIdMarker': page.get('NextVersionIdMarker')}
            token = {key: value for key, value in token.items() if value}
        box['complete'] = False
        return items

    def facts(items):
        low, high = _instant(window_start), _instant(window_end)
        inside = [item for item in items if isinstance(item.get('LastModified'), datetime)
                  and low <= item['LastModified'].astimezone(timezone.utc) <= high]
        lines = [f"{item.get('Key')}|{item.get('VersionId')}|{_iso(item.get('LastModified'))}" for item in inside]
        stamps = sorted(_iso(item['LastModified']) for item in inside)
        real = [item for item in inside if item['_kind'] == 'version' and item.get('VersionId') not in (None, 'null')]
        return {'prefix': PREFIX, 'listing_complete': box.get('complete', False), 'versions': sum(i['_kind'] == 'version' for i in items),
                'delete_markers': sum(i['_kind'] == 'marker' for i in items),
                'null_version_ids': sum(i.get('VersionId') in (None, 'null') for i in items),
                'window': {'start': window_start, 'end': window_end, 'objects': len(inside),
                           'with_real_version_id': len(real), 'null_version_ids': sum(i.get('VersionId') in (None, 'null') for i in inside),
                           'delete_markers': sum(i['_kind'] == 'marker' for i in inside),
                           'first': stamps[0] if stamps else None, 'last': stamps[-1] if stamps else None,
                           'objects_sha256': _digest(lines)}}
    return call, facts


def _lookup(cloudtrail, event_name, bucket, role, start, end):
    """The LookupEvents probe of one EventName: events of this bucket only, classed, never raw."""
    def call():
        events, complete = _paginate(cloudtrail.lookup_events, 'NextToken', 'NextToken', 'Events', LookupAttributes=[
            {'AttributeKey': 'EventName', 'AttributeValue': event_name}], StartTime=_instant(start), EndTime=_instant(end))
        return events, complete

    def facts(value):
        events, complete = value
        mine = []
        for event in events:
            try:
                body = json.loads(event.get('CloudTrailEvent') or '')
            except (TypeError, ValueError):
                continue
            request = body.get('requestParameters') if isinstance(body, dict) else None
            if isinstance(request, dict) and request.get('bucketName') == bucket:
                mine.append(body)
        rows = []
        for body in sorted(mine, key=lambda item: str(item.get('eventTime'))):
            identity = body.get('userIdentity') if isinstance(body.get('userIdentity'), dict) else {}
            arn = identity.get('arn') if isinstance(identity.get('arn'), str) else ''
            if identity.get('type') == 'AssumedRole' and f'assumed-role/{role}/' in arn:
                actor = 'PIPELINE_ROLE'
            else:
                actor = str(identity.get('type') or 'UNKNOWN')
            versioning = (body.get('requestParameters') or {}).get('VersioningConfiguration')
            row = {'event_time': body.get('eventTime'), 'actor': actor, 'error_code': body.get('errorCode')}
            if isinstance(versioning, dict):
                row['versioning_status'] = versioning.get('Status')
            rows.append(row)
        return {'event_name': event_name, 'range': {'start': start, 'end': end}, 'lookup_complete': complete,
                'events_seen': len(events), 'events_for_bucket': len(rows), 'events': rows}
    return call, facts


def _recorder(probe, config, bucket, start, end):
    recorders = probe.run('config-recorders', 'config', 'DescribeConfigurationRecorders',
                          config.describe_configuration_recorders,
                          lambda response: {'recorders': len(response.get('ConfigurationRecorders') or [])})
    status = probe.run('config-recorder-status', 'config', 'DescribeConfigurationRecorderStatus',
                       config.describe_configuration_recorder_status,
                       lambda response: {'recording': sum(bool(item.get('recording')) for item in response.get('ConfigurationRecordersStatus') or [])})
    if recorders.get('outcome') != 'ALLOWED' or status.get('outcome') != 'ALLOWED':
        return probe.skip('config-bucket-history', 'config', 'GetResourceConfigHistory', 'THE_RECORDER_READS_WERE_NOT_ALLOWED')
    if not (recorders['facts']['recorders'] and status['facts']['recording']):
        return probe.skip('config-bucket-history', 'config', 'GetResourceConfigHistory', 'NO_RECORDER_RECORDING')

    def facts(items):
        rows = []
        for item in items:
            try:
                body = json.loads(item.get('configuration') or '{}')
            except (TypeError, ValueError):
                body = {}
            versioning = body.get('versioningConfiguration') if isinstance(body, dict) else None
            rows.append({'capture_time': _iso(item.get('configurationItemCaptureTime')), 'status': item.get('configurationItemStatus'),
                         'versioning': versioning.get('status') if isinstance(versioning, dict) else None})
        return {'items': len(rows), 'history': rows}
    return probe.run('config-bucket-history', 'config', 'GetResourceConfigHistory',
                     lambda: _paginate(config.get_resource_config_history, 'nextToken', 'nextToken', 'configurationItems',
                                       resourceType='AWS::S3::Bucket', resourceId=bucket, chronologicalOrder='Forward',
                                       laterTime=_instant(start), earlierTime=_instant(end))[0], facts)


def _registry(probe, ecr, account):
    def names(items):
        found = sorted(item['repositoryName'] for item in items if str(item.get('repositoryName', '')).startswith(REPOSITORY_PREFIX))
        return {'repositories': len(found), 'names': found}
    entry = probe.run('registry-repositories', 'ecr', 'DescribeRepositories',
                      lambda: _paginate(ecr.describe_repositories, 'nextToken', 'nextToken', 'repositories', registryId=account)[0], names)
    if entry['outcome'] != 'ALLOWED':
        return
    for name in entry['facts']['names'][:MAX_REPOSITORIES]:
        def facts(response):
            digests = sorted({item.get('imageDigest') for item in response.get('imageDetails') or [] if item.get('imageDigest')})
            return {'digests': digests}
        probe.run(f'registry-stable:{name}', 'ecr', 'DescribeImages',
                  lambda name=name: ecr.describe_images(registryId=account, repositoryName=name, imageIds=[{'imageTag': 'stable'}]), facts)


def lifecycle_read(results):
    """The statement of the lifecycle read: one closed verdict, never inferred from a missing probe.

    ALLOWED_NO_CONFIGURATION needs the NoSuchLifecycleConfiguration code itself (an absence of another kind,
    or any other error, is ERROR): S3 answers it only to a caller allowed to read the configuration.
    """
    entry = next((item for item in results if item['probe'] == 'bucket-lifecycle'), None)
    error = (entry or {}).get('error') or {}
    if entry is None:
        verdict = 'NOT_RUN'
    elif entry['outcome'] == 'ALLOWED' and not entry.get('absent'):
        verdict = 'ALLOWED_WITH_CONFIGURATION'
    elif entry['outcome'] == 'ALLOWED' and error.get('code') == 'NoSuchLifecycleConfiguration':
        verdict = 'ALLOWED_NO_CONFIGURATION'
    elif entry['outcome'] in ('DENIED', 'NOT_RUN'):
        verdict = entry['outcome']
    else:
        verdict = 'ERROR'
    return {'api_operation': 's3:GetBucketLifecycleConfiguration', 'iam_action': LIFECYCLE_IAM_ACTION, 'verdict': verdict,
            'error_code': error.get('code'), 'denied_action': error.get('denied_action')}


# --- the run ------------------------------------------------------------------------------------

def build_report(clients, config, guard):
    """Every probe, in order, over injected clients. The identity must match before anything else is read."""
    sanitizer = Sanitizer(config['account'], config['role_arn'], config['bucket'])
    probe = Probe(sanitizer)
    account, bucket, role = config['account'], config['bucket'], sanitizer.role
    identity = _identity(probe, clients['sts'], account, role)
    if identity['outcome'] != 'ALLOWED' or not identity['facts'].get('role_matches'):
        report = {'identity_matched': False, 'probes': probe.results}
    else:
        s3, owner = clients['s3'], {'ExpectedBucketOwner': account}
        probe.run('bucket-head', 's3', 'HeadBucket', lambda: s3.head_bucket(Bucket=bucket, **owner),
                  lambda response: {'bucket_region_header': (response.get('BucketRegion') or response.get('ResponseMetadata', {}).get('HTTPHeaders', {}).get('x-amz-bucket-region'))})
        probe.run('bucket-versioning', 's3', 'GetBucketVersioning', lambda: s3.get_bucket_versioning(Bucket=bucket, **owner), _versioning)
        probe.run('bucket-lifecycle', 's3', 'GetBucketLifecycleConfiguration',
                  lambda: s3.get_bucket_lifecycle_configuration(Bucket=bucket, **owner), _lifecycle)
        probe.run('bucket-policy', 's3', 'GetBucketPolicy', lambda: s3.get_bucket_policy(Bucket=bucket, **owner), _policy)
        call, facts = _versions(s3, bucket, account, config['window_start'], config['window_end'])
        probe.run('object-versions', 's3', 'ListObjectVersions', call, facts)
        for name in EVENT_NAMES:
            call, facts = _lookup(clients['cloudtrail'], name, bucket, role, config['proof_start'], config['report_end'])
            probe.run(f'cloudtrail:{name}', 'cloudtrail', 'LookupEvents', call, facts)
        _recorder(probe, clients['config'], bucket, config['proof_start'], config['report_end'])
        _registry(probe, clients['ecr'], account)
        report = {'identity_matched': True, 'probes': probe.results}
    outcomes = [item['outcome'] for item in probe.results]
    report.update({
        'schema_version': 1, 'region': REGION, 'prefix': PREFIX,
        'range': {key: config[key] for key in ('proof_start', 'window_start', 'window_end', 'report_end')},
        'summary': {name: outcomes.count(name) for name in ('ALLOWED', 'DENIED', 'ERROR', 'NOT_RUN')},
        'allowed': [f"{item['service']}:{item['operation']}" for item in probe.results if item['outcome'] == 'ALLOWED'],
        'denied': [f"{item['service']}:{item['operation']}" for item in probe.results if item['outcome'] == 'DENIED'],
        'guard': {'seen': sorted({f'{service}:{operation}' for service, operation in guard.seen}),
                  'refused': sorted({f'{service}:{operation}' for service, operation in guard.refused})},
        'lifecycle_read': lifecycle_read(probe.results), 'writes_attempted': 0})
    return sanitizer.clean(report), sanitizer


def summary_text(report):
    lines = ['## AWS read-only proof', '', f"identity matched: {report['identity_matched']}  ",
             f"ALLOWED {report['summary']['ALLOWED']}, DENIED {report['summary']['DENIED']}, "
             f"ERROR {report['summary']['ERROR']}, NOT_RUN {report['summary']['NOT_RUN']}", '',
             f"bucket lifecycle read ({report['lifecycle_read']['iam_action']}): {report['lifecycle_read']['verdict']}", '',
             '| probe | operation | outcome | detail |', '|---|---|---|---|']
    for item in report['probes']:
        error = item.get('error') or {}
        detail = error.get('code') or item.get('reason') or ('absent' if item.get('absent') else '')
        lines.append(f"| {item['probe']} | {item['service']}:{item['operation']} | {item['outcome']} | {detail} |")
    return '\n'.join(lines) + '\n'


def write_outputs(report, sanitizer, out):
    """report.json and summary.md in `out`; refuses, writing nothing, when an identifier remains."""
    texts = {'report.json': json.dumps(report, indent=2, sort_keys=True) + '\n', 'summary.md': summary_text(report)}
    if any(sanitizer.remains(text) for text in texts.values()):
        return False
    os.makedirs(out, exist_ok=True)
    for name, text in texts.items():
        with open(os.path.join(out, name), 'w', encoding='utf-8') as handle:
            handle.write(text)
    return True


def boto3_clients(profile):
    import boto3   # the pinned SDK of the job; only for the real run
    session = boto3.session.Session(profile_name=profile, region_name=REGION)
    return {name: session.client(name) for name in ('sts', 's3', 'cloudtrail', 'config', 'ecr')}


def _arguments(argv):
    parser = argparse.ArgumentParser(prog='aws_readonly_proof.py')
    parser.add_argument('--out', required=True)
    parser.add_argument('--profile', required=True)
    for name in ('--proof-start', '--window-start', '--window-end'):
        parser.add_argument(name, required=True)
    return parser.parse_args(argv)


def _valid(args, environ):
    """Every argument in its form, before any read; a value is never echoed."""
    instants = [args.proof_start, args.window_start, args.window_end]
    if not (PROFILE.fullmatch(args.profile) and all(INSTANT.fullmatch(item) for item in instants)):
        return False
    try:
        start, low, high = (_instant(item) for item in instants)
    except ValueError:
        return False
    match = ROLE_ARN.fullmatch(environ.get('FACTORY_V2_DEV_OPERATOR_ROLE_ARN', ''))
    return (start <= low <= high and bool(match) and match.group(1) == environ.get('FACTORY_V2_DEV_ACCOUNT')
            and bool(re.fullmatch(r'[a-z0-9][a-z0-9-]{1,61}[a-z0-9]', environ.get('FACTORY_V2_DEV_RECORDS_BUCKET', ''))))


def main(argv, environ=os.environ, clients=None, now=None, guard=None):
    try:
        args = _arguments(argv)
    except SystemExit:
        return 2
    if not _valid(args, environ):
        print('::error::an argument or a variable is not in its form', file=sys.stderr)
        return 2
    config = {'account': environ['FACTORY_V2_DEV_ACCOUNT'], 'role_arn': environ['FACTORY_V2_DEV_OPERATOR_ROLE_ARN'],
              'bucket': environ['FACTORY_V2_DEV_RECORDS_BUCKET'], 'proof_start': args.proof_start,
              'window_start': args.window_start, 'window_end': args.window_end,
              'report_end': _iso(now or datetime.now(timezone.utc))}
    guard = guard or Guard()
    try:
        if clients is None:
            install(guard)
            clients = boto3_clients(args.profile)
        report, sanitizer = build_report(clients, config, guard)
    except WriteRefused:
        print('::error::a non-read AWS operation was refused before it was sent')
        return 1
    except Exception as error:   # noqa: BLE001 -- e.g. no credentials: closed, type only
        print(f'::error::the proof did not run ({type(error).__name__})')
        return 1
    if not write_outputs(report, sanitizer, args.out):
        print('::error::an identifier remains after sanitizing; nothing is written')
        return 1
    print(summary_text(report))
    bad = report['summary']['ERROR'] or report['guard']['refused'] or not report['identity_matched']
    if bad:
        print('::error::the proof is not complete: an ERROR, a refusal or an identity that does not match')
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
