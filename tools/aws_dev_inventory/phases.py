"""The three phases: their reads (CL-10 §9.2, §9.3 and the role read-back), two rounds, the lines.

Each phase runs the same reads twice (lição 6). Both rounds begin with ``GetCallerIdentity``: an
account or ARN that is not the expected one, or an identity read that does not conclude, stops the
phase with no other call (§9.1). A read whose sanitized hash differs between the rounds, or that
exists in one round only, makes every line that uses it ``NOT_PROVEN`` ("changed during the
reading"), never ``PASS`` nor ``FAIL``. The lines are evaluated on the first round.

Equal hashes in the two rounds show the same observation at two instants; they do not exclude a
change between the rounds, even one reverted (A, B, A). The same holds for a reference hash of the
``role`` phase: equal means equal documents at the two reads, not a role that did not change.

A line result is one of ``PASS``, ``FAIL``, ``NOT_PROVEN`` and ``OBSERVED`` (a record that never
blocks), the four results of §9.4. ``absence_confirmed`` marks a ``PASS`` that rests on a "not
found" code the line lists as the expected absence. ``401``/``403`` and ``AccessDenied`` are never
an absence: they are findings, kept apart from the divergences. A line marks ``divergent`` when what
it read differs from what it expects, and ``denied`` lists its reads that were denied in either
round. A denied read never leaves its line ``PASS`` or ``OBSERVED`` and never lets the phase be
``GO`` or ``PASS`` (§9.1: "Um ``AccessDenied`` é achado, nunca GO"), even in a line that does not
block; the one exception is the contract's own: a ``403`` on a V1 bucket name in I-02 is registered
as a name taken by a third party, without blocking.
"""

import dataclasses
import json
import pathlib
import urllib.parse

from . import (ABSENT_REPOSITORY, ACCOUNT, ATHENA_WORKGROUP, BASE_TAGS, CONFORMANCE_REPOSITORY,
               CONFORMANCE_ROLE, GLUE_DATABASE, IMAGE_BASE_PREFIX, OIDC_AUDIENCE, OIDC_PROVIDER_ARN,
               OPERATOR_ROLE, REGION, STATE_BUCKET, TRUST_SEARCH_STRINGS, V1_BUCKETS_USE1, V1_POLICY_ARN,
               V1_ROLES, V1_TFSTATE_BUCKET, V2_BUCKETS)
from . import requirements as req
from .canonical import DocumentError, decode_document, document_sha256, policy_comparison_form, shape_problem
from .reading import ACCESS_DENIED, EXPECTED, NOT_PROVEN, OK, PhaseStopped, Reading
from .session import GuardRefusal

CHECKS_PATH = pathlib.Path(__file__).resolve().parent / 'data' / 'checks.json'
PASS, FAIL, OBSERVED = 'PASS', 'FAIL', 'OBSERVED'
DENIED = 'denied'  # what a per-read check answers when the read was refused (a finding, not a divergence)
PHASES = ('inventory', 'readback', 'role')

ALLOWED = {
    'inventory': {
        ('sts', 'GetCallerIdentity'), ('s3', 'HeadBucket'), ('s3', 'ListBuckets'),
        ('ecr', 'DescribeRepositories'), ('ecr', 'GetRegistryScanningConfiguration'), ('ecr', 'GetRegistryPolicy'),
        ('ecr', 'DescribeRegistry'), ('ecr', 'DescribePullThroughCacheRules'),
        ('ecr', 'DescribeRepositoryCreationTemplates'),
        ('iam', 'GetRole'), ('iam', 'ListRolePolicies'), ('iam', 'GetRolePolicy'), ('iam', 'ListAttachedRolePolicies'),
        ('iam', 'GetPolicy'), ('iam', 'ListRoles'), ('iam', 'ListOpenIDConnectProviders'),
        ('iam', 'GetOpenIDConnectProvider'), ('iam', 'GetUser'), ('iam', 'ListAttachedUserPolicies'),
        ('iam', 'ListUserPolicies'), ('s3-control', 'GetPublicAccessBlock'),
        ('cloudtrail', 'DescribeTrails'), ('cloudtrail', 'ListEventDataStores'), ('cloudtrail', 'GetEventSelectors'),
        ('glue', 'GetDatabase'), ('athena', 'GetWorkGroup'),
    },
    'readback': {
        ('sts', 'GetCallerIdentity'), ('s3', 'HeadBucket'), ('s3', 'GetBucketVersioning'),
        ('s3', 'GetBucketOwnershipControls'), ('s3', 'GetPublicAccessBlock'), ('s3', 'GetBucketEncryption'),
        ('s3', 'GetBucketPolicy'), ('s3', 'GetBucketLifecycleConfiguration'), ('s3', 'GetObjectLockConfiguration'),
        ('s3', 'GetBucketTagging'), ('s3', 'ListObjectVersions'),
        ('ecr', 'DescribeRepositories'), ('ecr', 'GetLifecyclePolicy'), ('ecr', 'GetRepositoryPolicy'),
        ('ecr', 'ListTagsForResource'),
        ('iam', 'GetRole'), ('iam', 'ListRolePolicies'), ('iam', 'GetRolePolicy'), ('iam', 'ListAttachedRolePolicies'),
        ('iam', 'ListRoles'), ('iam', 'GetOpenIDConnectProvider'),
    },
    'role': {
        ('sts', 'GetCallerIdentity'), ('iam', 'GetRole'), ('iam', 'ListRolePolicies'), ('iam', 'GetRolePolicy'),
        ('iam', 'ListAttachedRolePolicies'),
    },
}


def _substitute(value):
    if isinstance(value, str):
        return value.replace('{account}', ACCOUNT)
    if isinstance(value, list):
        return [_substitute(item) for item in value]
    if isinstance(value, dict):
        return {_substitute(key): _substitute(item) for key, item in value.items()}
    return value


def load_checks(path=CHECKS_PATH):
    data = _substitute(json.loads(pathlib.Path(path).read_text(encoding='utf-8')))
    return {line['id']: line for line in data['lines']}, data['not_proven_by_readback']


@dataclasses.dataclass
class LineResult:
    id: str
    result: str
    detail: str
    observed: object = None
    absence_confirmed: bool = False
    notes: list = dataclasses.field(default_factory=list)
    reads: list = dataclasses.field(default_factory=list)
    requirement_rows: list = dataclasses.field(default_factory=list)
    changed: bool = False
    divergent: bool = False                   # what was read differs from what the line expects
    denied: list = dataclasses.field(default_factory=list)              # reads denied, in either round
    registered_denials: list = dataclasses.field(default_factory=list)  # I-02: a 403 on a V1 name
    requirements: bool = False                # the line takes its result from the requirements table
    pending_amendment: bool = False           # ... and no row of the table applies to it yet
    reason: str = None                        # why a NOT_PROVEN, when the line knows it


class IdentityStop(Exception):
    def __init__(self, read, reason):
        super().__init__(reason)
        self.read = read
        self.reason = reason


@dataclasses.dataclass
class Options:
    expected_arn: str
    principals: tuple = ()
    accepted_trusts: dict = dataclasses.field(default_factory=dict)  # role name -> canonical SHA-256
    expected_trust_sha256: str = None
    expected_inline_sha256: str = None


class RepositoryFiles:
    """Fixtures and lifecycles at the execution SHA (the worktree, which is clean at HEAD)."""

    def __init__(self, root):
        self.root = pathlib.Path(root)

    def json(self, relative):
        return json.loads((self.root / relative).read_text(encoding='utf-8'))

    def artifacts(self):
        return list(self.json('infra/catalog/artifacts.json'))

    def repositories(self):
        return [IMAGE_BASE_PREFIX + artifact for artifact in self.artifacts()] + [CONFORMANCE_REPOSITORY]


class Round:
    """One round of a phase: every read goes through here and is kept by its id."""

    def __init__(self, executor):
        self.executor = executor
        self.reads = {}
        self.order = []

    def read(self, reading):
        if reading.rid in self.reads:
            raise ValueError(f'read {reading.rid} twice in one round')
        result = self.executor.read(reading)
        self.reads[reading.rid] = result
        self.order.append(reading.rid)
        return result


# Reads ------------------------------------------------------------------------------------------

def _identity(round_, line, expected_arn):
    read = round_.read(Reading(f'{line}', line, 'sts', 'GetCallerIdentity', {}))
    if read.outcome != OK:
        raise IdentityStop(read, f'the identity read did not conclude ({read.outcome})')
    if read.data.get('Account') != ACCOUNT:
        raise IdentityStop(read, 'the account is not the DEV account')
    if read.data.get('Arn') != expected_arn:
        raise IdentityStop(read, 'the ARN is not the expected one')
    return read


def read_role(round_, line, name):
    """GetRole, ListRolePolicies, GetRolePolicy (each inline by name) and ListAttachedRolePolicies."""
    absent = frozenset({'NoSuchEntity'})
    get = round_.read(Reading(f'{line}:{name}:GetRole', line, 'iam', 'GetRole', {'RoleName': name}, absent))
    names = round_.read(Reading(f'{line}:{name}:ListRolePolicies', line, 'iam', 'ListRolePolicies',
                                {'RoleName': name}, absent, paginate='paginator'))
    documents = {}
    if names.outcome == OK:
        for policy in names.data.get('PolicyNames', []):
            got = round_.read(Reading(f'{line}:{name}:GetRolePolicy:{policy}', line, 'iam', 'GetRolePolicy',
                                      {'RoleName': name, 'PolicyName': policy}, absent))
            if got.outcome == OK:
                documents[policy] = got.data.get('PolicyDocument')
    attached = round_.read(Reading(f'{line}:{name}:ListAttachedRolePolicies', line, 'iam', 'ListAttachedRolePolicies',
                                   {'RoleName': name}, absent, paginate='paginator'))
    exists = True if get.outcome == OK else False if (get.outcome == EXPECTED and get.code == 'NoSuchEntity') else None
    facts = req.RoleFacts(
        name, exists,
        role=get.data.get('Role') if get.outcome == OK else None,
        inline_names=names.data.get('PolicyNames', []) if names.outcome == OK else None,
        inline_documents=documents,
        attached=attached.data.get('AttachedPolicies', []) if attached.outcome == OK else None)
    return facts


def _principal(arn):
    parts = arn.split(':', 5)
    if len(parts) != 6 or parts[0] != 'arn' or parts[2] != 'iam' or parts[4] != ACCOUNT:
        raise ValueError('a principal is not an IAM ARN of the DEV account')
    kind, _, path_name = parts[5].partition('/')
    if kind not in ('user', 'role') or not path_name:
        raise ValueError('a principal is neither a user nor a role')
    return kind, path_name.rsplit('/', 1)[-1]


def read_principal(round_, arn):
    kind, name = _principal(arn)
    absent = frozenset({'NoSuchEntity'})
    if kind == 'user':
        get = round_.read(Reading(f'I-07:{arn}:GetUser', 'I-07', 'iam', 'GetUser', {'UserName': name}, absent))
        attached = round_.read(Reading(f'I-07:{arn}:ListAttachedUserPolicies', 'I-07', 'iam', 'ListAttachedUserPolicies',
                                       {'UserName': name}, absent, paginate='paginator'))
        inline = round_.read(Reading(f'I-07:{arn}:ListUserPolicies', 'I-07', 'iam', 'ListUserPolicies',
                                     {'UserName': name}, absent, paginate='paginator'))
    else:
        get = round_.read(Reading(f'I-07:{arn}:GetRole', 'I-07', 'iam', 'GetRole', {'RoleName': name}, absent))
        attached = round_.read(Reading(f'I-07:{arn}:ListAttachedRolePolicies', 'I-07', 'iam', 'ListAttachedRolePolicies',
                                       {'RoleName': name}, absent, paginate='paginator'))
        inline = round_.read(Reading(f'I-07:{arn}:ListRolePolicies', 'I-07', 'iam', 'ListRolePolicies',
                                     {'RoleName': name}, absent, paginate='paginator'))
    exists = True if get.outcome == OK else False if get.outcome == EXPECTED else None
    return req.PrincipalFacts(
        arn, kind, exists,
        attached=attached.data.get('AttachedPolicies', []) if attached.outcome == OK else None,
        inline=inline.data.get('PolicyNames', []) if inline.outcome == OK else None)


def _trust_text(role):
    document = role.get('AssumeRolePolicyDocument')
    try:
        return json.dumps(decode_document(document), sort_keys=True)
    except DocumentError:
        return urllib.parse.unquote(document) if isinstance(document, str) else ''


def trust_candidates(list_roles_read):
    """Roles whose trust mentions the GitHub provider or AlricDev (CL-10 §9.2, I-06; §9.3, R-05)."""
    if list_roles_read.outcome != OK:
        return None
    return [role for role in list_roles_read.data.get('Roles', [])
            if any(text in _trust_text(role) for text in TRUST_SEARCH_STRINGS)]


def inventory_round(round_, options):
    _identity(round_, 'I-00', options.expected_arn)
    head_absent = frozenset({'404', 'NoSuchBucket'})
    for bucket in V2_BUCKETS:
        round_.read(Reading(f'I-01:{bucket}', 'I-01', 's3', 'HeadBucket',
                            {'Bucket': bucket, 'ExpectedBucketOwner': ACCOUNT}, head_absent))
    round_.read(Reading('I-02:list', 'I-02', 's3', 'ListBuckets', {}, paginate='paginator'))
    for bucket in V1_BUCKETS_USE1:
        round_.read(Reading(f'I-02:{bucket}', 'I-02', 's3', 'HeadBucket', {'Bucket': bucket}, head_absent))
    round_.read(Reading(f'I-02:{V1_TFSTATE_BUCKET}', 'I-02', 's3-us-east-2', 'HeadBucket',
                        {'Bucket': V1_TFSTATE_BUCKET}, head_absent))
    round_.read(Reading('I-03', 'I-03', 'ecr', 'DescribeRepositories', {'registryId': ACCOUNT}, paginate='paginator'))
    round_.read(Reading('I-03-absent', 'I-03-absent', 'ecr', 'DescribeRepositories',
                        {'registryId': ACCOUNT, 'repositoryNames': [ABSENT_REPOSITORY]},
                        frozenset({'RepositoryNotFoundException'})))
    for role in (CONFORMANCE_ROLE,) + V1_ROLES:
        round_.read(Reading(f'I-04:{role}', 'I-04', 'iam', 'GetRole', {'RoleName': role}, frozenset({'NoSuchEntity'})))
    round_.read(Reading('I-04:v1-policy', 'I-04', 'iam', 'GetPolicy', {'PolicyArn': V1_POLICY_ARN},
                        frozenset({'NoSuchEntity'})))
    operator = read_role(round_, 'I-04-operator', OPERATOR_ROLE)
    roles = round_.read(Reading('I-04-list', 'I-04-list', 'iam', 'ListRoles', {}, paginate='paginator'))
    round_.read(Reading('I-05:scanning', 'I-05', 'ecr', 'GetRegistryScanningConfiguration', {}))
    round_.read(Reading('I-05:policy', 'I-05', 'ecr', 'GetRegistryPolicy', {},
                        frozenset({'RegistryPolicyNotFoundException'})))
    round_.read(Reading('I-05:registry', 'I-05', 'ecr', 'DescribeRegistry', {}))
    round_.read(Reading('I-05:pullthrough', 'I-05', 'ecr', 'DescribePullThroughCacheRules',
                        {'registryId': ACCOUNT}, paginate='paginator'))
    round_.read(Reading('I-05:templates', 'I-05', 'ecr', 'DescribeRepositoryCreationTemplates', {},
                        paginate='paginator'))
    round_.read(Reading('I-06:oidc', 'I-06', 'iam', 'ListOpenIDConnectProviders', {}))
    round_.read(Reading('I-06:github', 'I-06', 'iam', 'GetOpenIDConnectProvider',
                        {'OpenIDConnectProviderArn': OIDC_PROVIDER_ARN}, frozenset({'NoSuchEntity'})))
    for role in trust_candidates(roles) or []:
        name = role.get('RoleName')
        if name == OPERATOR_ROLE:
            continue
        absent = frozenset({'NoSuchEntity'})
        round_.read(Reading(f'I-06:{name}:GetRole', 'I-06', 'iam', 'GetRole', {'RoleName': name}, absent))
        round_.read(Reading(f'I-06:{name}:ListAttachedRolePolicies', 'I-06', 'iam', 'ListAttachedRolePolicies',
                            {'RoleName': name}, absent, paginate='paginator'))
        round_.read(Reading(f'I-06:{name}:ListRolePolicies', 'I-06', 'iam', 'ListRolePolicies',
                            {'RoleName': name}, absent, paginate='paginator'))
    principals = [read_principal(round_, arn) for arn in options.principals]
    round_.read(Reading('I-08', 'I-08', 's3control', 'GetPublicAccessBlock', {'AccountId': ACCOUNT},
                        frozenset({'NoSuchPublicAccessBlockConfiguration'})))
    trails = round_.read(Reading('I-09:trails', 'I-09', 'cloudtrail', 'DescribeTrails', {'includeShadowTrails': True}))
    round_.read(Reading('I-09:stores', 'I-09', 'cloudtrail', 'ListEventDataStores', {}, paginate='token'))
    if trails.outcome == OK:
        for trail in trails.data.get('trailList', []):
            arn = trail.get('TrailARN') or trail.get('Name')
            round_.read(Reading(f'I-09:{arn}', 'I-09', 'cloudtrail', 'GetEventSelectors', {'TrailName': arn},
                                frozenset({'TrailNotFoundException'})))
    round_.read(Reading('I-10:glue', 'I-10', 'glue', 'GetDatabase', {'Name': GLUE_DATABASE},
                        frozenset({'EntityNotFoundException'})))
    round_.read(Reading('I-10:athena', 'I-10', 'athena', 'GetWorkGroup', {'WorkGroup': ATHENA_WORKGROUP},
                        frozenset({'InvalidRequestException'})))
    return {'operator': operator, 'principals': principals}


R01_READS = (
    ('head', 'HeadBucket', frozenset({'404', 'NoSuchBucket'})),
    ('versioning', 'GetBucketVersioning', frozenset()),
    ('ownership', 'GetBucketOwnershipControls', frozenset({'OwnershipControlsNotFoundError'})),
    ('pab', 'GetPublicAccessBlock', frozenset({'NoSuchPublicAccessBlockConfiguration'})),
    ('encryption', 'GetBucketEncryption', frozenset({'ServerSideEncryptionConfigurationNotFoundError'})),
    ('policy', 'GetBucketPolicy', frozenset({'NoSuchBucketPolicy'})),
    ('lifecycle', 'GetBucketLifecycleConfiguration', frozenset({'NoSuchLifecycleConfiguration'})),
    ('objectlock', 'GetObjectLockConfiguration', frozenset({'ObjectLockConfigurationNotFoundError'})),
    ('tags', 'GetBucketTagging', frozenset({'NoSuchTagSet'})),
)


def _keys_and_versions(data):
    """R-04: only the keys and whether each version is the latest; nothing of the objects."""
    keep = lambda items: [{'Key': i.get('Key'), 'IsLatest': i.get('IsLatest')} for i in items or []]
    return {'Versions': keep(data.get('Versions')), 'DeleteMarkers': keep(data.get('DeleteMarkers'))}


def readback_round(round_, options, files):
    _identity(round_, 'R-00', options.expected_arn)
    for bucket in V2_BUCKETS:
        for aspect, operation, codes in R01_READS:
            round_.read(Reading(f'R-01-{aspect}:{bucket}', f'R-01-{aspect}', 's3', operation,
                                {'Bucket': bucket, 'ExpectedBucketOwner': ACCOUNT}, codes))
    repositories = files.repositories()
    round_.read(Reading('R-02:list', 'R-02', 'ecr', 'DescribeRepositories', {'registryId': ACCOUNT}, paginate='paginator'))
    round_.read(Reading('R-02-absent', 'R-02-absent', 'ecr', 'DescribeRepositories',
                        {'registryId': ACCOUNT, 'repositoryNames': [ABSENT_REPOSITORY]},
                        frozenset({'RepositoryNotFoundException'})))
    round_.read(Reading('R-02:repos', 'R-02', 'ecr', 'DescribeRepositories',
                        {'registryId': ACCOUNT, 'repositoryNames': repositories},
                        frozenset({'RepositoryNotFoundException'})))
    missing = frozenset({'RepositoryNotFoundException'})
    for name in repositories:
        round_.read(Reading(f'R-02-lifecycle:{name}', 'R-02-lifecycle', 'ecr', 'GetLifecyclePolicy',
                            {'registryId': ACCOUNT, 'repositoryName': name},
                            missing | {'LifecyclePolicyNotFoundException'}))
        round_.read(Reading(f'R-02-policy:{name}', 'R-02-policy', 'ecr', 'GetRepositoryPolicy',
                            {'registryId': ACCOUNT, 'repositoryName': name},
                            missing | {'RepositoryPolicyNotFoundException'}))
        round_.read(Reading(f'R-02-tags:{name}', 'R-02-tags', 'ecr', 'ListTagsForResource',
                            {'resourceArn': f'arn:aws:ecr:{REGION}:{ACCOUNT}:repository/{name}'}, missing))
    conformance = read_role(round_, 'R-03-conformance', CONFORMANCE_ROLE)
    operator = read_role(round_, 'R-03-operator', OPERATOR_ROLE)
    round_.read(Reading('R-04', 'R-04', 's3', 'ListObjectVersions',
                        {'Bucket': STATE_BUCKET, 'ExpectedBucketOwner': ACCOUNT}, paginate='paginator',
                        project=_keys_and_versions))
    round_.read(Reading('R-05', 'R-05', 'iam', 'ListRoles', {}, paginate='paginator'))
    round_.read(Reading('R-05:provider', 'R-05', 'iam', 'GetOpenIDConnectProvider',
                        {'OpenIDConnectProviderArn': OIDC_PROVIDER_ARN}, frozenset({'NoSuchEntity'})))
    return {'conformance': conformance, 'operator': operator}


def role_round(round_, options):
    _identity(round_, 'ROLE-00', options.expected_arn)
    return {'operator': read_role(round_, 'role', OPERATOR_ROLE)}


# Evaluation helpers ------------------------------------------------------------------------------

def _state(read, absent_codes=None):
    if read is None:
        return 'missing'
    if read.outcome == OK:
        return 'present'
    if read.outcome == EXPECTED and (absent_codes is None or read.code in absent_codes):
        return 'absent'
    if read.outcome == ACCESS_DENIED:
        return 'denied'
    return 'unknown'


def _combine(fails, unknowns, passes_detail, denied=()):
    """``fails`` are divergences, ``denied`` the reads refused: both are ``FAIL``, kept apart."""
    if fails or denied:
        return FAIL, '; '.join([*fails, *denied])
    if unknowns:
        return NOT_PROVEN, '; '.join(unknowns)
    return PASS, passes_detail


def _denial(rid, read):
    return f'{rid}: access denied ({read.code}), never an absence'


def _absent_line(line, reads, label):
    fails, denied, unknowns, observed = [], [], [], {}
    for rid, read in reads:
        state = _state(read)
        observed[rid] = state
        if state == 'present':
            fails.append(f'{rid}: exists')
        elif state == 'denied':
            denied.append(_denial(rid, read))
        elif state != 'absent':
            unknowns.append(f'{rid}: did not conclude')
    result, detail = _combine(fails, unknowns, f'{label}: absence confirmed in every read', denied)
    return LineResult(line, result, detail, observed, absence_confirmed=result == PASS,
                      reads=[rid for rid, _ in reads], divergent=bool(fails))


def _reads_of(round_, prefix):
    return [(rid, round_.reads[rid]) for rid in round_.order if rid == prefix or rid.startswith(prefix + ':')]


def _covers(prefix_or_filter):
    """A registry rule prefix covers the V2 names when either string is a prefix of the other."""
    if prefix_or_filter in (None, '', 'ROOT'):
        return True
    return any(p.startswith(prefix_or_filter) or prefix_or_filter.startswith(p)
               for p in (IMAGE_BASE_PREFIX.rstrip('-'), 'distroless-v2'))


def _requirements_line(line, table, facts_list, role_name, reads):
    result, rows, detail = req.evaluate_line(table, line, facts_list, role_name)
    pending = not any(line in row['applies_to'] for row in table['rows'])
    reason = 'pending-amendment' if pending else ('nothing-read' if not facts_list else None)
    return LineResult(line, result, detail, observed={'rows': len(rows)}, requirement_rows=rows, reads=reads,
                      divergent=result == FAIL, requirements=True, pending_amendment=pending, reason=reason)


def _role_reads(round_, line):
    return [rid for rid in round_.order if rid.startswith(f'{line}:')]


def _derived_role_facts(facts):
    """Facts the evidence may hold about a role: hashes and counts, never document content."""
    observed = {'exists': facts.exists}
    if facts.role is not None:
        role = facts.role
        observed.update({'path': role.get('Path'), 'max_session_duration': role.get('MaxSessionDuration'),
                         'permissions_boundary': 'PermissionsBoundary' in role})
        try:
            trust = decode_document(role.get('AssumeRolePolicyDocument'))
            observed['trust_sha256'] = document_sha256(trust)
            statements = trust.get('Statement')
            observed['trust_statements'] = 1 if isinstance(statements, dict) else len(statements)
        except DocumentError as error:  # its message holds no content of the document
            observed['trust_unreadable'] = str(error)
    if facts.inline_names is not None:
        observed['inline_count'] = len(facts.inline_names)
        hashes = {}
        for name in facts.inline_names:
            document = (facts.inline_documents or {}).get(name)
            try:
                hashes[name] = document_sha256(document) if document is not None else None
            except DocumentError:
                hashes[name] = None
        observed['inline_sha256'] = hashes
    if facts.attached is not None:
        observed['attached_count'] = len(facts.attached)
    return observed


# Inventory lines --------------------------------------------------------------------------------

def evaluate_inventory(round_, extra, options, table, files):
    results = []
    r = round_.reads
    results.append(LineResult('I-00', PASS, 'identity as expected', reads=['I-00']))
    results.append(_absent_line('I-01', _reads_of(round_, 'I-01'), 'the 4 V2 bucket names'))

    # I-02
    fails, denied, unknowns, notes, observed, registered = [], [], [], [], {}, []
    listing = r['I-02:list']
    if listing.outcome == OK:
        names = {b.get('Name') for b in listing.data.get('Buckets', [])}
        hit = sorted(names & (set(V2_BUCKETS) | set(V1_BUCKETS_USE1) | {V1_TFSTATE_BUCKET}))
        observed['listed'] = len(names)
        if hit:
            fails.append(f'ListBuckets lists {hit}')
    elif _state(listing) == 'denied':
        denied.append(_denial('I-02:list', listing))
    else:
        unknowns.append('ListBuckets did not conclude')
    for rid, read in _reads_of(round_, 'I-02'):
        if rid == 'I-02:list':
            continue
        state = _state(read)
        observed[rid] = state
        if state == 'present':
            fails.append(f'{rid}: a V1 bucket is alive')
        elif state == 'denied' and (read.code == '403' or read.attempts[-1].http_status == 403):
            # §9.2 I-02: "um 403 num nome da V1 é registrado como nome tomado por terceiro, sem bloquear"
            notes.append(f'{rid}: 403, the name is taken by a third party (registered, does not block)')
            registered.append(rid)
        elif state == 'denied':
            denied.append(_denial(rid, read))
        elif state != 'absent':
            unknowns.append(f'{rid}: did not conclude')
    result, detail = _combine(fails, unknowns, 'no V2 or V1 name in the account; V1 names absent', denied)
    results.append(LineResult('I-02', result, detail, observed, notes=notes, divergent=bool(fails),
                              registered_denials=registered, reads=[rid for rid, _ in _reads_of(round_, 'I-02')]))

    # I-03
    read = r['I-03']
    if read.outcome == OK:
        names = sorted(repo.get('repositoryName') for repo in read.data.get('repositories', []))
        # CL-10 §9.2 I-03, blocking column: any ``image-base-*`` or ``distroless-v2-conformance``, besides
        # the 25 contracted names. The other names are enumerated and registered, never adopted.
        v2 = set(files.repositories())
        hit = sorted(name for name in names
                     if name in v2 or name.startswith(IMAGE_BASE_PREFIX) or name == CONFORMANCE_REPOSITORY)
        result = FAIL if hit else PASS
        results.append(LineResult('I-03', result, f'V2 names present: {hit}' if hit else 'no V2 repository name',
                                  {'repositories': names}, reads=['I-03'], divergent=bool(hit)))
    elif _state(read) == 'denied':
        results.append(LineResult('I-03', FAIL, _denial('I-03', read), reads=['I-03']))
    else:
        results.append(LineResult('I-03', NOT_PROVEN, f'DescribeRepositories {read.outcome} {read.code or ""}'.strip(),
                                  reads=['I-03']))
    results.append(_absent_line('I-03-absent', [('I-03-absent', r['I-03-absent'])], 'the reserved absent name'))
    results.append(_absent_line('I-04', _reads_of(round_, 'I-04'), 'conformance role, V1 roles and V1 policy'))

    roles = r['I-04-list']
    if roles.outcome == OK:
        results.append(LineResult('I-04-list', OBSERVED, f'{len(roles.data.get("Roles", []))} roles',
                                  {'roles': sorted(role.get('RoleName') for role in roles.data.get('Roles', []))},
                                  reads=['I-04-list']))
    elif _state(roles) == 'denied':
        results.append(LineResult('I-04-list', FAIL, _denial('I-04-list', roles), reads=['I-04-list']))
    else:
        results.append(LineResult('I-04-list', NOT_PROVEN, f'ListRoles {roles.outcome}', reads=['I-04-list']))
    results.append(_requirements_line('I-04-operator', table, [extra['operator']], OPERATOR_ROLE,
                                      _role_reads(round_, 'I-04-operator')))

    # I-05: the scanning configuration and the registry policy are registered (the expected of GO);
    # a read of them that is denied or does not conclude leaves nothing registered.
    fails, denied, unknowns, notes, observed = [], [], [], [], {}
    scanning = r['I-05:scanning']
    if scanning.outcome == OK:
        config = scanning.data.get('scanningConfiguration', {})
        observed['scan_type'] = config.get('scanType')
        observed['scanning_rules'] = len(config.get('rules', []))
    elif _state(scanning) == 'denied':
        denied.append(_denial('I-05:scanning', scanning))
    else:
        unknowns.append('I-05:scanning: the scanning configuration was not registered (did not conclude)')
    policy = r['I-05:policy']
    if _state(policy, {'RegistryPolicyNotFoundException'}) == 'absent':
        observed['registry_policy'] = 'absent'
    elif policy.outcome == OK:
        observed['registry_policy'] = 'present'
        notes.append('a registry policy exists (expected absent; registered for the owner)')
    elif _state(policy) == 'denied':
        denied.append(_denial('I-05:policy', policy))
    else:
        unknowns.append('I-05:policy: the registry policy was not registered (did not conclude)')
    registry = r['I-05:registry']
    if registry.outcome == OK:
        covering = 0
        for rule in registry.data.get('replicationConfiguration', {}).get('rules', []):
            filters = rule.get('repositoryFilters') or [{'filter': None}]
            covering += any(_covers(f.get('filter')) for f in filters)
        observed['replication_rules_covering'] = covering
        if covering:
            fails.append(f'{covering} replication rules cover image-base or distroless-v2')
    elif _state(registry) == 'denied':
        denied.append(_denial('I-05:registry', registry))
    else:
        unknowns.append(f'DescribeRegistry {registry.outcome}')
    for rid, key, field in (('I-05:pullthrough', 'pullThroughCacheRules', 'ecrRepositoryPrefix'),
                            ('I-05:templates', 'repositoryCreationTemplates', 'prefix')):
        read = r[rid]
        if read.outcome == OK:
            covering = [item.get(field) for item in read.data.get(key, []) if _covers(item.get(field))]
            observed[rid] = {'count': len(read.data.get(key, [])), 'covering': covering}
            if covering:
                fails.append(f'{rid}: prefixes {covering} cover image-base or distroless-v2')
        elif _state(read) == 'denied':
            denied.append(_denial(rid, read))
        else:
            unknowns.append(f'{rid} {read.outcome}')
    result, detail = _combine(fails, unknowns, 'no replication, pull-through or template covers the V2 names; '
                                               'scanning and registry policy registered', denied)
    results.append(LineResult('I-05', result, detail, observed, notes=notes, divergent=bool(fails),
                              reads=[rid for rid, _ in _reads_of(round_, 'I-05')]))

    results.append(_evaluate_trusts('I-06', round_, roles, r['I-06:github'], options, extra_reads=
                                    [rid for rid, _ in _reads_of(round_, 'I-06')] + ['I-04-list']))
    results.append(_requirements_line('I-06-operator', table, [extra['operator']], OPERATOR_ROLE,
                                      _role_reads(round_, 'I-04-operator') + ['I-04-list']))
    principal_reads = [rid for rid in round_.order if rid.startswith('I-07:')]
    results.append(_requirements_line('I-07', table, extra['principals'], OPERATOR_ROLE, principal_reads))

    read = r['I-08']
    if read.outcome == OK:
        config = read.data.get('PublicAccessBlockConfiguration', {})
        results.append(LineResult('I-08', OBSERVED, 'registered', config, reads=['I-08']))
    elif _state(read, {'NoSuchPublicAccessBlockConfiguration'}) == 'absent':
        results.append(LineResult('I-08', OBSERVED, 'no account public access block (absence)',
                                  {'configuration': 'absent'}, reads=['I-08']))
    elif _state(read) == 'denied':
        results.append(LineResult('I-08', FAIL, _denial('I-08', read), reads=['I-08']))
    else:
        results.append(LineResult('I-08', NOT_PROVEN, f'GetPublicAccessBlock {read.outcome} {read.code or ""}'.strip(),
                                  reads=['I-08']))

    trails = r['I-09:trails']
    observed = {}
    i09_reads = _reads_of(round_, 'I-09')
    i09_denied = [_denial(rid, read) for rid, read in i09_reads if _state(read) == 'denied']
    if i09_denied:
        results.append(LineResult('I-09', FAIL, '; '.join(i09_denied), reads=[rid for rid, _ in i09_reads]))
    elif trails.outcome == OK:
        observed['trails'] = len(trails.data.get('trailList', []))
        stores = r['I-09:stores']
        observed['event_data_stores'] = len(stores.data.get('EventDataStores', [])) if stores.outcome == OK else None
        selectors = {rid: read.outcome for rid, read in i09_reads if rid not in ('I-09:trails', 'I-09:stores')}
        observed['selectors'] = selectors
        results.append(LineResult('I-09', OBSERVED, 'registered', observed, reads=[rid for rid, _ in i09_reads]))
    else:
        results.append(LineResult('I-09', NOT_PROVEN, f'DescribeTrails {trails.outcome}',
                                  reads=[rid for rid, _ in i09_reads]))

    fails, denied, unknowns, observed = [], [], [], {}
    for rid, codes in (('I-10:glue', {'EntityNotFoundException'}), ('I-10:athena', {'InvalidRequestException'})):
        state = _state(r[rid], codes)
        observed[rid] = state
        if state == 'present':
            fails.append(f'{rid}: exists (a finding for the owner, D12)')
        elif state == 'denied':
            denied.append(_denial(rid, r[rid]))
        elif state != 'absent':
            unknowns.append(f'{rid}: did not conclude')
    result, detail = _combine(fails, unknowns, 'Glue database and Athena workgroup of the V1 absent', denied)
    results.append(LineResult('I-10', result, detail, observed, absence_confirmed=result == PASS,
                              reads=['I-10:glue', 'I-10:athena'], divergent=bool(fails)))
    return results


def _evaluate_trusts(line, round_, roles_read, provider_read, options, extra_reads):
    fails, denied, unknowns, observed = [], [], [], {}
    state = _state(provider_read)
    if state == 'present':
        audiences = provider_read.data.get('ClientIDList', [])
        observed['provider_audience_ok'] = OIDC_AUDIENCE in audiences
        if OIDC_AUDIENCE not in audiences:
            fails.append('the GitHub provider has no sts.amazonaws.com audience')
    elif state == 'absent':
        fails.append('the GitHub OIDC provider is absent')
    elif state == 'denied':
        denied.append('the GitHub OIDC provider read was denied, never an absence')
    else:
        unknowns.append('the GitHub OIDC provider read did not conclude')
    candidates = trust_candidates(roles_read)
    if candidates is None:
        if _state(roles_read) == 'denied':
            denied.append('ListRoles was denied: the trusts of the provider were not read')
        else:
            unknowns.append('ListRoles did not conclude')
        candidates = []
    seen = {}
    for role in candidates:
        name = role.get('RoleName')
        try:
            trust = decode_document(role.get('AssumeRolePolicyDocument'))
            digest = document_sha256(trust)
        except DocumentError as error:  # its message holds no content of the document
            unknowns.append(f'{name}: trust unreadable ({error})')
            continue
        seen[name] = digest
        if name == OPERATOR_ROLE and line == 'I-06':
            continue  # I-06-operator, by the requirements table
        problem = shape_problem(trust)
        if problem is not None:
            unknowns.append(f'{name}: trust unreadable ({problem})')
        elif not _has_sub_binding(trust):
            fails.append(f'{name}: a trust of the provider without an accepted sub binding')
        if line == 'R-05' and not options.accepted_trusts:
            continue  # nothing to compare with: reported once below as not proven
        accepted = options.accepted_trusts.get(name)
        if accepted is None:
            fails.append(f'{name}: a role of the provider or with AlricDev without a decision of the owner')
        elif accepted != digest:
            fails.append(f'{name}: the trust differs from the accepted one')
    if line == 'R-05':
        accepted_names = set(options.accepted_trusts)
        if not accepted_names:
            unknowns.append('no accepted trust was given (--accepted-trust); the set accepted in I-06 is unknown')
        for name in sorted(accepted_names - set(seen)):
            fails.append(f'{name}: accepted in I-06 but no longer found')
    observed['roles'] = {name: digest for name, digest in sorted(seen.items())}
    result, detail = _combine(fails, unknowns, 'provider present; every other role of the provider accepted', denied)
    return LineResult(line, result, detail, observed, reads=extra_reads, divergent=bool(fails))


def _has_sub_binding(trust):
    statements = trust.get('Statement')
    statements = [statements] if isinstance(statements, dict) else statements or []
    for statement in statements:
        if statement.get('Effect') != 'Allow':
            continue
        conditions = statement.get('Condition') or {}
        keys = {key for operator, body in conditions.items()
                if operator in ('StringEquals', 'StringLike') for key in (body or {})}
        if 'token.actions.githubusercontent.com:sub' not in keys:
            return False
    return True


# Read-back lines --------------------------------------------------------------------------------

def _tags(pairs):
    return {pair.get('Key'): pair.get('Value') for pair in pairs or []}


def _lifecycle_rules(rules):
    normalised = {}
    for rule in rules or []:
        rule = dict(rule)
        if rule.get('Filter') in ({'Prefix': ''},):
            rule['Filter'] = {}
        if 'Prefix' in rule and rule['Prefix'] == '' and 'Filter' not in rule:
            rule.pop('Prefix')
            rule['Filter'] = {}
        normalised[rule.get('ID')] = rule
    return normalised


def evaluate_readback(round_, extra, options, table, checks, files, not_proven_static):
    results = [LineResult('R-00', PASS, 'identity as expected', reads=['R-00'])]
    r = round_.reads

    def per_bucket(aspect, check):
        """``check`` gives (True, why), (False, why: a divergence), ('denied', why) or (None, why)."""
        line = f'R-01-{aspect}'
        fails, denied, unknowns, observed = [], [], [], {}
        for bucket in V2_BUCKETS:
            rid = f'{line}:{bucket}'
            ok, why = check(bucket, r[rid])
            observed[bucket] = 'ok' if ok is True else why
            if ok is None:
                unknowns.append(f'{bucket}: {why}')
            elif ok == DENIED:
                denied.append(f'{bucket}: {why}')
            elif not ok:
                fails.append(f'{bucket}: {why}')
        result, detail = _combine(fails, unknowns, 'as expected in the 4 buckets', denied)
        absence = aspect in ('lifecycle', 'objectlock')
        return LineResult(line, result, detail, observed, absence_confirmed=absence and result == PASS,
                          reads=[f'{line}:{bucket}' for bucket in V2_BUCKETS], divergent=bool(fails))

    def outcome_gate(read, absent_codes=()):
        state = _state(read)
        if state == 'denied':
            return DENIED, f'access denied ({read.code}), never an absence'
        if state == 'unknown' or state == 'missing':
            return None, 'did not conclude'
        if read.outcome == EXPECTED and read.code not in absent_codes:
            return False, f'not found ({read.code})'
        return 'go', ''

    def head(bucket, read):
        gate, why = outcome_gate(read)
        if gate != 'go':
            return gate, why
        region = read.data.get('BucketRegion')
        return region == REGION, f'BucketRegion {region}'

    expected_versioning = checks['R-01-versioning']['values']

    def versioning(bucket, read):
        gate, why = outcome_gate(read)
        if gate != 'go':
            return gate, why
        status = read.data.get('Status')
        ok = status == expected_versioning[bucket] and 'MFADelete' not in read.data
        return ok, f'Status {status}, MFADelete {"present" if "MFADelete" in read.data else "absent"}'

    def ownership(bucket, read):
        gate, why = outcome_gate(read)
        if gate != 'go':
            return gate, why
        rules = read.data.get('OwnershipControls', {}).get('Rules')
        return rules == [{'ObjectOwnership': 'BucketOwnerEnforced'}], f'rules {rules}'

    def pab(bucket, read):
        gate, why = outcome_gate(read)
        if gate != 'go':
            return gate, why
        config = read.data.get('PublicAccessBlockConfiguration', {})
        names = ('BlockPublicAcls', 'IgnorePublicAcls', 'BlockPublicPolicy', 'RestrictPublicBuckets')
        return all(config.get(n) is True for n in names) and set(config) == set(names), f'{config}'

    def encryption(bucket, read):
        gate, why = outcome_gate(read)
        if gate != 'go':
            return gate, why
        rules = read.data.get('ServerSideEncryptionConfiguration', {}).get('Rules', [])
        if len(rules) != 1:
            return False, f'{len(rules)} rules'
        rule = rules[0]
        default = rule.get('ApplyServerSideEncryptionByDefault', {})
        ok = (default == {'SSEAlgorithm': 'AES256'} and rule.get('BucketKeyEnabled') is False
              and rule.get('BlockedEncryptionTypes', {}).get('EncryptionType') == ['SSE-C'])
        return ok, 'AES256, no bucket key, SSE-C blocked' if ok else 'differs from the contract'

    def policy(bucket, read):
        gate, why = outcome_gate(read)
        if gate != 'go':
            return gate, why
        fixture = files.json(checks['R-01-policy']['fixtures'][bucket])
        try:
            same = policy_comparison_form(read.data.get('Policy')) == policy_comparison_form(fixture)
        except DocumentError as error:  # its message holds no content of the policy
            return False, f'policy not comparable with the fixture (§4.1): {error}'
        return same, 'equal to the fixture (§4.1)' if same else 'differs from the fixture (§4.1)'

    expected_rules = checks['R-01-lifecycle']['rules']

    def lifecycle(bucket, read):
        expected = expected_rules[bucket]
        state = _state(read, {'NoSuchLifecycleConfiguration'})
        if expected is None:
            if state == 'absent':
                return True, 'NoSuchLifecycleConfiguration'
            if state == 'present':
                return False, 'a lifecycle exists'
            return (DENIED, f'access denied ({read.code}), never an absence') if state == 'denied' else \
                (None, 'did not conclude')
        gate, why = outcome_gate(read)
        if gate != 'go':
            return gate, why
        got = _lifecycle_rules(read.data.get('Rules'))
        want = _lifecycle_rules(expected)
        return got == want, f'rules {sorted(map(str, got))}'

    def objectlock(bucket, read):
        state = _state(read, {'ObjectLockConfigurationNotFoundError'})
        if state == 'absent':
            return True, 'ObjectLockConfigurationNotFoundError'
        if state == 'present':
            return False, 'an Object Lock configuration exists'
        return (DENIED, f'access denied ({read.code}), never an absence') if state == 'denied' else \
            (None, 'did not conclude')

    expected_tags = checks['R-01-tags']['tags']

    def tags(bucket, read):
        gate, why = outcome_gate(read)
        if gate != 'go':
            return gate, why
        want = dict(BASE_TAGS, **expected_tags[bucket])
        got = _tags(read.data.get('TagSet'))
        return got == want, 'exact tags' if got == want else f'tags differ ({sorted(set(got) ^ set(want))})'

    for aspect, check in (('head', head), ('versioning', versioning), ('ownership', ownership), ('pab', pab),
                          ('encryption', encryption), ('policy', policy), ('lifecycle', lifecycle),
                          ('objectlock', objectlock), ('tags', tags)):
        results.append(per_bucket(aspect, check))

    # R-02
    repositories = files.repositories()
    fails, denied, unknowns, observed = [], [], [], {}
    listing = r['R-02:list']
    if listing.outcome == OK:
        names = {repo.get('repositoryName') for repo in listing.data.get('repositories', [])}
        missing = sorted(set(repositories) - names)
        if missing:
            fails.append(f'not listed: {missing}')
    elif _state(listing) == 'denied':
        denied.append(_denial('R-02:list', listing))
    else:
        unknowns.append(f'DescribeRepositories (list) {listing.outcome}')
    repos = r['R-02:repos']
    if repos.outcome == OK:
        by_name = {repo.get('repositoryName'): repo for repo in repos.data.get('repositories', [])}
        for name in repositories:
            repo = by_name.get(name)
            if repo is None:
                fails.append(f'{name}: not described')
                continue
            problems = []
            if repo.get('registryId') != ACCOUNT:
                problems.append('registryId')
            if repo.get('imageTagMutability') != 'IMMUTABLE_WITH_EXCLUSION':
                problems.append('imageTagMutability')
            if repo.get('imageTagMutabilityExclusionFilters') != [{'filterType': 'WILDCARD', 'filter': 'stable'}]:
                problems.append('exclusion filters')
            if repo.get('imageScanningConfiguration', {}).get('scanOnPush') is not True:
                problems.append('scanOnPush')
            if repo.get('encryptionConfiguration') != {'encryptionType': 'AES256'}:
                problems.append('encryption')
            observed[name] = problems or 'ok'
            if problems:
                fails.append(f'{name}: {problems}')
    elif repos.outcome == EXPECTED:
        fails.append('a V2 repository does not exist (RepositoryNotFoundException)')
    elif _state(repos) == 'denied':
        denied.append(_denial('R-02:repos', repos))
    else:
        unknowns.append(f'DescribeRepositories (names) {repos.outcome}')
    result, detail = _combine(fails, unknowns, 'the 25 repositories as in the contract', denied)
    results.append(LineResult('R-02', result, detail, observed, reads=['R-02:list', 'R-02:repos'],
                              divergent=bool(fails)))
    results.append(_absent_line('R-02-absent', [('R-02-absent', r['R-02-absent'])], 'the reserved absent name'))

    lifecycle_files = checks['R-02-lifecycle']['files']
    fails, denied, unknowns, observed = [], [], [], {}
    for name in repositories:
        read = r[f'R-02-lifecycle:{name}']
        gate, why = outcome_gate(read)
        if gate != 'go':
            {None: unknowns, DENIED: denied}.get(gate, fails).append(f'{name}: {why}')
            continue
        expected = files.json(lifecycle_files['conformance' if name == CONFORMANCE_REPOSITORY else 'image-base'])
        try:
            same = json.loads(read.data.get('lifecyclePolicyText', '')) == expected
        except ValueError:
            same = False
        observed[name] = 'equal' if same else 'differs'
        if not same:
            fails.append(f'{name}: lifecycle differs from the §10 file')
    result, detail = _combine(fails, unknowns, 'every lifecycle equal to its §10 file', denied)
    results.append(LineResult('R-02-lifecycle', result, detail, observed, divergent=bool(fails),
                              reads=[f'R-02-lifecycle:{n}' for n in repositories]))

    fails, denied, unknowns = [], [], []
    for name in repositories:
        read = r[f'R-02-policy:{name}']
        state = _state(read, {'RepositoryPolicyNotFoundException'})
        if state == 'present':
            fails.append(f'{name}: a repository policy exists')
        elif state == 'denied':
            denied.append(_denial(name, read))
        elif state != 'absent':
            unknowns.append(f'{name}: did not conclude')
    result, detail = _combine(fails, unknowns, 'no repository policy', denied)
    results.append(LineResult('R-02-policy', result, detail, absence_confirmed=result == PASS, divergent=bool(fails),
                              reads=[f'R-02-policy:{n}' for n in repositories]))

    fails, denied, unknowns = [], [], []
    for name in repositories:
        read = r[f'R-02-tags:{name}']
        gate, why = outcome_gate(read)
        if gate != 'go':
            {None: unknowns, DENIED: denied}.get(gate, fails).append(f'{name}: {why}')
            continue
        want = dict(BASE_TAGS, Root='infra/dev')
        if name == CONFORMANCE_REPOSITORY:
            want['Purpose'] = 'conformance'
        else:
            want.update(Purpose='image-base', Artifact=name[len(IMAGE_BASE_PREFIX):])
        if _tags(read.data.get('tags')) != want:
            fails.append(f'{name}: tags differ')
    result, detail = _combine(fails, unknowns, 'exact tags on the 25 repositories', denied)
    results.append(LineResult('R-02-tags', result, detail, reads=[f'R-02-tags:{n}' for n in repositories],
                              divergent=bool(fails)))

    results.append(_requirements_line('R-03-conformance', table, [extra['conformance']], CONFORMANCE_ROLE,
                                      _role_reads(round_, 'R-03-conformance')))
    results.append(_requirements_line('R-03-operator', table, [extra['operator']], OPERATOR_ROLE,
                                      _role_reads(round_, 'R-03-operator')))

    read = r['R-04']
    gate, why = outcome_gate(read)
    if gate != 'go':
        results.append(LineResult('R-04', NOT_PROVEN if gate is None else FAIL, why, reads=['R-04'],
                                  divergent=gate is False))
    else:
        versions = read.data.get('Versions', [])
        markers = read.data.get('DeleteMarkers', [])
        problems = []
        for key in ('bootstrap/terraform.tfstate', 'dev/terraform.tfstate'):
            latest = [v for v in versions if v.get('Key') == key and v.get('IsLatest')]
            current_marker = [m for m in markers if m.get('Key') == key and m.get('IsLatest')]
            if len(latest) != 1 or current_marker:
                problems.append(f'{key}: {len(latest)} current versions, {len(current_marker)} current delete markers')
        stuck = sorted({v.get('Key') for v in versions if v.get('IsLatest') and str(v.get('Key')).endswith('.tflock')})
        if stuck:
            problems.append(f'current lock objects: {stuck}')
        results.append(LineResult('R-04', FAIL if problems else PASS, '; '.join(problems) or
                                  'two state objects with one current version each; no current lock',
                                  {'keys': sorted({v.get('Key') for v in versions})}, reads=['R-04'],
                                  divergent=bool(problems)))

    results.append(_evaluate_trusts('R-05', round_, r['R-05'], r['R-05:provider'], options,
                                    extra_reads=['R-05', 'R-05:provider']))
    return results


def evaluate_role(round_, extra, options, table):
    facts = extra['operator']
    reads = _role_reads(round_, 'role')
    results = [LineResult('ROLE-00', PASS, 'identity as expected', reads=['ROLE-00'])]
    requirements_line = _requirements_line('role', table, [facts], OPERATOR_ROLE, reads)
    requirements_line.id = 'ROLE-REQ'
    requirements_line.observed = dict(_derived_role_facts(facts), rows=len(requirements_line.requirement_rows))
    results.append(requirements_line)
    derived = _derived_role_facts(facts)
    trust = derived.get('trust_sha256')
    inline_hashes = derived.get('inline_sha256') or {}
    inline = next(iter(inline_hashes.values())) if len(inline_hashes) == 1 else None
    operation = lambda rid: rid.split(':')[2]  # role:<name>:<operation>[:<policy>]; IAM names have no ':'
    trust_reads = [rid for rid in reads if operation(rid) == 'GetRole']
    inline_reads = [rid for rid in reads if operation(rid) in ('ListRolePolicies', 'GetRolePolicy')]
    for line, current, expected, line_reads in (
            ('ROLE-HASH-TRUST', trust, options.expected_trust_sha256, trust_reads),
            ('ROLE-HASH-INLINE', inline, options.expected_inline_sha256, inline_reads)):
        if current is None:
            results.append(LineResult(line, NOT_PROVEN, 'the document was not read or there is not one inline',
                                      {'sha256': None}, reads=line_reads))
        elif expected is None:
            results.append(LineResult(line, OBSERVED, 'registered; no reference hash was given',
                                      {'sha256': current}, reads=line_reads))
        elif expected == current:
            # Equal hashes: the document read now equals the one of the reference read. Each read gives
            # the state at its instant; a change between the two reads, even one reverted, is not excluded.
            results.append(LineResult(line, PASS, 'equal to the reference read (the same canonical hash at both '
                                      'reads); a change between the reads, even one reverted, is not excluded',
                                      {'sha256': current}, reads=line_reads))
        else:
            results.append(LineResult(line, NOT_PROVEN, 'differs from the reference read: the window is inconclusive',
                                      {'sha256': current}, reads=line_reads, reason='differs-from-reference'))
    return results


# The phase --------------------------------------------------------------------------------------

@dataclasses.dataclass
class PhaseOutcome:
    phase: str
    rounds: list            # Round objects
    round_times: list       # (started, finished)
    lines: list             # LineResult
    stopped: dict = None
    changed_reads: list = dataclasses.field(default_factory=list)


def compare_rounds(first, second):
    """Reads whose sanitized hash differs, or that exist in one round only."""
    changed = []
    for rid in sorted(set(first.reads) | set(second.reads)):
        a, b = first.reads.get(rid), second.reads.get(rid)
        if a is None or b is None or a.sha256 != b.sha256:
            changed.append(rid)
    return changed


def run(phase, executor, options, table, files, clock):
    checks, static = load_checks()
    rounds, times, extras = [], [], []
    for _ in (1, 2):
        round_ = Round(executor)
        started = clock()
        try:
            if phase == 'inventory':
                extra = inventory_round(round_, options)
            elif phase == 'readback':
                extra = readback_round(round_, options, files)
            else:
                extra = role_round(round_, options)
        except IdentityStop as stop:
            rounds.append(round_)
            times.append((started, clock()))
            line = {'inventory': 'I-00', 'readback': 'R-00', 'role': 'ROLE-00'}[phase]
            result = NOT_PROVEN if stop.read.outcome != OK else FAIL
            identity = LineResult(line, result, stop.reason, reads=[line], divergent=result == FAIL,
                                  denied=[line] if stop.read.outcome == ACCESS_DENIED else [])
            return PhaseOutcome(phase, rounds, times, [identity],
                                stopped={'reason': 'identity', 'detail': stop.reason, 'round': len(rounds)})
        except PhaseStopped as stop:
            rounds.append(round_)
            times.append((started, clock()))
            return PhaseOutcome(phase, rounds, times, [], stopped={
                'reason': stop.kind, 'detail': f'{stop.error_type} at {stop.reading_id}', 'round': len(rounds)})
        except GuardRefusal as refusal:
            rounds.append(round_)
            times.append((started, clock()))
            return PhaseOutcome(phase, rounds, times, [], stopped={
                'reason': 'internal-defect', 'detail': str(refusal), 'round': len(rounds)})
        rounds.append(round_)
        times.append((started, clock()))
        extras.append(extra)
    changed = compare_rounds(rounds[0], rounds[1])
    first = rounds[0]
    if phase == 'inventory':
        lines = evaluate_inventory(first, extras[0], options, table, files)
    elif phase == 'readback':
        lines = evaluate_readback(first, extras[0], options, table, checks, files, static)
    else:
        lines = evaluate_role(first, extras[0], options, table)
    changed_set = set(changed)
    for line in lines:
        line.denied = denied_reads(line, rounds)
        if line.denied and line.result in (PASS, OBSERVED):
            # §9.1: a denied read is a finding; it never leaves its line approved nor merely registered.
            # The table lines follow §4.10 of the amendment, where access denied is inconclusive.
            line.result = NOT_PROVEN if line.requirements else FAIL
            line.detail = f'access denied in {len(line.denied)} reads: a finding, never an absence nor a record'
            line.absence_confirmed = False
        if changed_set & set(line.reads):
            line.changed = True
            line.result = NOT_PROVEN
            line.divergent = False
            line.absence_confirmed = False
            line.detail = 'changed during the reading: a read differs between the two rounds'
    return PhaseOutcome(phase, rounds, times, lines, changed_reads=changed)


def denied_reads(line, rounds):
    """The reads of ``line`` denied in either round, but the 403s the contract registers (I-02)."""
    denied = {rid for rid in line.reads for round_ in rounds
              if rid in round_.reads and round_.reads[rid].outcome == ACCESS_DENIED}
    return sorted(denied - set(line.registered_denials))


def verdict(phase, lines, checks):
    """GO or PASS only when every blocking line is PASS and no read of the phase was denied (§9.1)."""
    blocking = [line for line in lines if checks[line.id]['blocking'] and line.result != OBSERVED]
    good = all(line.result == PASS for line in blocking) and bool(blocking) and not any(line.denied for line in lines)
    if phase == 'inventory':
        return 'GO' if good else 'NO_GO'
    return 'PASS' if good else 'FAIL'
