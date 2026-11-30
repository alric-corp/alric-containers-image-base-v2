"""Read-only checks for an externally administered HOM role. IAM mutation belongs outside Git."""
import hashlib
import json
import re


class IdentityHold(ValueError):
    pass


def canonical_hash(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def sso_identity(identity, hom_account):
    if not re.fullmatch(r'[0-9]{12}', hom_account) or identity.get('Account') != hom_account:
        raise IdentityHold('WRONG_ACCOUNT')
    pattern = rf'arn:aws:sts::{hom_account}:assumed-role/AWSReservedSSO_[^/]+/[^/]+'
    if not re.fullmatch(pattern, identity.get('Arn', '')):
        raise IdentityHold('NOT_IDENTITY_CENTER')


def verify_trust(doc, *, account, provider_arn, provider, repository, owner_id, repo_id, github):
    issuer = 'token.actions.githubusercontent.com'
    owner, name = repository.split('/')
    prefix = f'repo:{owner}@{owner_id}/{name}@{repo_id}'
    if (provider_arn != f'arn:aws:iam::{account}:oidc-provider/{issuer}'
            or provider.get('Url') not in (issuer, 'https://' + issuer)
            or 'sts.amazonaws.com' not in provider.get('ClientIDList', ())
            or not provider.get('ThumbprintList')):
        raise IdentityHold('OIDC_PROVIDER')
    if (github.get('use_default') is not True or github.get('use_immutable_subject') is not True
            or github.get('sub_claim_prefix') != prefix):
        raise IdentityHold('OIDC_SUBJECT')
    if doc.get('Version') != '2012-10-17' or set(doc) != {'Version', 'Statement'}:
        raise IdentityHold('TRUST_DOCUMENT')
    statements = doc['Statement']
    if not isinstance(statements, list) or len(statements) != 1:
        raise IdentityHold('TRUST_STATEMENTS')
    rule = statements[0]
    if (set(rule) - {'Sid', 'Effect', 'Action', 'Principal', 'Condition'}
            or rule.get('Effect') != 'Allow' or rule.get('Action') != 'sts:AssumeRoleWithWebIdentity'
            or rule.get('Principal') != {'Federated': provider_arn}):
        raise IdentityHold('TRUST_PRINCIPAL')
    conditions = rule.get('Condition', {})
    if (set(conditions) != {'StringEquals', 'StringLike'}
            or conditions['StringEquals'] != {issuer + ':aud': 'sts.amazonaws.com'}
            or conditions['StringLike'] != {issuer + ':sub': prefix + ':ref:refs/heads/*'}):
        raise IdentityHold('TRUST_CLAIMS')


# The signed API copies both OCI images and referrers. It needs no registry login.
ECR_ACTIONS = ('BatchCheckLayerAvailability', 'BatchGetImage', 'CompleteLayerUpload',
               'DescribeImages', 'DescribeRepositories', 'GetDownloadUrlForLayer', 'GetLifecyclePolicy',
               'InitiateLayerUpload', 'PutImage', 'UploadLayerPart')
BUCKET_ACTIONS = ('GetBucketPolicy', 'GetBucketVersioning', 'GetLifecycleConfiguration',
                  'GetBucketObjectLockConfiguration', 'GetEncryptionConfiguration', 'ListBucket', 'ListBucketVersions')
SPACES = ('approvals', 'evidence', 'receipts', 'releases', 'state')
RETIREMENT_SPACES = ('approvals', 'evidence', 'receipts')
RETIREMENT_TAG_ACTIONS = ('GetObjectTagging', 'GetObjectVersionTagging', 'PutObjectTagging', 'PutObjectVersionTagging')


def permission_pairs(account, region, repositories, bucket):
    """Exact required action/resource pairs given a ratified and independently observed inventory."""
    prefix = f'arn:aws:ecr:{region}:{account}:repository/'
    if (region != 'sa-east-1' or not re.fullmatch('[0-9]{12}', account)
            or not isinstance(repositories, dict) or not repositories
            or any(not re.fullmatch('[a-z0-9][a-z0-9-]*', name) or not arn.startswith(prefix)
                   or not re.fullmatch(r'[a-z0-9][a-z0-9._/-]+', arn[len(prefix):])
                   for name, arn in repositories.items())
            or len(set(repositories.values())) != len(repositories)
            or not re.fullmatch(r'[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]', bucket)):
        raise IdentityHold('HOM_RESOURCES')
    resources = [f'arn:aws:s3:::{bucket}/v2/HOM/{space}/*' for space in SPACES]
    pairs = {('ecr:' + a, r) for a in ECR_ACTIONS for r in repositories.values()}
    pairs.update(('s3:' + a, 'arn:aws:s3:::' + bucket) for a in BUCKET_ACTIONS)
    pairs.update(('s3:GetObject', r) for r in resources)
    pairs.update(('s3:' + a, r) for a in ('GetObjectVersion', 'PutObject')
                 for r in resources if not r.endswith('/state/*'))
    pairs.update(('s3:' + action, f'arn:aws:s3:::{bucket}/v2/HOM/{space}/*')
                 for action in RETIREMENT_TAG_ACTIONS for space in RETIREMENT_SPACES)
    state = f'arn:aws:s3:::{bucket}/v2/HOM/state/'
    pairs.update(('s3:PutObject', state + name + '.json') for name in (*repositories, 'promotion-lock'))
    return pairs


def required_conditions(action, resource):
    if action == 's3:ListBucketVersions':
        return ({'StringLike': {'s3:prefix': [f'v2/HOM/{s}/*' for s in SPACES if s != 'state']}},)
    if action != 's3:PutObject':
        return ({},)
    absent = {'StringEquals': {'s3:if-none-match': '*'}}
    if resource.endswith('/state/promotion-lock.json'):
        return (absent, {'Null': {'s3:if-match': 'false'}})
    return ({},) if '/v2/HOM/state/' in resource else (absent,)


def verify_inline(doc, allowed):
    if set(doc) != {'Version', 'Statement'} or doc['Version'] != '2012-10-17' or not allowed:
        raise IdentityHold('INLINE_DOCUMENT')
    seen, sids = set(), set()
    for row in doc['Statement']:
        if (set(row) - {'Condition'} != {'Sid', 'Effect', 'Action', 'Resource'} or not row['Sid']
                or row['Sid'] in sids or row['Effect'] != 'Allow'):
            raise IdentityHold('INLINE_STATEMENT')
        sids.add(row['Sid'])
        actions = row['Action'] if isinstance(row['Action'], list) else [row['Action']]
        resources = row['Resource'] if isinstance(row['Resource'], list) else [row['Resource']]
        if not actions or not resources:
            raise IdentityHold('INLINE_EMPTY')
        pairs = {(a, r, canonical_hash(row.get('Condition', {}))) for a in actions for r in resources}
        if pairs & seen:
            raise IdentityHold('INLINE_DUPLICATE')
        seen.update(pairs)
    if seen != {(a, r, canonical_hash(c)) for a, r in allowed for c in required_conditions(a, r)}:
        raise IdentityHold('INLINE_SCOPE')


def disposition(role, *, trust, inline, name, managed=(), policies=(), actual_inline=None):
    if role is None:
        return 'CREATE'
    if (role.get('RoleName') == name and role.get('Path') == '/' and role.get('MaxSessionDuration') == 3600
            and 'PermissionsBoundary' not in role and role.get('AssumeRolePolicyDocument') == trust
            and not managed and list(policies) == [name] and actual_inline == inline):
        return 'ALREADY_COMPATIBLE'
    raise IdentityHold('EXISTING_ROLE_DIVERGES')
