"""Check saved Terraform plans of the V2 infrastructure roots against CL-10 section 6.9.

Usage:
    python3 -I -B infra/tools/verify_plan.py --root {bootstrap,bootstrap-hom,dev,hom} --plan-json <file>

    python3 -I -B infra/tools/verify_plan.py --root {bootstrap-hom,hom} --saved-plan <file> --expected-sha256 <digest>

The optional binary interface runs from the selected initialized HOM root and verifies the
initial plan against its embedded previous state. The JSON file is the output of ``terraform show -json <plan>``. The expected addresses,
bucket policy fixtures and ECR lifecycle policies are read relative to this file; the
root outputs of the contract are listed below (CL-10 section 3.4). Standard
library only: no network, no AWS and no credential is ever touched. One JSON document
is printed; the exit status is 0 only when every check passes, and 1 otherwise,
including an unreadable plan, a duplicated JSON key or an invalid command line.
"""
import argparse
import importlib.util
import json
import re
import sys
from pathlib import Path

INFRA = Path(__file__).resolve().parent.parent
ROOTS = ('bootstrap', 'bootstrap-hom', 'dev', 'hom')
PROVIDER = 'registry.terraform.io/hashicorp/aws'
CALLER_IDENTITY = 'data.aws_caller_identity.current'
IMAGE_BASE_LIFECYCLE = re.compile(
    r'module\.image_base_repository\["[^"]+"\]\.aws_ecr_lifecycle_policy\.this\[0\]')
LIFECYCLE_POLICY_INSTANCE = re.compile(
    r'module\.(?:image_base_repository\["[^"]+"\]|conformance_repository)\.aws_ecr_lifecycle_policy\.this\[0\]')
IMAGE_BASE_REPOSITORY = re.compile(r'module\.image_base_repository\["([^"]+)"\]\.aws_ecr_repository\.this')
ECR_REPOSITORY = re.compile(
    r'module\.(?:image_base_repository\["[^"]+"\]|conformance_repository)\.aws_ecr_repository\.this')
# Pipeline roles are external (CL-10 sections 4.6 to 4.10 and D57): infrastructure roots
# create, import, read and output no IAM, so any aws_iam_* in their plans is a defect.
IAM_RESOURCE = re.compile(r'(^|\.)aws_iam_[A-Za-z0-9_]+\.')
KMS_RESOURCE = re.compile(r'(^|\.)aws_kms_[A-Za-z0-9_]+\.')
KMS_PERMISSION = re.compile(r'\bkms:[A-Za-z0-9*?]+', re.IGNORECASE)
# A stable release is MAJOR.MINOR.PATCH, optionally followed by SemVer build
# metadata (``+`` then dot-separated ``[0-9A-Za-z-]`` identifiers, e.g.
# ``1.11.0+ent``). Build metadata does not change precedence (HashiCorp go-version
# ignores it when ordering), so a stable release with metadata still satisfies the
# ``>=1.11.0,<2.0.0`` floor. A prerelease (``1.11.0-alpha1``) is NOT a stable
# release -- range operators do not select prereleases -- so it is rejected, with or
# without metadata. ``fullmatch`` anchors both ends; only the numeric groups are
# read for the range comparison, metadata being neutral.
VERSION = re.compile(r'([0-9]+)\.([0-9]+)\.([0-9]+)(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?')
LIST_FIELDS = ('Action', 'NotAction', 'Resource', 'NotResource')
# Root outputs of the contract (CL-10 section 3.4). Terraform counts a root output
# change as a change of the plan (v1.15.8, internal/plans/changes_src.go Empty), so the
# plan that removes an output the state still holds, such as the former ``roles`` of
# the DEV root, is applyable although every resource is ``no-op``.
CONTRACT_OUTPUTS = {
    'bootstrap': ('state_bucket',),
    'bootstrap-hom': ('state_bucket',),
    'dev': ('buckets', 'repositories'),
    'hom': ('account', 'buckets', 'lock_key', 'plans_prefix', 'policy_deny_sids', 'records_bucket_arn',
            'region', 'repositories', 'repository_arns', 'repository_prefix'),
}
PRINCIPAL_FIELDS = ('Principal', 'NotPrincipal')


class VerificationError(ValueError):
    """The plan, a fixture or the command line cannot be read as required."""


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise VerificationError(f'invalid command line: {message}')


def _unique_keys(pairs):
    keys = [key for key, _ in pairs]
    repeated = sorted({key for key in keys if keys.count(key) > 1})
    if repeated:
        raise VerificationError(f'duplicated JSON key(s): {repeated}')
    return dict(pairs)


def loads(text):
    """Parse JSON text, refusing duplicated keys anywhere in the document."""
    try:
        return json.loads(text, object_pairs_hook=_unique_keys)
    except json.JSONDecodeError as error:
        raise VerificationError(f'not valid JSON: {error}') from None


def load(path):
    return loads(Path(path).read_text(encoding='utf-8'))


def _sorted_values(value):
    """A scalar counts as a one-item list; order of the values does not matter."""
    values = value if isinstance(value, list) else [value]
    if not values or not all(isinstance(item, (str, bool, int, float)) for item in values):
        raise VerificationError(f'not a scalar or a list of scalars: {value!r}')
    return sorted(values, key=lambda item: json.dumps(item, sort_keys=True))


def canonical_policy(document):
    """The comparison form of CL-10 section 4.1 for bucket policies (IAM policy grammar).

    Statements are matched by Sid, which must be present and unique. Scalars equal
    one-item lists and value order is ignored in Action, NotAction, Resource,
    NotResource, principal identifiers and condition values. Nothing is discarded:
    any extra field, operator, condition or statement makes the forms differ.
    """
    if not isinstance(document, dict):
        raise VerificationError('a policy document is a JSON object')
    statements = document.get('Statement')
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list) or not statements:
        raise VerificationError('a policy document needs a non-empty Statement')
    canonical = {key: value for key, value in document.items() if key != 'Statement'}
    by_sid = {}
    for statement in statements:
        if not isinstance(statement, dict):
            raise VerificationError('every statement is a JSON object')
        sid = statement.get('Sid')
        if not isinstance(sid, str) or not sid:
            raise VerificationError('every statement needs a Sid')
        if sid in by_sid:
            raise VerificationError(f'repeated Sid {sid!r}')
        form = {}
        for key, value in statement.items():
            if key in LIST_FIELDS:
                form[key] = _sorted_values(value)
            elif key in PRINCIPAL_FIELDS and isinstance(value, dict):
                form[key] = {kind: _sorted_values(ids) for kind, ids in value.items()}
            elif key == 'Condition':
                if not isinstance(value, dict) or not all(isinstance(body, dict) for body in value.values()):
                    raise VerificationError(f'malformed Condition in {sid!r}')
                form[key] = {operator: {name: _sorted_values(item) for name, item in body.items()}
                             for operator, body in value.items()}
            else:
                form[key] = value
        by_sid[sid] = form
    canonical['Statement'] = by_sid
    return canonical


def expected_addresses(root):
    filename = 'foundation-plan-addresses.txt' if root == 'hom' else 'plan-addresses.txt'
    lines = (INFRA / root / 'tests' / 'expected' / filename).read_text(encoding='ascii').splitlines()
    if not lines or any(not line for line in lines):
        raise VerificationError(f'malformed expected address list of {root}')
    return lines


def expected_policies(root, addresses):
    """Map each policy address of the root to (comparison kind, file)."""
    if root in ('bootstrap', 'bootstrap-hom'):
        expected = 'bootstrap' if root == 'bootstrap' else 'bootstrap-hom'
        return {'module.state_bucket.aws_s3_bucket_policy.this':
                ('bucket_policy', INFRA / expected / 'tests' / 'expected' / 'state-bucket-policy.json')}
    if root == 'hom':
        fixtures = INFRA / 'hom' / 'tests' / 'expected'
        return {
            'module.records_bucket.aws_s3_bucket_policy.this': ('bucket_policy', fixtures / 'records-bucket-policy.json'),
            'module.conformance_bucket.aws_s3_bucket_policy.this':
                ('bucket_policy', fixtures / 'conformance-bucket-policy.json'),
            'module.conformance_unversioned_bucket.aws_s3_bucket_policy.this':
                ('bucket_policy', fixtures / 'conformance-unversioned-bucket-policy.json'),
            'module.conformance_repository.aws_ecr_lifecycle_policy.this[0]':
                ('json', INFRA / 'hom' / 'policies' / 'ecr-lifecycle-conformance.json'),
        }
    fixtures = INFRA / 'dev' / 'tests' / 'expected'
    lifecycles = INFRA / 'dev' / 'policies'
    policies = {
        'module.records_bucket.aws_s3_bucket_policy.this': ('bucket_policy', fixtures / 'records-bucket-policy.json'),
        'module.conformance_bucket.aws_s3_bucket_policy.this':
            ('bucket_policy', fixtures / 'conformance-bucket-policy.json'),
        'module.conformance_unversioned_bucket.aws_s3_bucket_policy.this':
            ('bucket_policy', fixtures / 'conformance-unversioned-bucket-policy.json'),
        'module.conformance_repository.aws_ecr_lifecycle_policy.this[0]':
            ('json', lifecycles / 'ecr-lifecycle-conformance.json'),
    }
    for address in addresses:
        if IMAGE_BASE_LIFECYCLE.fullmatch(address):
            policies[address] = ('json', lifecycles / 'ecr-lifecycle-image-base.json')
    return policies


def _state_resources(module):
    if not isinstance(module, dict):
        raise VerificationError('malformed module in prior_state')
    yield from module.get('resources') or []
    for child in module.get('child_modules') or []:
        yield from _state_resources(child)


def prior_managed(plan):
    prior = plan.get('prior_state')
    if prior is None:
        return []
    root_module = (prior.get('values') or {}).get('root_module') or {}
    addresses = [resource.get('address') for resource in _state_resources(root_module)
                 if isinstance(resource, dict) and resource.get('mode') == 'managed']
    if not all(isinstance(address, str) for address in addresses):
        raise VerificationError('a managed resource of prior_state has no address')
    return addresses


def prior_outputs(plan):
    """Names of the root outputs that the prior state holds."""
    prior = plan.get('prior_state')
    if prior is None:
        return []
    outputs = (prior.get('values') or {}).get('outputs') or {}
    if not isinstance(outputs, dict):
        raise VerificationError('malformed outputs in prior_state')
    return sorted(outputs)


def prior_output_values(plan):
    """The root outputs of the prior state, as held: {name: {"sensitive", "value", ...}}."""
    prior = plan.get('prior_state')
    outputs = ((prior or {}).get('values') or {}).get('outputs') or {}
    if not isinstance(outputs, dict):
        raise VerificationError('malformed outputs in prior_state')
    return outputs


def _output_changes(plan):
    outputs = plan.get('output_changes')
    if outputs is None:
        return {}
    if not isinstance(outputs, dict) or not all(
            isinstance(change, dict) and isinstance(change.get('actions'), list) for change in outputs.values()):
        raise VerificationError('malformed output_changes')
    return outputs


def _changes(plan):
    changes = plan.get('resource_changes')
    if changes is None:
        return []
    if not isinstance(changes, list) or not all(
            isinstance(change, dict) and isinstance(change.get('address'), str) and isinstance(change.get('change'), dict)
            for change in changes):
        raise VerificationError('malformed resource_changes')
    return changes


def _actions(change):
    actions = change['change'].get('actions')
    if not isinstance(actions, list):
        raise VerificationError(f'no action list for {change.get("address")!r}')
    return actions


class Report:
    def __init__(self, root, plan_json):
        self.root = root
        self.plan_json = plan_json
        self.checks = []

    def add(self, check, passed, detail):
        self.checks.append({'check': check, 'result': 'PASS' if passed else 'FAIL', 'detail': detail})

    def run(self, check, function):
        try:
            passed, detail = function()
        except (VerificationError, KeyError, TypeError, AttributeError, OSError) as error:
            passed, detail = False, f'{type(error).__name__}: {error}'
        self.add(check, passed, detail)

    def document(self):
        passed = bool(self.checks) and all(check['result'] == 'PASS' for check in self.checks)
        return {'root': self.root, 'plan_json': self.plan_json,
                'result': 'PASS' if passed else 'FAIL', 'checks': self.checks}


def _version_check(plan):
    version = plan.get('terraform_version')
    match = VERSION.fullmatch(version) if isinstance(version, str) else None
    if match is None:
        return False, f'unreadable or non-stable terraform_version {version!r}; a prerelease or malformed version does not satisfy a stable floor (build metadata such as +ent is allowed)'
    number = tuple(int(part) for part in match.groups())
    return (1, 11, 0) <= number < (2, 0, 0), f'{version}; required >= 1.11.0 and < 2.0.0'


def _action_check(change, prior):
    address = change.get('address')
    actions = _actions(change)
    previous_address = change.get('previous_address')
    expected = ['no-op'] if address in prior or previous_address in prior else ['create']
    problems = []
    if change.get('mode') != 'managed':
        problems.append(f'mode {change.get("mode")!r}')
    if actions != expected:
        problems.append(f'actions {actions}, expected {expected}')
    if change.get('provider_name') != PROVIDER:
        problems.append(f'provider {change.get("provider_name")!r}')
    if previous_address is not None and not (
            isinstance(address, str) and LIFECYCLE_POLICY_INSTANCE.fullmatch(address) and
            previous_address == address.removesuffix('[0]')):
        problems.append(f'previous_address {previous_address!r}')
    if change['change'].get('importing') is not None or change.get('importing') is not None:
        problems.append('importing')
    return not problems, '; '.join(problems) or f'{actions[0]}'


def _data_check(change):
    address = change.get('address')
    actions = _actions(change)
    passed = address == CALLER_IDENTITY and actions == ['read']
    return passed, f'actions {actions}' if passed else f'only {CALLER_IDENTITY} may be read; got {address!r} {actions}'


def _planned(changes, address, attribute):
    matches = [change for change in changes if change.get('address') == address]
    if len(matches) != 1:
        raise VerificationError(f'{address} is planned {len(matches)} time(s)')
    after = matches[0]['change'].get('after')
    value = after.get(attribute) if isinstance(after, dict) else None
    if not isinstance(value, str):
        raise VerificationError(f'{attribute} of {address} is not a known JSON text')
    return loads(value)


def _json_equal(left, right):
    """Deep equality that honours JSON types, where ``bool`` is not a number.

    Python makes ``True == 1`` and ``False == 0`` true because ``bool`` subclasses
    ``int``; a plain ``==`` on two parsed documents would therefore accept a boolean
    where the contract fixes a number (``rulePriority`` / ``countNumber``), or the
    reverse. This compares object keys, array order and scalar types faithfully: a
    boolean matches only a boolean, and a number only a non-boolean number.
    """
    if isinstance(left, bool) or isinstance(right, bool):
        return left is right
    if isinstance(left, dict) and isinstance(right, dict):
        return left.keys() == right.keys() and all(_json_equal(left[key], right[key]) for key in left)
    if isinstance(left, list) and isinstance(right, list):
        return len(left) == len(right) and all(_json_equal(a, b) for a, b in zip(left, right))
    if isinstance(left, (int, float)) and isinstance(right, (int, float)):
        return left == right
    return type(left) is type(right) and left == right


def _ecr_repository_check(changes, address, *, hom=False, initial_hom=False):
    """Require the ECR security settings approved for the foundation."""
    matches = [change for change in changes if change.get('address') == address]
    if len(matches) != 1:
        raise VerificationError(f'{address} is planned {len(matches)} time(s)')
    change = matches[0].get('change')
    after = change.get('after') if isinstance(change, dict) else None
    unknown = change.get('after_unknown') if isinstance(change, dict) else None
    if not isinstance(after, dict):
        raise VerificationError(f'after of {address} is not an object')
    expected = {
        'image_tag_mutability': 'IMMUTABLE_WITH_EXCLUSION',
        'image_tag_mutability_exclusion_filter': [{'filter': 'stable', 'filter_type': 'WILDCARD'}],
        'encryption_configuration': [{'encryption_type': 'AES256', 'kms_key': None}],
        'image_scanning_configuration': [{'scan_on_push': True}],
        'force_delete': False,
    }
    # The AWS provider reads an absent KMS key on an existing AES256 repository as an empty string.
    read_back = [{'encryption_type': 'AES256', 'kms_key': ''}]
    before = change.get('before')
    if (hom and change.get('actions') == ['no-op'] and isinstance(before, dict)
            and (unknown is None or isinstance(unknown, dict))
            and _json_equal(before.get('encryption_configuration'), read_back)
            and _json_equal(after.get('encryption_configuration'), read_back)):
        expected['encryption_configuration'] = read_back
    problems = []
    for attribute, value in expected.items():
        # In an authenticated first HOM plan the pinned AWS provider computes this
        # one optional field even with AES256 and a null KMS input in the reviewed HCL.
        if (initial_hom and attribute == 'encryption_configuration'
                and _json_equal(after.get(attribute), [{'encryption_type': 'AES256'}])
                and isinstance(unknown, dict) and _json_equal(unknown.get(attribute), [{'kms_key': True}])
                and not _marked(change.get('after_sensitive', {}).get(attribute))):
            continue
        if _marked(unknown.get(attribute) if isinstance(unknown, dict) else None):
            problems.append(f'{attribute} is unknown')
        elif not _json_equal(after.get(attribute), value):
            problems.append(f'{attribute} is {after.get(attribute)!r}, expected {value!r}')
    detail = 'AES256, stable tag exception, scan on push, no force delete'
    if initial_hom:
        detail += '; read back AES256 and absence of a KMS key after creation'
    return not problems, '; '.join(problems) or detail


def _policy_check(changes, address, kind, path):
    planned = _planned(changes, address, 'policy')
    expected = load(path)
    same = (canonical_policy(planned) == canonical_policy(expected) if kind == 'bucket_policy'
            else _json_equal(planned, expected))
    relative = path.relative_to(INFRA)
    return same, f'equal to infra/{relative}' if same else f'differs from infra/{relative}'


def _marked(value):
    """Whether a Terraform marker (after_unknown, *_sensitive) marks any part: a true
    anywhere in a nested object or list. Absent or all-false marks nothing."""
    if value is True:
        return True
    if isinstance(value, dict):
        return any(_marked(item) for item in value.values())
    if isinstance(value, list):
        return any(_marked(item) for item in value)
    return False


def _created_image_base(changes):
    """The artifacts whose image-base repository this plan creates."""
    created = set()
    for change in changes:
        match = IMAGE_BASE_REPOSITORY.fullmatch(change.get('address') or '')
        if match and change['change'].get('actions') == ['create']:
            created.add(match[1])
    return created


def _repositories_update(change, held_value, created):
    """CL-10 section 6.9 (#132): the DEV ``repositories`` output may be updated only to add
    one ``image_base`` entry per image-base repository that the same plan creates, as
    ``image-base-<artifact>``. ``before`` is the value the prior state holds; every entry of
    it stays as it is, ``conformance`` included; nothing is removed, renamed or replaced;
    no part is unknown or sensitive. Anything else fails, as before."""
    before, after = change.get('before'), change.get('after')
    problems = []
    if _marked(change.get('after_unknown')):
        problems.append('a part of the new value is unknown')
    if _marked(change.get('before_sensitive')) or _marked(change.get('after_sensitive')):
        problems.append('a part of the value is sensitive')
    if not isinstance(held_value, dict) or held_value.get('sensitive') is not False:
        problems.append('the prior state does not hold it as a non-sensitive value')
    elif not _json_equal(held_value.get('value'), before):
        problems.append('before is not the value the prior state holds')
    shape = all(isinstance(value, dict) and set(value) == {'image_base', 'conformance'}
                and isinstance(value['image_base'], dict) for value in (before, after))
    if not shape:
        problems.append('before or after is not {image_base = {...}, conformance}')
    else:
        old, new = before['image_base'], after['image_base']
        removed = sorted(set(old) - set(new))
        changed = sorted(key for key in set(old) & set(new) if not _json_equal(old[key], new[key]))
        added = sorted(set(new) - set(old))
        if removed:
            problems.append(f'entries removed: {removed}')
        if changed:
            problems.append(f'entries changed: {changed}')
        if not _json_equal(before['conformance'], after['conformance']):
            problems.append('conformance changed')
        if not added:
            problems.append('no entry added')
        if added != sorted(created):
            problems.append(f'entries added {added}, but the plan creates the repositories of {sorted(created)}')
        wrong = sorted(key for key in added if new[key] != f'image-base-{key}')
        if wrong:
            problems.append(f'new entries not named image-base-<artifact>: {wrong}')
    return not problems, '; '.join(problems) or (
        f"actions ['update']: only the entries {sorted(created)} added, one per image-base repository created")


def _output_check(root, name, change, prior, held_value=None, created=frozenset()):
    """A contract output is created when the prior state lacks it and is otherwise
    unchanged; an output outside the contract may only be deleted, and only when the
    prior state holds it. The single ``update`` admitted is the DEV ``repositories``
    output gaining exactly the entries of the image-base repositories the same plan
    creates (_repositories_update, #132); any other ``update`` fails, also on a resumed
    plan: fail closed."""
    actions = change['actions']
    if name in CONTRACT_OUTPUTS[root]:
        if (root, name) == ('dev', 'repositories') and name in prior and actions == ['update']:
            return _repositories_update(change, held_value, created)
        expected = ['no-op'] if name in prior else ['create']
    elif name in prior:
        expected = ['delete']
    else:
        return False, f'actions {actions}; not a contract output and not in the prior state'
    return actions == expected, f'actions {actions}' + ('' if actions == expected else f', expected {expected}')


def _no_iam_check(changes):
    """Any aws_iam_* resource or data source in the plan is a defect."""
    iam = sorted(change.get('address') for change in changes
                 if isinstance(change.get('address'), str) and IAM_RESOURCE.search(change['address']))
    return not iam, f'no aws_iam_* in the plan' if not iam else f'aws_iam_* present: {iam}'


def _no_kms_check(changes):
    """HOM has no KMS resources, grants or KMS IAM actions under RD-08(a)."""
    addresses = sorted(change.get('address') for change in changes
                       if isinstance(change.get('address'), str) and KMS_RESOURCE.search(change['address']))
    permissions = sorted(change.get('address') for change in changes
                         if KMS_PERMISSION.search(json.dumps(change.get('change', {}), sort_keys=True)))
    problems = []
    if addresses:
        problems.append(f'KMS resources present: {addresses}')
    if permissions:
        problems.append(f'KMS permissions present in planned changes: {permissions}')
    return not problems, '; '.join(problems) or 'no KMS resources, grants, or permissions'


def _hom_lifecycle_targets(changes):
    """The three disposable lifecycles must actually target the conformance resources."""
    permitted = {
        'module.conformance_bucket.aws_s3_bucket_lifecycle_configuration.this[0]':
            ('bucket', '248908662184-distroless-v2-conformance-hom'),
        'module.conformance_unversioned_bucket.aws_s3_bucket_lifecycle_configuration.this[0]':
            ('bucket', '248908662184-distroless-v2-conformance-unversioned-hom'),
        'module.conformance_repository.aws_ecr_lifecycle_policy.this[0]':
            ('repository', 'distroless-v2-conformance'),
    }
    observed = {}
    for change in changes:
        address = change['address']
        after = change['change'].get('after') or {}
        if address in permitted:
            field, _ = permitted[address]
            observed[address] = after.get(field)
        if address == 'module.records_bucket.aws_s3_bucket.this' and after.get('lifecycle_rule'):
            return False, 'inline lifecycle rules on the HOM records bucket'
    expected = {address: target for address, (_, target) in permitted.items()}
    return observed == expected, 'expected both conformance buckets and the conformance repository'


def verify(root, plan, plan_json='<memory>'):
    """Return the CL-10 section 6.9 report of one parsed plan."""
    return _verify(root, plan, plan_json)


def _verify(root, plan, plan_json, previous_outputs=None):
    report = Report(root, plan_json)
    if root not in ROOTS:
        report.add('root', False, f'unknown root {root!r}; expected one of {list(ROOTS)}')
        return report.document()
    if not isinstance(plan, dict):
        report.add('plan_json', False, 'the plan JSON is not an object')
        return report.document()
    addresses = expected_addresses(root)
    report.run('terraform_version', lambda: _version_check(plan))
    report.run('format_version', lambda: (
        isinstance(plan.get('format_version'), str) and plan['format_version'].startswith('1.'),
        f'{plan.get("format_version")!r}'))
    report.run('plan_is_complete', lambda: (
        plan.get('complete') is True and plan.get('errored') is False,
        f'complete={plan.get("complete")!r} errored={plan.get("errored")!r}'))
    report.run('no_resource_drift', lambda: (
        plan.get('resource_drift') in (None, []),
        f'{len(plan.get("resource_drift") or [])} drifted resource(s)'))
    try:
        prior = prior_managed(plan)
        changes = _changes(plan)
        outputs = _output_changes(plan)
        held_values = prior_output_values(plan)
        held_outputs = (list(previous_outputs) if previous_outputs is not None
                        else prior_outputs(plan))
        created = _created_image_base(changes)
    except (VerificationError, KeyError, TypeError, AttributeError) as error:
        report.add('plan_structure', False, f'{type(error).__name__}: {error}')
        return report.document()
    migration_sources = {
        address.removesuffix('[0]') for address in addresses
        if LIFECYCLE_POLICY_INSTANCE.fullmatch(address)
    }
    outside = sorted(set(prior) - set(addresses) - migration_sources)
    report.add('prior_state_within_contract', not outside,
               f'{len(prior)} managed address(es) in prior state' + (f'; outside the contract: {outside}' if outside else ''))
    for change in changes:
        address = change.get('address')
        if change.get('mode') == 'data':
            report.run(f'data_source {address}', lambda change=change: _data_check(change))
        else:
            report.run(f'action {address}', lambda change=change: _action_check(change, prior))
    managed = sorted(change.get('address') for change in changes if change.get('mode') != 'data')
    missing = sorted(set(addresses) - set(managed))
    extra = sorted(set(managed) - set(addresses))
    repeated = sorted({address for address in managed if managed.count(address) > 1})
    report.add('address_set', managed == sorted(addresses),
               f'{len(managed)} planned, {len(addresses)} expected; missing {missing}; unexpected {extra}; repeated {repeated}')
    for name, change in sorted(outputs.items()):
        report.run(f'output {name}', lambda name=name, change=change: _output_check(
            root, name, change, held_outputs, held_values.get(name), created))
    kept = sorted(name for name, change in outputs.items() if change['actions'] != ['delete'])
    report.add('output_set', kept == sorted(CONTRACT_OUTPUTS[root]),
               f'{kept} after the plan; expected {sorted(CONTRACT_OUTPUTS[root])}')
    report.run('applyable_matches_changes', lambda: (
        plan.get('applyable') is (any(_actions(change) != ['no-op'] for change in changes)
                                  or any(change['actions'] != ['no-op'] for change in outputs.values())),
        f'applyable={plan.get("applyable")!r}; resource changes other than no-op: '
        f'{sum(_actions(change) != ["no-op"] for change in changes)}; output changes other than no-op: '
        f'{sum(change["actions"] != ["no-op"] for change in outputs.values())}'))
    for address, (kind, path) in sorted(expected_policies(root, addresses).items()):
        report.run(f'policy {address}', lambda address=address, kind=kind, path=path:
                   _policy_check(changes, address, kind, path))
    for address in addresses:
        if ECR_REPOSITORY.fullmatch(address):
            report.run(f'ecr_repository {address}', lambda address=address:
                       _ecr_repository_check(changes, address, hom=root == 'hom',
                                             initial_hom=root == 'hom' and previous_outputs is not None))
    if root in ('bootstrap', 'bootstrap-hom', 'dev', 'hom'):
        report.run('no_iam_resources', lambda: _no_iam_check(changes))
    if root == 'hom':
        report.run('no_kms_resources_or_permissions', lambda: _no_kms_check(changes))
        report.run('conformance_lifecycle_targets', lambda: _hom_lifecycle_targets(changes))
    return report.document()


def _saved_helper(name):
    # -I deliberately omits this directory from sys.path. Load the sibling from the reviewed export.
    try:
        spec = importlib.util.spec_from_file_location(name, INFRA / 'tools' / f'{name}.py')
        helper = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(helper)
        return helper
    except (OSError, ImportError, SyntaxError) as error:
        raise VerificationError('saved-plan helper missing or unreadable in reviewed export') from error

def _saved_plan(root, path, digest):
    shared = _saved_helper('verify_saved_bootstrap')
    try:
        if root == 'hom':
            hom = _saved_helper('verify_saved_hom_foundation')
            return hom.verify(path, digest, INFRA, loads, _json_equal, _verify, shared)
        return shared.verify(path, digest, INFRA, loads, _json_equal, _verify)
    except shared.SavedPlanError as error:
        raise VerificationError(str(error)) from None


def main(argv=None):
    root, plan_json = None, None
    try:
        parser = _Parser(description='Check a saved Terraform plan against CL-10 section 6.9.')
        parser.add_argument('--root', required=True, choices=ROOTS)
        source = parser.add_mutually_exclusive_group(required=True)
        source.add_argument('--plan-json')
        source.add_argument('--saved-plan')
        parser.add_argument('--expected-sha256')
        arguments = parser.parse_args(argv)
        root, plan_json = arguments.root, arguments.plan_json
        if arguments.saved_plan is not None:
            if root not in ('bootstrap-hom', 'hom'):
                raise VerificationError('saved-plan evidence is limited to the first HOM bootstrap or data foundation')
            document = _saved_plan(root, arguments.saved_plan, arguments.expected_sha256)
        else:
            if arguments.expected_sha256 is not None:
                raise VerificationError('--expected-sha256 requires --saved-plan')
            document = verify(root, load(plan_json), plan_json)
    except (VerificationError, OSError, UnicodeDecodeError) as error:
        document = {'root': root, 'plan_json': plan_json, 'result': 'FAIL',
                    'checks': [{'check': 'read_input', 'result': 'FAIL',
                                'detail': f'{type(error).__name__}: {error}'}]}
    print(json.dumps(document, indent=2))
    return 0 if document['result'] == 'PASS' else 1


if __name__ == '__main__':
    sys.exit(main())
