"""Check the saved plan of infra/dev that adds the ECR repositories of a catalog increment (D11, D60 section 4).

Usage:
    python3 -I -B tools/infra_plan/verify_plan_increment.py --plan-json <file> [--created <file>]

The file is the output of ``terraform show -json <plan>``; ``--created`` lists the addresses the plan may create
(default: tools/infra_plan/plan-increment-d11.txt, the six repositories of go1-27, nodejs26 and python3-15 and
the lifecycle policy of each). The D11 manifest pins the addresses before the ECR module adopted count. For an
increment after that migration, supply the reviewed --created manifest with the indexed lifecycle addresses. The
manifest selects one exact layout for both the plan and its prior state. A migration is never part of an increment.
The plan passes only when:

* every managed change is ``create`` for an address of that list and ``no-op`` for every other address, so an
  ``update``, ``delete``, ``replace`` (``delete`` and ``create``), ``forget``, ``read`` with an effect, an import, a
  moved address or an address outside the list is a refusal;
* the list is exactly the set of creations (nothing missing, nothing extra), is part of the selected layout of
  infra/dev/tests/expected/plan-addresses.txt, and the prior state holds exactly its other addresses (the catalog before the
  increment), so a plan that starts from an empty or a different state is not an increment;
* the new repositories and lifecycle policies carry the contract settings;
* the only output that changes is ``repositories``, and only by gaining one ``image_base`` entry per new repository.

It lives outside infra/ because the file count of infra/ is pinned (CL-10 section 13.1). It does not replace infra/tools/verify_plan.py (CL-10 section 6.9, the full plan of an empty state). That verifier
compares the ``repositories`` output with the output of ``prior_state``; Terraform 1.15 fills that output with the
value of the new configuration, so for an incremental plan the check cannot pass (D60 note in the report of this
change). Here ``before`` is bound to the repositories that the prior state holds as resources instead.

Standard library only: no network, no AWS and no credential is touched. The output names addresses, counts and the
SHA-256 of the file read, never an account, an ARN or a bucket. Exit status 0 only when every check passes.
"""
import argparse
import hashlib
import importlib.util
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
INFRA = HERE.parents[1] / 'infra'
DEFAULT_CREATED = HERE / 'plan-increment-d11.txt'
_spec = importlib.util.spec_from_file_location('infra_tools_verify_plan', INFRA / 'tools' / 'verify_plan.py')
vp = importlib.util.module_from_spec(_spec)
sys.modules.setdefault('infra_tools_verify_plan', vp)
_spec.loader.exec_module(vp)

VerificationError = vp.VerificationError
REPOSITORY = re.compile(r'module\.image_base_repository\["([^"]+)"\]\.aws_ecr_repository\.this')
LIFECYCLE = re.compile(r'module\.image_base_repository\["([^"]+)"\]\.aws_ecr_lifecycle_policy\.this(?:\[0\])?')
EXCLUSION = [{'filter': 'stable', 'filter_type': 'WILDCARD'}]
# What Terraform may leave unknown on a new repository: the identifiers the provider assigns, and the tag maps that are
# computed from the provider default tags (all empty here, so the marker is an empty object).
KNOWN_UNKNOWN = {'arn', 'id', 'registry_id', 'repository_url', 'tags', 'tags_all', 'encryption_configuration',
                 'image_scanning_configuration', 'image_tag_mutability_exclusion_filter'}
BASE_TAGS = {'ManagedBy': 'Terraform', 'Repository': 'alric-corp/alric-containers-image-base-v2', 'Root': 'infra/dev',
             'Environment': 'DEV', 'Purpose': 'image-base'}


def increment_contract(created):
    """Use the reviewed creation list to select the pre-migration or indexed addresses for the entire DEV root."""
    addresses = vp.expected_addresses('dev')
    if any(LIFECYCLE.fullmatch(address) and not address.endswith('[0]') for address in created):
        # The ECR module moved exactly these singleton policy resources to their count index zero.
        return [address.removesuffix('[0]') if vp.LIFECYCLE_POLICY_INSTANCE.fullmatch(address) else address
                for address in addresses]
    return addresses


def read_created(path):
    """The addresses the plan may create, as a list; the file must be well formed and inside the contract."""
    lines = Path(path).read_text(encoding='ascii').splitlines()
    if not lines or any(not line for line in lines) or len(set(lines)) != len(lines):
        raise VerificationError('the list of created addresses is empty, has a blank line or repeats an address')
    contract = set(increment_contract(lines))
    outside = sorted(set(lines) - contract)
    if outside:
        raise VerificationError(f'addresses outside plan-addresses.txt: {outside}')
    artifacts = {}
    for address in lines:
        for kind, pattern in (('repository', REPOSITORY), ('lifecycle', LIFECYCLE)):
            match = pattern.fullmatch(address)
            if match:
                artifacts.setdefault(match[1], set()).add(kind)
                break
        else:
            raise VerificationError(f'not an image-base repository or lifecycle address: {address}')
    incomplete = sorted(name for name, kinds in artifacts.items() if kinds != {'repository', 'lifecycle'})
    if incomplete:
        raise VerificationError(f'an artifact without its repository and its lifecycle policy: {incomplete}')
    return lines


def increment_artifacts(created):
    return sorted({REPOSITORY.fullmatch(address)[1] for address in created if REPOSITORY.fullmatch(address)})


def _prior_repository_artifacts(plan):
    """The artifacts whose image-base repository the prior state holds, read from its resources (not from its outputs)."""
    prior = plan.get('prior_state')
    if prior is None:
        raise VerificationError('the plan has no prior_state')
    root = (prior.get('values') or {}).get('root_module') or {}
    found = {}
    for resource in vp._state_resources(root):
        match = REPOSITORY.fullmatch(resource.get('address') or '') if isinstance(resource, dict) else None
        if match:
            found[match[1]] = (resource.get('values') or {}).get('name')
    return found


def _action_check(change, created):
    address = change['address']
    actions = vp._actions(change)
    expected = ['create'] if address in created else ['no-op']
    problems = []
    if change.get('mode') != 'managed':
        problems.append(f'mode {change.get("mode")!r}')
    if actions != expected:
        problems.append(f'actions {actions}, expected {expected}')
    if change.get('provider_name') != vp.PROVIDER:
        problems.append('provider')
    if change.get('previous_address') is not None:
        problems.append('previous_address')
    if change['change'].get('importing') is not None or change.get('importing') is not None:
        problems.append('importing')
    if change['change'].get('replace_paths'):
        problems.append('replace_paths')
    if change.get('action_reason') not in (None, ''):
        problems.append(f'action_reason {change["action_reason"]!r}')
    return not problems, '; '.join(problems) or actions[0]


def _repository_settings(change, artifact):
    after = change['change'].get('after')
    if not isinstance(after, dict):
        raise VerificationError('no planned value')
    problems = []
    if after.get('name') != f'image-base-{artifact}':
        problems.append('name')
    if after.get('image_tag_mutability') != 'IMMUTABLE_WITH_EXCLUSION':
        problems.append('image_tag_mutability')
    if after.get('image_tag_mutability_exclusion_filter') != EXCLUSION:
        problems.append('exclusion filter')
    if after.get('encryption_configuration') != [{'encryption_type': 'AES256'}]:
        problems.append('encryption')
    if after.get('image_scanning_configuration') != [{'scan_on_push': True}]:
        problems.append('scan_on_push')
    if after.get('force_delete') is not False:
        problems.append('force_delete')
    if after.get('tags') != {**BASE_TAGS, 'Artifact': artifact}:
        problems.append('tags')
    unknown = change['change'].get('after_unknown')
    if not isinstance(unknown, dict) or not set(unknown) <= KNOWN_UNKNOWN:
        problems.append('unknown attributes outside the identifiers the provider assigns')
    if vp._marked(change['change'].get('after_sensitive')) or vp._marked(change['change'].get('before_sensitive')):
        problems.append('sensitive')
    return not problems, ('settings are the contract ones' if not problems else 'differs: ' + ', '.join(problems))


def _repositories_output(change, prior_artifacts, new_artifacts):
    actions = change['actions']
    if actions != ['update']:
        return False, f'actions {actions}, expected [\'update\']'
    before, after = change.get('before'), change.get('after')
    problems = []
    if vp._marked(change.get('after_unknown')) or vp._marked(change.get('before_sensitive')) \
            or vp._marked(change.get('after_sensitive')):
        problems.append('unknown or sensitive part')
    shape = all(isinstance(value, dict) and set(value) == {'image_base', 'conformance'}
                and isinstance(value['image_base'], dict) for value in (before, after))
    if not shape:
        return False, 'before or after is not {image_base, conformance}'
    old, new = before['image_base'], after['image_base']
    if sorted(old) != sorted(prior_artifacts):
        problems.append(f'before holds {len(old)} entries, the prior state holds {len(prior_artifacts)} repositories')
    if any(old.get(key) != name for key, name in prior_artifacts.items()):
        problems.append('a before entry is not the name of the repository of the prior state')
    if sorted(set(new) - set(old)) != sorted(new_artifacts) or sorted(set(old) - set(new)):
        problems.append(f'entries added are not exactly {sorted(new_artifacts)}, or one was removed')
    if any(not vp._json_equal(old[key], new[key]) for key in set(old) & set(new)):
        problems.append('an existing entry changed')
    if any(new.get(key) != f'image-base-{key}' for key in new_artifacts):
        problems.append('a new entry is not image-base-<artifact>')
    if not vp._json_equal(before['conformance'], after['conformance']):
        problems.append('conformance changed')
    return not problems, '; '.join(problems) or f'only the entries {sorted(new_artifacts)} are added'


def verify(plan, created, plan_json='<memory>', plan_sha256=None):
    """The report of one parsed plan against the list of addresses it may create."""
    report = vp.Report('dev', plan_json)
    if not isinstance(plan, dict):
        report.add('plan_json', False, 'the plan JSON is not an object')
        return _document(report, plan_sha256, created)
    contract = increment_contract(created)
    created_set = set(created)
    new_artifacts = increment_artifacts(created)
    report.run('terraform_version', lambda: vp._version_check(plan))
    report.run('format_version', lambda: (isinstance(plan.get('format_version'), str)
                                          and plan['format_version'].startswith('1.'), repr(plan.get('format_version'))))
    report.run('plan_is_complete', lambda: (plan.get('complete') is True and plan.get('errored') is False,
                                            f'complete={plan.get("complete")!r} errored={plan.get("errored")!r}'))
    report.run('no_resource_drift', lambda: (plan.get('resource_drift') in (None, []),
                                             f'{len(plan.get("resource_drift") or [])} drifted resource(s)'))
    try:
        changes = vp._changes(plan)
        outputs = vp._output_changes(plan)
        prior = vp.prior_managed(plan)
        prior_artifacts = _prior_repository_artifacts(plan)
    except (VerificationError, KeyError, TypeError, AttributeError) as error:
        report.add('plan_structure', False, f'{type(error).__name__}: {error}')
        return _document(report, plan_sha256, created)
    expected_prior = sorted(set(contract) - created_set)
    report.add('prior_state_is_the_catalog_before', sorted(prior) == expected_prior,
               f'{len(prior)} managed address(es) in the prior state, {len(expected_prior)} expected; missing '
               f'{sorted(set(expected_prior) - set(prior))}; unexpected {sorted(set(prior) - set(expected_prior))}')
    for change in changes:
        address = change['address']
        if change.get('mode') == 'data':
            report.run(f'data_source {address}', lambda change=change: vp._data_check(change))
        else:
            report.run(f'action {address}', lambda change=change: _action_check(change, created_set))
    managed = sorted(change['address'] for change in changes if change.get('mode') != 'data')
    report.add('managed_address_set', managed == sorted(contract),
               f'{len(managed)} planned, {len(contract)} expected; missing {sorted(set(contract) - set(managed))}; '
               f'unexpected {sorted(set(managed) - set(contract))}; repeated '
               f'{sorted({a for a in managed if managed.count(a) > 1})}')
    made = sorted(change['address'] for change in changes if change['change'].get('actions') == ['create'])
    report.add('creations_are_exactly_the_list', made == sorted(created_set),
               f'{len(made)} created, {len(created_set)} expected; missing {sorted(created_set - set(made))}; '
               f'extra {sorted(set(made) - created_set)}')
    other = sorted(change['address'] for change in changes
                   if change['change'].get('actions') not in (['create'], ['no-op'], ['read']))
    report.add('no_update_delete_replace', not other, 'every action is create, no-op or the identity read'
               if not other else f'other actions: {other}')
    for change in changes:
        match = REPOSITORY.fullmatch(change['address'])
        if match and change['address'] in created_set:
            report.run(f'settings {change["address"]}', lambda change=change, artifact=match[1]:
                       _repository_settings(change, artifact))
        match = LIFECYCLE.fullmatch(change['address'])
        if match and change['address'] in created_set:
            report.run(f'lifecycle {change["address"]}', lambda change=change: vp._policy_check(
                changes, change['address'], 'json', INFRA / 'dev' / 'policies' / 'ecr-lifecycle-image-base.json'))
    if 'buckets' in outputs:
        report.add('output buckets', outputs['buckets']['actions'] == ['no-op'], f'actions {outputs["buckets"]["actions"]}')
    if 'repositories' in outputs:
        report.run('output repositories', lambda: _repositories_output(outputs['repositories'], prior_artifacts,
                                                                       new_artifacts))
    else:
        report.add('output repositories', False, 'the plan does not change the repositories output')
    report.add('outputs_are_the_contract_ones', sorted(outputs) == ['buckets', 'repositories'],
               f'output changes of {sorted(outputs)}')
    report.run('applyable_with_creations', lambda: (plan.get('applyable') is True and bool(made),
                                                    f'applyable={plan.get("applyable")!r}; {len(made)} creation(s)'))
    report.run('no_iam_resources', lambda: vp._no_iam_check(changes))
    return _document(report, plan_sha256, created)


def _document(report, plan_sha256, created):
    document = report.document()
    document.pop('root', None)
    document['kind'] = 'infra-dev-plan-increment'
    document['expected_created'] = sorted(created)
    document['plan_json_sha256'] = plan_sha256
    return document


def main(argv=None):
    plan_json, created = None, []
    try:
        parser = vp._Parser(description='Check the saved plan of infra/dev that adds the ECR repositories of D11.')
        parser.add_argument('--plan-json', required=True)
        parser.add_argument('--created', default=str(DEFAULT_CREATED))
        arguments = parser.parse_args(argv)
        plan_json = Path(arguments.plan_json).name
        created = read_created(arguments.created)
        raw = Path(arguments.plan_json).read_bytes()
        document = verify(vp.loads(raw.decode('utf-8')), created, plan_json, hashlib.sha256(raw).hexdigest())
    except (VerificationError, OSError, UnicodeDecodeError) as error:
        document = {'kind': 'infra-dev-plan-increment', 'plan_json': plan_json, 'result': 'FAIL',
                    'expected_created': sorted(created), 'plan_json_sha256': None,
                    'checks': [{'check': 'read_input', 'result': 'FAIL', 'detail': f'{type(error).__name__}: {error}'}]}
    print(json.dumps(document, indent=2))
    return 0 if document['result'] == 'PASS' else 1


if __name__ == '__main__':
    sys.exit(main())
