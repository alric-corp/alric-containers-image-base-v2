"""Authenticate the bytes and initial-state projections of a 45-resource HOM plan.

The caller supplies the reviewed export and the independent expected SHA-256.
These checks do not attest the AWS session, backend initialization or state lock.
"""
import hashlib
import io
import re
import subprocess
import zipfile
import zlib

ROOT = 'hom'
ACCOUNT = '248908662184'
REGION = 'sa-east-1'
BUCKETS = {
    name: f'{ACCOUNT}-distroless-v2-{name.replace("_", "-")}-hom'
    for name in ('records', 'conformance', 'conformance_unversioned')
}
CONFORMANCE_ECR = 'distroless-v2-conformance'
MODULES = {
    'conformance_bucket': 's3-bucket',
    'conformance_repository': 'ecr-repository',
    'conformance_unversioned_bucket': 's3-bucket',
    'image_base_repository': 'ecr-repository',
    'records_bucket': 's3-bucket',
    'retention_readiness': 'hom-retention-readiness',
}


def archive_states(data, infra, loads, shared):
    require = shared.require
    files = {'.terraform.lock.hcl': infra / ROOT / '.terraform.lock.hcl'}
    manifest = [{'Key': '', 'Dir': '.'}]
    directories = {'': infra / ROOT}
    for key, name in MODULES.items():
        source = f'../modules/{name}'
        manifest.append({'Key': key, 'Dir': source, 'Source': source})
        directories[key] = infra / 'modules' / name
    for key, directory in directories.items():
        for path in directory.iterdir():
            if path.name.endswith(('.tf', '.tf.json')):
                require(path.is_file() and not re.search(r'(^|_)override\.tf(?:\.json)?$', path.name),
                        'unexpected override or invalid reviewed HOM configuration')
                files[f'tfconfig/m-{key}/{path.name}'] = path
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        expected = set(files) | {'tfplan', 'tfstate', 'tfstate-prev', 'tfconfig/modules.json'}
        members = archive.infolist()
        require(len(members) == len(expected) and set(archive.namelist()) == expected and
                sum(m.file_size for m in members) <= shared.MAX_SIZE, 'unknown or ambiguous HOM plan envelope')
        require(all(m.compress_type in (zipfile.ZIP_DEFLATED, zipfile.ZIP_STORED) and not m.flag_bits & 1
                    for m in members), 'unrecognized ZIP encoding')
        for name, path in files.items():
            require(archive.read(name) == path.read_bytes(), 'HOM configuration or provider lock differs')
        require(loads(archive.read('tfconfig/modules.json')) == manifest, 'HOM module selection differs')
        return loads(archive.read('tfstate-prev')), loads(archive.read('tfstate'))


def output_type(value):
    """Return the Terraform static type of the string/object/tuple outputs in this root."""
    if isinstance(value, dict):
        return ['object', {name: output_type(item) for name, item in value.items()}]
    if isinstance(value, list):
        return ['tuple', [output_type(item) for item in value]]
    return 'string'


def expected_outputs(infra, loads, require):
    catalog = loads((infra / 'catalog/artifacts.json').read_bytes())
    require(isinstance(catalog, list) and len(catalog) == 24 and len(set(catalog)) == 24 and
            all(isinstance(item, str) and re.fullmatch(r'[a-z0-9]+(?:-[a-z0-9]+)*', item) for item in catalog),
            'unexpected reviewed HOM catalog')
    repositories = {key: 'image-base-' + key for key in catalog}
    policy = loads((infra / ROOT / 'tests/expected/records-bucket-policy.json').read_bytes())
    return {
        'account': ACCOUNT, 'region': REGION, 'buckets': BUCKETS,
        'records_bucket_arn': 'arn:aws:s3:::' + BUCKETS['records'],
        'repository_prefix': 'image-base-',
        'repositories': {'image_base': repositories, 'conformance': CONFORMANCE_ECR},
        'repository_arns': {key: f'arn:aws:ecr:{REGION}:{ACCOUNT}:repository/{name}'
                            for key, name in repositories.items()},
        'policy_deny_sids': [statement['Sid'] for statement in policy['Statement']],
        'lock_key': 'v2/HOM/state/promotion-lock.json', 'plans_prefix': 'v2/HOM/evidence/copy-plans/',
    }


def check_snapshots(plan, previous, refreshed, expected, equal, shared):
    require = shared.require
    header = {'version': 4, 'terraform_version': shared.VERSION, 'serial': 0, 'lineage': '', 'check_results': None}
    for state in (previous, refreshed):
        require(set(state) == set(header) | {'outputs', 'resources'} and
                all(type(state[k]) is type(v) and state[k] == v for k, v in header.items()),
                'unsupported or non-initial HOM snapshot')
    require(previous['resources'] == [] and previous['outputs'] == {}, 'previous HOM snapshot is not empty')
    require(len(refreshed['resources']) == 1, 'unexpected refreshed HOM resources')
    identity, = refreshed['resources']
    require(set(identity) == {'instances', 'mode', 'type', 'name', 'provider'} and
            (identity['mode'], identity['type'], identity['name'], identity['provider']) ==
            ('data', 'aws_caller_identity', 'current', f'provider["{shared.PROVIDER}"]') and
            len(identity['instances']) == 1, 'unexpected refreshed HOM identity')
    instance, = identity['instances']
    attrs = instance['attributes']
    require(equal(instance, {'attributes': attrs, 'schema_version': 0, 'identity_schema_version': 0,
                             'sensitive_attributes': []}) and set(attrs) == {'account_id', 'arn', 'id', 'user_id'}
            and attrs['account_id'] == attrs['id'] == ACCOUNT and
            re.fullmatch(r'arn:aws:(?:iam|sts)::' + ACCOUNT + r':\S+', attrs['arn']) and
            isinstance(attrs['user_id'], str) and attrs['user_id'], 'invalid refreshed HOM account identity')
    prior = plan['prior_state']
    require(prior['terraform_version'] == shared.VERSION and prior['format_version'] == '1.0' and
            equal(prior['values']['root_module'], {'resources': [{
                'address': shared.IDENTITY, 'mode': 'data', 'type': 'aws_caller_identity', 'name': 'current',
                'provider_name': shared.PROVIDER, 'schema_version': 0, 'values': attrs, 'sensitive_values': {},
            }]}), 'rendered prior HOM state differs from refresh')

    projections = {name: {'type': output_type(value), 'value': value} for name, value in expected.items()}
    require(equal(refreshed['outputs'], projections), 'HOM outputs in refreshed snapshot differ')
    rendered = {name: {'sensitive': False, **output} for name, output in projections.items()}
    require(equal(prior['values']['outputs'], rendered) and equal(plan['planned_values']['outputs'], rendered),
            'HOM outputs in rendered state or planned values differ')
    changes = {name: {'actions': ['create'], 'before': None, 'after': value, 'after_unknown': False,
                      'before_sensitive': False, 'after_sensitive': False} for name, value in expected.items()}
    require(equal(plan['output_changes'], changes), 'HOM output changes differ from known initial creations')


def check_resources(plan, addresses, repositories, equal, shared):
    require = shared.require
    require(plan['format_version'] == '1.2' and plan['terraform_version'] == shared.VERSION and
            not any(plan.get(k) for k in ('deferred_changes', 'deferred_action_invocations', 'action_invocations')),
            'unsupported or deferred HOM plan')
    require(len(addresses) == len(set(addresses)) == 45, 'unexpected reviewed HOM foundation inventory')
    changes = plan['resource_changes']
    require(sorted(change['address'] for change in changes) == sorted(addresses), 'HOM creation inventory differs')
    modules = plan['planned_values']['root_module']
    require(set(modules) == {'child_modules'}, 'unexpected HOM root resource or module')
    planned = {}
    for module in modules['child_modules']:
        require(set(module) == {'address', 'resources'} and module['resources'], 'unexpected planned HOM module')
        for resource in module['resources']:
            address = resource['address']
            require(address not in planned and address.rsplit('.', 2)[0] == module['address'] and
                    resource['mode'] == 'managed' and resource['provider_name'] == shared.PROVIDER,
                    'unexpected or ambiguous planned HOM resource')
            planned[address] = resource
    require(set(planned) == set(addresses), 'HOM planned values inventory differs')

    calls = plan['configuration']['root_module']['module_calls']
    for key in ('conformance_repository', 'image_base_repository'):
        expressions = calls[key]['expressions']
        require(expressions['encryption_type'] == {'constant_value': 'AES256'} and
                expressions['kms_key_id'] == {'constant_value': None}, 'ECR encryption inputs differ')
    ecr_names = {f'module.image_base_repository["{key}"].aws_ecr_repository.this': name
                 for key, name in repositories['image_base'].items()}
    ecr_names['module.conformance_repository.aws_ecr_repository.this'] = repositories['conformance']
    require({c['address'] for c in changes if c['type'] == 'aws_ecr_repository'} == set(ecr_names),
            'HOM ECR inventory differs from reviewed catalog')
    for item in changes:
        address, change = item['address'], item['change']
        resource = planned[address]
        module, kind, _ = address.rsplit('.', 2)
        require(item['module_address'] == module and item['type'] == kind and
                item['mode'] == 'managed' and item['provider_name'] == shared.PROVIDER and
                item['type'] == resource['type'] and item['name'] == resource['name'] and
                change['actions'] == ['create'] and change['before'] is None and
                all(obj.get(k) is None for obj, k in ((item, 'previous_address'), (item, 'importing'),
                                                       (change, 'importing'))) and
                equal(change['after'], resource['values']), 'HOM creation differs from planned values')
        after, unknown = change['after'], change['after_unknown']
        if address in ecr_names:
            field, target = 'name', ecr_names[address]
            require(equal(after['encryption_configuration'], [{'encryption_type': 'AES256'}]) and
                    equal(unknown['encryption_configuration'], [{'kms_key': True}]),
                    'unexpected ECR encryption value or computed mask')
        elif kind == 'aws_ecr_lifecycle_policy':
            field, target = 'repository', CONFORMANCE_ECR
        else:
            field, target = 'bucket', BUCKETS[module.removeprefix('module.').removesuffix('_bucket')]
        require(after['region'] == REGION and after[field] == target and
                unknown.get('region', False) is False and unknown.get(field, False) is False,
                'unknown or unexpected HOM region or resource target')
        if 'policy' in after:
            require(unknown.get('policy', False) is False, 'unknown HOM policy')


def verify(path, expected_digest, infra, loads, equal, verify_plan, shared):
    try:
        require = shared.require
        require(isinstance(expected_digest, str) and re.fullmatch(r'[a-f0-9]{64}', expected_digest),
                'a reviewed lowercase SHA-256 is required')
        data = shared.plan_bytes(path)
        require(hashlib.sha256(data).hexdigest() == expected_digest, 'saved HOM plan digest differs')
        previous, refreshed = archive_states(data, infra, loads, shared)
        plan = shared.render(data, infra, loads, root=ROOT)
        outputs = expected_outputs(infra, loads, require)
        check_snapshots(plan, previous, refreshed, outputs, equal, shared)
        addresses = (infra / ROOT / 'tests/expected/foundation-plan-addresses.txt').read_text('ascii').splitlines()
        check_resources(plan, addresses, outputs['repositories'], equal, shared)
        document = verify_plan(ROOT, plan, '<saved-plan>', previous['outputs'])
        require(hashlib.sha256(shared.plan_bytes(path)).hexdigest() == expected_digest,
                'saved HOM plan changed during verification')
        document['plan_sha256'] = expected_digest
        return document
    except shared.SavedPlanError:
        raise
    except (OSError, ValueError, TypeError, KeyError, AttributeError, IndexError, EOFError, OverflowError,
            RuntimeError, subprocess.SubprocessError, zipfile.BadZipFile, zlib.error) as error:
        raise shared.SavedPlanError(f'invalid or unreadable saved HOM plan ({type(error).__name__})') from None
