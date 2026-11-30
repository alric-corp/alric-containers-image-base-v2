"""Read the two snapshots of an initial HOM bootstrap in a reviewed Terraform 1.15.8 plan."""
import base64
import hashlib
import io
import os
import re
import shutil
import stat
import subprocess
import tempfile
import zipfile
import zlib
from pathlib import Path

VERSION = '1.15.8'
PROVIDER = 'registry.terraform.io/hashicorp/aws'
PROVIDER_VERSION = '6.70.0'
ROOT = 'bootstrap-hom'
OUTPUT = 'state_bucket'
IDENTITY = 'data.aws_caller_identity.current'
BUCKET = 'module.state_bucket.aws_s3_bucket.this'
# A real bootstrap archive is about 20 KiB uncompressed. Bound both the file and ZIP inflation.
MAX_SIZE = 16 * 1024 * 1024


class SavedPlanError(ValueError):
    """A sanitized diagnostic for the private saved-plan interface."""


def require(condition, message):
    if not condition:
        raise SavedPlanError(message)


def plan_bytes(path):
    with os.fdopen(os.open(path, os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0)), 'rb') as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= MAX_SIZE, 'invalid saved-plan file or size')
        data = stream.read(MAX_SIZE + 1)
        require(len(data) == info.st_size, 'saved plan changed while reading')
        return data


def sources(infra):
    files = {'.terraform.lock.hcl': infra / ROOT / '.terraform.lock.hcl'}
    for directory, prefix in ((infra / ROOT, 'tfconfig/m-'), (infra / 'modules/s3-bucket', 'tfconfig/m-state_bucket')):
        for path in directory.iterdir():
            if path.name.endswith(('.tf', '.tf.json')) and path != infra / ROOT / 'backend_override.tf':
                require(path.is_file() and not re.search(r'(^|_)override\.tf(?:\.json)?$', path.name),
                        'unexpected override or invalid reviewed Terraform configuration file')
                files[f'{prefix}/{path.name}'] = path
    return files


def archive_states(data, infra, loads):
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        files = sources(infra)
        override = 'tfconfig/m-/backend_override.tf'
        manifest = 'tfconfig/modules.json'
        expected = set(files) | {override, manifest, 'tfplan', 'tfstate', 'tfstate-prev'}
        members = archive.infolist()
        require(len(members) == len(expected) and set(archive.namelist()) == expected and
                sum(member.file_size for member in members) <= MAX_SIZE, 'unknown or ambiguous plan envelope')
        require(all(m.compress_type in (zipfile.ZIP_DEFLATED, zipfile.ZIP_STORED) and not m.flag_bits & 1
                    for m in members), 'unrecognized ZIP encoding')
        for name, path in files.items():
            require(archive.read(name) == path.read_bytes(), 'embedded configuration or lock differs from reviewed files')
        require(re.fullmatch(rb'\s*terraform\s*\{\s*backend\s+"local"\s*\{\s*\}\s*\}\s*',
                             archive.read(override)), 'unsupported bootstrap backend override')
        require(loads(archive.read(manifest)) == [
            {'Key': '', 'Dir': '.'}, {'Key': 'state_bucket', 'Source': '../modules/s3-bucket',
                                       'Dir': '../modules/s3-bucket'}], 'embedded module selection differs')
        return loads(archive.read('tfstate-prev')), loads(archive.read('tfstate'))


def terraform_json(command, workspace, loads):
    # The operator supplies a trusted CLI on PATH. Pass no ambient CLI, provider, proxy or AWS settings.
    result = subprocess.run(command, cwd=workspace, timeout=90, capture_output=True, check=False,
                            env={'PATH': os.defpath, 'HOME': str(workspace), 'TF_IN_AUTOMATION': '1',
                                 'CHECKPOINT_DISABLE': '1', 'AWS_EC2_METADATA_DISABLED': 'true'})
    require(result.returncode == 0, 'Terraform could not read its version or render the pinned plan')
    return loads(result.stdout)


def install_schema_provider(workspace, package, platform, lock):
    # Installed Terraform packages use Go dirhash.Hash1: hash sorted "<hex>  <relative name>\n" lines.
    # Hash the private copies that show will execute. Never start a plugin from the caller's working directory.
    binary = f'terraform-provider-aws_v{PROVIDER_VERSION}_x5' + ('.exe' if platform.startswith('windows_') else '')
    names = sorted(['LICENSE.txt', binary])
    require(sorted(path.name for path in package.iterdir()) == names, 'unrecognized installed AWS provider package')
    destination = workspace / '.terraform/providers' / PROVIDER / PROVIDER_VERSION / platform
    destination.mkdir(parents=True)
    hashes = hashlib.sha256()
    for name in names:
        require((package / name).is_file(), 'invalid installed AWS provider file')
        copied = destination / name
        shutil.copyfile(package / name, copied)
        with copied.open('rb') as stream:
            digest = hashlib.file_digest(stream, 'sha256').hexdigest()
        hashes.update(f'{digest}  {name}\n'.encode('ascii'))
    wanted = 'h1:' + base64.b64encode(hashes.digest()).decode('ascii')
    require(wanted in re.findall(r'^\s*"(h1:[A-Za-z0-9+/=]+)",\s*$', lock.decode('ascii'), re.M),
            'installed AWS provider package does not match the reviewed lock')
    (destination / binary).chmod(0o500)
    (workspace / '.terraform.lock.hcl').write_bytes(lock)


def render(data, infra, loads, root=ROOT):
    command = shutil.which('terraform')
    require(command and Path(command).is_absolute(), 'a trusted Terraform executable on an absolute PATH is required')
    with tempfile.TemporaryDirectory() as temporary:
        workspace = Path(temporary)
        version = terraform_json([command, 'version', '-json'], workspace, loads)
        platform = version['platform']
        require(version['terraform_version'] == VERSION and re.fullmatch(r'[a-z0-9]+_[a-z0-9]+', platform),
                'unsupported Terraform CLI version or platform')
        package = Path.cwd() / '.terraform/providers' / PROVIDER / PROVIDER_VERSION / platform
        install_schema_provider(workspace, package, platform, (infra / root / '.terraform.lock.hcl').read_bytes())
        snapshot = workspace / 'exact.tfplan'
        snapshot.write_bytes(data)
        snapshot.chmod(0o400)
        return terraform_json([command, 'show', '-json', str(snapshot)], workspace, loads)


def initial_outputs(plan, previous, refreshed, state_policy, equal):
    for state in (previous, refreshed):
        require(set(state) == {'version', 'terraform_version', 'serial', 'lineage', 'outputs', 'resources',
                               'check_results'}, 'unsupported v4 snapshot structure')
        require(state['terraform_version'] == VERSION and type(state['version']) is int and state['version'] == 4
                and type(state['serial']) is int and state['serial'] == 0 and state['lineage'] == ''
                and state['check_results'] in (None, []), 'state snapshot is not an initial v4 snapshot')
    require(previous['resources'] == [] and previous['outputs'] == {}, 'previous state is not empty')
    require(plan['terraform_version'] == VERSION and plan['format_version'] == '1.2'
            and not any(plan.get(k) for k in ('deferred_changes', 'deferred_action_invocations',
                                              'action_invocations')), 'unsupported or deferred plan')
    require(len(refreshed['resources']) == 1 and set(refreshed['outputs']) == {OUTPUT},
            'additional resources or outputs in refreshed state')
    identity = refreshed['resources'][0]
    require((identity.get('module', ''), identity['mode'], identity['type'], identity['name'], identity['provider'])
            == ('', 'data', 'aws_caller_identity', 'current', f'provider["{PROVIDER}"]')
            and len(identity['instances']) == 1, 'refreshed state is not the root identity read')
    instance = identity['instances'][0]
    account = instance['attributes']['account_id']
    require(re.fullmatch(r'[0-9]{12}', account), 'invalid refreshed account')
    bucket = account + '-distroless-v2-tfstate'
    expected = {'name': bucket, 'arn': 'arn:aws:s3:::' + bucket}
    transport, = [s for s in state_policy['Statement'] if s['Sid'] == 'DenyInsecureTransport']
    require(sorted(transport['Resource']) == [expected['arn'], expected['arn'] + '/*'], 'unexpected HOM state bucket')

    prior = plan['prior_state']['values']
    require(set(prior['root_module']) == {'resources'} and len(prior['root_module']['resources']) == 1,
            'additional resources in rendered prior state')
    public_identity = prior['root_module']['resources'][0]
    require((public_identity['address'], public_identity['mode'], public_identity['type'], public_identity['name'],
             public_identity['provider_name']) == (IDENTITY, 'data', 'aws_caller_identity', 'current', PROVIDER)
            and equal(public_identity['values'], instance['attributes']), 'refreshed and rendered identity differ')
    changes = plan['resource_changes']
    require(len(changes) == 6 and all(c['mode'] == 'managed' and c['change']['actions'] == ['create']
            and c['change']['before'] is None and c.get('previous_address') is None
            and c.get('importing') is None and c['change'].get('importing') is None for c in changes),
            'not an initial six-resource creation')
    buckets = [c['change']['after'].get('bucket') for c in changes if c['address'] == BUCKET]
    require(buckets == [bucket] and set(plan['output_changes']) == {OUTPUT}, 'wrong bucket or output set')
    out = plan['output_changes'][OUTPUT]
    require(out['actions'] == ['create'] and out['before'] is None and equal(out['after'], expected)
            and all(out[k] is False for k in ('after_unknown', 'before_sensitive', 'after_sensitive')),
            'state_bucket is not a known nonsensitive creation')
    public_output = {'sensitive': False, 'type': ['object', {'name': 'string', 'arn': 'string'}], 'value': expected}
    # State v4 omits sensitive when false, while show -json prints it.
    raw = {'sensitive': False, **refreshed['outputs'][OUTPUT]}
    require(equal(raw, public_output) and equal(prior['outputs'], {OUTPUT: public_output}) and
            equal(plan['planned_values']['outputs'], {OUTPUT: public_output}), 'bucket output projections differ')
    return previous['outputs']


def verify(path, expected_digest, infra, loads, equal, verify_plan):
    try:
        return _verify_saved(path, expected_digest, infra, loads, equal, verify_plan)
    except SavedPlanError:
        raise
    except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError, EOFError, OverflowError,
            subprocess.SubprocessError, zipfile.BadZipFile, RuntimeError, zlib.error) as error:
        # Private paths, account identifiers, provider diagnostics and document values stay private.
        raise SavedPlanError(f'invalid or unreadable saved-plan evidence ({type(error).__name__})') from None


def _verify_saved(path, expected_digest, infra, loads, equal, verify_plan):
    require(isinstance(expected_digest, str) and re.fullmatch(r'[a-f0-9]{64}', expected_digest),
            'a reviewed lowercase SHA-256 is required')
    data = plan_bytes(path)
    require(hashlib.sha256(data).hexdigest() == expected_digest, 'saved plan digest differs')
    previous, refreshed = archive_states(data, infra, loads)
    plan = render(data, infra, loads)
    policy = loads((infra / ROOT / 'tests/expected/state-bucket-policy.json').read_bytes())
    output_evidence = initial_outputs(plan, previous, refreshed, policy, equal)
    document = verify_plan(ROOT, plan, '<saved-plan>', output_evidence)
    require(hashlib.sha256(plan_bytes(path)).hexdigest() == expected_digest, 'saved plan changed during verification')
    document['plan_sha256'] = expected_digest
    return document
