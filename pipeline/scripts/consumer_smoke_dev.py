"""Consumer smoke by digest on a hosted runner, DEV (D8, #210): the reads, the smoke and the reports.

One command per step of ``.github/workflows/consumer-smoke-dev.yml``:

``smoke-dir --root <tools/smoke> --unit <unit>``
    The one directory under the root whose ``units`` file declares the unit. A unit that no
    directory declares is refused, and the refusal lists the units that are covered. A unit two
    directories declare, a declaration that is not a list of catalog units, and a ``units`` file or
    directory that is a symbolic link are refused too. No AWS, no network.

``registry-host --config ... --config-sha256 ... --window ...``
    The registry of the configured account and region, for ``docker login``, after the same checks
    of the configuration as ``resolve``. No AWS. It goes to a private file, never to a report.

``resolve --config ... --config-sha256 ... --window ... --release ... --unit ... --members ...
--platform ... --out <dir> [--registry-password]``
    Before any read: the configuration must be the one of the window (its SHA-256 equals
    ``--config-sha256`` and its ``authorized_window`` equals ``--window``), DEV, us-east-1, prefix
    ``image-base-``, and ``--members`` must be the members the library gives for the unit. Then,
    in order: GetCallerIdentity, judged against the configured account and role (no S3 or ECR read
    after anything but MATCH); the create-once release record, by S3 GetObject; for each member of
    the unit, its index by the digest of the record and the manifest of this platform, by ECR
    BatchGetImage, each proven to hash back to the digest asked. With ``--registry-password``, and
    only when all of that holds, ECR GetAuthorizationToken, whose endpoint must be the registry of
    the configured account and region; the password goes to standard output and nowhere else, for
    ``docker login --password-stdin``. Writes ``resolution.json`` (no account, no host) and, under
    ``private/``, the pull references with the host, which never leave the runner.

``report --resolution ... --facts <dir> --platform ... --out <file> [identity options]``
    The report of one platform, from the resolution and the facts the workflow wrote: the
    ``docker image inspect`` of each base, the consumer image ID, ``uname -m``, the output and the
    exit code of the smoke and the outcome of each step. PASSED only when every step succeeded, every
    base was pulled by the digest of the record for this platform, the runner is this platform, and
    the smoke ended with 0 and printed ``status`` ``ok``. Anything missing is a reason, never a
    silence. The report has no account, host, ARN or bucket.

``summary --reports <dir> --platforms ... --out <file> [identity options]``
    One result for the run: every platform of the matrix has exactly one PASSED report of this run,
    release and unit, and the platforms consumed the same index digests. A platform without a
    report is MISSING, and MISSING is a failure.

Exit status: 0 done and PASSED; 1 refused, not concluded or FAILED (fail closed); 2 usage, invocation
or configuration refused, before any AWS call.

Mechanism of the read-only behaviour. The identity is the DEV pipeline role, which CAN WRITE: nothing
in IAM makes this script read-only. Two things do, in this process: the guard of AWS operations
(``health_collect_guard``), installed before any driver is imported, with the closed list below,
which refuses any other operation before it is signed or sent; and the facades handed to the
adapters, which have no method but ``get`` (S3) and ``get_manifest`` (ECR). What they do not cover:
a child process (the Docker daemon pulls with the registry password, which carries the role's
permissions; the workflow never pushes, tags or deletes, and its contract test reads every command),
another SDK, direct HTTP to AWS, and code that removes the guard.

What a PASSED report does not say: that a signature was verified, that the release was promoted or is
the ``stable`` of its repositories, or that the image is free of vulnerabilities. It says that the
digests of the record were pulled on this runner and that the smoke of the unit ran on them without
network, with a read-only root file system, as 10000:10000, with no capability.

Standard library at import time; the Factory package is imported only by ``smoke-dir`` and
``resolve``, and the drivers only after the guard. No network and no clock at import.
"""
import argparse
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import sys

REPOSITORY = 'alric-corp/alric-containers-image-base-v2'
# The closed list of the guard: the reads of the resolution and the registry password, nothing else.
READ_OPERATIONS = {
    'sts': frozenset({'GetCallerIdentity', 'AssumeRoleWithWebIdentity'}),
    's3': frozenset({'GetObject'}),
    'ecr': frozenset({'BatchGetImage', 'GetAuthorizationToken'}),
}
# The current Factory OCI contract (the indexes have exactly these platforms) and the two runners.
PLATFORMS = ('linux/amd64', 'linux/arm64')
MACHINES = {'linux/amd64': 'x86_64', 'linux/arm64': 'aarch64'}
ROLES = ('RUNTIME_IMAGE', 'DEV_IMAGE')            # the build arguments of every smoke Dockerfile
DECLARATION = 'units'
DIGEST = re.compile(r'sha256:[0-9a-f]{64}')
SHA = re.compile(r'[0-9a-f]{40}')
HEX = re.compile(r'[0-9a-f]{64}')
NAME = re.compile(r'[a-z0-9][a-z0-9-]{0,62}')
WINDOW = re.compile(r'[a-z0-9][a-z0-9-]{2,62}')
RELEASE = re.compile(r'r[1-9][0-9]*-a[1-9][0-9]*')
PLATFORM_MANIFESTS = ('application/vnd.oci.image.manifest.v1+json',
                      'application/vnd.docker.distribution.manifest.v2+json')
STEPS = ('smoke-dir', 'resolve', 'pull-build', 'run')
OUTPUT_LIMIT = 65536                               # bytes of the smoke output kept in the report
PASSED, FAILED, MISSING = 'PASSED', 'FAILED', 'MISSING'


class Refused(Exception):
    """A fact of the configuration, the catalog, the release or the registry does not allow the smoke."""


class InvocationRefused(Exception):
    """The invocation or the configuration is refused before any AWS call (exit 2)."""


class NotARead(AttributeError):
    """A transport method that is not a read of the consumer smoke; the facades have no such method."""


def _sha256(data):
    return hashlib.sha256(data).hexdigest()


# --- smoke-dir ---------------------------------------------------------------------------------

def declarations(root, known_units):
    """{directory name: declared units} for every directory of ``root``; malformed ones are refused.

    ``known_units`` is the catalog: a declared name outside it is refused, so a typo cannot make a
    unit look covered. Comment lines start with ``#``; blank lines are ignored.
    """
    root = Path(root)
    if root.is_symlink() or not root.is_dir():
        raise Refused(f'{root.name}: the smoke root is not a directory')
    found = {}
    for entry in sorted(root.iterdir()):
        if entry.is_symlink():
            raise Refused(f'{entry.name}: a symbolic link in the smoke root is refused')
        if not entry.is_dir():
            continue
        declaration = entry / DECLARATION
        if declaration.is_symlink():
            raise Refused(f'{entry.name}/{DECLARATION}: a symbolic link is refused')
        if not declaration.is_file():
            continue
        names = [line.strip() for line in declaration.read_text(encoding='utf-8').splitlines()
                 if line.strip() and not line.strip().startswith('#')]
        if not names:
            raise Refused(f'{entry.name}/{DECLARATION}: declares no unit')
        for name in names:
            if NAME.fullmatch(name) is None or name not in known_units:
                raise Refused(f'{entry.name}/{DECLARATION}: {name!r} is not a unit of the catalog')
        if len(set(names)) != len(names):
            raise Refused(f'{entry.name}/{DECLARATION}: a unit is declared twice')
        found[entry.name] = tuple(names)
    return found


def smoke_directory(root, unit, known_units):
    """The name of the one directory that declares ``unit``; refused, with the covered units, otherwise."""
    if unit not in known_units:
        raise Refused(f'{unit} is not a unit of the catalog')
    found = declarations(root, known_units)
    owners = [name for name, units in found.items() if unit in units]
    if len(owners) > 1:
        raise Refused(f'{unit} is declared by more than one smoke: {", ".join(owners)}')
    if not owners:
        covered = sorted({name for units in found.values() for name in units})
        raise Refused(f'{unit} has no smoke; the smokes cover: {", ".join(covered) or "no unit"}')
    return owners[0]


def _catalog_units():
    from distroless_factory.catalog.units import canonical_units
    return tuple(unit.unit_id for unit in canonical_units())


# --- resolve -----------------------------------------------------------------------------------

class ReadOnlyS3:
    """The only S3 method the release record reader may use here: ``get`` (GetObject)."""

    def __init__(self, transport):
        self._transport = transport

    def get(self, key):
        return self._transport.get(key)

    def __getattr__(self, name):
        raise NotARead(f'S3 {name} is not a read of the consumer smoke')


class ReadOnlyEcr:
    """The only ECR method the index reader may use here: ``get_manifest`` (BatchGetImage by digest)."""

    def __init__(self, transport, region):
        self._transport = transport
        self.region = region

    def get_manifest(self, registry_id, repository, digest, media_types):
        return self._transport.get_manifest(registry_id, repository, digest, media_types)

    def __getattr__(self, name):
        raise NotARead(f'ECR {name} is not a read of the consumer smoke')


def registry_host(configuration):
    """The registry of the configured account and region; it never goes into a report."""
    return f'{configuration.account}.dkr.ecr.{configuration.region}.amazonaws.com'


def roles_of(unit):
    """{member: build argument} of a unit of one runtime and its dev image; any other unit is refused."""
    if unit.dev is None:
        raise Refused(f'{unit.unit_id} has no dev image: the smoke is built from a dev and a runtime image')
    return {unit.runtime: 'RUNTIME_IMAGE', unit.dev: 'DEV_IMAGE'}


def _platform_manifest(transport, destination, artifact, digest):
    """The config digest of the platform manifest ``digest``, read by digest and proven by its bytes."""
    repository = destination.repository_of(artifact)
    fetch = transport.get_manifest(destination.registry_id, repository, digest, PLATFORM_MANIFESTS)
    images, failures = getattr(fetch, 'images', None), getattr(fetch, 'failures', None)
    if not (isinstance(images, tuple) and len(images) == 1 and failures == ()):
        raise Refused(f'{artifact}: the manifest {digest} was not read as one image')
    image = images[0]
    text = getattr(image, 'manifest', None)
    if not (getattr(image, 'digest', None) == digest and getattr(image, 'repository', None) == repository
            and isinstance(text, str) and 'sha256:' + _sha256(text.encode('utf-8')) == digest):
        raise Refused(f'{artifact}: the bytes read are not the manifest {digest}')
    try:
        document = json.loads(text)
    except ValueError:
        raise Refused(f'{artifact}: the manifest {digest} is not JSON') from None
    config = document.get('config') if isinstance(document, dict) else None
    if not (document.get('schemaVersion') == 2 and document.get('mediaType') in PLATFORM_MANIFESTS
            and isinstance(config, dict) and isinstance(config.get('digest'), str)
            and DIGEST.fullmatch(config['digest']) and isinstance(document.get('layers'), list)):
        raise Refused(f'{artifact}: {digest} is not a platform manifest')
    return config['digest']


def _read(what, function):
    """The answer of one read; a fault that is not a Refused becomes one, naming only its type.

    The messages of the adapters and of botocore can carry the account, the bucket or an ARN, so
    their text never reaches a report.
    """
    try:
        return function()
    except Refused:
        raise
    except Exception as error:
        raise Refused(f'{what} did not conclude: {type(error).__name__}') from None


def resolve(request, configuration, producer, *, identity, s3, ecr):
    """The members of the unit in the release, by digest, for one platform; Refused at the first fault.

    ``request`` has ``release_id``, ``unit`` (a UnitId), ``members`` and ``platform``. The transports
    are the existing S3 and ECR drivers or their models; only ``get`` and ``get_manifest`` reach them.
    """
    from distroless_factory.adapters.ecr_index import EcrIndexReader
    from distroless_factory.adapters.ecr_registry import RegistryDestination
    from distroless_factory.adapters.s3_releases import S3ReleaseRecords
    from distroless_factory.composition import PreflightResult, judge_identity
    from distroless_factory.lifecycle.identity import ReleaseRef
    from distroless_factory.lifecycle.model import Environment

    unit = request.unit.unit
    roles = roles_of(unit)
    if tuple(request.members) != unit.members:
        raise Refused(f'the members given ({" ".join(request.members)}) are not the members of {unit.unit_id} '
                      f'({" ".join(unit.members)})')
    if request.platform not in PLATFORMS:
        raise Refused(f'{request.platform} is not a platform of the smoke')
    judged = judge_identity(_read('the caller identity', identity), configuration)
    if judged.result is not PreflightResult.MATCH:
        raise Refused(f'the caller identity is {judged.result.value}, not the configured account and role; '
                      'nothing else is read')
    records = S3ReleaseRecords(ReadOnlyS3(s3), Environment.DEV)
    record = _read(f'the release record {request.release_id}',
                   lambda: records.release_record(ReleaseRef(producer, request.release_id)))
    if record is None:
        raise Refused(f'the release record {request.release_id} is absent; no digest is invented')
    release = record.release
    if request.unit not in release.units:
        raise Refused(f'the release {request.release_id} does not have the unit {unit.unit_id}; '
                      f'it has {", ".join(str(u) for u in release.units)}')
    images = {image.artifact: image for image in release.images}
    missing = [artifact for artifact in unit.members if artifact not in images]
    if missing:
        raise Refused(f'the release {request.release_id} has no digest for {", ".join(missing)}')
    facade = ReadOnlyEcr(ecr, configuration.region)
    destination = RegistryDestination(
        Environment.DEV, configuration.account, configuration.region,
        tuple((artifact, configuration.registry.repository_prefix + artifact) for artifact in unit.members),
        facade)
    reader = EcrIndexReader((destination,))
    members = []
    for artifact in unit.members:
        digest = images[artifact].digest
        if not isinstance(digest, str) or DIGEST.fullmatch(digest) is None:
            raise Refused(f'{artifact}: the digest of the record is not sha256 and 64 lowercase hexadecimal digits')
        platforms = _read(f'{artifact}: the index {digest}',
                          lambda a=artifact, d=digest: reader.manifest_digests(Environment.DEV, a, d))
        if platforms == {}:
            raise Refused(f'{artifact}: the index {digest} of the record is absent from the registry')
        if set(platforms) != set(PLATFORMS):
            raise Refused(f'{artifact}: the index {digest} lists {", ".join(sorted(platforms))}, '
                          f'not exactly {", ".join(PLATFORMS)}')
        platform_digest = platforms[request.platform]
        config_digest = _read(f'{artifact}: the manifest {platform_digest}',
                              lambda a=artifact, d=platform_digest: _platform_manifest(facade, destination, a, d))
        members.append(dict(artifact=artifact, role=roles[artifact], repository=destination.repository_of(artifact),
                            index_digest=digest, platform_digest=platform_digest, config_digest=config_digest))
    return dict(release=str(request.release_id), unit=unit.unit_id, platform=request.platform,
                source_sha=release.source_sha, members=members)


def registry_password(client, host):
    """The password of one GetAuthorizationToken answer whose endpoint is ``host``; refused otherwise."""
    answer = _read('the registry authorization', client.get_authorization_token)
    data = answer.get('authorizationData') if isinstance(answer, dict) else None
    if not (isinstance(data, list) and len(data) == 1 and isinstance(data[0], dict)):
        raise Refused('the authorization answer is not one token')
    if data[0].get('proxyEndpoint') != 'https://' + host:
        raise Refused('the authorization token is not for the registry of the configured account and region')
    try:
        user, colon, password = base64.b64decode(data[0].get('authorizationToken') or '', validate=True) \
            .decode('ascii').partition(':')
    except (ValueError, UnicodeError):
        raise Refused('the authorization token is not base64 of user:password') from None
    if user != 'AWS' or not colon or not password or any(c in password for c in '\r\n'):
        raise Refused('the authorization token is not the AWS user with a password')
    return password


def _dev_configuration(args):
    """The DEV configuration of the window, refused before any AWS call when it is not that one."""
    from distroless_factory.composition import load_configuration
    from distroless_factory.lifecycle.model import Environment
    configuration, digest = load_configuration(args.config)
    found = [item for item in configuration.environments if item.environment is Environment.DEV]
    if len(found) != 1:
        raise InvocationRefused('the configuration has no single DEV environment')
    dev = found[0]
    if digest != args.config_sha256:
        raise InvocationRefused('the configuration is not the one of the window (config_sha256 differs)')
    if dev.authorized_window != args.window:
        raise InvocationRefused('the configuration authorizes another window')
    if dev.region != 'us-east-1' or dev.records.base_prefix != '' or dev.registry.repository_prefix != 'image-base-':
        raise InvocationRefused('the configuration is not the DEV destination of the Factory')
    return dev


def _producer(configuration, config_path):
    from distroless_factory.adapters.file_policies import FilePolicies
    from distroless_factory.drivers.policy_files import PolicyDirectory
    policies = FilePolicies(PolicyDirectory(Path(config_path).parent / configuration.policies_dir))
    producers = [producer for producer in policies.accepted_producers() if producer.repository == REPOSITORY]
    if len(producers) != 1:
        raise InvocationRefused('the policies do not accept exactly one producer of this repository')
    return producers[0]


def _guard():
    path = Path(__file__).with_name('health_collect_guard.py')
    spec = importlib.util.spec_from_file_location('consumer_smoke_guard', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.install(READ_OPERATIONS)


def _resolve_arguments(argv):
    parser = argparse.ArgumentParser(prog='consumer_smoke_dev.py resolve')
    for name in ('config', 'config-sha256', 'window', 'release', 'unit', 'members', 'platform', 'out'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--registry-password', action='store_true')
    args = parser.parse_args(argv)
    from distroless_factory.lifecycle.identity import ReleaseId, UnitId
    if not (HEX.fullmatch(args.config_sha256) and WINDOW.fullmatch(args.window) and RELEASE.fullmatch(args.release)
            and NAME.fullmatch(args.unit) and args.platform in PLATFORMS):
        raise InvocationRefused('an argument is not of its form')
    try:
        args.release_id = ReleaseId.parse(args.release)
        args.unit = UnitId.parse(args.unit)
    except Exception:
        raise InvocationRefused('the release or the unit is not of the catalog') from None
    args.members = tuple(args.members.split())
    return args


def _write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding='utf-8')


def resolve_main(argv, stdout, stderr):
    try:
        args = _resolve_arguments(argv)
        configuration = _dev_configuration(args)
        producer = _producer(configuration, args.config)
    except (InvocationRefused, SystemExit) as error:
        stderr.write(f'consumer smoke resolution refused before AWS: {error if isinstance(error, InvocationRefused) else "usage"}\n')
        return 2
    except Exception as error:
        stderr.write(f'consumer smoke resolution refused before AWS: {type(error).__name__}\n')
        return 2
    out = Path(args.out)
    document = dict(record='consumer-smoke-resolution-dev', schema_version=1, environment='DEV',
                    release=str(args.release_id), unit=str(args.unit), platform=args.platform,
                    config_sha256=args.config_sha256, window=args.window, resolved=False, reason=None, members=[])
    password = None
    guard = None
    try:
        guard = _guard()   # before the drivers, the sessions, the credential refresh and the clients
        from distroless_factory.drivers import ecr, s3, sts
        session = sts.open_session(configuration.profile, configuration.region)
        storage = s3.S3Transport(s3.new_s3_client(session, configuration.region), bucket=configuration.records.bucket,
                                 expected_owner=configuration.account, region=configuration.region)
        client = ecr.new_ecr_client(session, configuration.region)
        transport = ecr.Boto3EcrTransport(client, region=configuration.region)
        resolved = resolve(args, configuration, producer,
                           identity=lambda: sts.caller_identity(session, configuration.region),
                           s3=storage, ecr=transport)
        host = registry_host(configuration)
        if args.registry_password:
            password = registry_password(client, host)
        document.update(resolved, resolved=True)
        _write(out / 'private' / 'images.tsv', ''.join(
            f'{member["role"]}\t{member["artifact"]}\t{host}/{member["repository"]}@{member["index_digest"]}\n'
            for member in resolved['members']))
    except Refused as error:
        document['reason'] = str(error)
    except Exception as error:   # a port error or a refusal of the guard; its text could carry identifiers
        document['reason'] = f'the resolution did not conclude: {type(error).__name__}'
    if guard is not None:
        document['guard'] = dict(allowed={service: sorted(names) for service, names in READ_OPERATIONS.items()},
                                 seen=[list(pair) for pair in guard.seen],
                                 refused=[list(pair) for pair in guard.refused])
    _write(out / 'resolution.json', json.dumps(document, sort_keys=True, indent=2) + '\n')
    if not document['resolved']:
        stderr.write(f'consumer smoke resolution: {document["reason"]}\n')
        return 1
    if password is not None:
        stdout.write(password)
        stdout.flush()
    return 0


# --- report and summary ------------------------------------------------------------------------

def _read_text(path, limit=OUTPUT_LIMIT):
    """(text, sha256, truncated) of a file, or None when it is absent."""
    if path.is_symlink() or not path.is_file():
        return None
    data = path.read_bytes()
    return data[:limit].decode('utf-8', errors='replace'), _sha256(data), len(data) > limit


def _without_host(reference):
    """``repository@digest`` of a ``host/repository@digest`` reference; the host never enters a report."""
    return reference.split('/', 1)[1] if '/' in reference else reference


def _inspected(path):
    """(repo digests without host, os/architecture, image id) of a ``docker image inspect`` file, or None."""
    text = _read_text(path, limit=4_000_000)
    if text is None:
        return None
    try:
        document = json.loads(text[0])
    except ValueError:
        return None
    if not (isinstance(document, list) and len(document) == 1 and isinstance(document[0], dict)):
        return None
    image = document[0]
    digests = image.get('RepoDigests')
    if not (isinstance(digests, list) and all(isinstance(item, str) for item in digests)):
        return None
    return (sorted(_without_host(item) for item in digests), f'{image.get("Os")}/{image.get("Architecture")}',
            image.get('Id') if isinstance(image.get('Id'), str) else None)


def _steps(text):
    """{step: outcome} of ``name=outcome`` pairs; every step of STEPS must be named once."""
    pairs = {}
    for token in (text or '').split():
        name, equal, outcome = token.partition('=')
        if not equal or name in pairs:
            raise ValueError('the step outcomes are not name=outcome pairs, each once')
        pairs[name] = outcome
    if set(pairs) != set(STEPS):
        raise ValueError(f'the step outcomes must name exactly {", ".join(STEPS)}')
    return {name: pairs[name] for name in STEPS}


def build_report(identity, platform, resolution, facts, steps, smoke_dir):
    """The report of one platform and its reasons; ``resolution`` is the parsed resolution.json or None."""
    reasons = []
    for name in STEPS:
        if steps.get(name) != 'success':
            reasons.append(f'the step {name} ended {steps.get(name) or "without an outcome"}')
    members = []
    if not isinstance(resolution, dict) or resolution.get('record') != 'consumer-smoke-resolution-dev':
        reasons.append('there is no resolution of the members')
    else:
        if resolution.get('resolved') is not True:
            reasons.append(f'the members were not resolved: {resolution.get("reason")}')
        for name in ('release', 'unit'):
            if resolution.get(name) != identity.get(name):
                reasons.append(f'the resolution is of another {name}')
        if resolution.get('platform') != platform:
            reasons.append('the resolution is of another platform')
        for member in resolution.get('members') or []:
            artifact = member.get('artifact')
            expected = f'{member.get("repository")}@{member.get("index_digest")}'
            pulled = _inspected(facts / f'inspect-{artifact}.json')
            item = dict(artifact=artifact, role=member.get('role'), repository=member.get('repository'),
                        index_digest=member.get('index_digest'), platform_digest=member.get('platform_digest'),
                        config_digest=member.get('config_digest'), pulled=None)
            if pulled is None:
                reasons.append(f'{artifact}: no local image was inspected after the pull')
            else:
                repo_digests, os_arch, image_id = pulled
                item['pulled'] = dict(repo_digests=repo_digests, os_arch=os_arch, image_id=image_id)
                if expected not in repo_digests:
                    reasons.append(f'{artifact}: the local image is not {expected}, the digest of the record')
                if os_arch != platform:
                    reasons.append(f'{artifact}: the local image is {os_arch}, not {platform}')
            members.append(item)
        if resolution.get('resolved') is True and not members:
            reasons.append('the resolution has no member')
    iid = _read_text(facts / 'consumer.iid')
    consumer_id = iid[0].strip() if iid else None
    if consumer_id is None or DIGEST.fullmatch(consumer_id) is None:
        reasons.append('there is no consumer image ID')
        consumer_id = None
    uname = _read_text(facts / 'uname-m')
    machine = uname[0].strip() if uname else None
    if machine != MACHINES.get(platform):
        reasons.append(f'the runner is {machine or "unknown"}, not {MACHINES.get(platform)}')
    code_text = _read_text(facts / 'app.exit-code')
    code = int(code_text[0].strip()) if code_text and re.fullmatch(r'[0-9]{1,3}', code_text[0].strip()) else None
    if code != 0:
        reasons.append(f'the smoke ended with {code if code is not None else "no exit code"}, not 0')
    stdout, stderr = _read_text(facts / 'app.stdout'), _read_text(facts / 'app.stderr')
    status = None
    if stdout is not None:
        lines = [line for line in stdout[0].splitlines() if line.strip()]
        try:
            printed = json.loads(lines[-1]) if lines else None
        except ValueError:
            printed = None
        status = printed.get('status') if isinstance(printed, dict) else None
    if status != 'ok':
        reasons.append('the smoke did not print a JSON object with status ok')
    report = dict(record='consumer-smoke-dev', schema_version=1, environment='DEV', **identity,
                  platform=platform, smoke_directory=smoke_dir, members=members,
                  consumer=dict(image_id=consumer_id),
                  runner=dict(uname_m=machine),
                  app=dict(exit_code=code,
                           stdout=stdout[0] if stdout else None, stdout_sha256=stdout[1] if stdout else None,
                           stdout_truncated=stdout[2] if stdout else None,
                           stderr=stderr[0] if stderr else None, stderr_sha256=stderr[1] if stderr else None,
                           stderr_truncated=stderr[2] if stderr else None),
                  guard=resolution.get('guard') if isinstance(resolution, dict) else None,
                  steps=steps, result=FAILED if reasons else PASSED, reasons=reasons)
    return report


def _identity_arguments(parser):
    for name in ('run', 'sha', 'window', 'config-sha256', 'release', 'unit'):
        parser.add_argument('--' + name, required=True)


def _identity(args):
    if not (re.fullmatch(r'r[1-9][0-9]*-a[1-9][0-9]*', args.run) and SHA.fullmatch(args.sha)
            and WINDOW.fullmatch(args.window) and HEX.fullmatch(args.config_sha256)
            and RELEASE.fullmatch(args.release) and NAME.fullmatch(args.unit)):
        raise ValueError('an identity argument is not of its form')
    return dict(run=args.run, sha=args.sha, window=args.window, config_sha256=args.config_sha256,
                release=args.release, unit=args.unit)


def report_main(argv, stdout, stderr):
    parser = argparse.ArgumentParser(prog='consumer_smoke_dev.py report')
    _identity_arguments(parser)
    for name in ('resolution', 'facts', 'platform', 'steps', 'smoke-dir', 'out'):
        parser.add_argument('--' + name, required=True)
    try:
        args = parser.parse_args(argv)
        identity = _identity(args)
        steps = _steps(args.steps)
        if args.platform not in PLATFORMS:
            raise ValueError('not a platform of the smoke')
    except (SystemExit, ValueError) as error:
        stderr.write(f'consumer smoke report refused: {error if isinstance(error, ValueError) else "usage"}\n')
        return 2
    text = _read_text(Path(args.resolution), limit=4_000_000)
    try:
        resolution = json.loads(text[0]) if text else None
    except ValueError:
        resolution = None
    smoke_dir = args.smoke_dir if NAME.fullmatch(args.smoke_dir) else None
    report = build_report(identity, args.platform, resolution, Path(args.facts), steps, smoke_dir)
    body = json.dumps(report, sort_keys=True, indent=2) + '\n'
    _write(Path(args.out), body)
    stdout.write(f'{args.platform}: {report["result"]}; report sha256 {_sha256(body.encode())}\n')
    for reason in report['reasons']:
        stdout.write(f'- {reason}\n')
    return 0 if report['result'] == PASSED else 1


def build_summary(identity, platforms, reports):
    """One result over the reports of the run; ``reports`` is a list of (name, parsed report or None)."""
    reasons, by_platform = [], {}
    for name, report in reports:
        if not isinstance(report, dict) or report.get('record') != 'consumer-smoke-dev':
            reasons.append(f'{name}: not a consumer smoke report')
            continue
        if any(report.get(key) != value for key, value in identity.items()):
            reasons.append(f'{name}: a report of another run, commit, window, release or unit')
            continue
        platform = report.get('platform')
        if platform not in platforms:
            reasons.append(f'{name}: a report of {platform}, not a platform of the matrix')
            continue
        if platform in by_platform:
            reasons.append(f'{platform}: more than one report')
            continue
        by_platform[platform] = report
    results = {}
    for platform in platforms:
        report = by_platform.get(platform)
        results[platform] = MISSING if report is None else report.get('result')
        if results[platform] != PASSED:
            reasons.append(f'{platform}: {results[platform]}')
    indexes = {platform: [(m.get('artifact'), m.get('index_digest')) for m in report.get('members') or []]
               for platform, report in by_platform.items()}
    if len({json.dumps(value) for value in indexes.values()}) > 1:
        reasons.append('the platforms consumed different index digests')
    return dict(record='consumer-smoke-dev-summary', schema_version=1, environment='DEV', **identity,
                platforms=results, result=FAILED if reasons else PASSED, reasons=reasons)


def summary_main(argv, stdout, stderr):
    parser = argparse.ArgumentParser(prog='consumer_smoke_dev.py summary')
    _identity_arguments(parser)
    for name in ('reports', 'platforms', 'out'):
        parser.add_argument('--' + name, required=True)
    try:
        args = parser.parse_args(argv)
        identity = _identity(args)
        platforms = tuple(args.platforms.split())
        if not platforms or len(set(platforms)) != len(platforms) or not set(platforms) <= set(PLATFORMS):
            raise ValueError('the platforms are not distinct platforms of the smoke')
    except (SystemExit, ValueError) as error:
        stderr.write(f'consumer smoke summary refused: {error if isinstance(error, ValueError) else "usage"}\n')
        return 2
    reports = []
    root = Path(args.reports)
    for path in sorted(root.rglob('consumer-smoke-*.json')) if root.is_dir() else []:
        text = _read_text(path, limit=4_000_000)
        try:
            reports.append((path.name, json.loads(text[0]) if text else None))
        except ValueError:
            reports.append((path.name, None))
    summary = build_summary(identity, platforms, reports)
    body = json.dumps(summary, sort_keys=True, indent=2) + '\n'
    _write(Path(args.out), body)
    stdout.write(f'consumer smoke: {summary["result"]}; ' + ', '.join(
        f'{platform} {result}' for platform, result in summary['platforms'].items()) + '\n')
    for reason in summary['reasons']:
        stdout.write(f'- {reason}\n')
    return 0 if summary['result'] == PASSED else 1


def registry_host_main(argv, stdout, stderr):
    parser = argparse.ArgumentParser(prog='consumer_smoke_dev.py registry-host')
    for name in ('config', 'config-sha256', 'window'):
        parser.add_argument('--' + name, required=True)
    try:
        args = parser.parse_args(argv)
        if not (HEX.fullmatch(args.config_sha256) and WINDOW.fullmatch(args.window)):
            raise InvocationRefused('an argument is not of its form')
        configuration = _dev_configuration(args)
    except (InvocationRefused, SystemExit) as error:
        stderr.write(f'consumer smoke registry refused: {error if isinstance(error, InvocationRefused) else "usage"}\n')
        return 2
    except Exception as error:
        stderr.write(f'consumer smoke registry refused: {type(error).__name__}\n')
        return 2
    stdout.write(registry_host(configuration) + '\n')
    return 0


def smoke_dir_main(argv, stdout, stderr):
    parser = argparse.ArgumentParser(prog='consumer_smoke_dev.py smoke-dir')
    parser.add_argument('--root', required=True)
    parser.add_argument('--unit', required=True)
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        stderr.write('consumer smoke directory refused: usage\n')
        return 2
    try:
        name = smoke_directory(args.root, args.unit, _catalog_units())
    except Refused as error:
        stderr.write(f'consumer smoke directory refused: {error}\n')
        return 1
    stdout.write(name + '\n')
    return 0


COMMANDS = {'smoke-dir': smoke_dir_main, 'registry-host': registry_host_main, 'resolve': resolve_main,
            'report': report_main, 'summary': summary_main}


def main(argv, stdout=sys.stdout, stderr=sys.stderr):
    if not argv or argv[0] not in COMMANDS:
        stderr.write(f'usage: consumer_smoke_dev.py {{{",".join(COMMANDS)}}} ...\n')
        return 2
    return COMMANDS[argv[0]](argv[1:], stdout, stderr)


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
