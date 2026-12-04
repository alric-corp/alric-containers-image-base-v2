"""Consumer verification of a promoted release, DEV (#55, KI-40 criterion 2): the opt-in mode ``verify`` of
``.github/workflows/consumer-smoke-dev.yml`` (reservation #36/7416186407 item 2; cut #55/7415436613).

The smoke of D8 proves that the digests of a release pull and run; it never verifies a signature. This mode runs,
as a consumer and after the fact, the verification the consumer journey documents (``docs/engineering/
jornada-consumidor-v2.md`` §2 and §3), on the digests of the create-once release record, with the pinned cosign
the signer uses, and certifies the refusal on the same bytes by changing only what is expected.

``session-resolve --config ... --config-sha256 ... --window ... --release ... --unit ... --members ...
--token-file ... --out <dir> [--registry-password]``
    The checks of the configuration of the smoke (the one of the window, DEV, the Factory destination), then a
    **short session of the pipeline role restricted by a session policy**: AssumeRoleWithWebIdentity with the
    GitHub OIDC token of the job, 900 seconds, and an inline policy that grants only the reads of the release
    record (S3 GetObject and ListBucket on the records bucket), the reads of the repositories of the unit's members
    (ECR BatchGetImage, DescribeImages and GetDownloadUrlForLayer on those two repositories) and the registry token
    (ECR GetAuthorizationToken). Every action is one the ``consumer_smoke`` line of the identity matrix declares;
    the session policy only narrows what the role grants, it never adds (no role, no trust, no IAM change). With
    that session, and the guard of AWS operations of the smoke installed first: the caller identity judged
    against the configured account and role, the record, and each member's index and platform manifests, by the
    resolver of the smoke (``consumer_smoke_dev.resolve``), for both platforms. With ``--registry-password`` the
    password of the configured registry goes to standard output only, for ``docker login --password-stdin`` into
    an isolated ``DOCKER_CONFIG``. Writes ``verify-resolution.json`` (no account, no host) and, under
    ``private/``, the references with the host.

``verify --resolution ... --refs ... --cosign ... --docker ... --quarantine ... --out <file> [identity options]``
    For each member, the five calls and the reads of the journey, in its order:

    1. the index read by digest (``docker buildx imagetools inspect --raw``): its bytes hash to the digest of the
       record, and it lists exactly one ``linux/amd64`` and one ``linux/arm64``, the digests the registry read gave;
    2. ``cosign verify`` of the index, with the exact identity of ``sign-dev.yml@refs/heads/develop`` and the GitHub
       issuer;
    3. ``cosign verify-attestation --type spdxjson`` on the index: its statement is about the index digest and its
       SBOM names the index;
    4. ``cosign verify-attestation --type slsaprovenance`` on the index: about the index digest, SLSA v0.2, the build
       workflow of this repository on ``develop``, the builder at the **build run of the release**
       (``r<run>-a<attempt>``) and the commit **the record gives** (``source_sha``);
    5. ``cosign verify-attestation --type spdxjson`` on each platform manifest: about that platform's digest.

    Then the quarantine of the **protected checkout** (``policies/quarantine.json``) must list none of those digests.

    The **certification of the refusal**, on the same bytes, changing only the expectation: ``cosign verify`` with the
    identity of another workflow of ``develop`` (``build-scan-publish-dev.yml``) must be refused by cosign; and the
    SBOM statement of ``linux/amd64`` read in step 5 must be refused when the subject expected is the
    ``linux/arm64`` digest. Each runs after the positive call it varies, which proved the path was reachable.

States, per call: ``VERIFICADO`` (exit 0 and the read holds), ``RECUSADO`` (the tool answered and refused, or the
read does not hold) and ``INDETERMINADO`` (the tool did not end, did not start, answered 401/403/429/5xx, a
connection, DNS or TLS failure, or an output that cannot be read). cosign v3.1.3 has no distinct exit code for
"did not verify", so the class of a non-zero exit comes from the closed list of transport markers below, and a
non-zero exit without them is ``RECUSADO`` (fail closed: never ``VERIFICADO``). The result of the run:
``VERIFICADO`` only when every positive call is ``VERIFICADO``, the quarantine is clear and both refusals are
``RECUSADO``; ``RECUSADO`` when a positive call or a read is refused, a digest is quarantined or a refusal was
accepted (the tool verified what it had to refuse); ``INDETERMINADO`` otherwise.

The receipt keeps no output of a tool: only its SHA-256, its exit code and this module's own state and reason (the
output of cosign carries the certificate, and its errors may carry the registry host). It names no account, host,
ARN or bucket. Exit status: 0 VERIFICADO; 1 RECUSADO or INDETERMINADO (fail closed); 2 usage or a configuration
refused before AWS.

What a VERIFICADO receipt does not say: that the release is the ``stable`` of its repositories, that the image is
free of vulnerabilities, or anything about the public Sigstore beyond what cosign verified (the job is not confined:
cosign reads the public TUF root and Rekor).

Standard library at import time; the Factory package and the drivers are imported only by ``session-resolve``,
after the guard. No network and no clock at import.
"""
import argparse
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys

REPOSITORY = 'alric-corp/alric-containers-image-base-v2'
ISSUER = 'https://token.actions.githubusercontent.com'
IDENTITY = f'https://github.com/{REPOSITORY}/.github/workflows/sign-dev.yml@refs/heads/develop'
# The identity the certification of the refusal expects instead: another workflow of the same repository and ref.
REFUSAL_IDENTITY = f'https://github.com/{REPOSITORY}/.github/workflows/build-scan-publish-dev.yml@refs/heads/develop'
BUILD_WORKFLOW = '.github/workflows/build-scan-publish-dev.yml'
BUILD_TYPE = f'https://github.com/{REPOSITORY}/{BUILD_WORKFLOW}@v1'
CONFIG_SOURCE = f'git+https://github.com/{REPOSITORY}@refs/heads/develop'
PROVENANCE_TYPE = 'https://slsa.dev/provenance/v0.2'
PLATFORMS = ('linux/amd64', 'linux/arm64')
SESSION_SECONDS = 900
# The session policy: only actions the consumer_smoke line of the identity matrix declares (contract-tested).
S3_RECORD_ACTIONS = ('s3:GetObject',)
S3_BUCKET_ACTIONS = ('s3:ListBucket',)
ECR_MEMBER_ACTIONS = ('ecr:BatchGetImage', 'ecr:DescribeImages', 'ecr:GetDownloadUrlForLayer')
ECR_TOKEN_ACTIONS = ('ecr:GetAuthorizationToken',)
TIMEOUT = 300
VERIFICADO, RECUSADO, INDETERMINADO = 'VERIFICADO', 'RECUSADO', 'INDETERMINADO'
# A non-zero exit whose error output carries one of these is a failure to conclude, never a refusal: transport and
# access (401/403/429/5xx, DNS, TLS, timeouts), and a tool that is missing or was called wrongly (a usage error says
# nothing about the release, so it must not read as a refusal of it).
TRANSPORT = re.compile(r'\b(?:401|403|429|5\d\d)\b|unauthori[sz]ed|forbidden|denied|toomanyrequests|'
                       r'i/o timeout|timed? ?out|deadline exceeded|connection (?:refused|reset)|no such host|'
                       r'tls handshake|x509|network is unreachable|temporary failure in name resolution|'
                       r'is not a docker command|unknown (?:flag|command|shorthand flag)|command not found|'
                       r'no such file or directory|executable file not found',
                       re.IGNORECASE)
DIGEST = re.compile(r'sha256:[0-9a-f]{64}')
SHA = re.compile(r'[0-9a-f]{40}')
HEX = re.compile(r'[0-9a-f]{64}')
RELEASE = re.compile(r'r([1-9][0-9]*)-a([1-9][0-9]*)')
REFERENCE = re.compile(r'[a-z0-9.-]+/[a-z0-9._/-]+@sha256:[0-9a-f]{64}')


def _smoke():
    """The smoke module of the same checkout: its checks of the configuration, its guard and its resolver."""
    path = Path(__file__).with_name('consumer_smoke_dev.py')
    spec = importlib.util.spec_from_file_location('consumer_smoke_dev_for_verify', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _sha256(data):
    return hashlib.sha256(data).hexdigest()


# --- session-resolve -----------------------------------------------------------------------------

def session_policy(configuration, members):
    """The inline session policy: the record, the two repositories of the unit, the registry token. Nothing else."""
    bucket = configuration.records.bucket
    prefix = f'arn:aws:ecr:{configuration.region}:{configuration.account}:repository/'
    repositories = [prefix + configuration.registry.repository_prefix + member for member in members]
    return {'Version': '2012-10-17', 'Statement': [
        {'Sid': 'ReleaseRecord', 'Effect': 'Allow', 'Action': list(S3_RECORD_ACTIONS),
         'Resource': [f'arn:aws:s3:::{bucket}/*']},
        {'Sid': 'ReleaseRecordAbsence', 'Effect': 'Allow', 'Action': list(S3_BUCKET_ACTIONS),
         'Resource': [f'arn:aws:s3:::{bucket}']},
        {'Sid': 'MemberRepositories', 'Effect': 'Allow', 'Action': list(ECR_MEMBER_ACTIONS), 'Resource': repositories},
        {'Sid': 'RegistryToken', 'Effect': 'Allow', 'Action': list(ECR_TOKEN_ACTIONS), 'Resource': '*'}]}


def policy_actions(policy):
    """The actions a session policy grants (for the receipt and the contract test), sorted."""
    return sorted({action for statement in policy['Statement'] for action in statement['Action']})


def restricted_session(configuration, token, policy, label):
    """A boto3 session of the configured role, AssumeRoleWithWebIdentity with ``policy``, over the pinned botocore
    configuration of the drivers. The answer's credentials stay in memory; the call is unsigned by design."""
    import boto3
    import botocore.session
    from distroless_factory.drivers import sts
    core = botocore.session.Session()
    for name, value in sts.session_variables(configuration.region).items():
        core.set_config_variable(name, value)
    core.set_default_client_config(sts.client_config(configuration.region))
    client = boto3.session.Session(botocore_session=core).client('sts', region_name=configuration.region)
    answer = client.assume_role_with_web_identity(
        RoleArn=configuration.role_arn, RoleSessionName=label, WebIdentityToken=token,
        Policy=json.dumps(policy, sort_keys=True, separators=(',', ':')), DurationSeconds=SESSION_SECONDS)
    credentials = answer['Credentials']
    restricted = botocore.session.Session()
    for name, value in sts.session_variables(configuration.region).items():
        restricted.set_config_variable(name, value)
    restricted.set_default_client_config(sts.client_config(configuration.region))
    restricted.set_credentials(credentials['AccessKeyId'], credentials['SecretAccessKey'], credentials['SessionToken'])
    return boto3.session.Session(botocore_session=restricted, region_name=configuration.region)


def _session_arguments(argv, smoke):
    parser = argparse.ArgumentParser(prog='consumer_verify_dev.py session-resolve')
    for name in ('config', 'config-sha256', 'window', 'release', 'unit', 'members', 'token-file', 'out'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--registry-password', action='store_true')
    parser.add_argument('--label', default='consumer-verify')
    args = parser.parse_args(argv)
    from distroless_factory.lifecycle.identity import ReleaseId, UnitId
    if not (HEX.fullmatch(args.config_sha256) and smoke.WINDOW.fullmatch(args.window)
            and smoke.RELEASE.fullmatch(args.release) and smoke.NAME.fullmatch(args.unit)
            and re.fullmatch(r'[A-Za-z0-9+=,.@_-]{2,64}', args.label)):
        raise smoke.InvocationRefused('an argument is not of its form')
    try:
        args.release_id = ReleaseId.parse(args.release)
        args.unit = UnitId.parse(args.unit)
    except Exception:
        raise smoke.InvocationRefused('the release or the unit is not of the catalog') from None
    args.members = tuple(args.members.split())
    return args


def session_resolve_main(argv, stdout, stderr):
    smoke = _smoke()
    try:
        args = _session_arguments(argv, smoke)
        configuration = smoke._dev_configuration(args)
        producer = smoke._producer(configuration, args.config)
        token = Path(args.token_file).read_text(encoding='ascii').strip()
        if not token:
            raise smoke.InvocationRefused('the OIDC token file is empty')
    except (smoke.InvocationRefused, SystemExit) as error:
        stderr.write('consumer verify resolution refused before AWS: '
                     f'{error if isinstance(error, smoke.InvocationRefused) else "usage"}\n')
        return 2
    except Exception as error:
        stderr.write(f'consumer verify resolution refused before AWS: {type(error).__name__}\n')
        return 2
    out = Path(args.out)
    policy = session_policy(configuration, args.members)
    document = dict(record='consumer-verify-resolution-dev', schema_version=1, environment='DEV',
                    release=str(args.release_id), unit=str(args.unit), config_sha256=args.config_sha256,
                    window=args.window, session=dict(seconds=SESSION_SECONDS, actions=policy_actions(policy)),
                    resolved=False, reason=None, members=[])
    password, guard = None, None
    try:
        guard = smoke._guard()   # before the drivers, the sessions and the clients
        from distroless_factory.drivers import ecr, s3, sts
        session = restricted_session(configuration, token, policy, args.label)
        storage = s3.S3Transport(s3.new_s3_client(session, configuration.region), bucket=configuration.records.bucket,
                                 expected_owner=configuration.account, region=configuration.region)
        client = ecr.new_ecr_client(session, configuration.region)
        transport = ecr.Boto3EcrTransport(client, region=configuration.region)
        by_platform = {}
        for platform in PLATFORMS:
            args.platform = platform
            by_platform[platform] = smoke.resolve(args, configuration, producer,
                                                  identity=lambda: sts.caller_identity(session, configuration.region),
                                                  s3=storage, ecr=transport)
        first = by_platform[PLATFORMS[0]]
        members = []
        for index, member in enumerate(first['members']):
            others = [by_platform[p]['members'][index] for p in PLATFORMS]
            if any(o['artifact'] != member['artifact'] or o['index_digest'] != member['index_digest'] for o in others):
                raise smoke.Refused(f'{member["artifact"]}: the two platform reads disagree on the index')
            members.append(dict(artifact=member['artifact'], repository=member['repository'],
                                index_digest=member['index_digest'],
                                platforms={p: by_platform[p]['members'][index]['platform_digest'] for p in PLATFORMS}))
        host = smoke.registry_host(configuration)
        if args.registry_password:
            password = smoke.registry_password(client, host)
        document.update(source_sha=first['source_sha'], members=members, resolved=True)
        smoke._write(out / 'private' / 'refs.tsv', ''.join(f'{m["artifact"]}\t{host}/{m["repository"]}\n'
                                                           for m in members))
    except smoke.Refused as error:
        document['reason'] = str(error)
    except Exception as error:   # a port error, an STS refusal or a refusal of the guard; never its text
        document['reason'] = f'the resolution did not conclude: {type(error).__name__}'
    if guard is not None:
        document['guard'] = dict(seen=[list(pair) for pair in guard.seen], refused=[list(pair) for pair in guard.refused])
    smoke._write(out / 'verify-resolution.json', json.dumps(document, sort_keys=True, indent=2) + '\n')
    if not document['resolved']:
        stderr.write(f'consumer verify resolution: {document["reason"]}\n')
        return 1
    if password is not None:
        stdout.write(password)
        stdout.flush()
    return 0


# --- verify --------------------------------------------------------------------------------------

def run_tool(argv, env, timeout=TIMEOUT):
    """``(exit code or None, stdout, stderr)``; None when the tool did not start or did not end."""
    try:
        done = subprocess.run(argv, env=env, capture_output=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None, b'', b''
    return done.returncode, done.stdout, done.stderr


def classify(code, stderr):
    """The state of a call that did not end with 0: INDETERMINADO on a transport marker or no exit, else RECUSADO."""
    if code is None:
        return INDETERMINADO, 'a ferramenta não terminou ou não iniciou'
    if TRANSPORT.search(stderr.decode('utf-8', 'replace')):
        return INDETERMINADO, f'saída {code} com erro de transporte ou de acesso'
    return RECUSADO, f'a ferramenta recusou (saída {code})'


def statements(stdout):
    """The in-toto statements of the DSSE envelopes cosign prints, one per line; ValueError when unreadable."""
    found = []
    for line in stdout.decode('utf-8').splitlines():
        if not line.strip():
            continue
        envelope = json.loads(line)
        statement = json.loads(base64.b64decode(envelope['payload'], validate=True))
        if not isinstance(statement, dict) or not isinstance(statement.get('subject'), list):
            raise ValueError('a statement without subjects')
        found.append(statement)
    if not found:
        raise ValueError('no statement')
    return found


def about(statement, digest):
    """True when the statement's subject is ``digest`` (sha256:<hex>)."""
    want = digest.split(':', 1)[1]
    return any(isinstance(s, dict) and (s.get('digest') or {}).get('sha256') == want for s in statement['subject'])


def index_platforms(raw, digest):
    """``{platform: digest}`` of the index bytes, or the reason they are refused (the script of the journey §3.2)."""
    if 'sha256:' + _sha256(raw) != digest:
        return None, 'os bytes do índice não têm o digest pedido'
    try:
        manifests = json.loads(raw)['manifests']
    except (ValueError, KeyError, TypeError):
        return None, 'o índice não é legível'
    found = {}
    for manifest in manifests if isinstance(manifests, list) else []:
        platform = (manifest.get('platform') or {}) if isinstance(manifest, dict) else {}
        key = f'{platform.get("os")}/{platform.get("architecture")}'
        if key in PLATFORMS:
            if key in found:
                return None, f'{key} aparece duas vezes no índice'
            found[key] = manifest.get('digest')
    if set(found) != set(PLATFORMS) or not all(isinstance(d, str) and DIGEST.fullmatch(d) for d in found.values()):
        return None, f'as plataformas do índice são {sorted(found)}'
    return found, None


def provenance_problems(statement, index_digest, build_run, source_sha):
    """What a provenance statement of the index does not give as the journey and the record expect."""
    problems = []
    if not about(statement, index_digest):
        problems.append('a provenance é de outro digest')
    if statement.get('predicateType') != PROVENANCE_TYPE:
        problems.append(f'predicateType {statement.get("predicateType")!r}')
    predicate = statement.get('predicate') if isinstance(statement.get('predicate'), dict) else {}
    invocation = predicate.get('invocation') if isinstance(predicate.get('invocation'), dict) else {}
    source = invocation.get('configSource') if isinstance(invocation.get('configSource'), dict) else {}
    environment = invocation.get('environment') if isinstance(invocation.get('environment'), dict) else {}
    builder = predicate.get('builder') if isinstance(predicate.get('builder'), dict) else {}
    expected_builder = f'https://github.com/{REPOSITORY}/{BUILD_WORKFLOW}@{build_run}'
    for what, got, want in (('buildType', predicate.get('buildType'), BUILD_TYPE),
                            ('configSource.uri', source.get('uri'), CONFIG_SOURCE),
                            ('builder.id', builder.get('id'), expected_builder),
                            ('configSource.digest.sha1', (source.get('digest') or {}).get('sha1')
                             if isinstance(source.get('digest'), dict) else None, source_sha),
                            ('environment.buildRun', environment.get('buildRun'), build_run)):
        if got != want:
            problems.append(f'{what} não é o do registro')
    return problems


class Verifier:
    """The calls of one run, recorded as steps; ``run(argv) -> (code, stdout, stderr)`` is injected."""

    def __init__(self, run, cosign, docker):
        self.run, self.cosign, self.docker = run, cosign, docker

    def step(self, name, subject, argv, judge=None):
        """One call: VERIFICADO only on exit 0 and when ``judge(stdout)`` (if any) gives no problem."""
        code, out, err = self.run(argv)
        entry = dict(step=name, subject=subject, exit=code, stdout_sha256=_sha256(out) if code is not None else None)
        if code != 0:
            state, reason = classify(code, err)
            entry.update(state=state, reason=reason)
            return entry, out
        if judge is not None:
            try:
                problems = judge(out)
            except (ValueError, KeyError, TypeError, UnicodeError):
                entry.update(state=INDETERMINADO, reason='a saída não é legível')
                return entry, out
            if problems:
                entry.update(state=RECUSADO, reason='; '.join(problems))
                return entry, out
        entry.update(state=VERIFICADO, reason=None)
        return entry, out

    def cosign_args(self, *subcommand, identity=IDENTITY):
        return [self.cosign, *subcommand, '--certificate-identity', identity, '--certificate-oidc-issuer', ISSUER]


def verify_member(verifier, member, host_repository, build_run, source_sha):
    """The steps of one member (journey §3.1 to §3.3) and its two refusals; returns ``(steps, refusals)``."""
    steps, refusals = [], []
    index = member['index_digest']
    image = f'{host_repository}@{index}'
    if REFERENCE.fullmatch(image) is None:
        steps.append(dict(step='referencia', subject=index, exit=None, stdout_sha256=None, state=RECUSADO,
                          reason='a referência não é por digest'))
        return steps, refusals
    read = {}

    def judge_index(out):
        platforms, problem = index_platforms(out, index)
        if problem:
            return [problem]
        read.update(platforms)
        return [] if platforms == member['platforms'] else ['as plataformas do índice não são as do registry lido']

    entry, _ = verifier.step('indice', index, [verifier.docker, 'buildx', 'imagetools', 'inspect', '--raw', image],
                             judge_index)
    steps.append(entry)
    entry, _ = verifier.step('assinatura', index, verifier.cosign_args('verify') + [image])
    steps.append(entry)
    signature_reached = entry['state'] == VERIFICADO
    entry, _ = verifier.step(
        'spdx-indice', index, verifier.cosign_args('verify-attestation', '--type', 'spdxjson') + [image],
        lambda out: [] if all(about(s, index) and 'SPDXRef-Package-sha256-' + index.split(':', 1)[1]
                              in json.dumps(s.get('predicate')) for s in statements(out))
        else ['o SBOM do índice não é do índice'])
    steps.append(entry)
    entry, _ = verifier.step(
        'provenance', index, verifier.cosign_args('verify-attestation', '--type', 'slsaprovenance') + [image],
        lambda out: [p for s in statements(out) for p in provenance_problems(s, index, build_run, source_sha)])
    steps.append(entry)
    sboms = {}
    for platform in PLATFORMS:
        digest = member['platforms'][platform]
        entry, out = verifier.step(
            f'spdx-{platform}', digest,
            verifier.cosign_args('verify-attestation', '--type', 'spdxjson') + [f'{host_repository}@{digest}'],
            lambda o, d=digest: [] if all(about(s, d) for s in statements(o)) else ['o SBOM é de outro digest'])
        steps.append(entry)
        if entry['state'] == VERIFICADO:
            sboms[platform] = out
    # the certification of the refusal: the same bytes, only the expectation changes
    if signature_reached:
        entry, _ = verifier.step('recusa-identidade', index,
                                 verifier.cosign_args('verify', identity=REFUSAL_IDENTITY) + [image])
        refusals.append(dict(entry, expectativa=REFUSAL_IDENTITY))
    else:
        refusals.append(dict(step='recusa-identidade', subject=index, exit=None, stdout_sha256=None,
                             state=INDETERMINADO, reason='o positivo não foi verificado: o caminho não está provado',
                             expectativa=REFUSAL_IDENTITY))
    other = member['platforms'][PLATFORMS[1]]
    if PLATFORMS[0] in sboms:
        held = all(about(s, other) for s in statements(sboms[PLATFORMS[0]]))
        refusals.append(dict(step='recusa-sujeito', subject=member['platforms'][PLATFORMS[0]], exit=None,
                             stdout_sha256=_sha256(sboms[PLATFORMS[0]]), expectativa=other,
                             state=VERIFICADO if held else RECUSADO,
                             reason=None if held else 'o SBOM de linux/amd64 não é do digest de linux/arm64'))
    else:
        refusals.append(dict(step='recusa-sujeito', subject=member['platforms'][PLATFORMS[0]], exit=None,
                             stdout_sha256=None, expectativa=other, state=INDETERMINADO,
                             reason='o SBOM de linux/amd64 não foi verificado'))
    return steps, refusals


def quarantined(path, digests):
    """The digests of ``digests`` the quarantine of the protected checkout lists, or None when it is unreadable."""
    try:
        document = json.loads(Path(path).read_text(encoding='utf-8'))
        entries = document['entries']
        if document.get('policy') != 'quarantine' or not isinstance(entries, list):
            return None
    except (OSError, ValueError, KeyError, TypeError):
        return None
    listed = {entry.get('digest') for entry in entries if isinstance(entry, dict)}
    return sorted(set(digests) & listed)


def build_receipt(identity, resolution, refs, verifier, quarantine_path):
    """The receipt of the run. ``refs`` maps an artifact to its ``host/repository`` (never written)."""
    match = RELEASE.fullmatch(resolution.get('release') or '')
    source_sha = resolution.get('source_sha')
    receipt = dict(record='consumer-verify-dev', schema_version=1, environment='DEV', mode='verify', **identity,
                   release=resolution.get('release'), unit=resolution.get('unit'), source_sha=source_sha,
                   identity_expected=IDENTITY, issuer=ISSUER, session=resolution.get('session'),
                   confined=False, members=[], quarantine=None, result=INDETERMINADO, reasons=[])
    if not (resolution.get('resolved') is True and match and isinstance(source_sha, str) and SHA.fullmatch(source_sha)):
        receipt['reasons'].append('a resolução não concluiu: nada foi verificado')
        return receipt
    build_run = match.group(1)
    digests = []
    for member in resolution['members']:
        steps, refusals = verify_member(verifier, member, refs.get(member['artifact'], ''), build_run, source_sha)
        receipt['members'].append(dict(artifact=member['artifact'], index_digest=member['index_digest'],
                                       platforms=member['platforms'], steps=steps, refusals=refusals))
        digests += [member['index_digest'], *member['platforms'].values()]
    listed = quarantined(quarantine_path, digests)
    receipt['quarantine'] = dict(state=INDETERMINADO if listed is None else RECUSADO if listed else VERIFICADO,
                                 listed=listed or [])
    positives = [step for m in receipt['members'] for step in m['steps']]
    refusals = [r for m in receipt['members'] for r in m['refusals']]
    if any(s['state'] == RECUSADO for s in positives) or receipt['quarantine']['state'] == RECUSADO:
        receipt['result'] = RECUSADO
        receipt['reasons'].append('uma verificação do consumidor recusou a release')
    elif any(r['state'] == VERIFICADO for r in refusals):
        receipt['result'] = RECUSADO
        receipt['reasons'].append('uma recusa esperada foi aceita: a verificação não certifica')
    elif all(s['state'] == VERIFICADO for s in positives) and receipt['quarantine']['state'] == VERIFICADO \
            and refusals and all(r['state'] == RECUSADO for r in refusals):
        receipt['result'] = VERIFICADO
    else:
        receipt['reasons'].append('uma verificação ou uma recusa não concluiu')
    return receipt


def _identity_arguments(parser):
    for name in ('run', 'sha', 'window', 'config-sha256'):
        parser.add_argument('--' + name, required=True)


def verify_main(argv, stdout, stderr, run=None):
    parser = argparse.ArgumentParser(prog='consumer_verify_dev.py verify')
    for name in ('resolution', 'refs', 'cosign', 'docker', 'quarantine', 'out'):
        parser.add_argument('--' + name, required=True)
    _identity_arguments(parser)
    try:
        args = parser.parse_args(argv)
        if not (re.fullmatch(r'r[1-9][0-9]*-a[1-9][0-9]*', args.run) and SHA.fullmatch(args.sha)
                and HEX.fullmatch(args.config_sha256) and re.fullmatch(r'[a-z0-9][a-z0-9-]{2,62}', args.window)):
            raise ValueError('an argument is not of its form')
        resolution = json.loads(Path(args.resolution).read_text(encoding='utf-8'))
        refs = {}
        for line in Path(args.refs).read_text(encoding='utf-8').splitlines():
            artifact, _, repository = line.partition('\t')
            refs[artifact] = repository
    except (SystemExit, ValueError, OSError) as error:
        stderr.write(f'consumer verify refused: {type(error).__name__}\n')
        return 2
    environment = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'HOME': os.environ.get('HOME', '/tmp'),
                   'DOCKER_CONFIG': os.environ.get('DOCKER_CONFIG', '')}
    verifier = Verifier(run or (lambda argv: run_tool(argv, environment)), args.cosign, args.docker)
    identity = dict(run=args.run, sha=args.sha, window=args.window, config_sha256=args.config_sha256)
    receipt = build_receipt(identity, resolution, refs, verifier, args.quarantine)
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(receipt, sort_keys=True, indent=2) + '\n', encoding='utf-8')
    stdout.write(f'consumer verify DEV {receipt["release"]} {receipt["unit"]}: {receipt["result"]}\n')
    for reason in receipt['reasons']:
        stdout.write(f'- {reason}\n')
    return 0 if receipt['result'] == VERIFICADO else 1


COMMANDS = {'session-resolve': session_resolve_main, 'verify': verify_main}


def main(argv, stdout=sys.stdout, stderr=sys.stderr):
    if not argv or argv[0] not in COMMANDS:
        stderr.write(f'usage: consumer_verify_dev.py {{{",".join(COMMANDS)}}} ...\n')
        return 2
    return COMMANDS[argv[0]](argv[1:], stdout, stderr)


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
