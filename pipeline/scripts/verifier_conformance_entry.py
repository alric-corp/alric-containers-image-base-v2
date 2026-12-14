#!/usr/bin/env python3
"""Protected entry of the verifier conformance (M3-11, #35): TRUST and SCAN of the real verifier, read only.

verifier-conformance-dev.yml runs this script in three steps, each in its own process and each with its
own web-identity session of the existing DEV role. Nothing here writes: the plan of the window is only
read, the pre-fetch only reads, and the verifier only reads what it was given.

``ready``    composes DEV as a plan does (identity preflight, configuration, policies), reads the registered
             Release by its identifier and binds it to the inputs of the dispatch: the SHA of the code, the
             digest of the configuration, the release, its source commit, its units and the exact digest of
             every member. Any difference refuses with exit 2 before anything is fetched. It writes the
             digests to pre-fetch (``ready.json``).
``prefetch`` fetches the layout of each member BY DIGEST (pipeline/scripts/prefetch_candidate.py, unchanged)
             into the directory the composition reads. This is the only process that talks to the registry
             with the credential for the layers. It runs outside the processes of the tools.
``verify``   composes DEV again, binds the Release to ``ready.json`` and to the inputs once more, and gives
             every member image to the real verifier (``ToolsArtifactVerifier``: cosign and Trivy, in the
             no-network namespace of the composition, with the environment the transport rebuilds). The
             verdict is the receipt of the window: ``receipt.json``.

What is allowed to reach AWS (requirements 2 and 3 of the admission #35/7646754674): the guard of this
process, installed BEFORE any client exists, refuses every operation that is not in the closed list of the
step, and refuses a read outside the dispatch: S3 only ``GetObject`` of the one key of the record of the
dispatched release (opened by the step once it knows the release, never before); ECR only the nominal
registry, only the repositories of the members, and ``BatchGetImage`` by the digests of the dispatch (``ready``
reads no image). The pre-fetch keeps the walk down by digest from the index (manifests, blobs, referrers), and
refuses a tag, a malformed digest and any S3 read. A write (S3 ``PutObject``, ECR ``PutImage``, anything else)
is refused before it is signed or sent. The guard is the one of the health collection (health_collect_guard.py)
with the nominal check added; it has its limits: a client created before ``install()``, a child process,
another SDK, code that removes the handler. The tools are children of this process: they get an environment
rebuilt by the transport (never this one), so they hold no credential.

A member is CONFORM only with TRUST and SCAN PASSED on its digest AND the evidence of the verification observed for
the call that gave them (CL-14 section 5.3: cosign and Trivy read from the running tool at their pin, the
vulnerability database identified, the scan counts present, no cause of indeterminacy, and the evidence channel
provided). A positive gate without that observation ends NOT_CONCLUDED (exit 3), never CONFORM.

Exit status: 0 every member passed TRUST and SCAN (conform); 1 a gate failed (not conform); 2 the
invocation, the configuration, the identity or the binding is refused, nothing was read of the registry
beyond that; 3 not concluded (a verifier call was Indeterminate, or the gates did not cover every
member); 70 a defect. A report names no account, role, bucket, ARN or URL.

The guarantees E-1 to E-6 of the L-20 are observed per member and per tool run (``ProofRecorder``, ``judge``) and the
receipt carries those observations. Not covered: the real services (the offline stand-ins of the tests are never
evidence of them); a tool transport that is not ``SubprocessVerifierTools`` (its runs are not observed, so the member
is NOT_CONCLUDED); a process that does not go through ``SubprocessVerifierTools.run``; the word of the transport about
the no-network namespace, which the workflow proves apart before ``verify`` (the isolation file); a run that ends in an
error, which leaves no observation; and the role's own policy, which can write.
"""
import argparse
import contextlib
import hashlib
import io
import json
import os
import re
import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))   # python -I does not put the script's folder first
import health_collect_guard as base  # noqa: E402

READY, RECEIPT = 'verifier-conformance-ready', 'verifier-conformance-receipt'
SCHEMA = 1
CONFORM, NOT_CONFORM, REFUSED, NOT_CONCLUDED, DEFECT = 0, 1, 2, 3, 70
SHA = re.compile(r'[0-9a-f]{40}')
SHA256 = re.compile(r'[0-9a-f]{64}')
DIGEST = re.compile(r'sha256:[0-9a-f]{64}')
ARTIFACT = re.compile(r'[a-z0-9][a-z0-9-]*')
WINDOW = re.compile(r'[a-z0-9][a-z0-9-]{2,62}')
RELEASE = re.compile(r'r[1-9][0-9]*-a[1-9][0-9]*')
OPERATION = re.compile(r'op-promote-r[1-9][0-9]*-a[1-9][0-9]*')
GATES = ('SCAN', 'TRUST')

# The closed lists of reads, by step. ``prefetch`` reads the registry only.
# ``ready`` and ``verify`` read ONE record (the Release registered under the dispatched identifier) and, in ``verify``, the
# index of each member by its expected digest. Nothing else of the plan is read here (no listing, no state, no registry check).
COMPOSITION_READS = {
    's3': frozenset({'GetObject'}),
    'ecr': frozenset({'BatchGetImage'}),
    'sts': frozenset({'GetCallerIdentity', 'AssumeRoleWithWebIdentity'}),
}
PREFETCH_READS = {
    'ecr': frozenset({'BatchGetImage', 'GetDownloadUrlForLayer', 'ListImageReferrers'}),
    'sts': frozenset({'GetCallerIdentity', 'AssumeRoleWithWebIdentity'}),
}


class Refused(Exception):
    """The invocation or a binding is refused; the text is closed and names no value."""


class NominalGuard(base.Guard):
    """The guard of the health collection, plus: only the nominal objects of the dispatch may be read.

    The check runs on ``before-parameter-build`` (the parameters as the caller gave them), and the default-deny of
    the operation runs on ``before-call`` as in the base guard. Both raise ``WriteRefused`` before anything is
    signed or sent. What is accepted:

    - S3: ``GetObject`` of the one key set by ``allow_release_record`` (the record of the dispatched release), in the
      nominal bucket, with no version: until the key is set, no S3 read is accepted;
    - ECR: the nominal registry and one of ``repositories`` (the members of the release); ``BatchGetImage`` by digest
      only (a tag, or a digest outside ``digests`` when it is given, is refused); with ``digests`` None, any well formed
      digest is accepted, which is the path of the pre-fetch down the descendants of the index (manifests, blobs and
      referrers are reached by digest from the index, never by tag);
    - STS: not checked here (the web identity exchange).
    A call whose parameters cannot be read is refused.
    """

    def __init__(self, allowed, *, account, repositories, bucket=None, digests=None):
        super().__init__(allowed)
        self.account, self.repositories, self.bucket = account, frozenset(repositories), bucket
        self.digests = None if digests is None else frozenset(digests)
        self.record_key = None

    def allow_release_record(self, key):
        """Open the one S3 key that may be read: the record of the dispatched release."""
        self.record_key = key

    def attach(self, client):
        super().attach(client)
        client.meta.events.register_first('before-parameter-build', self.check_nominal,
                                          unique_id='verifier-conformance-nominal')
        return client

    def _refuse(self, service, operation, why):
        self.refused.append((str(service), str(operation)))
        raise base.WriteRefused(f'{service} {operation} is refused: {why}')

    def _digest(self, service, operation, value):
        if not isinstance(value, str) or not DIGEST.fullmatch(value):
            self._refuse(service, operation, 'the object is not addressed by a well formed digest')
        if self.digests is not None and value not in self.digests:
            self._refuse(service, operation, 'the digest is not one of the dispatch')

    def check_nominal(self, model=None, params=None, **_):
        service = getattr(getattr(model, 'service_model', None), 'service_name', None)
        operation = getattr(model, 'name', None)
        params = params if isinstance(params, dict) else {}
        if service == 'ecr':
            if params.get('registryId') != self.account:
                self._refuse(service, operation, 'the registry is not the nominal one')
            names = params.get('repositoryNames') if 'repositoryNames' in params else [params.get('repositoryName')]
            if not isinstance(names, list) or not names or not all(name in self.repositories for name in names):
                self._refuse(service, operation, 'the repository is not a nominal one')
            if operation == 'BatchGetImage':
                ids = params.get('imageIds')
                if not isinstance(ids, list) or not ids or not all(
                        isinstance(item, dict) and set(item) == {'imageDigest'} for item in ids):
                    self._refuse(service, operation, 'the image is not addressed by digest alone')
                for item in ids:
                    self._digest(service, operation, item['imageDigest'])
            elif operation == 'GetDownloadUrlForLayer':
                self._digest(service, operation, params.get('layerDigest'))
            elif operation == 'ListImageReferrers':
                subject = params.get('subjectId')
                self._digest(service, operation, subject.get('imageDigest') if isinstance(subject, dict) else None)
        elif service == 's3':
            if self.bucket is None or params.get('Bucket') != self.bucket:
                self._refuse(service, operation, 'the bucket is not the nominal one')
            if operation != 'GetObject' or self.record_key is None or params.get('Key') != self.record_key \
                    or 'VersionId' in params:
                self._refuse(service, operation, 'the object is not the record of the dispatched release')


def install_guard(allowed, *, account, repositories, bucket=None, digests=None):
    """Install the nominal guard for the whole process, once, before any client exists."""
    if base.installed() is not None:
        raise RuntimeError('an AWS guard is already installed in this process')
    import botocore.session
    original = getattr(botocore.session.Session, 'create_client', None)
    if not callable(original):
        raise RuntimeError('botocore.session.Session.create_client is missing; the guard cannot be installed')
    guard = NominalGuard(allowed, account=account, repositories=repositories, bucket=bucket, digests=digests)

    def create_client(self, *args, **kwargs):
        return guard.attach(original(self, *args, **kwargs))

    create_client.__wrapped__ = original
    botocore.session.Session.create_client = create_client
    base._INSTALLED = guard
    return guard


# --- the binding to the inputs of the dispatch ---------------------------------------------------------------

def parse_digests(text):
    """``artifact=sha256:<hex>`` pairs separated by single spaces, as a dict; anything else is refused."""
    pairs = {}
    for item in text.split(' '):
        artifact, separator, digest = item.partition('=')
        if not separator or not ARTIFACT.fullmatch(artifact) or not DIGEST.fullmatch(digest) or artifact in pairs:
            raise Refused('the digests are not artifact=digest pairs, one per artifact')
        pairs[artifact] = digest
    return pairs


def check_inputs(args):
    """The inputs of the dispatch, checked in form before anything is composed."""
    if not SHA.fullmatch(args.sha) or not SHA.fullmatch(args.source_sha):
        raise Refused('a commit is not 40 lowercase hexadecimal digits')
    if not SHA256.fullmatch(args.config_sha256):
        raise Refused('the configuration digest is not 64 lowercase hexadecimal digits')
    if not RELEASE.fullmatch(args.release) or not WINDOW.fullmatch(args.window):
        raise Refused('the release or the window is not an identifier')
    units = args.units.split(' ')
    if not all(ARTIFACT.fullmatch(unit) for unit in units) or len(set(units)) != len(units):
        raise Refused('the units are not unit ids, one per unit')
    return units, parse_digests(args.digests)


def compose_dev(args, compose, invocation_class, command):
    """The DEV composition of a plan (reads only); a refusal of the configuration or of the identity is exit 2."""
    from distroless_factory.composition import ConfigurationError, PreflightRefused
    from distroless_factory.lifecycle.identity import OperationId
    from distroless_factory.lifecycle.model import Environment
    invocation = invocation_class(command.PLAN, args.config, Environment.DEV, OperationId.parse(args.op_id),
                                  release=args.release, window=args.window)
    try:
        composed = compose(invocation)
    except PreflightRefused:
        raise Refused('the identity of the session is not the one of the configuration') from None
    except ConfigurationError:
        raise Refused('the configuration or the window is refused') from None
    if composed.config_sha256 != args.config_sha256:
        raise Refused('the configuration is not the one of the dispatch')
    return composed


def registered_release(composed, release_text, units, digests, source_sha, guard, base_prefix):
    """The Release registered under ``release_text``, bound to the inputs: source, units and every digest, exactly."""
    from distroless_factory.lifecycle.identity import IdentityError, ReleaseId, ReleaseRef
    ports = composed.ports
    producers = tuple(ports.policies.accepted_producers())
    if len(producers) != 1:
        raise Refused('exactly one accepted producer is needed')
    try:
        ref = ReleaseRef(producers[0], ReleaseId.parse(release_text))
    except IdentityError:
        raise Refused('the release is not an identifier') from None
    # The only S3 read of the entry: the record of this release, by its canonical key, and nothing else.
    # The canonical layout of the adapter (v2/<ENV>/releases/<repository_id>-<owner_id>/<release_id>.json); a test reads the
    # key the real adapter asks the transport for and compares it with this one.
    producer = ref.producer
    guard.allow_release_record(f'{base_prefix}v2/DEV/releases/{producer.repository_id}-{producer.owner_id}/{ref.release_id}.json')
    record = ports.releases.release_record(ref)
    if record is None:
        raise Refused('no Release is registered for this identifier')
    release = record.release
    if release.source_sha != source_sha:
        raise Refused('the source commit of the Release is not the one of the dispatch')
    if sorted(str(unit) for unit in release.units) != sorted(units):
        raise Refused('the units of the Release are not the ones of the dispatch')
    if {image.artifact: image.digest for image in release.images} != digests:
        raise Refused('the digests of the Release are not exactly the ones of the dispatch')
    return release


def catalog_repositories(prefix):
    from distroless_factory.catalog.units import catalog_artifacts
    return {prefix + artifact for artifact in catalog_artifacts()}


def configuration_of(path):
    """The DEV section of the configuration and its digest, read before any client exists."""
    from distroless_factory.composition import ConfigurationError, load_configuration
    from distroless_factory.lifecycle.model import Environment
    try:
        factory, digest = load_configuration(path)
    except ConfigurationError:
        raise Refused('the configuration is refused') from None
    found = [item for item in factory.environments if item.environment is Environment.DEV]
    if len(found) != 1:
        raise Refused('the configuration has no DEV section')
    return found[0], digest


# --- the three steps -----------------------------------------------------------------------------------------

def write_new(path, document):
    """Write ``document`` as JSON to a path that must not exist (create-once, owner only)."""
    data = json.dumps(document, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False) + '\n'
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, 'w', encoding='utf-8') as handle:
        handle.write(data)
    return hashlib.sha256(data.encode('utf-8')).hexdigest()


def common_document(record, args, members):
    return {'record': record, 'schema_version': SCHEMA, 'sha': args.sha, 'config_sha256': args.config_sha256,
            'release': args.release, 'source_sha': args.source_sha, 'window': args.window, 'op_id': args.op_id,
            'units': sorted(args.units.split(' ')),
            'members': [{'artifact': artifact, 'digest': members[artifact]} for artifact in sorted(members)]}


def step_ready(args, *, compose, guard_installer=install_guard):
    from distroless_factory.composition import Command, Invocation
    units, digests = check_inputs(args)
    configuration, digest = configuration_of(args.config)
    if digest != args.config_sha256:
        raise Refused('the configuration is not the one of the dispatch')
    guard = guard_installer(COMPOSITION_READS, account=configuration.account, repositories=(),
                            bucket=configuration.records.bucket, digests=())
    composed = compose_dev(args, compose, Invocation, Command)
    registered_release(composed, args.release, units, digests, args.source_sha, guard,
                       configuration.records.base_prefix)
    write_new(args.out, common_document(READY, args, digests))
    sys.stdout.write(f'ready: release {args.release} bound to {len(digests)} member digest(s)\n')
    return CONFORM


def read_ready(args, digests):
    """``ready.json`` of the first step, which must say exactly what the inputs of this step say."""
    try:
        document = json.loads(Path(args.ready).read_text(encoding='utf-8'))
    except (OSError, ValueError):
        raise Refused('the report of the ready step cannot be read') from None
    expected = common_document(READY, args, digests)
    if document != expected:
        raise Refused('the report of the ready step is not of these inputs')
    return document


def step_prefetch(args, *, prefetch_main=None, guard_installer=install_guard):
    units, digests = check_inputs(args)
    read_ready(args, digests)
    configuration, digest = configuration_of(args.config)
    if digest != args.config_sha256:
        raise Refused('the configuration is not the one of the dispatch')
    prefix = configuration.registry.repository_prefix
    # No S3 at all; the ECR reads are by digest only, down from the index (the digests of the descendants are not known yet).
    guard_installer(PREFETCH_READS, account=configuration.account,
                    repositories={prefix + artifact for artifact in digests})
    if prefetch_main is None:
        import prefetch_candidate
        prefetch_main = prefetch_candidate.main
    for artifact in sorted(digests):
        out = Path(args.layouts) / artifact / digests[artifact]
        # The pre-fetch module prints its own line (repository, digest and layout path); it is not part of the closed line
        # of this entry and must not reach the step summary, so its stdout is discarded here (what it fetched is already in
        # the ready report by digest). Its diagnostics on stderr stay in the reports, which only the sanitizer publishes.
        with contextlib.redirect_stdout(io.StringIO()):
            code = prefetch_main([configuration.account, configuration.region, prefix + artifact, digests[artifact],
                                  str(out)])
        if code != 0:
            raise Refused(f'the pre-fetch of {artifact} did not conclude')
    sys.stdout.write(f'prefetch: {len(digests)} layout(s) by digest\n')
    return CONFORM


def observed(evidence):
    """True when one call's evidence shows the guarantees of the verification were OBSERVED (CL-14 section 5.3).

    The evidence is the document of the call (``VerifierCallLog.report``): no cause of indeterminacy, cosign and Trivy
    read from the running tool at their pin, the vulnerability database identified as the contract identifies it (CL-14
    section 4.3 and R-1; CL-09 C-6 (b)): read from the running tool, with a version and an update instant, and the key
    ``digest`` PRESENT with the value null (the verifier never emits a digest of the database; one that is filled is not an
    observation of this verifier), ``downloaded_at`` optional, and the scan counts present. Anything absent or different
    is not an observation.
    """
    if not isinstance(evidence, dict) or evidence.get('cause') is not None:
        return False
    for name in ('cosign', 'trivy'):
        tool = evidence.get(name)
        if not isinstance(tool, dict) or tool.get('source') != 'RUNNING_TOOL' or tool.get('executed') is None \
                or tool.get('executed') != tool.get('pinned'):
            return False
    database = evidence.get('vulnerability_db')
    if not isinstance(database, dict) or database.get('source') != 'RUNNING_TOOL' \
            or any(database.get(key) is None for key in ('version', 'updated_at')) \
            or 'digest' not in database or database['digest'] is not None:
        return False
    return isinstance(evidence.get('scan'), dict)


# The environment the tool transport builds for a child (drivers/verifier_tools.py): nothing else may reach a child.
# shortcut: a copy of that closed set, so a change of the driver turns E-3 false (NOT_CONCLUDED) until this is updated.
CLOSED_ENVIRONMENT = frozenset({'PATH', 'HOME', 'DOCKER_CONFIG', 'AWS_EC2_METADATA_DISABLED'})
# What must not appear in the output of a tool kept for the receipt: a key, a session token, a pre-signed URL, a JWT, a
# private key. The output itself is never kept; only whether this pattern was seen.
SECRET_PATTERN = re.compile(
    rb'AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|aws_secret_access_key|aws_session_token|X-Amz-(?:Signature|Security-Token)'
    rb'|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.|Bearer\s+\S+|-----BEGIN [A-Z ]*PRIVATE KEY', re.IGNORECASE)
PROOFS = ('E1', 'E2', 'E3', 'E4', 'E5')


def final_environment(argv, command):
    """The environment the tool gets, or None when the command does not end exactly in the reconstruction.

    The transport builds an environment for the process that starts the wrapper, and the wrapper (``sudo``, ``unshare``,
    ``setpriv``) discards it; ``/usr/bin/env -i K=V ...`` after the drop of uid is what the tool really gets (CL-14 E-2
    and E-3). ``command`` is the expected tool command: the executable and the arguments of the call itself. The argv
    must END with ``/usr/bin/env -i``, then only assignments, then exactly ``command``. By the rule of ``env``, every word
    with ``=`` is an assignment, whatever its name (``B-C=1`` too); a stage between the reconstruction and the tool, a
    block after the tool, a repeated name, or a reconstruction before another stage (the ``sudo`` discards it) is not that
    form, so nothing is observed. The names and values are returned only to be judged, never kept.
    """
    argv, command = list(argv), list(command)
    if not command or argv[len(argv) - len(command):] != command:
        return None
    before = argv[:len(argv) - len(command)]
    for index in range(len(before) - 2, -1, -1):
        if before[index] == '/usr/bin/env' and before[index + 1] == '-i':
            words = before[index + 2:]
            break
    else:
        return None
    found = {}
    for word in words:
        name, separator, value = word.partition('=')
        if not separator or name in found:
            return None
        found[name] = value
    return found


class ProofRecorder:
    """Observes, while the verifier runs, what each run of a tool showed of the guarantees E-1 to E-5 of the L-20.

    The verifier port gives back gates and a call record, not the proofs of each tool run (CL-14 sections 5.3 and 5.4:
    each is a separate requirement, with its own verification). This records them from the execution itself, bound to
    the call and to the member by the digest:

    - E-1 no secret persisted: the run held no secret and the transport reported ``secret_never_written``;
    - E-2 isolated environment: the isolated directory was sealed and unchanged, the standard input was /dev/null, the
      working directory was the isolated one, and the FINAL environment (the ``env -i`` the wrapper runs after the drop of
      uid) has HOME and DOCKER_CONFIG in that directory and the metadata service off;
    - E-3 no inherited variable: the names of that final environment are exactly the closed set of the transport, so no
      credential, token or variable of this process or of an intermediate stage reached the tool (values are never kept);
    - E-4 protected logs: the output of the run was scanned for the shape of a secret and was never kept;
    - E-5 no contact outside the registry: the transport reported ``registry_contact_confined`` from the proven namespace.
    E-6 (fail safe) is the call itself: concluded, with no cause of indeterminacy and the evidence observed (``judge``).
    A run that ended in an error leaves no record, so the member lacks a run and is not observed.

    It wraps ``SubprocessVerifierTools.run`` for the time of the verification and puts it back after. What it does not
    cover: another transport (a stand-in is not observed), a process that does not go through that method, and the
    word of the transport about the namespace, which the workflow proves apart (the isolation file).
    """

    def __init__(self, commands=None):
        """``commands``: tool name -> the executable (and prefix) the transport runs; by default the ones the composition
        installs (VERIFIER_COSIGN_PATH and VERIFIER_TRIVY_PATH)."""
        self.runs = {}
        self._key = None
        self._restore = None
        self._commands = None if commands is None else {name: tuple(prefix) for name, prefix in commands.items()}

    def command_of(self, call):
        """The command the transport must have run for ``call``: its executable and the arguments of the call itself."""
        if self._commands is None:
            from distroless_factory.composition import VERIFIER_COSIGN_PATH, VERIFIER_TRIVY_PATH
            self._commands = {'cosign': (VERIFIER_COSIGN_PATH,), 'trivy': (VERIFIER_TRIVY_PATH,)}
        prefix = self._commands.get(call.tool.value)
        return None if prefix is None else (*prefix, *call.arguments)

    def begin(self, artifact, digest):
        self._key = (artifact, digest)
        self.runs.setdefault(self._key, [])

    def end(self):
        self._key = None

    def record(self, call, completion, seen):
        if self._key is None:
            return
        final, isolated = seen.get('final'), seen.get('dir')
        directory = isinstance(isolated, str) and isolated != os.getcwd() and Path(isolated).name.startswith('verifier-')
        self.runs[self._key].append({
            'tool': call.tool.value,
            'E1': completion.secret_never_written is True and not call.secrets,
            # E-2 and E-3 are about the environment the tool gets AFTER the wrapper rebuilt it (``env -i K=V ...`` after the
            # drop of uid), read from the final argv, never from the environment of the process that starts the wrapper.
            'E2': completion.isolated_untouched is True and seen.get('stdin') is True and directory
            and final is not None and final.get('HOME') == isolated and final.get('DOCKER_CONFIG') == isolated
            and final.get('AWS_EC2_METADATA_DISABLED') == 'true' and bool(final.get('PATH')),
            'E3': final is not None and frozenset(final) == CLOSED_ENVIRONMENT,
            'E4': SECRET_PATTERN.search(completion.stdout) is None and SECRET_PATTERN.search(completion.stderr) is None,
            'E5': completion.registry_contact_confined is True})

    def observation(self, artifact, digest):
        """E-1 to E-5 of one member, true only when every run of it showed the guarantee, and the runs by tool."""
        runs = self.runs.get((artifact, digest), [])
        found = {name: bool(runs) and all(run[name] for run in runs) for name in PROOFS}
        found['runs'] = {tool: sum(1 for run in runs if run['tool'] == tool) for tool in ('cosign', 'trivy')}
        return found

    def install(self):
        import subprocess
        from distroless_factory.drivers import verifier_tools
        cls = verifier_tools.SubprocessVerifierTools
        original, recorder = cls.run, self

        def run(tools, call):
            seen = {}
            real = subprocess.run

            def spy(argv, *args, **kwargs):
                command = recorder.command_of(call)
                seen['final'] = None if command is None else final_environment(argv, command)
                seen['stdin'] = kwargs.get('stdin') is subprocess.DEVNULL
                seen['dir'] = kwargs.get('cwd')
                return real(argv, *args, **kwargs)
            subprocess.run = spy
            try:
                completion = original(tools, call)
            finally:
                subprocess.run = real
            recorder.record(call, completion, seen)
            return completion
        cls.run = run
        self._restore = (cls, original)

    def uninstall(self):
        if self._restore is not None:
            cls, original = self._restore
            cls.run = original
            self._restore = None


def judge(release, report, recorder=None):
    """(verdict, members) of the verifier calls.

    A member is conform only with TRUST and SCAN PASSED on its exact digest AND the evidence of the call that gave
    them observed, bound to that member by the digest of the call's image. A positive gate without the observation is
    not concluded (never conform), and so is a report whose evidence channel was not provided.

    One call per member is what the entry makes. A member that shows more than one call is never settled by the last
    one: any call with a gate that is not PASSED makes it NOT_CONFORM, and otherwise it is NOT_CONCLUDED (the entry did
    not make that call, so the report is not the one it expects), whatever the order of the calls.
    """
    calls = report.get('calls') or []
    channel = report.get('channel') == 'PROVIDED'
    found, proof, count = {}, {}, {}
    for call in calls:
        image = call.get('image') or {}
        key = (image.get('artifact'), image.get('digest'))
        count[key] = count.get(key, 0) + 1
        proof[key] = proof.get(key, True) and channel and observed(call.get('evidence'))
        for item in call.get('gates') or []:
            found.setdefault(key + (item['gate'],), []).append(item['status'])
    members, verdict = [], CONFORM
    for image in release.images:
        key = (image.artifact, image.digest)
        given = {gate: found.get(key + (gate,), []) for gate in GATES}
        # a gate shows its status only when every call agrees; a conflict is shown as such
        gates = {gate: (None if not statuses else statuses[0] if len(set(statuses)) == 1 else 'CONFLICT')
                 for gate, statuses in given.items()}
        # E-6 is the call itself: one call, both gates present, evidence observed. E-1 to E-5 come from the runs of the
        # tools of this member, observed during the call (``ProofRecorder``); without a recorder nothing is observed.
        e6 = proof.get(key, False) and count.get(key, 0) == 1 and all(given.values())
        observations = recorder.observation(*key) if recorder is not None else {
            **{name: False for name in PROOFS}, 'runs': {'cosign': 0, 'trivy': 0}}
        observations = {**observations, 'E6': e6}
        seen = e6 and all(observations[name] for name in PROOFS + ('E6',)) \
            and observations['runs']['cosign'] >= 1 and observations['runs']['trivy'] >= 1
        members.append({'artifact': image.artifact, 'digest': image.digest, 'gates': gates,
                        'evidence': 'OBSERVED' if seen else 'NOT_OBSERVED', 'observations': observations})
        statuses = [status for values in given.values() for status in values]
        if any(not values for values in given.values()):
            verdict = max(verdict, NOT_CONCLUDED)
        elif any(status != 'PASSED' for status in statuses):
            verdict = max(verdict, NOT_CONFORM)
        elif not seen or count.get(key, 0) != 1:
            verdict = max(verdict, NOT_CONCLUDED)
    return verdict, members


def step_verify(args, *, compose, guard_installer=install_guard, recorder=None):
    from distroless_factory.composition import Command, Invocation
    from distroless_factory.adapters.verifier_report import VerifierEvidenceError
    from distroless_factory.lifecycle.identity import OperationId
    from distroless_factory.lifecycle.ports import PortError
    units, digests = check_inputs(args)
    read_ready(args, digests)
    configuration, digest = configuration_of(args.config)
    if digest != args.config_sha256:
        raise Refused('the configuration is not the one of the dispatch')
    prefix = configuration.registry.repository_prefix
    guard = guard_installer(COMPOSITION_READS, account=configuration.account,
                            repositories={prefix + artifact for artifact in digests},
                            bucket=configuration.records.bucket, digests=set(digests.values()))
    composed = compose_dev(args, compose, Invocation, Command)
    release = registered_release(composed, args.release, units, digests, args.source_sha, guard,
                                 configuration.records.base_prefix)
    # CL-09 section 9.9, item 4: the log accepts only the images of the plan it was given.
    composed.verifier_log.deliver_plan(SimpleNamespace(op_id=OperationId.parse(args.op_id), release=release))
    ended = None
    recorder = ProofRecorder() if recorder is None else recorder
    recorder.install()
    try:
        for image in release.images:
            recorder.begin(image.artifact, image.digest)
            try:
                composed.ports.verifier.verify(composed.configuration.environment, release.ref.producer, image)
            except (PortError, VerifierEvidenceError) as error:
                ended = type(error).__name__
                break
            finally:
                recorder.end()
    finally:
        recorder.uninstall()
    report = composed.verifier_log.report()
    verdict, members = judge(release, report, recorder)
    if ended is not None:
        verdict = max(verdict, NOT_CONCLUDED)
    document = common_document(RECEIPT, args, digests)
    document.update({'members': members, 'verdict': ('CONFORM', 'NOT_CONFORM', None, 'NOT_CONCLUDED')[verdict],
                     'ended_by': ended, 'verifier': report,
                     'aws': {'seen': sorted({f'{service}:{operation}' for service, operation in guard.seen}),
                             'refused': sorted({f'{service}:{operation}' for service, operation in guard.refused})}})
    write_new(args.out, document)
    sys.stdout.write(f'verify: {document["verdict"]}\n')
    return verdict


# --- the command line ----------------------------------------------------------------------------------------

def parser():
    top = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    steps = top.add_subparsers(dest='step', required=True)
    for name in ('ready', 'prefetch', 'verify'):
        sub = steps.add_parser(name)
        for option in ('config', 'config-sha256', 'sha', 'window', 'release', 'source-sha', 'units', 'digests',
                       'op-id'):
            sub.add_argument('--' + option, required=True)
        if name == 'ready':
            sub.add_argument('--out', required=True)
        else:
            sub.add_argument('--ready', required=True)
        if name == 'prefetch':
            sub.add_argument('--layouts', required=True)
        if name == 'verify':
            sub.add_argument('--out', required=True)
    return top


def main(argv=None, *, compose=None, prefetch_main=None, guard_installer=install_guard, recorder=None):
    args = parser().parse_args(argv)
    try:
        if not OPERATION.fullmatch(args.op_id):
            raise Refused('the operation is not an op-promote identifier')
        if args.step == 'prefetch':
            return step_prefetch(args, prefetch_main=prefetch_main, guard_installer=guard_installer)
        if compose is None:
            from distroless_factory.composition import compose as real_compose
            compose = real_compose
        step = step_ready if args.step == 'ready' else step_verify
        if step is step_verify:
            return step(args, compose=compose, guard_installer=guard_installer, recorder=recorder)
        return step(args, compose=compose, guard_installer=guard_installer)
    except Refused as error:
        sys.stderr.write(f'refused: {error}\n')
        return REFUSED
    except base.WriteRefused as error:
        sys.stderr.write(f'refused: {error}\n')
        return REFUSED
    except Exception as error:   # noqa: BLE001 -- anything else is a defect, never a pass
        # Only the class of the error: its message and its traceback can carry an identifier of the account (a bucket, a
        # key, a role) and this stream is kept with the reports. The class name is closed.
        sys.stderr.write(f'defect: {type(error).__name__}\n')
        return DEFECT


if __name__ == '__main__':
    sys.exit(main())
