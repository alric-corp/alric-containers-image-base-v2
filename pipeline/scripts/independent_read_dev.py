"""Coleta independente DEV (#125), sem julgamento de saúde ou escrita operacional.

A role/policy contratada PODE ESCREVER; não é IAM somente leitura. Antes de criar
clientes, instala-se a guarda before-call de health_collect_guard: lista fechada,
recusa antes de assinar/enviar. A fachada dos transports também recusa escritores.
Isso não cobre clientes anteriores à instalação, subprocessos, outro SDK, HTTP
AWS direto nem remoção deliberada da guarda. Não se executam CLI de mutação.

O grupo do Actions serializa os participantes gerenciados do DEV, por CL-09 §10.6;
não exclui escritores externos. Cada leitura tem seu intervalo, não um snapshot
atômico entre GitHub/S3/ECR. Ausência atual não significa ausência histórica.
Release: registro canônico, origem Actions e índices/manifests ECR por digest.
Operation (opcional): acrescenta aprovação, recibos/eventos, estados e stable.
DEV/promote apenas; HOM/recovery e verificação criptográfica ficam fora do escopo.
Saída 0: todos os objetos exigidos lidos e vínculos conferidos; 1: evidência faltante,
incompleta, negada ou contraditória; 2: invocação/configuração recusada. Não promove.
"""
import argparse
from datetime import datetime, timezone
from http.client import IncompleteRead as HTTPIncompleteRead
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import sys
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener

from distroless_factory.adapters.ecr_index import EcrIndexReader
from distroless_factory.adapters.ecr_registry import (
    ACCEPTED_MEDIA_TYPES, EcrImageRegistry, RegistryDestination,
)
from distroless_factory.adapters.s3_receipts import (
    ListingPage, ResponseLost, S3TerminalReceipts, StorageError,
)
from distroless_factory.adapters.s3_releases import S3ReleaseRecords
from distroless_factory.adapters.s3_states import S3UnitStates
from distroless_factory.composition import PreflightResult, judge_identity, load_configuration
from distroless_factory.lifecycle.identity import OperationId, ReleaseId, ReleaseRef, UnitId
from distroless_factory.lifecycle.model import (
    DerivedEvidence, Environment, EvidenceKind, TerminalStatus,
)
from distroless_factory.lifecycle.ports import AccessDenied, Indeterminate, RecordIntegrityError

REPOSITORY = 'alric-corp/alric-containers-image-base-v2'
READ_OPERATIONS = {
    's3': frozenset({'GetObject', 'ListObjectVersions'}),
    'ecr': frozenset({'DescribeImages', 'BatchGetImage'}),
    'sts': frozenset({'GetCallerIdentity', 'AssumeRoleWithWebIdentity'}),
}
FOUND, ABSENT, DENIED = 'FOUND', 'ABSENT_CONFIRMED', 'ACCESS_DENIED'
INCOMPLETE, UNKNOWN = 'INCOMPLETE', 'INDETERMINATE'
SHA = re.compile(r'[0-9a-f]{40}')
HEX = re.compile(r'[0-9a-f]{64}')
PLATFORMS = frozenset({'linux/amd64', 'linux/arm64'})  # current Factory OCI contract


class IncompleteRead(Indeterminate):
    """A response/page is missing or cannot complete the requested reading."""


class GitHubReadError(Exception):
    def __init__(self, status):
        self.status = status


def _hash(body):
    return hashlib.sha256(body).hexdigest()


def _now():
    return datetime.now(timezone.utc).isoformat()


def _interval(start, end):
    try:
        a, b = datetime.fromisoformat(start), datetime.fromisoformat(end)
        return a.utcoffset() is not None and b.utcoffset() is not None and a <= b
    except (ValueError, TypeError):
        return False


class Trace:
    """Small per-call journal; values/exceptions never get copied to the report."""

    def __init__(self, request, region, clock=_now):
        self.request, self.region, self.clock = request, region, clock
        self.rows = []

    def call(self, service, operation, subject, function, *, absent=lambda value: False,
             raw=False, current_object=False):
        row = dict(sequence=len(self.rows) + 1, service=service, operation=operation,
                   subject=subject, source_run=str(self.request.release_id.build),
                   source_sha=self.request.source_sha, region=self.region,
                   account='[REDACTED]', started_at=self.clock(), result=UNKNOWN, raw=raw)
        self.rows.append(row)
        try:
            value = function()
            confirmed_absent = absent(value)
            if value is None and not confirmed_absent:
                raise IncompleteRead('missing response')
            row['result'] = ABSENT if confirmed_absent else FOUND
            if isinstance(value, bytes):
                row.update(sha256=_hash(value), bytes=len(value))
            return value
        except Exception as error:
            if isinstance(error, (AccessDenied, StorageError)) and (
                    isinstance(error, AccessDenied) or error.status == 403
                    or (service == 'ecr' and error.status == 401)):
                row['result'] = DENIED
            elif isinstance(error, (ResponseLost, IncompleteRead)):
                row['result'] = INCOMPLETE
            elif isinstance(error, GitHubReadError):
                row['result'] = DENIED if error.status in (401, 403) else UNKNOWN
            elif raw and current_object and service == 's3' and operation == 'GetObject' \
                    and isinstance(error, StorageError) and (error.status, error.code) == (404, 'NoSuchKey'):
                row['result'] = ABSENT  # only this exact current-object absence
            elif isinstance(error, RecordIntegrityError):
                row['reason'] = 'RECORD_INTEGRITY'
            # Never expose error text, which may contain destination or credentials.
            raise
        finally:
            row['completed_at'] = self.clock()
            if not _interval(row['started_at'], row['completed_at']):
                row.update(result=UNKNOWN, reason='INVALID_READING_INTERVAL')

    def read(self, service, operation, subject, function, **kwargs):
        try:
            return self.call(service, operation, subject, function, **kwargs)
        except Exception:
            return None


class ReadTransport:
    """Observation facade over the EXISTING S3/ECR drivers, not a storage backend."""

    METHODS = {'get': ('s3', 'GetObject'), 'get_version': ('s3', 'GetObject'),
               'list_versions': ('s3', 'ListObjectVersions'), 'get_manifest': ('ecr', 'BatchGetImage'),
               'describe_tag': ('ecr', 'DescribeImages')}

    def __init__(self, transport, trace):
        self.transport, self.trace = transport, trace
        self.region = getattr(transport, 'region', trace.region)

    def __getattr__(self, method):
        if method not in self.METHODS:
            raise RuntimeError('non-read transport method refused')
        service, operation = self.METHODS[method]

        def call(*args):
            subject = args[0] if service == 's3' else args[1]

            def invoke():
                value = getattr(self.transport, method)(*args)
                if method == 'list_versions':
                    if not isinstance(value, ListingPage) or type(value.is_truncated) is not bool \
                            or not isinstance(value.entries, tuple):
                        raise IncompleteRead('invalid page')
                    following = value.next_key_marker, value.next_version_id_marker
                    if value.is_truncated and not all(isinstance(v, str) and v for v in following):
                        raise IncompleteRead('missing continuation')
                    if not value.is_truncated and following != (None, None):
                        raise IncompleteRead('contradictory terminal')
                if method in ('get', 'get_version') and not isinstance(value, bytes):
                    raise IncompleteRead('missing object body')
                return value

            result = self.trace.call(service, operation, subject, invoke, raw=True, current_object=method == 'get',
                                     absent=lambda value: False)
            row = self.trace.rows[-1]
            if method == 'get_version':
                row['version_id_sha256'] = _hash(args[1].encode())
            if method == 'list_versions':
                row.update(is_truncated=result.is_truncated, entries=len(result.entries))
            return result
        return call


def _run_matches(run, producer, target, sha, workflow):
    repository = run.get('repository', {}) if isinstance(run, dict) else {}
    head = run.get('head_repository', {}) if isinstance(run, dict) else {}
    return (isinstance(run, dict) and isinstance(repository, dict)
            and isinstance(head, dict) and head.get('id') == producer.repository_id
            and type(run.get('id')) is int and run['id'] == target.run
            and type(run.get('run_attempt')) is int and run['run_attempt'] == target.attempt
            and run.get('head_sha') == sha and run.get('path') == workflow
            and run.get('event') == 'workflow_dispatch'
            and run.get('status') == 'completed' and run.get('conclusion') == 'success'
            and repository.get('full_name') == producer.repository
            and repository.get('id') == producer.repository_id
            and isinstance(repository.get('owner'), dict)
            and repository['owner'].get('id') == producer.owner_id)


def _child(transport, destination, artifact, digest):
    repository = destination.repository_of(artifact)
    fetch = transport.get_manifest(destination.registry_id, repository, digest, ACCEPTED_MEDIA_TYPES)
    images, failures = getattr(fetch, 'images', None), getattr(fetch, 'failures', None)
    if images == () and isinstance(failures, tuple) and len(failures) == 1 \
            and failures[0].digest == digest and failures[0].code == 'ImageNotFound':
        # The index already referenced this child: missing child is an integrity failure.
        raise RecordIntegrityError('referenced child missing')
    if not (isinstance(images, tuple) and len(images) == 1 and failures == ()):
        raise IncompleteRead('manifest answer incomplete')
    image = images[0]
    text = getattr(image, 'manifest', None)
    if not (image.registry_id == destination.registry_id and image.repository == repository
            and image.digest == digest and isinstance(text, str)
            and 'sha256:' + _hash(text.encode()) == digest):
        raise RecordIntegrityError('manifest identity or bytes differ')
    document = json.loads(text)
    if not (isinstance(document, dict) and document.get('schemaVersion') == 2
            and document.get('mediaType') in (
                'application/vnd.oci.image.manifest.v1+json',
                'application/vnd.docker.distribution.manifest.v2+json')
            and image.media_type == document['mediaType']
            and isinstance(document.get('config'), dict) and isinstance(document.get('layers'), list)):
        raise RecordIntegrityError('not a platform manifest')
    return digest


def collect(request, configuration, producer, *, identity, s3, ecr, github_get, clock=_now):
    """Injected existing transports let the exact collector run over project models offline."""
    trace = Trace(request, configuration.region, clock)
    report = dict(record='independent-read-dev', schema_version=1, environment='DEV',
                  collector=dict(run=request.collector_run, sha=request.collector_sha),
                  release_id=str(request.release_id), source_sha=request.source_sha,
                  operation=request.operation, operation_sha=request.operation_sha,
                  units=[str(unit) for unit in request.units],
                  started_at=clock(), reads=trace.rows, checks=[], members=[], complete=False,
                  temporal_consistency='SEQUENTIAL_NON_ATOMIC',
                  concurrency_scope='MANAGED_ACTIONS_JOBS_ONLY',
                  account='[REDACTED]', account_matches_expected=False, region=configuration.region,
                  iam_read_only=False, signature_verification_performed=False,
                  source_artifact_verification_performed=False,
                  destination=dict(account='[REDACTED]', records_bucket='[REDACTED]',
                                   region=configuration.region,
                                   binding='STS_CALLER_EXPECTED_BUCKET_OWNER_ECR_REGISTRY_AND_REGIONAL_ENDPOINTS'))

    def check(name, matches):
        report['checks'].append(dict(check=name, matches=bool(matches)))
        return bool(matches)

    def finish():
        report['completed_at'] = clock()
        check('collection_interval', _interval(report['started_at'], report['completed_at']))
        report['complete'] = (bool(trace.rows) and all(row['result'] == FOUND for row in trace.rows)
                              and bool(report['checks']) and all(row['matches'] for row in report['checks']))
        report['exit_code'] = 0 if report['complete'] else 1
        return report

    answer = trace.read('sts', 'GetCallerIdentity', 'DEV caller', identity, raw=True)
    judged = judge_identity(answer, configuration)
    report['account_matches_expected'] = judged.result is PreflightResult.MATCH
    if not check('caller_matches_configured_account_and_role', report['account_matches_expected']):
        if trace.rows[-1]['result'] == FOUND:
            trace.rows[-1].update(result=UNKNOWN, reason='DESTINATION_MISMATCH')
        return finish()  # no S3/ECR after a mismatch, denial or unanswered identity read

    targets = [('source', request.release_id.build, request.source_sha,
                '.github/workflows/build-scan-publish-dev.yml')]
    if request.operation:
        targets.append(('operation', OperationId.parse(request.operation).run, request.operation_sha,
                        '.github/workflows/promote-dev.yml'))
    for label, target, sha, workflow in targets:
        path = f'/repos/{producer.repository}/actions/runs/{target.run}/attempts/{target.attempt}'
        position = len(trace.rows)
        value = trace.read('github', 'GET', label + ':' + str(target), lambda p=path: github_get(p), raw=True)
        observed_sha = value.get('head_sha') if isinstance(value, dict) else None
        trace.rows[position].update(queried_run=str(target), expected_sha=sha,
                                    observed_sha=observed_sha if isinstance(observed_sha, str)
                                    and SHA.fullmatch(observed_sha) else None)
        check(label + '_github_origin_sha_attempt_workflow', _run_matches(value, producer, target, sha, workflow))

    observed_s3, observed_ecr = ReadTransport(s3, trace), ReadTransport(ecr, trace)
    releases = S3ReleaseRecords(observed_s3, Environment.DEV)
    ref = ReleaseRef(producer, request.release_id)
    record = trace.read('s3', 'release_record', str(request.release_id), lambda: releases.release_record(ref),
                        absent=lambda value: value is None)
    if record is None:
        return finish()  # no invented member digests without the release
    release = record.release
    check('release_source_sha', release.source_sha == request.source_sha)
    check('release_exact_catalog_units', release.units == request.units)
    check('release_source_run_attempt', record.provenance['source_run'] == str(request.release_id.build.run)
          and record.provenance['source_attempt'] == str(request.release_id.build.attempt))
    # Only selected catalog members are queried, even if the persisted record is another selection.
    artifacts = tuple(member for unit in request.units for member in unit.unit.members)
    images = {image.artifact: image for image in release.images}
    destination = RegistryDestination(Environment.DEV, configuration.account, configuration.region,
                                      tuple((a, configuration.registry.repository_prefix + a) for a in artifacts),
                                      observed_ecr)
    index_reader = EcrIndexReader((destination,))
    registry = EcrImageRegistry((destination,))
    for artifact in artifacts:
        item = dict(member=artifact, repository=destination.repository_of(artifact), platforms={})
        report['members'].append(item)
        image = images.get(artifact)
        if not check('member_present:' + artifact, image is not None):
            continue
        item['digest'] = image.digest
        platforms = trace.read('ecr', 'index_by_digest', artifact,
                               lambda a=artifact, d=image.digest: index_reader.manifest_digests(Environment.DEV, a, d),
                               absent=lambda value: value == {})
        item['platforms'] = platforms or {}
        check('platforms:' + artifact, isinstance(platforms, dict) and set(platforms) == PLATFORMS)
        for platform, digest in (platforms or {}).items():
            trace.read('ecr', 'platform_manifest', artifact + ':' + platform,
                       lambda a=artifact, d=digest: _child(observed_ecr, destination, a, d))

    if request.operation:
        approval = trace.read('s3', 'approval_record', str(request.release_id),
                              lambda: releases.approval_record(ref, Environment.DEV), absent=lambda value: value is None)
        check('approval_binds_release', approval is not None and approval.approval.release == ref)
        receipts, states = S3TerminalReceipts(observed_s3), S3UnitStates(observed_s3)
        operation = OperationId.parse(request.operation)
        for unit in request.units:
            receipt = trace.read('s3', 'receipt', str(unit), lambda u=unit: receipts.read(Environment.DEV, u, operation),
                                 absent=lambda value: value is None)
            digests = tuple((a, images[a].digest) for a in unit.unit.members if a in images)
            check('receipt_links:' + str(unit), receipt is not None and receipt.unit == unit
                  and receipt.op_id == operation and receipt.environment is Environment.DEV
                  and receipt.release == ref and receipt.status is TerminalStatus.PROMOTED
                  and receipt.digests == digests and receipt.failed_phase is None)
            events = trace.read('s3', 'events', str(unit),
                                lambda u=unit: receipts.evidence(Environment.DEV, u, operation),
                                absent=lambda value: value == ())
            terminal = tuple(e for e in events if e.kind is not EvidenceKind.STARTED) if events is not None else ()
            check('derived_completed_event:' + str(unit), receipt is not None and events is not None
                  and receipt.evidence is EvidenceKind.COMPLETED and all(e.agrees_with(receipt) for e in events)
                  and terminal == (DerivedEvidence(
                      EvidenceKind.COMPLETED, unit, operation, Environment.DEV, ref, receipt.completed_at),))
            for artifact, digest in digests:
                state = trace.read('s3', 'state', artifact, lambda a=artifact: states.read(Environment.DEV, a),
                                   absent=lambda value: value is None)
                check('state_links:' + artifact, state is not None and state.current == ref
                      and state.digest == digest and state.hold is None
                      and (state.watermark is None or state.watermark.release == ref))
                stable = trace.read('ecr', 'stable', artifact, lambda a=artifact: registry.read_stable(Environment.DEV, a),
                                    absent=lambda value: value.digest is None)
                check('stable_links:' + artifact, stable is not None and stable.digest == digest)
    return finish()


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        return None


def github_reader(token):
    """One GET of an exact attempt, bounded response, no redirect/retry or exception text."""
    opener = build_opener(_NoRedirect())

    def get(path):
        if not re.fullmatch(r'/repos/' + re.escape(REPOSITORY) + r'/actions/runs/[1-9][0-9]*/attempts/[1-9][0-9]*', path):
            raise ValueError('non-read GitHub endpoint refused')
        request = Request('https://api.github.com' + path, method='GET', headers={
            'Authorization': 'Bearer ' + token, 'Accept': 'application/vnd.github+json',
            'X-GitHub-Api-Version': '2022-11-28', 'User-Agent': 'factory-independent-read-dev'})
        try:
            with opener.open(request, timeout=30) as response:
                body = response.read(2_000_001)
                if response.status != 200 or response.headers.get('Link') or len(body) > 2_000_000:
                    raise IncompleteRead('incomplete attempt response')
                length = response.headers.get('Content-Length')
                if length is not None and (not length.isdigit() or int(length) != len(body)):
                    raise IncompleteRead('incomplete response bytes')
                try:
                    document = json.loads(body)
                except (ValueError, UnicodeError):
                    raise IncompleteRead('unreadable response') from None
                if not isinstance(document, dict):
                    raise IncompleteRead('missing run')
                return document
        except HTTPError as error:
            raise GitHubReadError(error.code) from None
        except (OSError, URLError, HTTPIncompleteRead):
            raise IncompleteRead('GitHub response unavailable or incomplete') from None
    return get


def _guard():
    spec = importlib.util.spec_from_file_location('independent_read_guard', Path(__file__).with_name('health_collect_guard.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.install(READ_OPERATIONS)


def arguments(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('config', 'config-sha256', 'window', 'release', 'source-sha', 'units',
                 'collector-run', 'collector-sha', 'out'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--operation', default='')
    parser.add_argument('--operation-sha', default='')
    args = parser.parse_args(argv)
    args.release_id = ReleaseId.parse(args.release)
    if not (SHA.fullmatch(args.source_sha) and SHA.fullmatch(args.collector_sha)
            and HEX.fullmatch(args.config_sha256) and re.fullmatch(r'r[1-9][0-9]*-a[1-9][0-9]*', args.collector_run)):
        raise ValueError('invalid identity')
    units = [UnitId.parse(name) for name in args.units.split()]
    if not units or len(set(units)) != len(units):
        raise ValueError('nonempty distinct catalog units required')
    args.units = tuple(sorted(units, key=lambda unit: unit.position))
    if args.operation:
        if OperationId.parse(args.operation).action.value != 'promote' or not SHA.fullmatch(args.operation_sha):
            raise ValueError('only a DEV promote operation with its own SHA is supported')
    elif args.operation_sha:
        raise ValueError('operation SHA requires operation')
    return args


def main(argv):
    try:
        args = arguments(argv)
        configuration, digest = load_configuration(args.config)
        dev = next(item for item in configuration.environments if item.environment is Environment.DEV)
        if digest != args.config_sha256 or dev.authorized_window != args.window or dev.records.base_prefix != '' \
                or dev.region != 'us-east-1' or dev.registry.repository_prefix != 'image-base-':
            raise ValueError('configuration does not match the DEV window/destination')
        from distroless_factory.adapters.file_policies import FilePolicies
        from distroless_factory.drivers.policy_files import PolicyDirectory
        policies = FilePolicies(PolicyDirectory(Path(args.config).parent / dev.policies_dir))
        producers = [p for p in policies.accepted_producers() if p.repository == REPOSITORY]
        if len(producers) != 1 or not os.environ.get('GITHUB_TOKEN'):
            raise ValueError('one accepted producer and GitHub read credential required')
        guard = _guard()  # before driver imports, sessions, credential refresh and clients
        from distroless_factory.drivers import ecr, s3, sts
        session = sts.open_session(dev.profile, dev.region)
        storage = s3.S3Transport(s3.new_s3_client(session, dev.region), bucket=dev.records.bucket,
                                 expected_owner=dev.account, region=dev.region)
        registry = ecr.Boto3EcrTransport(ecr.new_ecr_client(session, dev.region), region=dev.region)
        report = collect(args, dev, producers[0], identity=lambda: sts.caller_identity(session, dev.region),
                         s3=storage, ecr=registry, github_get=github_reader(os.environ['GITHUB_TOKEN']))
        report['guard'] = dict(allowed={service: sorted(names) for service, names in READ_OPERATIONS.items()},
                               seen=guard.seen, refused=guard.refused)
        report['config_sha256'] = digest
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(report, sort_keys=True, indent=2) + '\n', encoding='utf-8')
        print(json.dumps(dict(complete=report['complete'], reads=len(report['reads']), exit_code=report['exit_code'])))
        return report['exit_code']
    except (Exception, SystemExit):
        print('independent DEV reading refused: invalid invocation/configuration or unavailable collector', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main(sys.argv[1:]))
