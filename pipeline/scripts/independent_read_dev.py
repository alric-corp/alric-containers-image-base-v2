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
--observe-promotion seleciona o registro distinto independent-promotion-observation-dev:
relatórios F-3 do artifact GitHub por id/hash, outcomes, efeitos/recibos/holds e stable.
Nesse modo 0 significa coleta completa/coerente, inclusive de PARTIAL/FAILED;
promotion.successful descreve a execução relatada, não o êxito desta coleta.
Os manifests/plataformas usam a mesma leitura por digest do modo de release.
DEV/promote apenas; HOM/recovery e verificação criptográfica ficam fora do escopo.
Saída 0: todos os objetos exigidos lidos e vínculos conferidos; 1: evidência faltante,
incompleta, negada ou contraditória; 2: invocação/configuração recusada. Não promove.
"""
import argparse
from datetime import datetime, timezone
from http.client import IncompleteRead as HTTPIncompleteRead
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import sys
import zipfile
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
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
from distroless_factory.adapters.receipt_codec import decode_receipt, encode_receipt
from distroless_factory.adapters.state_codec import decode_state, encode_state
from distroless_factory.adapters.json_records import _unique_object, _reject_constant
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


def _run_matches(run, producer, target, sha, workflow, conclusions=('success',)):
    repository = run.get('repository', {}) if isinstance(run, dict) else {}
    head = run.get('head_repository', {}) if isinstance(run, dict) else {}
    return (isinstance(run, dict) and isinstance(repository, dict)
            and isinstance(head, dict) and head.get('id') == producer.repository_id
            and type(run.get('id')) is int and run['id'] == target.run
            and type(run.get('run_attempt')) is int and run['run_attempt'] == target.attempt
            and run.get('head_sha') == sha and run.get('path') == workflow
            and run.get('event') == 'workflow_dispatch'
            and run.get('status') == 'completed' and run.get('conclusion') in conclusions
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


def collect(request, configuration, producer, *, identity, s3, ecr, github_get, clock=_now,
            promotion_source=None):
    """Injected existing transports let the exact collector run over project models offline."""
    trace = Trace(request, configuration.region, clock)
    observing = promotion_source is not None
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
    if observing:
        # A different record kind prevents an old consumer from interpreting a complete
        # observation of FAILED/PARTIAL as the approved mode's successful promotion.
        report.update(record='independent-promotion-observation-dev',
                      promotion=dict(units=[],successful=None,attestation_result=None,basis='EXECUTION_REPORT'),
                      collection=dict(complete=False,coherent=None),
                      manifest_verification_performed=False)

    contradictions = []

    def check(name, matches, *, evidence=False):
        matches = bool(matches)
        report['checks'].append(dict(check=name, matches=matches))
        # A failed comparison needs sufficient observations to prove a conflict.
        # Missing input can also make a check false; that alone proves nothing.
        if observing and evidence and not matches:
            contradictions.append(name)
        return matches

    def finish():
        report['completed_at'] = clock()
        check('collection_interval', _interval(report['started_at'], report['completed_at']), evidence=True)
        concluded = bool(trace.rows) and all(row['result'] == FOUND or
                     (row['result'] == ABSENT and row.get('expected_absence')) for row in trace.rows)
        coherent = bool(report['checks']) and all(row['matches'] for row in report['checks'])
        report['complete'] = concluded and coherent
        if observing:
            contradicted=bool(contradictions) or any(row.get('reason')=='RECORD_INTEGRITY' for row in trace.rows)
            report['collection'] = dict(complete=concluded,coherent=False if contradicted else coherent if concluded else None)
        report['exit_code'] = 0 if report['complete'] else 1
        return report

    answer = trace.read('sts', 'GetCallerIdentity', 'DEV caller', identity, raw=True)
    judged = judge_identity(answer, configuration)
    report['account_matches_expected'] = judged.result is PreflightResult.MATCH
    if not check('caller_matches_configured_account_and_role', report['account_matches_expected'],
                 evidence=judged.result is PreflightResult.MISMATCH):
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
        conclusions = ('success','failure') if observing and label == 'operation' else ('success',)
        check(label + '_github_origin_sha_attempt_workflow', _run_matches(value, producer, target, sha, workflow, conclusions),
              evidence=value is not None)
        if observing and label == 'operation':
            report['promotion']['run_conclusion'] = value.get('conclusion') if isinstance(value,dict) else None
            check('operation_develop_origin',isinstance(value,dict) and value.get('head_branch')=='develop',
                  evidence=value is not None)

    observed_s3, observed_ecr = ReadTransport(s3, trace), ReadTransport(ecr, trace)
    releases = S3ReleaseRecords(observed_s3, Environment.DEV)
    ref = ReleaseRef(producer, request.release_id)
    record = trace.read('s3', 'release_record', str(request.release_id), lambda: releases.release_record(ref),
                        absent=lambda value: value is None)
    if record is None:
        return finish()  # no invented member digests without the release
    release = record.release
    check('release_source_sha', release.source_sha == request.source_sha, evidence=True)
    check('release_exact_catalog_units', release.units == request.units, evidence=True)
    check('release_source_run_attempt', record.provenance['source_run'] == str(request.release_id.build.run)
          and record.provenance['source_attempt'] == str(request.release_id.build.attempt), evidence=True)
    source_units = {}
    if observing:
        blobs = trace.read('github','promotion_reports',request.operation,
                           lambda: promotion_source(trace))
        source = trace.read('artifact','decode_promotion_reports',request.operation,
                           lambda: promotion_documents(blobs,request,release)) if blobs is not None else None
        check('positive_execution_evidence',source is not None)
        if source is not None:
            source_units = {u['unit']:u for u in source['units']}
            report['promotion'].update(attestation_result=source['attestation_result'],
                                       report_sha256=source['report_sha256'],
                                       successful=source['successful'])
            check('closing_evidence',source['closing_coherent'],evidence=True)
            conclusion = 'success' if source['attestation_result']=='PROMOTED' else 'failure'
            check('job_conclusion_matches_attestation',report['promotion'].get('run_conclusion') == conclusion,
                  evidence=report['promotion'].get('run_conclusion') in ('success','failure'))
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
        if not check('member_present:' + artifact, image is not None, evidence=True):
            continue
        item['digest'] = image.digest
        if observing:
            report['manifest_verification_performed'] = True
        platforms = trace.read('ecr', 'index_by_digest', artifact,
                               lambda a=artifact, d=image.digest: index_reader.manifest_digests(Environment.DEV, a, d),
                               absent=lambda value: value == {})
        item['platforms'] = platforms or {}
        check('platforms:' + artifact, isinstance(platforms, dict) and set(platforms) == PLATFORMS,
              evidence=platforms is not None)
        for platform, digest in (platforms or {}).items():
            trace.read('ecr', 'platform_manifest', artifact + ':' + platform,
                       lambda a=artifact, d=digest: _child(observed_ecr, destination, a, d))

    if request.operation:
        approval = trace.read('s3', 'approval_record', str(request.release_id),
                              lambda: releases.approval_record(ref, Environment.DEV), absent=lambda value: value is None)
        check('approval_binds_release', approval is not None and approval.approval.release == ref,
              evidence=approval is not None)
        receipts, states = S3TerminalReceipts(observed_s3), S3UnitStates(observed_s3)
        operation = OperationId.parse(request.operation)
        for unit in request.units:
            if observing:
                _observe_unit(unit,request,release,source_units.get(str(unit)),receipts,states,registry,trace,report,check)
                continue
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


def _json(body):
    if not isinstance(body,bytes) or len(body)>2_000_000:
        raise IncompleteRead('missing or oversized report')
    value=json.loads(body.decode('utf-8'),object_pairs_hook=_unique_object,parse_constant=_reject_constant)
    if not isinstance(value,dict):raise IncompleteRead('report is not an object')
    return value


def _require(value):
    if not value:raise RecordIntegrityError('promotion evidence identity or shape differs')


def _ref_value(ref):
    return dict(producer=dict(repository=ref.producer.repository,repository_id=ref.producer.repository_id,
                              owner_id=ref.producer.owner_id),release_id=str(ref.release_id))


def _state_value(value):
    return decode_state(json.dumps(dict(record='artifact-state',schema_version=1,**value),
                                  sort_keys=True,separators=(',',':'),ensure_ascii=False).encode())


def _receipt_value(value):
    payload={k:v for k,v in value.items() if k!='record_sha256'}
    result=decode_receipt(json.dumps(dict(record='terminal-receipt',schema_version=1,**payload),
                         sort_keys=True,separators=(',',':'),ensure_ascii=False).encode())
    _require(_hash(encode_receipt(result))==value.get('record_sha256'))
    return result


def promotion_documents(blobs,request,release):
    """Bind the existing F-3 wire documents; never derive refusal from storage absence.

    The production provider authenticates the archive by the GitHub artifact id,
    workflow/run/SHA and archive digest. In-process providers are test injection.
    Raw reports stay in memory; only hashes and closed facts reach the output.
    This is a reader, not the attestation generator or a health/promotion engine.
    """
    p,c,a=(_json(blobs[name]) for name in ('3-promote.json','4-close.json','attestation.json'))
    op=OperationId.parse(request.operation);ref=_ref_value(release.ref)
    identity=a.get('identity',{})
    _require(a.get('record')=='operation-attestation' and a.get('environment')=='DEV'
             and type(a.get('schema_version')) is int and a['schema_version'] in (1,2) and a.get('result') in ('PROMOTED','PARTIAL','BLOCKED')
             and identity.get('run_id')==str(op.run.run) and identity.get('run_attempt')==str(op.run.attempt)
             and identity.get('sha')==request.operation_sha and identity.get('repository')==REPOSITORY
             and identity.get('ref')=='refs/heads/develop' and identity.get('workflow')=='.github/workflows/promote-dev.yml'
             and a.get('operation',{}).get('release') in (str(release.ref.release_id),str(release.ref)))
    steps=a.get('steps');_require(isinstance(steps,list))
    for label,doc in (('3-promote',p),('4-close',c)):
        matches=[s for s in steps if isinstance(s,dict) and s.get('step')==label]
        _require(len(matches)==1 and matches[0].get('report_sha256')==_hash(blobs[label+'.json']))
        _require(doc.get('record')=='operation-report' and type(doc.get('schema_version')) is int and doc['schema_version'] in (1,2,3)
                 and doc.get('environment')=='DEV' and doc.get('op_id')==request.operation
                 and doc.get('provenance',{}).get('executor',{}).get('revision')==request.operation_sha)
        _require(type(doc.get('exit_code')) is int and matches[0].get('exit_code')==doc['exit_code']
                 and type(matches[0].get('report_check')) is int and matches[0]['report_check']==0
                 and 'error' in doc and doc['error'] is None)
    execution=p.get('execution');plan=p.get('plan')
    _require(p.get('command')=='promote' and isinstance(plan,dict) and plan.get('status')=='EXECUTABLE'
             and plan.get('release',{}).get('ref')==ref and plan['release'].get('source_sha')==release.source_sha
             and isinstance(execution,dict) and execution.get('attempt')=='CONCLUDED' and execution.get('cause') is None)
    _require(plan['release'].get('images')==[dict(artifact=i.artifact,digest=i.digest,build_tag=str(i.build_tag)) for i in release.images])
    units=execution.get('units');_require(isinstance(units,list) and [u.get('unit') for u in units]==[str(u) for u in request.units])
    promoted=[];parsed=[]
    observations=execution.get('replan',{}).get('observations',[])
    _require(isinstance(observations,list))
    for entry,unit in zip(units,request.units):
        outcome=entry.get('outcome');_require(outcome in ('PROMOTED','REFUSED','FAILED'))
        reasons=entry.get('reasons');_require(isinstance(reasons,list) and all(isinstance(r,str) for r in reasons))
        _require(entry.get('effects') in ('NONE','CONFIRMED','UNCONFIRMED') and isinstance(entry.get('confirmed'),list)
                 and all(isinstance(v,str) for v in entry['confirmed'])
                 and isinstance(entry.get('unknown'),list) and not entry['unknown'])
        item=dict(unit=str(unit),outcome=outcome,effects=entry['effects'],
                  reason_sha256=[_hash(r.encode()) for r in reasons],
                  confirmed=entry['confirmed'],reported_receipt=None,expected_states={},before_stable={})
        if outcome!='PROMOTED':
            before=[v for v in observations if v.get('unit')==str(unit)]
            _require(len(before)==1 and before[0].get('environment')=='DEV')
            snapshots=before[0]['states'];stable=before[0]['stable']
            _require([s.get('artifact') for s in snapshots]==list(unit.unit.members)
                     and [s.get('artifact') for s in stable]==list(unit.unit.members)
                     and all(s.get('environment')=='DEV' and (s.get('digest') is None
                         or isinstance(s['digest'],str) and re.fullmatch(r'sha256:[0-9a-f]{64}',s['digest'])) for s in stable))
            item['before_stable']={s['artifact']:s['digest'] for s in stable}
        if outcome=='REFUSED':
            _require(entry.get('receipt') is None and entry['effects']=='NONE' and entry['confirmed']==[])
            item['expected_states']={s['artifact']:_state_value(s) for s in snapshots}
        else:
            receipt=_receipt_value(entry['receipt'])
            _require(receipt.op_id==op and receipt.unit==unit and receipt.release==release.ref
                     and receipt.environment is Environment.DEV and receipt.status.value==outcome)
            if outcome=='PROMOTED':
                _require(receipt.digests==tuple((artifact,release.image(artifact).digest) for artifact in unit.unit.members))
            item['reported_receipt']=receipt
            snapshots=entry.get('holds');_require(isinstance(snapshots,list)
                and ((outcome=='PROMOTED' and not snapshots)
                     or [s.get('artifact') for s in snapshots]==list(unit.unit.members)))
            item['expected_states']={s['artifact']:_state_value(s) for s in snapshots}
        if outcome=='PROMOTED':promoted.append(str(unit))
        parsed.append(item)
    _require(execution.get('promoted')==promoted and p['exit_code']==(0 if len(promoted)==len(units) else 1))
    mixed=bool(promoted) and len(promoted)<len(units)
    projected=[{k:u[k] for k in ('unit','outcome','reasons')} for u in units]
    _require((a['schema_version']==2 and a['result']=='PARTIAL' and a.get('units')==projected and mixed)
             or (a['schema_version']==1 and 'units' not in a and a['result'] in ('PROMOTED','BLOCKED')))
    failed={u['unit'] for u in units if u['outcome']=='FAILED'}
    close=c.get('reconciliation',{});operations=close.get('operations')
    coherent=c.get('command')=='reconcile' and close.get('mode')=='inspect' and isinstance(operations,list)
    if coherent and all(isinstance(o,dict) and isinstance(o.get('units'),list)
                        and all(isinstance(u,dict) for u in o['units']) for o in operations):
        own=[o for o in operations if isinstance(o,dict) and o.get('op_id')==request.operation]
        coherent=len(own)<=1 and all(isinstance(o,dict) and isinstance(o.get('units'),list) for o in operations)
        actual_failed={(o.get('op_id'),u.get('unit')) for o in operations for u in o.get('units',[]) if u.get('classification')=='FAILED'}
        coherent=coherent and actual_failed=={(request.operation,u) for u in failed} and c['exit_code']==(1 if failed else 0)
        if own:
            entries=own[0]['units'];byunit={u.get('unit'):u.get('classification') for u in entries}
            coherent=coherent and own[0].get('release')==ref and len(byunit)==len(entries)
            coherent=coherent and all(byunit.get(u)=='COMPLETE' for u in promoted)
        elif failed:coherent=False
    else:coherent=False
    expected_result='PROMOTED' if len(promoted)==len(units) else 'PARTIAL' if mixed else 'BLOCKED'
    # With no promoted unit the F-3 business verdict is BLOCKED even when its
    # concluded refusal/failure and closing were fully observed. Do not turn
    # that business policy into a failed reading. A mixed BLOCKED is different.
    coherent=coherent and a['result']==expected_result and (expected_result=='BLOCKED' or a.get('problems')==[])
    return dict(units=parsed,attestation_result=a['result'],report_sha256=_hash(blobs['3-promote.json']),
                closing_coherent=bool(coherent),successful=len(promoted)==len(units))


def _observe_unit(unit,request,release,source,receipts,states,registry,trace,report,check):
    """Outcome-specific required objects; source receipt absence never establishes REFUSED."""
    op=OperationId.parse(request.operation);outcome=source['outcome'] if source else None
    item=dict(unit=str(unit),outcome=outcome,receipt_status=None,members=[])
    report['promotion']['units'].append(item)
    if source:
        item.update(effects=source['effects'],reason_sha256=source['reason_sha256'])

    def read(service,operation,subject,call,absent,allowed=False):
        start=len(trace.rows);value=trace.read(service,operation,subject,call,absent=absent)
        semantic=trace.rows[start]
        if semantic['result']==ABSENT and allowed:
            for row in trace.rows[start:]:
                if row['result']==ABSENT:row['expected_absence']=True
                # EcrImageRegistry concludes tag absence only on its exact service/code pair.
                elif row['result']==UNKNOWN and row['operation']=='DescribeImages' and not row.get('reason'):
                    row.update(transport_result=UNKNOWN,result=ABSENT,expected_absence=True,
                               classification_basis='ECR_PORT_CONFIRMED_TAG_ABSENCE')
        return value

    receipt=read('s3','receipt',str(unit),lambda:receipts.read(Environment.DEV,unit,op),
                 lambda v:v is None,outcome=='REFUSED')
    item['receipt_status']=receipt.status.value if receipt else None
    item['receipt_sha256']=_hash(encode_receipt(receipt)) if receipt else None
    if source:check('receipt_links:'+str(unit),receipt==source['reported_receipt'],evidence=receipt is not None)
    events=read('s3','events',str(unit),lambda:receipts.evidence(Environment.DEV,unit,op),
                lambda v:v==(),outcome in ('FAILED','REFUSED'))
    if source and events is not None:
        # The bound execution already supplies a positive receipt to compare.
        # It does not replace the mandatory fresh S3 read or its completeness.
        reference=source['reported_receipt']
        if outcome=='REFUSED':valid=not events
        elif outcome=='FAILED':
            terminal=tuple(e for e in events if e.kind is not EvidenceKind.STARTED)
            valid=all(e.agrees_with(reference) for e in events) and terminal in ((),(DerivedEvidence(
                EvidenceKind.FAILED,unit,op,Environment.DEV,release.ref,reference.completed_at),))
        else:valid=tuple(e for e in events if e.kind is not EvidenceKind.STARTED)==(DerivedEvidence(
            EvidenceKind.COMPLETED,unit,op,Environment.DEV,release.ref,reference.completed_at),) and all(e.agrees_with(reference) for e in events)
        check('event_links:'+str(unit),valid,evidence=True)
    for artifact in unit.unit.members:
        expected=source['expected_states'].get(artifact) if source else None
        empty=outcome=='REFUSED' and expected is not None and expected.current is None and expected.hold is None and expected.watermark is None
        state=read('s3','state',artifact,lambda a=artifact:states.read(Environment.DEV,a),lambda v:v is None,empty)
        stable=read('ecr','stable',artifact,lambda a=artifact:registry.read_stable(Environment.DEV,a),lambda v:v.digest is None,
                    outcome in ('FAILED','REFUSED') and source['before_stable'].get(artifact) is None
                    and 'stable:'+artifact not in source['confirmed'])
        digest=stable.digest if stable else None
        member=dict(member=artifact,candidate_digest=release.image(artifact).digest,stable_digest=digest,
                    state_sha256=_hash(encode_state(state)) if state else None,hold=None)
        if state and state.hold:
            member['hold']=dict(cause=state.hold.cause.value,operation=str(state.hold.operation) if state.hold.operation else None,
                                pending=str(state.hold.pending.release_id) if state.hold.pending else None)
        item['members'].append(member)
        if not source:continue
        if outcome!='PROMOTED' or expected is not None:
            check('state_links:'+artifact,state==expected or (state is None and empty),evidence=state is not None)
        if outcome=='PROMOTED':
            check('stable_links:'+artifact,stable is not None and digest==release.image(artifact).digest,evidence=stable is not None)
            check('promoted_state:'+artifact,state is not None and state.current==release.ref
                  and state.digest==release.image(artifact).digest and state.hold is None
                  and (state.watermark is None or state.watermark.release==release.ref),evidence=state is not None)
        elif outcome=='REFUSED':check('stable_links:'+artifact,stable is not None and digest==source['before_stable'][artifact],
                                     evidence=stable is not None)
        else:
            check('failed_hold:'+artifact,state is not None and state.hold is not None
                  and state.hold.operation==op and state.hold.pending==release.ref,evidence=state is not None)
            check('failed_stable_link:'+artifact,stable is not None
                  and digest in (source['before_stable'][artifact],release.image(artifact).digest),evidence=stable is not None)
            if 'stable:'+artifact in source['confirmed']:
                check('confirmed_effect:'+artifact,stable is not None and digest==release.image(artifact).digest,evidence=stable is not None)


def github_promotion_source(token,request,producer):
    """Read the original report artifact by id and hash, not a caller's claimed outcome.

    Only GET: one complete bounded artifact listing, an archive redirect from the
    exact API endpoint and its HTTPS blob. No auth header reaches blob storage.
    Large/paginated inventories are explicitly INCOMPLETE, never absence. No ZIP
    path is extracted to disk. The legacy run-only reader remains unchanged.
    """
    op=OperationId.parse(request.operation)
    prefix='https://api.github.com/repos/'+REPOSITORY+'/actions/'
    opener=build_opener(_NoRedirect())
    maximum=16_000_000

    def get(url,limit,*,auth=True,redirect=False):
        headers={'User-Agent':'factory-independent-read-dev'}
        if auth:headers.update(Authorization='Bearer '+token,Accept='application/vnd.github+json',
                                **{'X-GitHub-Api-Version':'2022-11-28'})
        try:
            with opener.open(Request(url,method='GET',headers=headers),timeout=30) as response:
                body=response.read(limit+1)
                length=response.headers.get('Content-Length')
                if response.status!=200 or response.headers.get('Link') or len(body)>limit \
                        or (length is not None and (not length.isdigit() or int(length)!=len(body))):
                    raise IncompleteRead('incomplete bounded artifact response')
                return body
        except HTTPError as error:
            try:
                if redirect and error.code==302:
                    return error.headers.get('Location')
                raise GitHubReadError(error.code) from None
            finally:
                error.close()
        except (OSError,URLError,HTTPIncompleteRead):
            raise IncompleteRead('artifact response unavailable') from None

    def read(trace):
        listing=trace.call('github','GET_artifacts',str(op.run),lambda:_json(get(
            prefix+f'runs/{op.run.run}/artifacts?per_page=100',2_000_000)))
        entries=listing.get('artifacts');total=listing.get('total_count')
        if not isinstance(entries,list) or type(total) is not int or total!=len(entries) or total>100:
            raise IncompleteRead('artifact inventory incomplete')
        name=f'factory-v2-dev-promote-reports-{op.run}'
        candidates=[e for e in entries if isinstance(e,dict) and e.get('name')==name]
        if len(candidates)!=1:raise IncompleteRead('required artifact unavailable or ambiguous')
        entry=candidates[0];run=entry.get('workflow_run',{})
        if entry.get('expired') is True:raise IncompleteRead('required artifact expired')
        _require(type(entry.get('id')) is int and entry['id']>0 and entry.get('expired') is False
                 and isinstance(run,dict) and run.get('id')==op.run.run and run.get('head_sha')==request.operation_sha
                 and run.get('repository_id')==producer.repository_id and run.get('head_repository_id')==producer.repository_id
                 and type(entry.get('size_in_bytes')) is int and 0<entry['size_in_bytes']<=maximum
                 and isinstance(entry.get('digest'),str) and re.fullmatch(r'sha256:[0-9a-f]{64}',entry['digest']))
        location=trace.call('github','GET_archive_location',str(entry['id']),lambda:get(
            prefix+f'artifacts/{entry["id"]}/zip',maximum,redirect=True))
        parsed=urlsplit(location) if isinstance(location,str) else None
        _require(parsed is not None and parsed.scheme=='https' and parsed.hostname is not None
                 and parsed.hostname.endswith('.blob.core.windows.net') and parsed.port is None
                 and parsed.username is None and parsed.password is None and not parsed.fragment)
        # Signed URL is deliberately neither logged nor returned; no GitHub token on this GET.
        archive=trace.call('github','GET_archive_bytes',str(entry['id']),lambda:get(location,maximum,auth=False))
        _require(len(archive)==entry['size_in_bytes'] and 'sha256:'+_hash(archive)==entry['digest'])
        with zipfile.ZipFile(io.BytesIO(archive)) as z:
            names=z.namelist()
            _require(len(names)==len(set(names)) and all(not n.startswith('/') and '..' not in n.split('/') for n in names))
            required=('3-promote.json','4-close.json','attestation.json')
            if any(n not in names for n in required):raise IncompleteRead('required report missing')
            for name in required:
                if z.getinfo(name).file_size>2_000_000:raise IncompleteRead('report too large')
            return {name:z.read(name) for name in required}
    return read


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
    parser.add_argument('--observe-promotion',action='store_true',
                        help='additional operation-effects record: business outcomes and observation quality are separate; reads the F-3 Actions report artifact')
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
    if args.observe_promotion and not args.operation:
        raise ValueError('promotion observation requires operation and its SHA')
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
        extra = dict(promotion_source=github_promotion_source(os.environ['GITHUB_TOKEN'],args,producers[0])) if args.observe_promotion else {}
        report = collect(args, dev, producers[0], identity=lambda: sts.caller_identity(session, dev.region),
                         s3=storage, ecr=registry, github_get=github_reader(os.environ['GITHUB_TOKEN']),**extra)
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
