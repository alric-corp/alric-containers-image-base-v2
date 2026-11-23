"""Corroborate each CL-12 policy issuer with the exact successful, protected approval run."""
from dataclasses import dataclass
from datetime import datetime
import hashlib
import io
import json
import re
import subprocess
import zipfile

from distroless_factory.adapters.receipt_codec import _instant
from distroless_factory.cli import _approval_evidence
from distroless_factory.lifecycle import approval_policy
from distroless_factory.lifecycle.hom_promotion import require
from distroless_factory.lifecycle.model import BlockReason, Environment, Gate, GateResult, GateStatus

MAX_ARCHIVE = 16 * 1024 * 1024
MAX_REPORT = 2 * 1024 * 1024


def _get(path):
    proc = subprocess.run(['gh', 'api', '--hostname', 'github.com', path], capture_output=True, timeout=60)
    require(proc.returncode == 0, 'GitHub approval evidence could not be read')
    return proc.stdout


@dataclass(frozen=True)
class ApprovalRun:
    run: str
    revision: str
    digest: str
    report: dict
    evidence: bytes
    started_at: str


def artifact_files(producer, workflow, prefix, attempt, members, get):
    root = f'repos/{producer.repository}/actions'
    ref = f'runs/{attempt.run}'
    metadata = get(f'{root}/{ref}/attempts/{attempt.attempt}')
    data = json.loads(metadata)
    path = f'.github/workflows/{workflow}.yml'
    require(data['id'] == attempt.run and data['run_attempt'] == attempt.attempt and data['path'] == path
            and data['event'] == 'workflow_dispatch' and data['head_branch'] == 'develop'
            and data['status'] == 'completed' and data['conclusion'] == 'success'
            and data['repository']['id'] == data['head_repository']['id'] == producer.repository_id
            and data['repository']['owner']['id'] == producer.owner_id
            and re.fullmatch('[0-9a-f]{40}', data['head_sha']), 'untrusted approval workflow attempt')
    name = f'factory-v2-{prefix}-reports-{attempt}'
    listing = json.loads(get(f'{root}/{ref}/artifacts?name={name}&per_page=2'))
    items = listing['artifacts']
    require(listing['total_count'] == len(items) == 1, 'missing or ambiguous approval artifact')
    item = items[0]
    run = item['workflow_run']
    require(item['name'] == name and item['expired'] is False and type(item['id']) is int
            and run['id'] == attempt.run and run['head_sha'] == data['head_sha']
            and run['head_repository_id'] == run['repository_id'] == producer.repository_id
            and 0 < item['size_in_bytes'] <= MAX_ARCHIVE, 'approval artifact identity differs')
    raw = get(f'{root}/artifacts/{item["id"]}/zip')
    require(len(raw) == item['size_in_bytes'] and 'sha256:' + hashlib.sha256(raw).hexdigest() == item['digest'],
            'approval archive digest differs')
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        files = {}
        for name in members:
            require(archive.namelist().count(name) == 1 and archive.getinfo(name).file_size <= MAX_REPORT,
                    'approval archive lacks a bounded, unique original report')
            files[name] = archive.read(name)
    return data, hashlib.sha256(metadata).hexdigest(), item['digest'], files


def fetch(producer, env, attempt, get=_get):
    label = env.value.lower()
    data, _, digest, files = artifact_files(producer, f'approve-policy-{label}', f'{label}-approve-policy',
                                            attempt, ('p2-approve.json', 'evidence.json'), get)
    return ApprovalRun(str(attempt), data['head_sha'], digest, json.loads(files['p2-approve.json']),
                       files['evidence.json'], data['run_started_at'])


def corroborate(proof, env, release, original_hash, record, *, dev_record=None, operation=None):
    report = proof.report
    policy = approval_policy.policy_for(env)
    hom = env is Environment.HOM
    require(policy is not None and report['record'] == 'approval-policy-report'
            and type(report['schema_version']) is int and report['schema_version'] == (2 if hom else 1)
            and report['command'] == 'approve-by-policy' and report['environment'] == env.value
            and report['op_id'] == 'op-promote-' + proof.run and report['exit_code'] == 0
            and report['decision'] == 'APPROVED' and report['refusals'] == [] and report['error'] is None
            and report['policy']['id'] == policy.policy_id
            and record.approver == f'policy:{policy.policy_id}@{proof.revision}'
            and report['provenance']['executor']['revision'] == proof.revision,
            'approval run did not prove a policy decision')
    bound = report['release']
    require(bound['release_id'] == str(release.ref.release_id) and bound['release_sha256'] == original_hash
            and bound['source_sha'] == release.source_sha and bound['units'] == [str(u) for u in release.units]
            and bound['digests'] == {i.artifact: i.digest for i in release.images}
            and datetime.fromisoformat(proof.started_at) == record.approval.approved_at
            and report['write']['read_back'] == {'approver': record.approver, 'approved_at': _instant(record.approval.approved_at)}
            and report['write']['outcome'] in ('CREATED', 'ALREADY_PRESENT'), 'approval does not bind release bytes')
    evidence, doc = _approval_evidence(proof.evidence, True) if hom else _approval_evidence(proof.evidence)
    require(hashlib.sha256(proof.evidence).hexdigest() == report['evidence']['sha256'],
            'approval evidence digest differs')
    results = tuple(GateResult(Gate(g['gate']), g['artifact'], g['digest'], GateStatus(g['status']), '')
                    for g in report['verifier'])
    build = release.ref.release_id.build
    extra = {}
    if hom:
        require(dev_record is not None and report['origin']['environment'] == 'DEV'
                and report['origin']['approval'] == {'approver': dev_record.approver,
                    'approved_at': _instant(dev_record.approval.approved_at)}
                and report['policy']['dev_policies'] == list(policy.dev_policies)
                and report['evidence']['dev_promotion'] == doc['dev_promotion']
                and evidence.dev_promotion.operation == operation, 'HOM approval binds another DEV promotion')
        extra['origin_approver'] = dev_record.approver
    decision = approval_policy.decide(env, release, str(build.run), str(build.attempt),
                                      (BlockReason.APPROVAL_MISSING,), results, evidence, **extra)
    require(decision.approved, 'approval coverage, consumer smoke or gate evidence does not match')


def collect_evidence(producer, approval, attempt, release, operation, get=_get):
    """Build CL-12 §3.2 schema 2 from the original DEV approval and protected independent reading."""
    from storage import canonical
    run, metadata_sha, archive_sha, files = artifact_files(
        producer, 'independent-read-dev', 'dev-independent-read', attempt, ('independent-read.json',), get)
    raw = files['independent-read.json']
    reading = json.loads(raw)
    require(reading['record'] == 'independent-promotion-observation-dev' and reading['schema_version'] == 1
            and reading['collector'] == {'run': str(attempt), 'sha': run['head_sha']}
            and reading['environment'] == 'DEV' and reading['release_id'] == str(release.ref.release_id)
            and reading['source_sha'] == release.source_sha and reading['operation'] == str(operation),
            'DEV independent reading names another collector, operation or release')
    checks = [item['matches'] for item in reading['checks'] if item['check'] == 'approval_binds_release']
    require(len(checks) == 1, 'missing or ambiguous approval binding in DEV reading')
    units = []
    for item in reading['promotion']['units']:
        members = {}
        for row in item['members']:
            name = row['member']
            require(name not in members, 'duplicate member in DEV reading')
            members[name] = {'candidate': row['candidate_digest'], 'stable': row['stable_digest'],
                             'hold': row['hold']['cause'] if row['hold'] is not None else None}
        units.append({'unit': item['unit'], 'outcome': item['outcome'], 'effects': item['effects'], 'members': members})
    _, document = _approval_evidence(approval.evidence)
    document['schema_version'] = 2
    document['dev_promotion'] = {'environment': reading['environment'], 'release': reading['release_id'],
        'source_sha': reading['source_sha'], 'operation': reading['operation'], 'approval_binds_release': checks[0],
        'reading': {'run': str(attempt.run), 'attempt': str(attempt.attempt), 'conclusion': run['conclusion'],
                    'exit_code': reading['exit_code'], 'complete': reading['collection']['complete'],
                    'coherent': reading['collection']['coherent']}, 'units': units}
    document['sources']['dev_approval_evidence_sha256'] = hashlib.sha256(approval.evidence).hexdigest()
    document['sources']['dev_approval_archive_digest'] = approval.digest
    document['sources']['dev_independent_read'] = {'run_sha256': metadata_sha, 'archive_digest': archive_sha,
                                                  'report_sha256': hashlib.sha256(raw).hexdigest()}
    return canonical(document)
