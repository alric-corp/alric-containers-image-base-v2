"""Corroborate each CL-12 policy issuer with the exact successful, protected approval run."""
from dataclasses import dataclass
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


def fetch(producer, env, attempt, get=_get):
    root = f'repos/{producer.repository}/actions'
    ref = f'runs/{attempt.run}'
    data = json.loads(get(f'{root}/{ref}/attempts/{attempt.attempt}'))
    path = f'.github/workflows/approve-policy-{env.value.lower()}.yml'
    require(data['id'] == attempt.run and data['run_attempt'] == attempt.attempt and data['path'] == path
            and data['event'] == 'workflow_dispatch' and data['head_branch'] == 'develop'
            and data['status'] == 'completed' and data['conclusion'] == 'success'
            and data['repository']['id'] == data['head_repository']['id'] == producer.repository_id
            and data['repository']['owner']['id'] == producer.owner_id
            and re.fullmatch('[0-9a-f]{40}', data['head_sha']), 'untrusted approval workflow attempt')
    name = f'factory-v2-{env.value.lower()}-approve-policy-reports-{attempt}'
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
        for name in ('p2-approve.json', 'evidence.json'):
            require(archive.namelist().count(name) == 1 and archive.getinfo(name).file_size <= MAX_REPORT,
                    'approval archive lacks a bounded, unique original report')
            files[name] = archive.read(name)
    return ApprovalRun(str(attempt), data['head_sha'], item['digest'], json.loads(files['p2-approve.json']),
                       files['evidence.json'])


def corroborate(proof, env, release, original_hash, record):
    report = proof.report
    policy = approval_policy.policy_for(env)
    require(policy is not None and report['record'] == 'approval-policy-report' and report['schema_version'] == 1
            and report['command'] == 'approve-by-policy' and report['environment'] == env.value
            and report['op_id'] == 'op-promote-' + proof.run and report['exit_code'] == 0
            and report['decision'] == 'APPROVED' and report['refusals'] == [] and report['error'] is None
            and report['policy']['id'] == policy.policy_id
            and report['provenance']['executor']['revision'] == proof.revision,
            'approval run did not prove a policy decision')
    bound = report['release']
    require(bound['release_id'] == str(release.ref.release_id) and bound['release_sha256'] == original_hash
            and bound['source_sha'] == release.source_sha and bound['units'] == [str(u) for u in release.units]
            and bound['digests'] == {i.artifact: i.digest for i in release.images}
            and report['write']['read_back'] == {'approver': record.approver, 'approved_at': _instant(record.approval.approved_at)}
            and report['write']['outcome'] in ('CREATED', 'ALREADY_PRESENT'), 'approval does not bind release bytes')
    evidence, _ = _approval_evidence(proof.evidence)
    require(hashlib.sha256(proof.evidence).hexdigest() == report['evidence']['sha256'],
            'approval evidence digest differs')
    results = tuple(GateResult(Gate(g['gate']), g['artifact'], g['digest'], GateStatus(g['status']), '')
                    for g in report['verifier'])
    build = release.ref.release_id.build
    # Both environments require at least the integrated DEV checks of identity, TRUST, SCAN,
    # route coverage and consumer smoke. The authenticated HOM issuer also executed Part B.
    baseline = approval_policy.decide(Environment.DEV, release, str(build.run), str(build.attempt),
                                      (BlockReason.APPROVAL_MISSING,), results, evidence)
    require(baseline.approved, 'approval coverage, consumer smoke or gate evidence does not match')
