"""Run KI-28 inside the protected HOM workflow with a reviewed execution window."""
import argparse
from dataclasses import replace
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'pipeline/hom'), str(ROOT / 'pipeline/scripts')]

from distroless_factory import composition
from distroless_factory.adapters.file_policies import FilePolicies
from distroless_factory.adapters.receipt_codec import encode_receipt
from distroless_factory.adapters.release_codec import decode_release
from distroless_factory.adapters.state_codec import decode_state
from distroless_factory.catalog.units import catalog_artifacts
from distroless_factory.drivers.clock import SystemClock
from distroless_factory.drivers.policy_files import PolicyDirectory
from distroless_factory.lifecycle.hom_promotion import PromotionHold, require
from distroless_factory.lifecycle.identity import OperationAction, OperationId, ReleaseId, ReleaseRef
from distroless_factory.lifecycle.model import Environment, Operation
from distroless_factory.lifecycle.rules import recovery_target, states_after_success

from approval_runs import _get
from retention import RetentionLedger
from runtime import Endpoint, recover, recovery_admission
from storage import canonical, foundation_preflight

HOM = Environment.HOM
WORKFLOW = '.github/workflows/recover-hom.yml'
REPO = 'alric-corp/alric-containers-image-base-v2'


def check_window(window, name, op, source, now, env):
    """The grant is inside the independently pinned inventory, never a dispatch input."""
    start = datetime.fromisoformat(window['starts_at'])
    end = datetime.fromisoformat(window['ends_at'])
    require(start.utcoffset() is not None and end.utcoffset() is not None and start <= now < end,
            'outside the recovery execution window')
    require(window['window'] == name and window['workflow'] == WORKFLOW
            and window['release'] == str(op.release.release_id) and window['source_op'] == str(source)
            and source.action is OperationAction.PROMOTE and op.action is OperationAction.RECOVER
            and len(op.units) == 1 and window['unit'] == str(op.units[0])
            and window['reason'] == op.reason and op.reason.strip()
            and window['executor'] == env['GITHUB_ACTOR'] == env['GITHUB_TRIGGERING_ACTOR'],
            'recovery scope differs from the reviewed window')
    resume = window.get('reconcile', {})
    same_run = str(op.op_id.run.run) == env['GITHUB_RUN_ID'] and op.op_id.run.attempt == 1
    require(same_run or resume.get('operation') == str(op.op_id), 'unbound recovery operation')
    return True


def writer_terminated(previous, window, operation, env, get=_get):
    # A completed Actions job alone cannot fence a delayed ECR request. Require
    # a reviewed administrative receipt for this particular writer and operation.
    proof = window.get('reconcile', {})
    if (proof.get('operation') != str(operation) or proof.get('execution') != str(previous)
            or proof.get('writer_quiescent') is not True
            or not re.fullmatch('[0-9a-f]{64}', proof.get('evidence_sha256', ''))):
        return False
    attempt = ReleaseId.parse(str(previous)).build
    run = json.loads(get(f'repos/{REPO}/actions/runs/{attempt.run}/attempts/{attempt.attempt}'))
    return (run['repository']['id'] == run['head_repository']['id'] == int(env['GITHUB_REPOSITORY_ID'])
            and run['id'] == attempt.run and run['run_attempt'] == attempt.attempt
            and run['path'] == WORKFLOW and run['head_branch'] == 'develop'
            and run['event'] == 'workflow_dispatch' and run['status'] == 'completed'
            and run['head_sha'] == proof['revision'])


def read_back(endpoint, operation, source, release, root, foundation):
    ledger = RetentionLedger(endpoint.transport)
    snapshot = ledger.load()
    op_id = operation.op_id
    require(str(op_id) in snapshot.recovered_ops and snapshot.recovering[str(op_id)] == str(source),
            'recovery completion absent from the destination journal')
    recovery_admission(snapshot, endpoint, release, source, root,
                       verify_marks=foundation.get('retention_profile') == 'D59-v1')
    endpoint.gates(release, root, op_id)
    intent = snapshot.intents[str(op_id)]
    require(intent['reason'] == operation.reason, 'post-recovery reason differs from the sealed intent')
    baseline = {artifact: decode_state(canonical(value)) for artifact, value in intent['baseline'].items()}
    require(baseline.keys() == {image.artifact for image in release.images},
            'recovery baseline differs from the release')
    hashes = {}
    for observed in endpoint.view.observe(release, HOM):
        receipt = endpoint.view.receipts.read(HOM, observed.unit, op_id)
        require(receipt and recovery_target(release, observed.unit, HOM, (receipt,), op_id=op_id),
                'recovery receipt differs from the release')
        events = endpoint.view.receipts.evidence(HOM, observed.unit, op_id)
        before = replace(observed, states=tuple(baseline[state.artifact] for state in observed.states))
        expected = states_after_success(operation, release, before, receipt=receipt, evidence=tuple(events))
        require(observed.states == expected, 'post-recovery state differs from the sealed baseline and receipt')
        hashes[str(receipt.unit)] = hashlib.sha256(encode_receipt(receipt)).hexdigest()
    return {'result': 'RECOVERED', 'release': str(release.ref.release_id), 'source_op': str(source),
            'operation': str(op_id), 'receipts': hashes,
            'images': {image.artifact: image.digest for image in release.images}}


def check_release_policy(release, policies):
    policy = policies.promotion(HOM)
    require(policy.enabled and set(release.units) <= set(policy.units),
            'release outside the active HOM policy')
    require(policies.quarantined().isdisjoint(image.digest for image in release.images),
            'HOM recovery release contains a quarantined digest')


def dispatch(args, env):
    from distroless_factory._build_info import REVISION
    require(env.get('GITHUB_ACTIONS') == 'true' and env.get('GITHUB_EVENT_NAME') == 'workflow_dispatch'
            and env.get('GITHUB_REPOSITORY') == REPO and env.get('GITHUB_REF') == 'refs/heads/develop'
            and env.get('GITHUB_REF_PROTECTED') == 'true'
            and env.get('GITHUB_WORKFLOW_REF') == f'{REPO}/{WORKFLOW}@refs/heads/develop'
            and re.fullmatch('[0-9a-f]{40}', REVISION) and REVISION == env['GITHUB_SHA'] == env['DISPATCH_SHA'],
            'protected recovery workflow and pinned wheel required')
    raw = args.foundation.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == (ROOT / 'pipeline/hom/foundation.sha256').read_text().strip(),
            'unratified foundation')
    foundation = json.loads(raw)
    window = foundation['recovery_execution']
    config, _ = composition.load_configuration(str(args.config))
    hom, = config.environments
    require(hom.environment is HOM and hom.clock == 'system' and not hom.records.base_prefix
            and hom.authorized_window == args.window == window['window']
            and (hom.account, hom.role_arn, hom.records.bucket) == tuple(env['FACTORY_V2_HOM_' + key]
                 for key in ('ACCOUNT', 'OPERATOR_ROLE_ARN', 'RECORDS_BUCKET')), 'HOM binding differs')
    policies = FilePolicies(PolicyDirectory(ROOT / 'policies'))
    producer, = [p for p in policies.accepted_producers() if p.repository == REPO
                 and str(p.owner_id) == env['GITHUB_REPOSITORY_OWNER_ID']
                 and str(p.repository_id) == env['GITHUB_REPOSITORY_ID']]
    ref = ReleaseRef(producer, ReleaseId.parse(args.release))
    source = OperationId.parse(args.source_op)
    reader = Endpoint(hom, tuple(catalog_artifacts()))
    clock = SystemClock()
    foundation_preflight(hom, foundation, reader.s3, reader.ecr, reader.artifacts, clock.now())
    original = reader.records.original(ref)
    require(original is not None, 'missing original HOM release')
    release = decode_release(original.body).release
    require(release.ref == ref, 'original release identity differs')
    check_release_policy(release, policies)
    op = Operation(OperationId.parse(args.operation), HOM, ref, release.units, args.reason)
    def authorized(operation, target):
        return target == release and check_window(window, args.window, operation, source, clock.now(), env)
    require(authorized(op, release), 'recovery execution is not authorized')
    with tempfile.TemporaryDirectory(dir=composition.VERIFIER_LAYOUT_DIRECTORY) as folder:
        root = Path(folder)
        if args.mode == 'recover':
            writer = Endpoint(hom, reader.artifacts, recovery_authorized=lambda: authorized(op, release))
            recover(writer=writer, reader=reader, operation=op, original_op=source,
                    release=release, clock=clock, foundation=foundation, root=root, authorize=authorized,
                    execution=f'r{env["GITHUB_RUN_ID"]}-a{env["GITHUB_RUN_ATTEMPT"]}',
                    terminated=lambda previous: writer_terminated(previous, window, op.op_id, env))
            return {'result': 'RECORDED', 'operation': str(op.op_id)}
        return read_back(reader, op, source, release, root, foundation)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=('recover', 'read-recovery'))
    for name in ('operation', 'source-op', 'reason', 'release', 'window'):
        parser.add_argument('--' + name, required=True)
    for name in ('config', 'foundation'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    try:
        report = dispatch(args, os.environ)
    except Exception as exc:
        detail = str(exc) if isinstance(exc, PromotionHold) else type(exc).__name__
        print(json.dumps({'result': 'HOLD', 'reason': detail}))
        return 2
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
