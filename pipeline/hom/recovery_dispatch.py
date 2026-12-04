"""Plan or run KI-28 inside the protected HOM workflow."""
import argparse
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
from distroless_factory.catalog.units import catalog_artifacts
from distroless_factory.drivers.clock import SystemClock
from distroless_factory.drivers.policy_files import PolicyDirectory
from distroless_factory.lifecycle.hom_promotion import PromotionHold, require
from distroless_factory.lifecycle.identity import OperationAction, OperationId, ReleaseId, ReleaseRef
from distroless_factory.lifecycle.model import Environment, Operation

from approval_runs import _get
from retention import R3_PROFILE, RetentionLedger
from runtime import Endpoint, confirmed_recovery, plan_recovery, recover, recovery_admission
from storage import Journal, canonical, foundation_preflight

HOM = Environment.HOM
WORKFLOW = '.github/workflows/recover-hom.yml'
REPO = 'alric-corp/alric-containers-image-base-v2'
PLAN_READS = {
    'sts': {'AssumeRoleWithWebIdentity', 'GetCallerIdentity'},
    's3': {'HeadBucket', 'GetBucketVersioning', 'GetBucketLifecycleConfiguration', 'GetObjectLockConfiguration',
           'GetBucketPolicy', 'GetBucketEncryption', 'GetObject', 'ListObjectVersions',
           'HeadObject'},  # the R3 diary, once matured, reads each version's head (#318)
    'ecr': {'DescribeRepositories', 'GetLifecyclePolicy', 'DescribeImages', 'BatchGetImage',
            'ListImageReferrers', 'GetDownloadUrlForLayer'},
}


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


def read_back(endpoint, operation, source, release, root, foundation, *, quarantined=frozenset()):
    ledger = RetentionLedger.for_endpoint(endpoint)
    snapshot = ledger.load_for(foundation)
    op_id = operation.op_id
    require(str(op_id) in snapshot.recovered_ops and snapshot.recovering[str(op_id)] == str(source),
            'recovery completion absent from the destination journal')
    recovery_admission(snapshot, endpoint, release, source, root,
                       verify_marks=foundation.get('retention_profile') in ('D59-v1', R3_PROFILE), quarantined=quarantined)
    endpoint.gates(release, root, op_id)
    receipts = confirmed_recovery(endpoint, operation, release, snapshot.intents[str(op_id)])
    hashes = {str(receipt.unit): hashlib.sha256(encode_receipt(receipt)).hexdigest() for receipt in receipts}
    return {'result': 'RECOVERED', 'release': str(release.ref.release_id), 'source_op': str(source),
            'operation': str(op_id), 'receipts': hashes,
            'images': {image.artifact: image.digest for image in release.images}}


def check_release_policy(release, policies):
    policy = policies.promotion(HOM)
    require(policy.enabled and set(release.units) <= set(policy.units),
            'release outside the active HOM policy')
    require(policies.quarantined().isdisjoint(image.digest for image in release.images),
            'HOM recovery release contains a quarantined digest')


def plan_read_back(reader, operation, source, release, root, foundation, policies):
    cfg = reader.config
    journal = Journal(reader.s3, reader.transport, bucket=cfg.records.bucket, account=cfg.account)
    ledger = RetentionLedger.for_endpoint(reader)     # the S3 client too: a matured R3 diary reads each version's head
    before = journal._lock()
    require(before[0] is None or before[0]['state'] == 'idle', 'HOM destination lock is held')
    snapshot = ledger.load_for(foundation)
    plan = plan_recovery(reader, snapshot, operation, release, source, root, foundation, policies)
    require(ledger.load_for(foundation).sequence == snapshot.sequence and journal._lock() == before,
            'HOM recovery ledger or lock changed during planning')
    return {'result': 'VALID', 'operation': str(operation.op_id), 'plan': plan,
            'plan_sha256': hashlib.sha256(canonical(plan)).hexdigest()}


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
    planning = args.mode == 'plan-recovery'
    window = None if planning else foundation['recovery_execution']
    expected_window = foundation['window'] if planning else window['window']
    config, _ = composition.load_configuration(str(args.config))
    hom, = config.environments
    require(hom.environment is HOM and hom.clock == 'system' and not hom.records.base_prefix
            and hom.authorized_window == args.window == expected_window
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
    if planning:
        require(env.get('GITHUB_RUN_ATTEMPT') == '1' and str(op.op_id.run.run) == env['GITHUB_RUN_ID']
                and op.op_id.run.attempt == 1, 'recovery plan requires the current first attempt')
        with tempfile.TemporaryDirectory(dir=composition.VERIFIER_LAYOUT_DIRECTORY) as folder:
            return plan_read_back(reader, op, source, release, Path(folder), foundation, policies)

    def authorized(operation, target):
        return target == release and check_window(window, args.window, operation, source, clock.now(), env)

    require(authorized(op, release), 'recovery execution is not authorized')
    first_run = str(op.op_id.run.run) == env['GITHUB_RUN_ID']
    plan_sha = window.get('plan_sha256', '')
    with tempfile.TemporaryDirectory(dir=composition.VERIFIER_LAYOUT_DIRECTORY) as folder:
        root = Path(folder)
        if args.mode == 'recover':
            def compare_plan(snapshot, layout):
                require(re.fullmatch('[0-9a-f]{64}', plan_sha), 'reviewed HOM recovery plan is required')
                plan = plan_recovery(reader, snapshot, op, release, source, layout, foundation, policies)
                require(hashlib.sha256(canonical(plan)).hexdigest() == plan_sha, 'reviewed HOM recovery plan changed')
                return plan

            if first_run:
                require(re.fullmatch('[0-9a-f]{64}', plan_sha), 'reviewed HOM recovery plan is required')
            writer = Endpoint(hom, reader.artifacts, recovery_authorized=lambda: authorized(op, release))
            recover(writer=writer, reader=reader, operation=op, original_op=source,
                    release=release, clock=clock, foundation=foundation, root=root, authorize=authorized,
                    execution=f'r{env["GITHUB_RUN_ID"]}-a{env["GITHUB_RUN_ATTEMPT"]}',
                    terminated=lambda previous: writer_terminated(previous, window, op.op_id, env),
                    check_plan=compare_plan, quarantined=policies.quarantined())
            return {'result': 'RECORDED', 'operation': str(op.op_id)}
        report = read_back(reader, op, source, release, root, foundation, quarantined=policies.quarantined())
        if first_run:
            require(re.fullmatch('[0-9a-f]{64}', plan_sha), 'reviewed HOM recovery plan is required')
            report['authorized_plan_sha256'] = plan_sha
        return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=('plan-recovery', 'recover', 'read-recovery'))
    for name in ('operation', 'source-op', 'reason', 'release', 'window'):
        parser.add_argument('--' + name, required=True)
    for name in ('config', 'foundation'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    planning = args.mode == 'plan-recovery'
    try:
        if planning:
            from health_collect_guard import install
            install(PLAN_READS)
        report = dispatch(args, os.environ)
    except Exception as exc:
        detail = str(exc) if isinstance(exc, PromotionHold) else type(exc).__name__
        print(json.dumps({'result': 'REFUSED' if planning else 'HOLD', 'reason': detail}))
        return 2
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
