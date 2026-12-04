"""Execute the integrated CL-12 Part B command using its two preflights and the HOM ECR backend."""
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime
from functools import partial
import io
import json
import os
from pathlib import Path
import re
import tempfile

from distroless_factory import cli, composition
from distroless_factory.adapters.release_codec import decode_approval
from distroless_factory.drivers.clock import SystemClock
from distroless_factory.lifecycle.hom_promotion import PromotionHold, require
from distroless_factory.lifecycle import approval_policy
from distroless_factory.lifecycle.identity import OperationId

from approval_runs import ApprovalRun, _get, corroborate
from identity import canonical_hash
from runtime import DEV, HOM, approval_composition, approved, release_identity
from retention import RetentionLedger
from storage import Journal, canonical, foundation_preflight


def current_start(producer, attempt, revision, get=_get):
    path = f'repos/{producer.repository}/actions/runs/{attempt.run}/attempts/{attempt.attempt}'
    data = json.loads(get(path))
    require(data['id'] == attempt.run and data['run_attempt'] == attempt.attempt
            and data['status'] == 'in_progress' and data['path'] == '.github/workflows/approve-policy-hom.yml'
            and data['head_branch'] == 'develop' and data['head_sha'] == revision
            and data['event'] == 'workflow_dispatch'
            and data['head_repository']['id'] == data['repository']['id'] == producer.repository_id
            and data['repository']['owner']['id'] == producer.owner_id, 'approval dispatch differs')
    stamp = data['run_started_at']
    require(datetime.fromisoformat(stamp).utcoffset() is not None, 'approval run start lacks UTC offset')
    return stamp


def public_report(report, configs):
    # Hashes in the report refer to the original evidence bytes; that document has only
    # release metadata and digests of authenticated, already sanitized source artifacts.
    raw = canonical(report).decode()
    for cfg in configs:
        for value in (cfg.role_arn, cfg.records.bucket, cfg.role_arn.rsplit('/', 1)[1], cfg.account):
            raw = raw.replace(value, '[REDACTED]')
    raw = re.sub(r'arn:aws[a-z-]*:[^"\s]*', '[REDACTED]', raw)
    raw = re.sub(r'\bARO[A-Z0-9]{12,}', '[REDACTED]', raw)
    return raw.encode()


class AutomaticDestinationHold(PromotionHold):
    """A refusal before the automatic approval can call the issuing command."""


def automatic_destination(hom, release, ledger, foundation, *, journal=None):
    try:
        if journal is not None:
            active, _ = journal._lock()
            if active and active['state'] == 'active':
                raise AutomaticDestinationHold('HOM_DESTINATION_LOCK_ACTIVE')
        snapshot = ledger.load_for(foundation)
        resolved = set().union(*snapshot.failed.values())
        members = {image.artifact for image in release.images}
        incomplete = snapshot.reserved.keys() - snapshot.completed.keys() - resolved
        if snapshot.pending() or any(members & snapshot.reserved[op].indexes.keys() for op in incomplete):
            raise AutomaticDestinationHold('HOM_DESTINATION_PENDING')
        observed = hom.view.observe(release, HOM)
        require([item.unit for item in observed] == list(release.units), 'HOM destination inventory differs')
        for unit in observed:
            if unit.held:
                raise AutomaticDestinationHold('HOM_PERSISTED_DESTINATION_HOLD')
            if any(state.digest != stable.digest for state, stable in zip(unit.states, unit.stable, strict=True)):
                raise AutomaticDestinationHold('HOM_DESTINATION_STABLE_DIVERGENT')
        return snapshot
    except AutomaticDestinationHold:
        raise
    except Exception as error:
        # At both reads the issuing command has not run. A read error is safe
        # to refuse, including under the lock that this writer can release.
        raise AutomaticDestinationHold('HOM_DESTINATION_NOT_READ') from error


def automatic_refusal(args, op, release, original, key, code, lock):
    report = {
        'record': 'hom-automatic-approval-refusal', 'schema_version': 1, 'result': 'HOLD', 'code': code,
        'issuer': {'run': str(op.run), 'revision': os.environ['GITHUB_SHA']},
        'operation': str(op), 'key': key, 'release': str(release.ref.release_id),
        'release_sha256': original.sha256, 'digests': {image.artifact: image.digest for image in release.images},
        'lock': lock, 'approval_write': False,
    }
    (args.output_dir / 'destination.json').write_bytes(canonical(report))
    return {'result': 'HOLD', 'reason': code, 'release': report['release']}


def issue(dev, hom, args, op, release, original, dev_run, evidence, foundation):
    clock = SystemClock()
    now = clock.now()
    require(op.run.attempt == int(os.environ['GITHUB_RUN_ATTEMPT']), 'approval must bind the current attempt')
    approved_at = current_start(release.ref.producer, op.run, os.environ['GITHUB_SHA'])
    _, doc = approved(dev, release.ref, {'DEV': [dev_run.revision]}, now)
    source_approval = decode_approval(doc.body)
    corroborate(dev_run, DEV, release, original.sha256, source_approval)
    dev.check_repositories(tuple(i.artifact for i in release.images))
    foundation_preflight(hom.config, foundation, hom.s3, hom.ecr, hom.artifacts, now)
    ledger = RetentionLedger.for_endpoint(hom)
    identity = release_identity(release.ref)
    cfg = hom.config
    journal = Journal(hom.s3, hom.transport, bucket=cfg.records.bucket, account=cfg.account)
    key = os.getenv('AUTOMATIC_CYCLE_KEY', '')
    if key:
        binding = {'environment': 'HOM', 'repository': release.ref.producer.repository,
                   'release': str(release.ref.release_id)}
        require(key == canonical_hash(binding) and op.run.attempt == 1, 'invalid automatic approval key or attempt')
        try:
            snapshot = automatic_destination(hom, release, ledger, foundation, journal=journal)
        except AutomaticDestinationHold as stop:
            args.output_dir.mkdir(parents=True, exist_ok=False)
            return automatic_refusal(args, op, release, original, key, str(stop), 'NOT_ACQUIRED')
    else:
        snapshot = ledger.load_for(foundation)
    require(identity not in snapshot.retired, 'HOM approval belongs to a retired release')
    args.output_dir.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(dir=composition.VERIFIER_LAYOUT_DIRECTORY) as directory:
        work = Path(directory)
        proof = work / 'evidence.json'
        proof.write_bytes(evidence)
        parameters = ['approve-by-policy', '--env', 'HOM', '--config', str(args.config), '--release', args.release,
                      '--op-id', str(op), '--approved-at', approved_at, '--evidence', str(proof)]

        def invoke(extra):
            out = io.StringIO()
            with redirect_stdout(out), redirect_stderr(io.StringIO()):
                rc = cli.main([*parameters, *extra], compose=partial(approval_composition, endpoints=(dev, hom)))
            report = json.loads(out.getvalue())
            require(rc == 0 and report['exit_code'] == 0 and report['error'] is None,
                    'Part B refused: ' + ', '.join(str(item['gate']) for item in report['refusals']))
            return report

        first = invoke(['--before-verifier'])
        if first['decision'] == 'ALREADY_APPROVED':
            # Only the attempt which decided APPROVED can be supplied as the issuer.
            # A retry acknowledges the create-once record and never issues a substitute report.
            existing = hom.records.original(release.ref, approval=True)
            require(existing is not None, 'existing HOM approval is absent on versioned read-back')
            saved = decode_approval(existing.body)
            issuer = approval_policy.parse_policy_approver(saved.approver)
            require(issuer is not None and issuer[0] == approval_policy.policy_for(HOM).policy_id
                    and first['write']['read_back']['approver'] == saved.approver, 'existing HOM issuer differs')
            if key:
                return automatic_refusal(args, op, release, original, key, 'HOM_APPROVAL_ALREADY_EXISTS', 'NOT_ACQUIRED')
            return {'result': 'ALREADY_APPROVED', 'release': args.release}
        require(first['decision'] == 'READY_FOR_VERIFIER'
                and first['release']['release_sha256'] == original.sha256, 'Part B has not admitted the release')
        stage = work / 'dev'
        dev.collect(release, stage)
        try:
            with journal.exclusive():
                snapshot = (automatic_destination(hom, release, ledger, foundation)
                            if key else ledger.load_for(foundation))
                require(identity not in snapshot.retired, 'HOM approval belongs to a retired release')
                with dev.layouts(release, stage):
                    report = invoke([])
                persisted = hom.records.original(release.ref, approval=True)
        except AutomaticDestinationHold as stop:
            return automatic_refusal(args, op, release, original, key, str(stop), 'RELEASED')
        require(persisted is not None and dev.records.original(release.ref) == original
                and dev.records.original(release.ref, approval=True) == doc, 'versioned authority changed')
        proof = ApprovalRun(str(op.run), os.environ['GITHUB_SHA'], '', report, evidence, approved_at)
        corroborate(proof, HOM, release, original.sha256, decode_approval(persisted.body), dev_record=source_approval,
                    operation=OperationId.parse(args.dev_operation[0]))
        require(public_report(json.loads(evidence), (dev.config, hom.config)) == evidence,
                'approval evidence contains an administrative identifier')
        (args.output_dir / 'evidence.json').write_bytes(evidence)
        (args.output_dir / 'p2-approve.json').write_bytes(public_report(report, (dev.config, hom.config)))
        return {'result': 'APPROVED', 'release': args.release, 'approval_sha256': persisted.sha256}
