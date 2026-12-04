"""AWS composition of the controlled DEV to HOM promotion. Configuration is validated by CL-09."""
from dataclasses import asdict, replace
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace

from distroless_factory import composition
from distroless_factory.adapters.ecr_registry import EcrImageRegistry, RegistryDestination
from distroless_factory.adapters.destination import CheckResult, DestinationCheck
from distroless_factory.adapters.verifier_report import VerifierCallLog
from distroless_factory.adapters.hom_records import PromotionRecords
from distroless_factory.adapters.receipt_codec import encode_receipt
from distroless_factory.adapters.s3_releases import _record_key as release_key
from distroless_factory.adapters.s3_receipts import _record_key as receipt_key
from distroless_factory.adapters.release_codec import decode_approval, decode_release
from distroless_factory.adapters.s3_receipts import S3TerminalReceipts
from distroless_factory.adapters.s3_states import S3UnitStates
from distroless_factory.adapters.state_codec import decode_state, encode_state
from distroless_factory.catalog.units import canonical_units, catalog_artifacts
from distroless_factory.lifecycle.approval_policy import parse_policy_approver, policy_for
from distroless_factory.lifecycle.hom_promotion import (
    PromotionHold, RecordsView, execute_hom, execute_hom_recovery, require, verify_gates,
)
from distroless_factory.lifecycle.hom_retention import Activation
from distroless_factory.lifecycle.identity import OperationAction, OperationId, UnitId
from distroless_factory.lifecycle.model import Environment, Operation, TerminalStatus

from approval_runs import corroborate
from oci import ClosureReader, publish
from retention import R3_PROFILE, RetentionLedger, assert_kept, reconcile_records, tag_manifest
from storage import Journal, RecoveryWrites, canonical, foundation_preflight

DEV, HOM = Environment.DEV, Environment.HOM


def digest(data):
    return hashlib.sha256(data).hexdigest()


class PipelineDrivers(composition._Drivers):
    def __init__(self, *modules, endpoints):
        super().__init__(*modules)
        self.sessions = {(e.config.profile, e.config.region): e.session for e in endpoints}

    def open_session(self, profile, region):
        if self.sessions:
            require((profile, region) in self.sessions, 'approval selected another role or region')
            session = self.sessions[profile, region]
        else:
            session = super().open_session(profile, region)
        require(session.get_credentials().method == 'assume-role-with-web-identity',
                'pipeline session must use web identity')
        return session


def pipeline_drivers(endpoints=()):
    from distroless_factory.drivers import s3, s3_configuration, sts
    return PipelineDrivers(sts, s3, s3_configuration, endpoints=endpoints)


def registry_backend(drivers, session, config, artifacts):
    mapping = tuple((a, config.registry.repository_prefix + a) for a in artifacts)
    dest = RegistryDestination(config.environment, config.account, config.region, mapping,
                               drivers.ecr_transport(session, config))
    registry = EcrImageRegistry((dest,))
    def check():
        found = registry.check_destination(config.environment, artifacts)
        verdict = {True: CheckResult.PASSED, False: CheckResult.FAILED, None: CheckResult.NOT_CONCLUDED}
        return DestinationCheck(composition.REGISTRY_CHECK, verdict[found.passed], 'ecr:DescribeRepositories',
                                'checked repositories against the contracted regional destination')
    return composition.BackendParts(registry, (check,))


def approval_composition(invocation, *, endpoints):
    # Re-run each CL-09 preflight on its own web-identity session. The short-lived GitHub
    # JWT need not be exchanged again after a large layout download in the second pass.
    drivers = pipeline_drivers(endpoints)
    def registry(session, config):
        return registry_backend(drivers, session, config, tuple(catalog_artifacts()))
    overrides = {'registry': registry} if invocation.environment is HOM else None
    return composition.compose(invocation, aws=drivers, backends=overrides)


class Endpoint:
    def __init__(self, config, release_artifacts, *, recovery_authorized=None):
        from distroless_factory.drivers import ecr, s3
        self.config = config
        self.drivers = pipeline_drivers()
        self.session = self.drivers.open_session(config.profile, config.region)
        self.recovery_writes = None
        if recovery_authorized is not None:
            require(config.environment is HOM and callable(recovery_authorized), 'invalid recovery write guard')
            self.recovery_writes = RecoveryWrites(self.session, recovery_authorized)
        ident = composition.judge_identity(self.drivers.caller_identity(self.session, config.region), config)
        require(ident.result is composition.PreflightResult.MATCH, 'STS account or assumed role differs')
        self.s3 = s3.new_s3_client(self.session, config.region)
        self.ecr = ecr.new_ecr_client(self.session, config.region)
        self.transport = self.drivers.records_transport(self.session, config)
        self.records = PromotionRecords(self.transport, config.environment)
        self.artifacts = tuple(release_artifacts)
        registry = registry_backend(self.drivers, self.session, config, self.artifacts).port
        history = None
        if config.environment is HOM:
            ledger = RetentionLedger.for_endpoint(self)
            history = lambda prefix: ledger.load().history_bindings(prefix)
        self.view = RecordsView(S3UnitStates(self.transport), S3TerminalReceipts(self.transport, hom_history=history),
                                registry)

    def check_repositories(self, artifacts):
        checked = self.view.registry.check_destination(self.config.environment, artifacts)
        require(checked.passed is True, 'ECR destination verification inconclusive')

    def collect(self, release, root):
        graphs = {}
        for image in release.images:
            layout = root / image.artifact / image.digest
            repo = self.config.registry.repository_prefix + image.artifact
            graphs[image.artifact] = ClosureReader(self.ecr, self.config.account, repo, layout).collect(image.digest)
        return graphs

    @contextmanager
    def layouts(self, release, layout):
        # CL-14 option B uses a single fixed layout root. Give it only freshly downloaded
        # bytes of this endpoint. The source and read-back never share a cache or a subject.
        fixed = Path(composition.VERIFIER_LAYOUT_DIRECTORY)
        activated = []
        try:
            for image in release.images:
                dest = fixed / image.artifact
                require(not os.path.lexists(dest), 'verifier layout already contains this artifact')
                (layout / image.artifact).rename(dest)
                activated.append(dest)
            yield
        finally:
            for dest in reversed(activated):
                dest.rename(layout / dest.name)

    def gates(self, release, layout, op):
        with self.layouts(release, layout):
            parts = composition._default_verifier(self.drivers, self.session, self.config)
            require(callable(parts.verification_evidence), 'missing CL-09 verifier evidence channel')
            log = VerifierCallLog(parts.port, environment=self.config.environment, op_id=op,
                                  evidence=parts.verification_evidence)
            log.deliver_plan(SimpleNamespace(op_id=op, release=release))
            verify_gates(log, self.config.environment, release)


def approved(endpoint, ref, revisions, now):
    env = endpoint.config.environment
    policy = policy_for(env)
    require(policy is not None, f'{env.value} approval policy is not integrated')
    original = endpoint.records.original(ref, approval=True)
    require(original is not None, f'{env.value} policy approval is absent')
    record = decode_approval(original.body)
    require(record.approval.environment is env and record.approval.release == ref
            and record.approval.approved_at <= now, f'{env.value} approval binding differs')
    issuer = parse_policy_approver(record.approver)
    require(issuer is not None and issuer[0] == policy.policy_id and issuer[1] in revisions[env.value],
            f'{env.value} approval issuer is outside the reviewed policy')
    return record.approval, original


def authority(dev, hom, ref, dev_ops, proofs, clock):
    original = dev.records.original(ref)
    require(original is not None, 'original DEV release is absent')
    release = decode_release(original.body).release
    revisions = {env.value: [proof.revision] for env, proof in proofs.items()}
    _, dev_approval = approved(dev, ref, revisions, clock.now())
    approval, hom_approval = approved(hom, ref, revisions, clock.now())
    require(len(dev_ops) == 1, 'Part B requires a single DEV operation for the whole release')
    dev_record = decode_approval(dev_approval.body)
    corroborate(proofs[DEV], DEV, release, original.sha256, dev_record)
    corroborate(proofs[HOM], HOM, release, original.sha256, decode_approval(hom_approval.body),
                dev_record=dev_record, operation=dev_ops[0])
    receipts = dev.view.proven(release, DEV, dev_ops * len(release.units))
    facts = {'release_version': original.version, 'release_sha256': original.sha256,
             'approvals': [(a.version, a.sha256, proofs[env].run, proofs[env].digest)
                           for env, a in ((DEV, dev_approval), (HOM, hom_approval))],
             'dev_receipts': [(str(r.unit), str(r.op_id), digest(encode_receipt(r))) for r in receipts]}
    return release, approval, original, facts


def operation_scope(dev, hom, operation, already_bound):
    for known in canonical_units():
        unit = UnitId.of(known)
        for endpoint in (dev, hom):
            env = endpoint.config.environment
            allow_existing = already_bound and env is HOM and unit in operation.units
            receipt = endpoint.view.receipts.read(env, unit, operation.op_id)
            require(receipt is None or (allow_existing and receipt.release == operation.release),
                    'operation ID is already bound elsewhere')
            for member in unit.unit.members:
                state = endpoint.view.states.read(env, member)
                if state and state.held and state.hold.operation == operation.op_id:
                    require(allow_existing and state.hold.pending == operation.release,
                            'operation ID is already attached to another hold')


def destination_baseline(observations):
    return {state.artifact: [digest(encode_state(state)), stable.digest]
            for obs in observations for state, stable in zip(obs.states, obs.stable, strict=True)}


def check_baseline(reader, release, op, baseline, bound):
    for obs in reader.view.observe(release, HOM):
        for state, stable in zip(obs.states, obs.stable, strict=True):
            expected, old_stable = baseline[state.artifact]
            candidate = release.image(state.artifact).digest
            if digest(encode_state(state)) == expected and stable.digest == old_stable:
                continue
            if bound and state.held and state.hold.operation == op and state.hold.pending == release.ref:
                require(digest(encode_state(replace(state, hold=None))) == expected
                        and stable.digest in (old_stable, candidate), 'held destination baseline changed')
                continue
            terminal = reader.view.receipts.read(HOM, obs.unit, op) if bound else None
            require(terminal is not None and terminal.release == release.ref and not state.held
                    and state.current == release.ref and state.digest == stable.digest == candidate,
                    'destination changed since the frozen plan')


def release_identity(ref):
    return digest(canonical(release_key(HOM, 'releases', ref)))


def historical_keys(reader, op, receipts):
    keys = []
    for receipt in receipts:
        keys.append(receipt_key(receipt))
        keys.extend(receipt_key(event) for event in reader.view.receipts.evidence(HOM, receipt.unit, op))
    return keys


def observe_stable(reader, names):
    result = {}
    for artifact in names:
        state = reader.view.states.read(HOM, artifact)
        stable = reader.view.registry.read_stable(HOM, artifact).digest
        require((state is None and stable is None) or
                (state is not None and (not state.held or state.hold.cause.value == 'POST_RECOVERY')
                 and state.digest == stable), 'HOM retention cannot reconcile current state and stable')
        result[artifact] = (release_identity(state.current) if state and state.current else None, stable)
    return result


def recovery_admission(snapshot, reader, release, original_op, root, *, verify_marks=True, quarantined=frozenset()):
    """Verify the original promotion and all retained bytes for the whole release."""
    target = snapshot.target(str(original_op))
    require(target.release == release_identity(release.ref) and target.indexes ==
            {image.artifact: image.digest for image in release.images}, 'HOM recovery release binding differs')
    require(quarantined.isdisjoint(digest for manifests in target.manifests.values() for digest in manifests),
            'HOM recovery closure contains a quarantined digest')
    records = RetentionLedger.for_endpoint(reader)
    plan = Journal(reader.s3, reader.transport, bucket=reader.config.records.bucket,
                   account=reader.config.account).plan(original_op)
    require(plan is not None and digest(plan) == target.plan_sha, 'HOM recovery copy plan differs')
    persisted = reader.records.original(release.ref)
    require(persisted is not None and decode_release(persisted.body).release == release,
            'HOM recovery requires the original release')
    require(records.objects(snapshot.completed[target.op]) == snapshot.completed[target.op],
            'HOM recovery historical evidence differs')
    from distroless_factory.lifecycle.rules import recovery_target
    receipts = []
    for unit in release.units:
        receipt = reader.view.receipts.read(HOM, unit, original_op)
        require(receipt is not None and recovery_target(release, unit, HOM, (receipt,), op_id=original_op),
                'HOM recovery promotion receipt differs')
        receipts.append(receipt)
    observed = reader.collect(release, root)
    require({artifact: list(graph.manifests()) for artifact, graph in observed.items()} == target.manifests,
            'HOM recovery OCI closure differs')
    if verify_marks:
        for artifact, members in target.manifests.items():
            repo = reader.config.registry.repository_prefix + artifact
            for member in members:
                assert_kept(reader.ecr, reader.config.account, repo, member)
    return target, receipts


def recovery_destination(snapshot, reader, release):
    """Bind a consistent stable that is distinct from the requested historical release."""
    observations = reader.view.observe(release, HOM)
    images = {image.artifact: image.digest for image in release.images}
    require(tuple(item.unit for item in observations) == release.units, 'HOM recovery requires the whole destination')
    bound = {}
    for item in observations:
        for state, stable in zip(item.states, item.stable, strict=True):
            require(state.artifact == stable.artifact and state.artifact not in bound
                    and state.current is not None and state.current != release.ref
                    and not state.held and state.digest == stable.digest,
                    'HOM recovery requires a distinct, reconciled stable')
            bound[state.artifact] = state
        require(len({state.current for state in item.states}) == 1, 'HOM stable is split across releases')
    require(set(bound) == set(images) and any(bound[name].digest != value for name, value in images.items()),
            'HOM recovery requires a complete historical target with an observable change')
    snapshot.checked_stable({name: (release_identity(state.current), state.digest) for name, state in bound.items()})
    return bound


def plan_recovery(reader, snapshot, operation, release, original_op, root, foundation, policies):
    """Observe KI-28 admission without acquiring a write lock or changing remote state."""
    require(operation.environment is HOM and operation.action is OperationAction.RECOVER
            and operation.release == release.ref and operation.units == release.units and len(release.units) == 1
            and operation.reason.strip() and original_op.action is OperationAction.PROMOTE,
            'HOM recovery plan requires a reason and a whole V2 release with a promotion source')
    op = str(operation.op_id)
    require(not snapshot.pending() and op not in snapshot.recovering and op not in snapshot.failed_recoveries,
            'HOM recovery plan requires a fresh operation and no unresolved recovery')
    for unit in release.units:
        require(reader.view.receipts.read(HOM, unit, operation.op_id) is None,
                'HOM recovery operation already has a receipt')
        require(not any(receipt.status is TerminalStatus.FAILED
                        and receipt.op_id.action is not OperationAction.RECOVER and receipt.release == release.ref
                        for receipt in reader.view.receipts.history(HOM, unit)), 'HOM target has a FAILED veto')
    baseline = recovery_destination(snapshot, reader, release)
    target, receipts = recovery_admission(snapshot, reader, release, original_op, root,
                                          verify_marks=foundation.get('retention_profile') is not None,
                                          quarantined=policies.quarantined())
    original = reader.records.original(release.ref)
    require(original is not None and decode_release(original.body).release == release,
            'HOM recovery requires the original release')
    reader.gates(release, root, operation.op_id)
    require(recovery_destination(snapshot, reader, release) == baseline, 'HOM destination changed during planning')
    # The later execution window is separate authority and may be pinned after this read.
    foundation_scope = {key: value for key, value in foundation.items() if key != 'recovery_execution'}
    return {
        'schema_version': 1, 'environment': HOM.value, 'release': str(release.ref.release_id),
        'source_op': str(original_op), 'source_sha': release.source_sha, 'release_sha256': original.sha256,
        'reason_sha256': digest(operation.reason.encode()), 'foundation_scope_sha256': digest(canonical(foundation_scope)),
        'policy_sha256': digest(canonical(policies.provenance)),
        'historical': {'copy_plan_sha256': target.plan_sha, 'digests': target.indexes, 'manifests': target.manifests,
                       'evidence_sha256': digest(canonical(snapshot.completed[target.op])),
                       'receipts': [json.loads(encode_receipt(receipt)) for receipt in receipts]},
        'stable_before': {name: {'release': str(state.current.release_id), 'digest': state.digest,
                                 'state_sha256': digest(encode_state(state))} for name, state in baseline.items()},
        'gates': [{'gate': gate, 'artifact': image.artifact, 'digest': image.digest, 'status': 'PASSED'}
                  for image in release.images for gate in ('TRUST', 'SCAN')],
    }


def verify_protected(snapshot, reader, independent):
    kept = {op for window in snapshot.windows.values() for op in window}
    for op in kept:
        member = snapshot.reserved[op]
        sealed = snapshot.completed[op]
        require(independent.objects(sealed) == sealed, 'retained HOM evidence changed')
        for artifact, digests in member.manifests.items():
            repository = reader.config.registry.repository_prefix + artifact
            for digest in digests:
                assert_kept(reader.ecr, reader.config.account, repository, digest)


def select_historical(snapshot, journal, independent, writer, reader, *, profiles_active, recovery_artifacts):
    """Run under promotion-lock, independently confirm retirement before arming lifecycle."""
    known = tuple(getattr(reader, 'artifacts', ()) or snapshot.windows)
    snapshot.checked_stable(observe_stable(reader, known))
    if profiles_active:
        verify_protected(snapshot, reader, independent)
    # A recovery grant limits writes to whole releases with its exact artifact set.
    permitted = snapshot.reserved.keys()
    if recovery_artifacts is not None:
        granted = frozenset(recovery_artifacts)
        permitted = {op for op, item in snapshot.reserved.items() if item.indexes.keys() == granted}
    for op in snapshot.candidates():
        if op not in permitted:
            continue
        signal = snapshot.signal(op)
        require(independent.objects(signal['records']) == signal['records'],
                'HOM historical bundle differs before retirement')
        journal.append(independent, snapshot, 'retire', signal)
    if not profiles_active:
        return
    for signal in snapshot.retired.values():
        if signal['operation'] not in permitted:
            continue
        for artifact, digests in signal['manifests'].items():
            repo = reader.config.registry.repository_prefix + artifact
            for member in digests:
                tag_manifest(writer.ecr, reader.ecr, reader.config.account, repo, member, expire=True,
                             before_write=journal.before_write)


def recovery_baseline(intent, operation, release):
    names = {image.artifact for image in release.images}
    require(intent['reason'] == operation.reason and set(intent['baseline']) == names,
            'recovery reason or baseline differs from the release')
    states = {name: decode_state(canonical(value)) for name, value in intent['baseline'].items()}
    require(all(state.environment is HOM and state.artifact == name and not state.held
                for name, state in states.items()), 'recovery baseline is not the original HOM destination')
    return states


def confirmed_recovery(reader, operation, release, intent):
    """Derive the complete final state afresh from the sealed pre-write state and terminal evidence."""
    from distroless_factory.lifecycle import rules
    baseline = recovery_baseline(intent, operation, release)
    receipts = []
    for observed in reader.view.observe(release, HOM):
        receipt = reader.view.receipts.read(HOM, observed.unit, operation.op_id)
        require(receipt is not None and rules.recovery_target(release, observed.unit, HOM, (receipt,),
                                                              op_id=operation.op_id),
                'recovery receipt differs from the release')
        events = reader.view.receipts.evidence(HOM, observed.unit, operation.op_id)
        before = replace(observed, states=tuple(baseline[state.artifact] for state in observed.states))
        expected = rules.states_after_success(operation, release, before, receipt=receipt, evidence=events)
        require(observed.states == expected, 'post-recovery state differs from the sealed baseline and receipt')
        receipts.append(receipt)
    return tuple(receipts)


def recover(*, writer, reader, operation, release, original_op, clock, foundation, root, authorize,
            execution, terminated=None, check_plan=None, quarantined=frozenset()):
    """KI-28 boundary for a future authorized dispatcher; no hosted entrypoint."""
    require(operation.environment is HOM and operation.action is OperationAction.RECOVER
            and operation.release == release.ref and operation.units == release.units,
            'recovery operation does not bind the whole release')
    require(authorize(operation, release) is True, 'HOM recovery execution is not authorized')
    def check_window():
        require(authorize(operation, release) is True, 'HOM recovery authorization changed')

    cfg = reader.config
    artifacts = tuple(image.artifact for image in release.images)
    scope_artifacts = tuple(getattr(reader, 'artifacts', ()) or artifacts)
    foundation_preflight(cfg, foundation, reader.s3, reader.ecr, scope_artifacts, clock.now())
    send_guard = getattr(writer, 'recovery_writes', None)
    require(isinstance(send_guard, RecoveryWrites),
            'HOM recovery requires a writer guarded at the AWS send boundary')
    journal = Journal(writer.s3, writer.transport, bucket=cfg.records.bucket, account=cfg.account,
                      recovery_writes=send_guard)
    write_ledger = RetentionLedger.for_endpoint(writer, before_write=check_window)
    read_ledger = RetentionLedger.for_endpoint(reader)
    op = str(operation.op_id)
    with journal.exclusive(recovery=op, execution=execution, terminated=terminated, before_acquire=check_window):
        check_window()
        foundation_preflight(cfg, foundation, reader.s3, reader.ecr, scope_artifacts, clock.now())
        snapshot = read_ledger.load_for(foundation)
        pending = snapshot.pending()
        require(not pending or pending == {op}, 'previous HOM recovery is unresolved')
        require(op not in snapshot.aborted_ops,
                'HOM recovery operation is already terminal')
        profile = foundation.get('retention_profile')
        profiles_active = profile in ('D59-v1', R3_PROFILE)
        reviewed = None
        if check_plan is not None and not pending and op not in snapshot.recovered_ops:
            reviewed = check_plan(snapshot, root)
        record_failed(snapshot, write_ledger, read_ledger, reader.view, release.units)
        observations = reader.view.observe(release, HOM)
        if pending or op in snapshot.recovered_ops:
            binding = snapshot.intents[op]
            require(snapshot.recovering[op] == str(original_op) and binding.get('reason') == operation.reason
                    and snapshot.reserved[str(original_op)].release == release_identity(release.ref)
                    and set(binding['baseline']) == set(artifacts), 'retry differs from the bound recovery intent')
            baseline = recovery_baseline(binding, operation, release)
            if op in snapshot.failed_recoveries:
                require(all(state == baseline[state.artifact] and stable.digest == state.digest
                            for obs in observations for state, stable in zip(obs.states, obs.stable, strict=True)),
                        'failed HOM recovery requires reconciliation to the frozen destination')
                write_ledger.append(read_ledger, snapshot, 'recovery_aborted', {'operation': op})
                raise PromotionHold('failed HOM recovery resolved at the original destination')
        else:
            snapshot.checked_stable(observe_stable(reader, artifacts))
            require(all(not obs.held for obs in observations), 'HOM recovery requires a reconciled destination')
            baseline = {state.artifact: state for obs in observations for state in obs.states}
        if reviewed is None:
            recovery_admission(snapshot, reader, release, original_op, root, verify_marks=profiles_active,
                               quarantined=quarantined)
            reader.gates(release, root, operation.op_id)
        else:
            snapshot.target(str(original_op))
            require({name: digest(encode_state(state)) for name, state in baseline.items()} ==
                    {name: item['state_sha256'] for name, item in reviewed['stable_before'].items()},
                    'HOM destination differs from the reviewed recovery plan')
        check_window()
        if op in snapshot.recovered_ops:
            snapshot.checked_stable(observe_stable(reader, artifacts))
            receipts = confirmed_recovery(reader, operation, release, snapshot.intents[op])
            select_historical(snapshot, write_ledger, read_ledger, writer, reader,
                              profiles_active=profiles_active, recovery_artifacts=artifacts)
            if profile == R3_PROFILE:
                reconcile_records(snapshot, write_ledger, read_ledger, artifacts=artifacts)
            return receipts
        if not pending:
            require(all(reader.view.receipts.read(HOM, unit, operation.op_id) is None for unit in release.units),
                    'HOM recovery operation already has a receipt')
            write_ledger.append(read_ledger, snapshot, 'recovery_intent',
                                {'operation': op, 'original': str(original_op), 'reason': operation.reason,
                                 'baseline': {name: json.loads(encode_state(state)) for name, state in baseline.items()}})
        try:
            execute_hom_recovery(operation, release, writer=writer.view, reader=reader.view,
                                 clock=clock, baseline=baseline, before_write=check_window)
            receipts = confirmed_recovery(reader, operation, release, snapshot.intents[op])
            records = read_ledger.objects(historical_keys(reader, operation.op_id, receipts))
            write_ledger.append(read_ledger, snapshot, 'recovered',
                                {'operation': str(operation.op_id), 'records': records})
        except PromotionHold as exc:
            # The runner may have changed stable. Never release a post-intent hold.
            raise RuntimeError('HOM recovery must reconcile the destination') from exc
        select_historical(snapshot, write_ledger, read_ledger, writer, reader,
                          profiles_active=profiles_active, recovery_artifacts=artifacts)
        if profile == R3_PROFILE:
            reconcile_records(snapshot, write_ledger, read_ledger, artifacts=artifacts)
        return receipts


def record_failed(snapshot, journal, independent, view, units):
    for unit in units:
        for receipt in view.receipts.history(HOM, unit):
            if receipt.status is TerminalStatus.FAILED:
                identity = release_identity(receipt.release)
                op = str(receipt.op_id)
                if receipt.op_id.action is OperationAction.RECOVER:
                    if op not in snapshot.failed_recoveries:
                        journal.append(independent, snapshot, 'failed_recovery', {'release': identity, 'operation': op})
                    require(snapshot.failed_recoveries[op] == identity, 'FAILED recovery operation binds another release')
                elif op not in snapshot.failed.get(identity, ()):
                    journal.append(independent, snapshot, 'failed', {'release': identity, 'operation': op})


def run(mode, *, dev, writer, reader, ref, op, dev_ops, proofs, policies, clock, foundation, expected_sha):
    args = dev, reader, ref, dev_ops, proofs, clock
    release, approval, original, facts = authority(*args)
    names = tuple(image.artifact for image in release.images)
    dev.check_repositories(names)
    reader.check_repositories(names)
    cfg = reader.config
    foundation_preflight(cfg, foundation, reader.s3, reader.ecr, names, clock.now())
    operation = Operation(op, HOM, ref, release.units)
    def repo(endpoint, artifact):
        return endpoint.config.registry.repository_prefix + artifact
    fixed = Path(composition.VERIFIER_LAYOUT_DIRECTORY)
    with tempfile.TemporaryDirectory(prefix='.hom-copy-', dir=fixed) as folder:
        staged = Path(folder) / 'dev'
        graphs = dev.collect(release, staged)
        dev.gates(release, staged, op)
        journal = Journal(writer.s3, writer.transport, bucket=cfg.records.bucket, account=cfg.account)
        independent = Journal(reader.s3, reader.transport, bucket=cfg.records.bucket, account=cfg.account)
        write_ledger = RetentionLedger.for_endpoint(writer)
        read_ledger = RetentionLedger.for_endpoint(reader)
        snapshot = read_ledger.load_for(foundation)
        require(release_identity(ref) not in snapshot.retired, 'HOM release has already expired from recovery')
        previous = independent.plan(op)
        baseline = (json.loads(previous)['baseline'] if previous is not None
                    else destination_baseline(reader.view.observe(release, HOM)))
        plan = canonical({'schema_version': 1, 'operation': str(op), 'release': str(ref.release_id),
                          'producer': [ref.producer.owner_id, ref.producer.repository_id, ref.producer.repository],
                          'origin': [dev.config.account, dev.config.region], 'target': [cfg.account, cfg.region],
                          'foundation_sha256': digest(canonical(foundation)), 'authority': facts, 'baseline': baseline,
                          'policies': policies.provenance,
                          'images': {a: {'dev': repo(dev, a), 'hom': repo(reader, a), 'oci': asdict(graphs[a])}
                                     for a in names}})
        plan_sha = digest(plan)
        item = Activation(release_identity(ref), str(op), {image.artifact: image.digest for image in release.images},
                          {artifact: list(graph.manifests()) for artifact, graph in graphs.items()}, plan_sha)
        snapshot.admission(item)
        profile = foundation.get('retention_profile')
        profiles_active = profile in ('D59-v1', R3_PROFILE)
        require(previous in (None, plan), 'stored plan conflicts with current authority or OCI closure')

        def transfer(*, read_only):
            if not read_only:
                for image in release.images:
                    a = image.artifact
                    publish(writer.ecr, cfg.account, repo(writer, a), staged / a / image.digest, graphs[a])
            fresh = Path(folder) / 'hom'
            require(reader.collect(release, fresh) == graphs, 'HOM manifest/blob/referrer inventory differs')
            reader.gates(release, fresh, op)
            if profiles_active and not read_only:
                for artifact, members in item.manifests.items():
                    for member in members:
                        tag_manifest(writer.ecr, reader.ecr, cfg.account, repo(reader, artifact), member, expire=False)
            require(authority(*args)[3] == facts, 'DEV promotion or approval changed during copy')
            if not read_only:
                writer.records.copy_original(ref, original)
            persisted = reader.records.original(ref)
            require(persisted is not None and persisted.body == original.body, 'G4 original release differs in HOM')

        if mode == 'plan':
            from distroless_factory.lifecycle import rules
            from distroless_factory.lifecycle.model import Eligibility
            decision = rules.evaluate(release, approval, reader.view.observe(release, HOM), policies.promotion(HOM),
                                      policies.accepted_producers(), policies.quarantined(), clock.now(), requested=ref)
            if previous is None:
                require(decision.status is Eligibility.ELIGIBLE, 'HOM release is not eligible for a new plan')
            check_baseline(reader, release, op, baseline, previous is not None)
            operation_scope(dev, reader, operation, previous is not None)
            require(not any(entry.status is TerminalStatus.FAILED and entry.op_id.action is OperationAction.PROMOTE
                            and entry.release == release.ref
                            for unit in release.units for entry in reader.view.receipts.history(HOM, unit)),
                    'HOM release has a FAILED veto')
            return {'result': 'PLANNED', 'plan_sha256': plan_sha, 'images': len(names)}
        require(expected_sha == plan_sha, 'immutable plan no longer matches')
        if mode == 'verify':
            require(independent.plan(op) == plan, 'persisted plan differs')
            transfer(read_only=True)
            receipts = reader.view.proven(release, HOM, (op,) * len(release.units))
            require(str(op) in snapshot.completed
                    and read_ledger.objects(snapshot.completed[str(op)]) == snapshot.completed[str(op)],
                    'HOM promotion retention completion is unproven')
        else:
            require(mode == 'execute', 'unknown promotion mode')
            with journal.exclusive():
                require(authority(*args)[3] == facts, 'authority changed before admission')
                snapshot = Path(folder) / 'dev-locked'
                require(dev.collect(release, snapshot) == graphs, 'source referrers changed after planning')
                dev.gates(release, snapshot, op)
                all_names = tuple(getattr(reader, 'artifacts', ()) or names)
                foundation_preflight(cfg, foundation, reader.s3, reader.ecr, all_names, clock.now())
                snapshot = read_ledger.load_for(foundation)
                record_failed(snapshot, write_ledger, read_ledger, reader.view, release.units)
                require(not snapshot.pending(), 'HOM recovery is unresolved')
                snapshot.admission(item)
                bound = independent.plan(op)
                require(bound in (None, plan), 'operation already binds different bytes')
                check_baseline(reader, release, op, baseline, bound is not None)
                operation_scope(dev, reader, operation, bound is not None)
                def bind():
                    if str(op) not in snapshot.reserved:
                        write_ledger.reserve(read_ledger, snapshot, item)
                    journal.bind(op, plan)

                receipts = execute_hom(operation, release, writer=writer.view, reader=reader.view,
                                       policies=policies, approval=approval, clock=clock,
                                       previously_bound=bound is not None,
                                       bind_plan=bind, copy_and_verify=transfer)
                require(independent.plan(op) == plan, 'independent plan read-back differs')
                keys = historical_keys(reader, op, receipts)
                keys.extend((release_key(HOM, 'approvals', release.ref), 'v2/HOM/evidence/copy-plans/' + str(op) + '.json'))
                records = read_ledger.objects(keys)
                if str(op) not in snapshot.completed:
                    write_ledger.append(read_ledger, snapshot, 'complete', {'operation': str(op), 'records': records})
                else:
                    require(all(snapshot.completed[str(op)].get(key) == value for key, value in records.items()),
                            'HOM retained evidence changed on retry')
                select_historical(snapshot, write_ledger, read_ledger, writer, reader,
                                  profiles_active=profiles_active, recovery_artifacts=None)
        return {'result': 'PROMOTED' if mode == 'verify' else 'RECORDED', 'plan_sha256': plan_sha,
                'release': str(ref.release_id), 'operation': str(op), 'release_sha256': original.sha256,
                'foundation_sha256': digest(canonical(foundation)),
                'receipts': {str(r.unit): digest(encode_receipt(r)) for r in receipts}}
