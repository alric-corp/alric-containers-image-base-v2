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
from distroless_factory.adapters.release_codec import decode_approval, decode_release
from distroless_factory.adapters.s3_receipts import S3TerminalReceipts
from distroless_factory.adapters.s3_states import S3UnitStates
from distroless_factory.adapters.state_codec import encode_state
from distroless_factory.catalog.units import canonical_units, catalog_artifacts
from distroless_factory.lifecycle.approval_policy import parse_policy_approver, policy_for
from distroless_factory.lifecycle.hom_promotion import RecordsView, execute_hom, require, verify_gates
from distroless_factory.lifecycle.identity import OperationId, UnitId
from distroless_factory.lifecycle.model import Environment, Operation

from approval_runs import corroborate
from oci import ClosureReader, publish
from storage import Journal, canonical, foundation_preflight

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
    def __init__(self, config, release_artifacts):
        from distroless_factory.drivers import ecr, s3
        self.config = config
        self.drivers = pipeline_drivers()
        self.session = self.drivers.open_session(config.profile, config.region)
        ident = composition.judge_identity(self.drivers.caller_identity(self.session, config.region), config)
        require(ident.result is composition.PreflightResult.MATCH, 'STS account or assumed role differs')
        self.s3 = s3.new_s3_client(self.session, config.region)
        self.ecr = ecr.new_ecr_client(self.session, config.region)
        self.transport = self.drivers.records_transport(self.session, config)
        self.records = PromotionRecords(self.transport, config.environment)
        self.artifacts = tuple(release_artifacts)
        registry = registry_backend(self.drivers, self.session, config, self.artifacts).port
        self.view = RecordsView(S3UnitStates(self.transport), S3TerminalReceipts(self.transport), registry)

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
        previous = independent.plan(op)
        baseline = (json.loads(previous)['baseline'] if previous is not None
                    else destination_baseline(reader.view.observe(release, HOM)))
        plan = canonical({'schema_version': 1, 'operation': str(op), 'release': str(ref.release_id),
                          'producer': [ref.producer.owner_id, ref.producer.repository_id, ref.producer.repository],
                          'origin': [dev.config.account, dev.config.region], 'target': [cfg.account, cfg.region],
                          'foundation_sha256': digest(canonical(foundation)), 'authority': facts, 'baseline': baseline,
                          'policies': policies.provenance(),
                          'images': {a: {'dev': repo(dev, a), 'hom': repo(reader, a), 'oci': asdict(graphs[a])}
                                     for a in names}})
        plan_sha = digest(plan)
        require(previous in (None, plan), 'stored plan conflicts with current authority or OCI closure')

        def transfer(*, read_only):
            if not read_only:
                for image in release.images:
                    a = image.artifact
                    publish(writer.ecr, cfg.account, repo(writer, a), staged / a / image.digest, graphs[a])
            fresh = Path(folder) / 'hom'
            require(reader.collect(release, fresh) == graphs, 'HOM manifest/blob/referrer inventory differs')
            reader.gates(release, fresh, op)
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
            return {'result': 'PLANNED', 'plan_sha256': plan_sha, 'images': len(names)}
        require(expected_sha == plan_sha, 'immutable plan no longer matches')
        if mode == 'verify':
            require(independent.plan(op) == plan, 'persisted plan differs')
            transfer(read_only=True)
            receipts = reader.view.proven(release, HOM, (op,) * len(release.units))
        else:
            require(mode == 'execute', 'unknown promotion mode')
            with journal.exclusive():
                require(authority(*args)[3] == facts, 'authority changed before admission')
                snapshot = Path(folder) / 'dev-locked'
                require(dev.collect(release, snapshot) == graphs, 'source referrers changed after planning')
                dev.gates(release, snapshot, op)
                foundation_preflight(cfg, foundation, reader.s3, reader.ecr, names, clock.now())
                bound = independent.plan(op)
                require(bound in (None, plan), 'operation already binds different bytes')
                check_baseline(reader, release, op, baseline, bound is not None)
                operation_scope(dev, reader, operation, bound is not None)
                receipts = execute_hom(operation, release, writer=writer.view, reader=reader.view,
                                       policies=policies, approval=approval, clock=clock,
                                       previously_bound=bound is not None,
                                       bind_plan=lambda: journal.bind(op, plan), copy_and_verify=transfer)
                require(independent.plan(op) == plan, 'independent plan read-back differs')
        return {'result': 'PROMOTED' if mode == 'verify' else 'RECORDED', 'plan_sha256': plan_sha,
                'release': str(ref.release_id), 'operation': str(op), 'release_sha256': original.sha256,
                'foundation_sha256': digest(canonical(foundation)),
                'receipts': {str(r.unit): digest(encode_receipt(r)) for r in receipts}}
