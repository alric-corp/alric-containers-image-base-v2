"""CL-13 §10.5: the real use cases with the ECR adapter, against the oracle of the application fakes.

``plan_promotion`` and ``execute_promotion`` run twice per scenario. The oracle is the
``World`` of usecase_fakes with every port a fake. The ECR run is the same world with
``ports.registry = EcrImageRegistry`` over the KI-07 bridge, and ``ports.states`` and
``ports.receipts`` on the S3 adapters over one ``FakeBucket(page_size=1)``, as in KI-06.
Both runs must make the same port calls, with the same arguments, in the same order,
produce the same report (error texts only by presence) and leave the same records.

The release has go1-26, python3-13 and python3-14; python3-14 is the witness that runs
after the injected unit (aceite-demonstracao-dev.md §2). r99 and r100 are built here with
real digests: the SHA-256 of OCI indexes published, with their children, in each
artifact's own repository through the model's public API. Before each scenario ``stable``
of every member points at r99, put there through the same API. A green run proves the use
cases over the reference models; it proves nothing about hosted ECR or S3.
"""
from dataclasses import dataclass, field, replace
import unittest
from unittest import mock

from distroless_factory.adapters.ecr_registry import EcrImageRegistry, RegistryDestination, image_base_repositories
from distroless_factory.adapters.s3_receipts import S3TerminalReceipts
from distroless_factory.adapters.s3_states import S3UnitStates
from distroless_factory.catalog.units import catalog_artifacts
from distroless_factory.lifecycle.identity import BuildTag, ReleaseId, ReleaseRef, UnitId
from distroless_factory.lifecycle.model import (
    Environment, ImageCandidate, OperationPhase, PromotionPolicy, Release,
)
from distroless_factory.lifecycle.ports import Indeterminate
from distroless_factory.lifecycle.usecases import (
    READ_BACK_ATTEMPTS, Attempt, EndCause, UnitOutcome, execute_promotion, plan_promotion,
)
from tests.reference_ecr.model import ECRError
from tests.reference_s3.model import FakeBucket
from tests.unit.adapters.ecr_model_transport import (
    ACCOUNT, REGION, STAMP, EcrModelTransport, Publisher, ordinary_world, repository_of, stable_digests,
)
from tests.unit.adapters.model_transport import ModelTransport
from tests.unit.lifecycle.usecase_fakes import DEV, GO, OP, PRODUCER, PY, World, context

PY13 = UnitId('python3-13')
UNITS = (GO, PY13, PY)
MEMBERS = tuple(name for unit in UNITS for name in unit.unit.members)
RUNS = (99, 100)


def publish_releases(publisher):
    """One index per member and run, children first, in the member's repository: {(name, run): (text, digest)}."""
    return {(name, run): publisher.index(repository_of(name), f'{name}-r{run}') for name in MEMBERS for run in RUNS}


def _release(run, published):
    ref = ReleaseRef(PRODUCER, ReleaseId.parse(f'r{run}-a1'))
    tag = BuildTag(STAMP, ref.release_id)
    return Release(ref, 'a' * 40, tuple(ImageCandidate(name, published[name, run][1], tag) for name in MEMBERS))


def _reference():
    world = ordinary_world()
    publisher = Publisher(world)
    for name in MEMBERS:
        publisher.repository(repository_of(name))
    published = publish_releases(publisher)
    return published, _release(99, published), _release(100, published)


PUBLISHED, OLDER, NEWER = _reference()


class _Recorder:
    """The bridge; each ECR operation is appended to the shared call log first."""

    def __init__(self, bridge, log):
        self._bridge, self._log = bridge, log
        self.region = bridge.region

    def describe_tag(self, registry_id, repository, tag):
        self._log.append(('ECR.describe_tag', repository, tag))
        return self._bridge.describe_tag(registry_id, repository, tag)

    def get_manifest(self, registry_id, repository, digest, accepted):
        self._log.append(('ECR.get_manifest', repository, digest))
        return self._bridge.get_manifest(registry_id, repository, digest, accepted)

    def put_image(self, registry_id, repository, manifest, media_type, tag, digest):
        self._log.append(('ECR.put_image', repository, digest))
        return self._bridge.put_image(registry_id, repository, manifest, media_type, tag, digest)

    def describe_repository(self, registry_id, repository):
        self._log.append(('ECR.describe_repository', repository))
        return self._bridge.describe_repository(registry_id, repository)


class _Registry:
    """The ECR adapter as the use cases see it; each port call is logged as the application fake logs it."""

    def __init__(self, adapter, log):
        self._adapter, self._log = adapter, log

    def read_stable(self, environment, artifact):
        self._log.append(('ImageRegistry.read_stable', environment, artifact))
        return self._adapter.read_stable(environment, artifact)

    def copy_image(self, image, source, target):
        self._log.append(('ImageRegistry.copy_image', image, source, target))
        return self._adapter.copy_image(image, source, target)

    def write_stable(self, environment, image):
        self._log.append(('ImageRegistry.write_stable', environment, image))
        return self._adapter.write_stable(environment, image)


class _States:
    def __init__(self, adapter, log):
        self._adapter, self._log = adapter, log

    def read(self, environment, artifact):
        self._log.append(('UnitStates.read', environment, artifact))
        return self._adapter.read(environment, artifact)

    def write(self, state):
        self._log.append(('UnitStates.write', state))
        return self._adapter.write(state)


class _Receipts:
    def __init__(self, adapter, log):
        self._adapter, self._log = adapter, log

    def create(self, receipt):
        self._log.append(('TerminalReceipts.create', receipt))
        return self._adapter.create(receipt)

    def read(self, environment, unit, op_id):
        self._log.append(('TerminalReceipts.read', environment, unit, op_id))
        return self._adapter.read(environment, unit, op_id)

    def history(self, environment, unit):
        self._log.append(('TerminalReceipts.history', environment, unit))
        return self._adapter.history(environment, unit)

    def record(self, evidence):
        self._log.append(('TerminalReceipts.record', evidence))
        return self._adapter.record(evidence)

    def evidence(self, environment, unit, op_id):
        self._log.append(('TerminalReceipts.evidence', environment, unit, op_id))
        return self._adapter.evidence(environment, unit, op_id)


@dataclass
class Run:
    world: World
    ports: object
    model: object = None
    adapter: object = None
    observer: object = None
    publisher: object = None
    client: object = None
    mark: int = 0
    start: int = 0
    end: int = 0
    report: object = None
    calls: list = field(default_factory=list)

    @property
    def ecr(self):
        return self.model is not None

    def port_calls(self, start, stop=None):
        return [call for call in self.world.calls[start:stop] if not call[0].startswith('ECR.')]

    def ecr_calls(self, start=None, stop=None):
        return [call for call in self.world.calls[self.start if start is None else start:
                                                  self.end if stop is None else stop]
                if call[0].startswith('ECR.')]


def arrange(ecr, *, immutable=None):
    """r99 is current in DEV, with stable on its indexes; r100 is approved for every unit."""
    world = World()
    for environment in Environment:
        world.policy[environment] = PromotionPolicy(environment, True, UNITS, environment.minimum_soak)
    world.current(world.publish(OLDER))
    world.publish(NEWER)
    if not ecr:
        return Run(world, world.ports, mark=len(world.calls))
    model = ordinary_world()
    publisher = Publisher(model)
    for name in catalog_artifacts():
        if name == immutable:
            publisher.repository(repository_of(name), mutability='IMMUTABLE')
        else:
            publisher.repository(repository_of(name))
    assert publish_releases(publisher) == PUBLISHED  # deterministic bytes: the same digests
    for name in MEMBERS:
        publisher.point(repository_of(name), 'stable', PUBLISHED[name, 99][0])
    client = model.client(ACCOUNT, REGION)  # the bridge's client; the observer is another one (R-M8)
    adapter = EcrImageRegistry((RegistryDestination(
        DEV, ACCOUNT, REGION, image_base_repositories(catalog_artifacts()),
        _Recorder(EcrModelTransport(client), world.calls)),))
    transport = ModelTransport(FakeBucket(page_size=1))
    ports = replace(world.ports, registry=_Registry(adapter, world.calls),
                    states=_States(S3UnitStates(transport), world.calls),
                    receipts=_Receipts(S3TerminalReceipts(transport), world.calls))
    for record in world.states.values():
        ports.states.write(record)  # the prior promotion, stored as the application fake holds it
    return Run(world, ports, model, adapter, model.client(ACCOUNT, REGION), publisher, client, len(world.calls))


def report_signature(report, exact):
    """What the report says; without ``exact`` the error texts count only by presence (adapter wording)."""
    text = (lambda value: value) if exact else bool
    return (report.attempt, report.cause, text(report.detail), report.plan, report.replan, report.aggregate_ready,
            tuple((item.unit, item.outcome, item.phase, text(item.reasons), item.receipt, item.confirmed,
                   item.unknown, item.holds) for item in report.units))


def records(run):
    """Every DEV state, the receipts and events of the operation, and stable, as each world holds them."""
    ports = run.ports
    if run.ecr:
        stable = {name: (stable_digests(run.observer, repository_of(name)) or [None])[0] for name in MEMBERS}
    else:
        stable = {name: run.world.stable.get((DEV, name)) for name in MEMBERS}
    return (tuple(ports.states.read(DEV, name) for name in catalog_artifacts()),
            tuple(ports.receipts.read(DEV, unit, OP) for unit in UNITS),
            tuple(ports.receipts.evidence(DEV, unit, OP) for unit in UNITS),
            stable)


class EcrUseCaseTests(unittest.TestCase):
    def both(self, inject=None, *, exact, immutable=None, executor=None):
        """The scenario over the oracle and over ECR; the use cases must see the same."""
        runs = []
        for ecr in (False, True):
            run = arrange(ecr, immutable=immutable)
            plan = plan_promotion(run.ports, DEV, OP)
            if inject is not None:
                inject(run)
            run.start = len(run.world.calls)
            run.report = execute_promotion(run.ports, plan, executor(run) if executor else context())
            run.end = len(run.world.calls)
            run.calls = run.port_calls(run.mark, run.end)  # the plan and the execution
            runs.append(run)
        oracle, ecr = runs
        self.assertEqual(oracle.calls, ecr.calls, 'the use cases made other port calls over ECR')
        self.assertEqual(report_signature(oracle.report, exact), report_signature(ecr.report, exact))
        self.assertEqual(records(oracle), records(ecr))
        return oracle, ecr

    @staticmethod
    def puts(run, name=None):
        return [call for call in run.ecr_calls() if call[0] == 'ECR.put_image'
                and (name is None or call[1] == repository_of(name))]

    def test_u01_d01_success_promotes_every_unit_and_moves_stable_in_the_model(self):
        oracle, ecr = self.both(exact=True)
        report = ecr.report
        self.assertEqual((report.attempt, report.cause, report.promoted, report.aggregate_ready),
                         (Attempt.CONCLUDED, None, UNITS, True))
        for name in MEMBERS:
            self.assertEqual(stable_digests(ecr.observer, repository_of(name)), [NEWER.image(name).digest])
        # Per member during the execution: the replan read, one BatchGetImage and one PutImage
        # (§8: at most 2 requests and 1 PutImage per write_stable), then the read-back.
        for name in MEMBERS:
            operations = [call[0] for call in ecr.ecr_calls() if call[1] == repository_of(name)]
            self.assertEqual(operations, ['ECR.describe_tag', 'ECR.get_manifest', 'ECR.put_image',
                                          'ECR.describe_tag'])
        # The volume of §8 for N = 4 artifacts without injected errors: plan N, replan N, writes
        # 2N with N PutImage, read-back N. The 16 DescribeRepositories of the destination check
        # belong to the composition (slice 2): 20 + 16 = 36, the lower bound of §8.
        everything = ecr.ecr_calls(ecr.mark, ecr.end)
        self.assertEqual(len(everything), 5 * len(MEMBERS))
        self.assertEqual(sum(call[0] == 'ECR.put_image' for call in everything), len(MEMBERS))

    def test_u02_d05_another_writer_moves_python_back_after_the_put(self):
        def inject(run):
            if not run.ecr:
                run.world.lost_writes.add('python3-13')
                return
            client = run.client
            real_put = client.put_image

            def put_then_other_writer(**request):
                answer = real_put(**request)
                if request['repositoryName'] == repository_of('python3-13'):
                    run.publisher.point(repository_of('python3-13'), 'stable', PUBLISHED['python3-13', 99][0])
                return answer
            patcher = mock.patch.object(client, 'put_image', wraps=client.put_image, side_effect=put_then_other_writer)
            patcher.start()
            self.addCleanup(patcher.stop)
        oracle, ecr = self.both(inject, exact=True)
        report = ecr.report
        self.assertEqual((report.attempt, report.cause), (Attempt.CONCLUDED, None))
        python = report.unit(PY13)
        self.assertEqual((python.outcome, python.phase), (UnitOutcome.FAILED, OperationPhase.READ_BACK))
        self.assertEqual(report.unit(PY).outcome, UnitOutcome.PROMOTED)  # the witness
        self.assertEqual(stable_digests(ecr.observer, repository_of('python3-13')), [OLDER.image('python3-13').digest])
        self.assertEqual(len(self.puts(ecr, 'python3-13')), 1)  # never rewritten nor compensated

    def test_u03_d06_throttled_python_read_back_ends_the_attempt(self):
        def inject(run):
            if not run.ecr:
                world = run.world
                world.fail('ImageRegistry.read_stable', Indeterminate('Python read-back throttled.'),
                           when=lambda environment, artifact: artifact == 'python3-13' and world.written('python3-13'),
                           times=READ_BACK_ATTEMPTS)
                return
            log = run.world.calls

            def after_put(request):
                return request['repositoryName'] == repository_of('python3-13') and any(
                    call[0] == 'ECR.put_image' and call[1] == repository_of('python3-13') for call in log)
            run.model.fail('describe_images', ECRError('ThrottlingException'), times=READ_BACK_ATTEMPTS, when=after_put)
        oracle, ecr = self.both(inject, exact=False)
        report = ecr.report
        self.assertEqual((report.attempt, report.cause), (Attempt.ENDED, EndCause.PORT_ERROR))
        python = report.unit(PY13)
        self.assertEqual((python.outcome, python.phase), (UnitOutcome.UNRESOLVED, OperationPhase.READ_BACK))
        self.assertIn('ThrottlingException', python.reasons[0])
        self.assertEqual(report.unit(PY).outcome, UnitOutcome.NOT_STARTED)
        self.assertEqual(self.puts(ecr, 'python3-14'), [])
        calls = ecr.ecr_calls()
        put = next(index for index, call in enumerate(calls)
                   if call[0] == 'ECR.put_image' and call[1] == repository_of('python3-13'))
        self.assertEqual([call[0] for call in calls[put:] if call[1] == repository_of('python3-13')],
                         ['ECR.put_image'] + ['ECR.describe_tag'] * READ_BACK_ATTEMPTS)  # three reads, no rewrite

    def test_u04_d04_immutable_repository_fails_the_destination_check_and_refuses_all(self):
        def executor(run):
            if not run.ecr:
                return context(passed=False)
            start = len(run.world.calls)
            check = run.adapter.check_destination(DEV, catalog_artifacts())
            self.assertIs(check.passed, False)
            self.assertEqual(len(check.findings), 1)
            self.assertIn('python3-13: DescribeRepositories', check.findings[0])
            self.assertIn('D4: imageTagMutability is IMMUTABLE', check.findings[0])
            self.assertEqual(run.world.calls[start:], [('ECR.describe_repository', repository_of(name))
                                                       for name in catalog_artifacts()])
            return context(passed=check.passed)
        oracle, ecr = self.both(exact=True, immutable='python3-13', executor=executor)
        report = ecr.report
        self.assertEqual((report.attempt, report.cause, report.promoted), (Attempt.CONCLUDED, None, ()))
        for item in report.units:
            self.assertEqual(item.outcome, UnitOutcome.REFUSED)
            self.assertIn('Global gates failed (A2-13).', item.reasons)
        self.assertEqual(self.puts(ecr), [])
        self.assertFalse(any(call[0] == 'ImageRegistry.write_stable' for call in ecr.calls))


if __name__ == '__main__':
    unittest.main()
