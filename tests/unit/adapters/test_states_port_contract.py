"""The common UnitStates contract on the application fake and public S3 model."""
from dataclasses import replace
import unittest

from distroless_factory.adapters.s3_states import S3UnitStates
from distroless_factory.lifecycle.model import ArtifactState, Hold, HoldCause, Watermark
from distroless_factory.lifecycle.ports import AccessDenied, Indeterminate, UnitStates
from tests.reference_s3.model import FakeBucket, S3Error
from tests.unit.adapters.model_transport import ModelTransport
from tests.unit.lifecycle.usecase_fakes import DEV, GO, HOM, OP, PY, World, release


def state(artifact='go1-26', environment=DEV, run=100):
    candidate = release(run)
    return ArtifactState(environment, artifact, candidate.ref, candidate.image(artifact).digest,
                         Watermark(candidate.ref))


class CommonStatesContract:
    """Only guarantees represented by both implementations of the shared port."""

    def test_implements_the_complete_port(self):
        self.assertIsInstance(self.port, UnitStates)

    def test_absence_is_confirmed(self):
        self.assertIsNone(self.port.read(DEV, 'go1-26'))

    def test_write_then_read_preserves_the_whole_state(self):
        record = replace(state(), hold=Hold(HoldCause.INCOMPLETE_OPERATION,
                                            'Promotion needs reconciliation.', release(101).ref, OP))
        self.assertIsNone(self.port.write(record))
        self.assertEqual(self.port.read(DEV, record.artifact), record)

    def test_last_write_wins(self):
        first, second = state(), state(run=101)
        self.port.write(first)
        self.port.write(second)
        self.assertEqual(self.port.read(DEV, first.artifact), second)

    def test_identical_write_is_confirmed(self):
        record = state()
        self.port.write(record)
        self.assertIsNone(self.port.write(record))
        self.assertEqual(self.port.read(DEV, record.artifact), record)

    def test_environments_and_neighboring_artifacts_stay_separate(self):
        records = (state(), state('go1-26-dev'), state(PY.unit.members[0]), state(environment=HOM))
        for record in records:
            self.port.write(record)
        for record in records:
            self.assertEqual(self.port.read(record.environment, record.artifact), record)
        self.assertIsNone(self.port.read(HOM, 'go1-26-dev'))

    def test_read_errors_are_never_absence(self):
        record = state()
        self.port.write(record)
        for error_type in (AccessDenied, Indeterminate):
            with self.subTest(error=error_type.__name__):
                self.inject('read', error_type)
                with self.assertRaises(error_type):
                    self.port.read(DEV, record.artifact)
                self.assertEqual(self.port.read(DEV, record.artifact), record)

    def test_write_errors_never_claim_confirmation_or_change_prior_state(self):
        first, second = state(), state(run=101)
        self.port.write(first)
        for error_type in (AccessDenied, Indeterminate):
            with self.subTest(error=error_type.__name__):
                self.inject('write', error_type)
                with self.assertRaises(error_type):
                    self.port.write(second)
                self.assertEqual(self.port.read(DEV, first.artifact), first)


class ApplicationFakeStatesContractTests(CommonStatesContract, unittest.TestCase):
    def setUp(self):
        self.world = World()
        self.port = self.world.ports.states

    def inject(self, method, error_type):
        self.world.fail(f'UnitStates.{method}', error_type('Injected common port error.'))


class AdapterStatesContractTests(CommonStatesContract, unittest.TestCase):
    def setUp(self):
        self.bucket = FakeBucket(page_size=1)
        self.port = S3UnitStates(ModelTransport(self.bucket))

    def inject(self, method, error_type):
        status, code = (403, 'AccessDenied') if error_type is AccessDenied else (503, 'SlowDown')
        self.bucket.fail('get_object' if method == 'read' else 'put_object', S3Error(status, code))


if __name__ == '__main__':
    unittest.main()
