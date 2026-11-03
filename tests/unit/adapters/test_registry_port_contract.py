"""The common ImageRegistry contract on the application fake and on EcrImageRegistry (CL-13 §10.3).

Only what both implementations represent, in DEV. The adapter runs over the KI-07
bridge in the ordinary world of §10.1; candidates are published in the model through its
public API, index and children, and both implementations receive the same
``ImageCandidate`` objects, whose digest is the SHA-256 of the published index bytes.
Out of the battery: ``copy_image``, HOM, mutability, archiving, malformed answers and
request counts, which the fake does not represent (test_ecr_registry covers them).
"""
import unittest

from distroless_factory.adapters.ecr_registry import EcrImageRegistry, RegistryDestination, image_base_repositories
from distroless_factory.catalog.units import catalog_artifacts
from distroless_factory.lifecycle.model import Environment, StableObservation
from distroless_factory.lifecycle.ports import AccessDenied, ImageRegistry, Indeterminate
from tests.reference_ecr.model import ECRError
from tests.unit.adapters.ecr_model_transport import (
    ACCOUNT, REGION, EcrModelTransport, Publisher, candidate, ordinary_world, repository_of,
)
from tests.unit.lifecycle.usecase_fakes import World

DEV = Environment.DEV
NEIGHBOURS = ('go1-26', 'go1-26-dev', 'python3-13')
RUNS = (100, 101)


def publish_candidates(publisher):
    """Publish one index per (artifact, run) in its repository; the candidate digest is its SHA-256."""
    published = {}
    for artifact in NEIGHBOURS:
        for run in RUNS:
            _, digest = publisher.index(repository_of(artifact), f'{artifact}-r{run}')
            published[artifact, run] = candidate(artifact, digest, run)
    return published


def _reference_candidates():
    world = ordinary_world()
    publisher = Publisher(world)
    for artifact in NEIGHBOURS:
        publisher.repository(repository_of(artifact))
    return publish_candidates(publisher)


# The ImageCandidate objects both implementations receive (CL-13 §10.3).
CANDIDATES = _reference_candidates()


class CommonRegistryContract:
    """No ECR-specific assertion; every candidate is a published index in the model."""

    def candidates(self, artifact, *runs):
        return tuple(CANDIDATES[artifact, run] for run in runs)

    def test_implements_the_complete_port(self):
        self.assertIsInstance(self.port, ImageRegistry)

    def test_absent_stable_is_confirmed_and_names_the_request(self):
        self.assertEqual(self.port.read_stable(DEV, 'go1-26'), StableObservation(DEV, 'go1-26', None))

    def test_write_then_read_returns_the_candidate(self):
        (image,) = self.candidates('go1-26', 100)
        self.assertIsNone(self.port.write_stable(DEV, image))
        self.assertEqual(self.port.read_stable(DEV, 'go1-26'), StableObservation(DEV, 'go1-26', image.digest))

    def test_the_same_write_again_does_not_raise_and_stable_stays(self):
        (image,) = self.candidates('go1-26', 100)
        self.port.write_stable(DEV, image)
        self.assertIsNone(self.port.write_stable(DEV, image))
        self.assertEqual(self.port.read_stable(DEV, 'go1-26').digest, image.digest)

    def test_another_release_moves_stable_without_compare_and_swap(self):
        first, second = self.candidates('go1-26', 100, 101)
        self.port.write_stable(DEV, first)
        self.port.write_stable(DEV, second)
        self.assertEqual(self.port.read_stable(DEV, 'go1-26').digest, second.digest)
        self.port.write_stable(DEV, first)  # the last writer wins, even moving back
        self.assertEqual(self.port.read_stable(DEV, 'go1-26').digest, first.digest)

    def test_neighbouring_artifacts_never_mix(self):
        images = {artifact: self.candidates(artifact, 100)[0] for artifact in NEIGHBOURS}
        self.port.write_stable(DEV, images['go1-26-dev'])
        self.assertEqual(self.port.read_stable(DEV, 'go1-26').digest, None)
        self.assertEqual(self.port.read_stable(DEV, 'python3-13').digest, None)
        for artifact in ('go1-26', 'python3-13'):
            self.port.write_stable(DEV, images[artifact])
        for artifact, image in images.items():
            self.assertEqual(self.port.read_stable(DEV, artifact), StableObservation(DEV, artifact, image.digest))
        self.assertEqual(len({image.digest for image in images.values()}), 3)

    def test_read_errors_are_never_absence_and_the_next_read_works(self):
        for error_type in (AccessDenied, Indeterminate):
            with self.subTest(error=error_type.__name__):
                self.inject('read_stable', error_type)
                with self.assertRaises(error_type):
                    self.port.read_stable(DEV, 'go1-26')
                self.assertEqual(self.port.read_stable(DEV, 'go1-26').digest, None)

    def test_write_errors_before_the_effect_raise_and_stable_stays(self):
        first, second = self.candidates('go1-26', 100, 101)
        self.port.write_stable(DEV, first)
        for error_type in (AccessDenied, Indeterminate):
            with self.subTest(error=error_type.__name__):
                self.inject('write_stable', error_type)
                with self.assertRaises(error_type):
                    self.port.write_stable(DEV, second)
                self.assertEqual(self.port.read_stable(DEV, 'go1-26').digest, first.digest)


class ApplicationFakeRegistryContractTests(CommonRegistryContract, unittest.TestCase):
    def setUp(self):
        self.world = World()
        self.port = self.world.ports.registry

    def inject(self, method, error_type):
        self.world.fail(f'ImageRegistry.{method}', error_type('Injected common port error.'))


class AdapterRegistryContractTests(CommonRegistryContract, unittest.TestCase):
    def setUp(self):
        self.model = ordinary_world()
        publisher = Publisher(self.model)
        for artifact in catalog_artifacts():
            publisher.repository(repository_of(artifact))
        # Index and children of every candidate, published in this world through the public
        # API: deterministic bytes, so the digests are those of the shared candidates.
        self.assertEqual(publish_candidates(publisher), CANDIDATES)
        self.port = EcrImageRegistry((RegistryDestination(
            DEV, ACCOUNT, REGION, image_base_repositories(catalog_artifacts()),
            EcrModelTransport(self.model.client(ACCOUNT, REGION))),))

    def inject(self, method, error_type):
        code = 'AccessDeniedException' if error_type is AccessDenied else 'ServerException'
        # read_stable: its one DescribeImages; write_stable: the PutImage, before any effect.
        self.model.fail('describe_images' if method == 'read_stable' else 'put_image', ECRError(code))


if __name__ == '__main__':
    unittest.main()
