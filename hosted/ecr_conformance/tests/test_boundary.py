"""KI-11 review F2 applied here: the boundary refuses every form of a call outside CL-13 §11.1, before it
is built, so nothing is sent; the controls inside the boundary go through."""
import unittest

from distroless_factory.drivers.ecr import new_ecr_client

from hosted.ecr_conformance import run_conformance as rc
from hosted.ecr_conformance.tests import support

ACCOUNT, REPOSITORY, ABSENT = support.ACCOUNT, support.REPOSITORY, support.ABSENT
OWNED = 'sha256:' + 'a' * 64
LAYER = 'sha256:' + 'c' * 64      # a layer the run sent and the repository confirmed (TE-1w)


class BoundaryCase(support.OfflineCase):
    def client(self, label):
        self.ecr = support.FakeEcr()
        client = new_ecr_client(self.session(self.ecr), support.REGION)
        operations = rc.RAW_OPERATIONS if label == 'raw' else rc.DRIVER_OPERATIONS
        reads = frozenset({REPOSITORY, ABSENT}) if label == 'raw' else frozenset({REPOSITORY})
        self.boundary = rc.Boundary(service='ecr', account=ACCOUNT, operations=operations, reads=reads,
                                    writes=frozenset({REPOSITORY}), owned=lambda: frozenset({OWNED}),
                                    layers=lambda: frozenset({LAYER}))
        self.recorder = rc.Recorder(label, support.Clock().now, support.Clock().monotonic)
        rc.instrument(client, label=label, boundary=self.boundary, recorder=self.recorder)
        return client

    def assertRefused(self, call):
        with self.assertRaises(rc.BoundaryRefused):
            call()
        self.assertEqual(self.ecr.calls, [])
        self.assertEqual([entry['sends'] for entry in self.recorder.calls], [0] * len(self.recorder.calls))


class RawClientTests(BoundaryCase):
    def setUp(self):
        super().setUp()
        self.raw = self.client('raw')

    def test_boundary_decisions_preserve_names_and_delete_authority(self):
        # Decision assertions discriminate removed guards even if the SDK would
        # later reject a malformed request for an unrelated reason.
        for operation in rc.RAW_OPERATIONS - {'DescribeRepositories'}:
            for name in (None, '', 'image-base-go1-26'):
                with self.subTest(operation=operation, name=name):
                    self.assertTrue(self.boundary.problems(operation, {
                        'registryId': ACCOUNT, 'repositoryName': name,
                        'imageIds': [{'imageDigest': OWNED}]}))
        for digest, refused in ((OWNED, False), ('sha256:' + 'b' * 64, True)):
            self.assertEqual(bool(self.boundary.problems('BatchDeleteImage', {
                'registryId': ACCOUNT, 'repositoryName': REPOSITORY,
                'imageIds': [{'imageDigest': digest}]})), refused)
        self.assertEqual(self.boundary.problems('DescribeImages', {
            'registryId': ACCOUNT, 'repositoryName': ABSENT}), [])
        self.assertTrue(self.boundary.problems('PutImage', {
            'registryId': ACCOUNT, 'repositoryName': ABSENT}))

    def test_a_layer_check_of_a_layer_the_run_sent_in_the_conformance_repository_goes_through(self):
        # TE-1w: the one admitted form of BatchCheckLayerAvailability
        self.assertEqual(self.boundary.problems('BatchCheckLayerAvailability', {
            'registryId': ACCOUNT, 'repositoryName': REPOSITORY, 'layerDigests': [LAYER]}), [])
        self.raw.batch_check_layer_availability(registryId=ACCOUNT, repositoryName=REPOSITORY, layerDigests=[LAYER])
        self.assertEqual(self.ecr.operations(), ['BatchCheckLayerAvailability'])
        self.assertEqual(self.boundary.refused, [])

    def test_every_other_form_of_a_layer_check_is_refused_before_it_is_sent(self):
        other = 'sha256:' + 'd' * 64
        for label, params in (
                ('the absent name', {'repositoryName': ABSENT, 'layerDigests': [LAYER]}),
                ('another repository', {'repositoryName': 'image-base-go1-26', 'layerDigests': [LAYER]}),
                ('no repository', {'layerDigests': [LAYER]}),
                ('a layer the run did not send', {'repositoryName': REPOSITORY, 'layerDigests': [other]}),
                ('an image digest of the run', {'repositoryName': REPOSITORY, 'layerDigests': [OWNED]}),
                ('two layers', {'repositoryName': REPOSITORY, 'layerDigests': [LAYER, LAYER]}),
                ('no layers', {'repositoryName': REPOSITORY, 'layerDigests': []}),
                ('a digest that is not a list', {'repositoryName': REPOSITORY, 'layerDigests': LAYER}),
                ('no digests', {'repositoryName': REPOSITORY}),
                ('a token', {'repositoryName': REPOSITORY, 'layerDigests': [LAYER], 'nextToken': 't'})):
            with self.subTest(label=label):
                self.assertTrue(self.boundary.problems('BatchCheckLayerAvailability',
                                                       dict(params, registryId=ACCOUNT)))
        self.assertTrue(self.boundary.problems('BatchCheckLayerAvailability', {
            'registryId': '111122223333', 'repositoryName': REPOSITORY, 'layerDigests': [LAYER]}))
        self.assertRefused(lambda: self.raw.batch_check_layer_availability(
            registryId=ACCOUNT, repositoryName=ABSENT, layerDigests=[LAYER]))
        self.assertRefused(lambda: self.raw.batch_check_layer_availability(
            registryId=ACCOUNT, repositoryName=REPOSITORY, layerDigests=[OWNED]))

    def test_the_default_boundary_knows_no_layer_and_refuses_the_check(self):
        boundary = rc.Boundary(service='ecr', account=ACCOUNT, operations=rc.RAW_OPERATIONS,
                               reads=frozenset({REPOSITORY, ABSENT}), writes=frozenset({REPOSITORY}),
                               owned=lambda: frozenset({OWNED}))
        self.assertTrue(boundary.problems('BatchCheckLayerAvailability', {
            'registryId': ACCOUNT, 'repositoryName': REPOSITORY, 'layerDigests': [LAYER]}))

    def test_describe_repositories_without_names_is_refused(self):
        self.assertRefused(lambda: self.raw.describe_repositories(registryId=ACCOUNT))

    def test_describe_repositories_with_only_a_token_is_refused(self):
        self.assertRefused(lambda: self.raw.describe_repositories(registryId=ACCOUNT, nextToken='t'))

    def test_describe_repositories_with_two_names_or_a_production_name_is_refused(self):
        self.assertRefused(lambda: self.raw.describe_repositories(registryId=ACCOUNT,
                                                                  repositoryNames=[REPOSITORY, ABSENT]))
        self.assertRefused(lambda: self.raw.describe_repositories(registryId=ACCOUNT,
                                                                  repositoryNames=['image-base-go1-26']))

    def test_a_production_repository_is_refused_in_every_operation(self):
        for method, params in (('describe_images', {'imageIds': [{'imageTag': 'stable'}]}),
                               ('batch_get_image', {'imageIds': [{'imageTag': 'stable'}]}),
                               ('put_image', {'imageManifest': '{}', 'imageTag': 'stable'}),
                               ('initiate_layer_upload', {}),
                               ('batch_delete_image', {'imageIds': [{'imageDigest': OWNED}]})):
            with self.subTest(method=method):
                self.assertRefused(lambda: getattr(self.raw, method)(registryId=ACCOUNT,
                                                                     repositoryName='image-base-go1-26', **params))

    def test_a_call_without_a_repository_name_is_refused_in_every_operation(self):
        # Request item 5 ("inclusive sem nome") and KI-11 review F2: refused before the call is built, also
        # where the service model would refuse it later; nothing is sent.
        for method, params in (('describe_images', {'imageIds': [{'imageTag': 'stable'}]}),
                               ('batch_get_image', {'imageIds': [{'imageTag': 'stable'}]}),
                               ('put_image', {'imageManifest': '{}', 'imageTag': 'stable'}),
                               ('initiate_layer_upload', {}),
                               ('batch_delete_image', {'imageIds': [{'imageDigest': OWNED}]})):
            with self.subTest(method=method):
                self.assertRefused(lambda: getattr(self.raw, method)(registryId=ACCOUNT, **params))

    def test_a_listing_without_a_name_or_with_a_token_is_refused(self):
        self.assertRefused(lambda: self.raw.describe_images(registryId=ACCOUNT, repositoryName=REPOSITORY,
                                                            nextToken='t'))

    def test_registry_id_absent_or_of_another_account_is_refused(self):
        self.assertRefused(lambda: self.raw.describe_images(repositoryName=REPOSITORY,
                                                            imageIds=[{'imageTag': 'stable'}]))
        self.assertRefused(lambda: self.raw.describe_images(registryId='111122223333', repositoryName=REPOSITORY,
                                                            imageIds=[{'imageTag': 'stable'}]))

    def test_the_absent_name_is_only_read(self):
        for method, params in (('put_image', {'imageManifest': '{}'}), ('initiate_layer_upload', {}),
                               ('batch_delete_image', {'imageIds': [{'imageDigest': OWNED}]})):
            with self.subTest(method=method):
                self.assertRefused(lambda: getattr(self.raw, method)(registryId=ACCOUNT, repositoryName=ABSENT,
                                                                     **params))

    def test_a_delete_of_an_image_the_run_does_not_own_is_refused(self):
        for ids in ([{'imageDigest': 'sha256:' + 'b' * 64}], [{'imageTag': 'stable'}],
                    [{'imageDigest': OWNED, 'imageTag': 'stable'}], [{'imageDigest': OWNED},
                                                                     {'imageDigest': 'sha256:' + 'b' * 64}], []):
            with self.subTest(ids=ids):
                with self.assertRaises(rc.BoundaryRefused):
                    self.raw.batch_delete_image(registryId=ACCOUNT, repositoryName=REPOSITORY, imageIds=ids)
                self.assertEqual(self.ecr.calls, [])

    def test_operations_outside_section_11_1_are_refused(self):
        self.assertRefused(lambda: self.raw.delete_repository(registryId=ACCOUNT, repositoryName=REPOSITORY))
        self.assertRefused(lambda: self.raw.update_image_storage_class(
            registryId=ACCOUNT, repositoryName=REPOSITORY, imageId={'imageTag': 'stable'},
            targetStorageClass='ARCHIVE'))
        self.assertRefused(lambda: self.raw.get_authorization_token())

    def test_the_controls_inside_the_boundary_are_sent_once(self):
        self.raw.describe_repositories(registryId=ACCOUNT, repositoryNames=[REPOSITORY])
        with self.assertRaises(Exception):
            self.raw.describe_images(registryId=ACCOUNT, repositoryName=ABSENT, imageIds=[{'imageTag': 'stable'}])
        self.raw.initiate_layer_upload(registryId=ACCOUNT, repositoryName=REPOSITORY)
        self.assertEqual(self.ecr.operations(), ['DescribeRepositories', 'DescribeImages', 'InitiateLayerUpload'])
        self.assertEqual([entry['sends'] for entry in self.recorder.calls], [1, 1, 1])
        self.assertEqual(self.boundary.refused, [])


class DriverClientTests(BoundaryCase):
    def setUp(self):
        super().setUp()
        self.driver = self.client('driver')

    def test_the_driver_client_does_not_check_layers(self):
        self.assertRefused(lambda: self.driver.batch_check_layer_availability(
            registryId=ACCOUNT, repositoryName=REPOSITORY, layerDigests=[LAYER]))

    def test_the_driver_client_never_reaches_the_absent_name_nor_writes_layers(self):
        self.assertRefused(lambda: self.driver.describe_images(registryId=ACCOUNT, repositoryName=ABSENT,
                                                               imageIds=[{'imageTag': 'stable'}]))
        self.assertRefused(lambda: self.driver.initiate_layer_upload(registryId=ACCOUNT, repositoryName=REPOSITORY))
        self.assertRefused(lambda: self.driver.batch_delete_image(registryId=ACCOUNT, repositoryName=REPOSITORY,
                                                                  imageIds=[{'imageDigest': OWNED}]))


class StsTests(support.OfflineCase):
    def test_only_get_caller_identity_without_parameters(self):
        boundary = rc.Boundary(service='sts', account=ACCOUNT, operations=frozenset(), reads=frozenset(),
                               writes=frozenset(), owned=frozenset)
        self.assertEqual(boundary.problems('GetCallerIdentity', {}), [])
        self.assertTrue(boundary.problems('AssumeRole', {'RoleArn': support.ROLE_ARN}))
        self.assertTrue(boundary.problems('GetCallerIdentity', {'x': 1}))


if __name__ == '__main__':
    unittest.main()
