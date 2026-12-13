"""Each case with the documented answers, through ``botocore.stub.Stubber``: the exact request of every
call, the success and the documented errors, and the classification that follows."""
import datetime
import json
import unittest

from botocore.stub import Stubber

from hosted.ecr_conformance import images
from hosted.ecr_conformance import run_conformance as rc
from hosted.ecr_conformance.tests import support

IMAGES = images.build(support.WINDOW)
A, B = IMAGES['A'], IMAGES['B']
ACCOUNT, REPOSITORY, ABSENT = support.ACCOUNT, support.REPOSITORY, support.ABSENT
OK = {'HTTPStatusCode': 200, 'RetryAttempts': 0}
PUSHED = datetime.datetime(2026, 11, 5, tzinfo=datetime.timezone.utc)


def detail(digest, tags):
    return {'registryId': ACCOUNT, 'repositoryName': REPOSITORY, 'imageDigest': digest, 'imageTags': tags,
            'imagePushedAt': PUSHED}


class StubberCase(support.OfflineCase):
    def setUp(self):
        super().setUp()
        clock = support.Clock()
        self.run = rc.Run(support.config(), self.session(), now=clock.now, monotonic=clock.monotonic,
                          sleep=clock.sleep, log=lambda message: None)
        self.assertTrue(self.run.open_ecr())
        self.raw, self.driver = Stubber(self.run.raw), Stubber(self.run.driver_client)
        self.raw.activate()
        self.driver.activate()
        self.addCleanup(self.raw.deactivate)
        self.addCleanup(self.driver.deactivate)

    def tearDown(self):
        self.raw.assert_no_pending_responses()
        self.driver.assert_no_pending_responses()

    def result(self, case):
        return self.run.cases[case].result

    def verdict(self, name):
        return self.run.verdict(name)


class K03Tests(StubberCase):
    REQUEST = {'registryId': ACCOUNT, 'repositoryName': REPOSITORY, 'imageIds': [{'imageTag': 'stable'}]}

    def test_image_not_found_confirms_h30(self):
        self.driver.add_client_error('describe_images', 'ImageNotFoundException', 'not found', 400,
                                     expected_params=self.REQUEST)
        self.run.k03()
        self.assertEqual((self.result('K-03'), self.verdict('H-30')), (rc.CONFORME, rc.CONFIRMADA))

    def test_stubbed_zero_retries_without_a_send_does_not_confirm_h01(self):
        self.driver.add_client_error('describe_images', 'ImageNotFoundException', 'not found', 400,
                                     response_meta={'RetryAttempts': 0}, expected_params=self.REQUEST)
        self.run.k03()
        self.run.k01()
        call = self.run.recorders['driver'].calls[-1]
        self.assertEqual((call['retry_attempts'], call['sends']), (0, 0))
        self.assertEqual((self.result('K-01'), self.verdict('H-01')), (rc.INCONCLUSIVO, rc.INCONCLUSIVA))

    def test_a_present_stable_is_inconclusive(self):
        self.driver.add_response('describe_images', {'imageDetails': [detail(A.digest, ['stable'])],
                                                     'ResponseMetadata': OK}, self.REQUEST)
        self.run.k03()
        self.assertEqual((self.result('K-03'), self.verdict('H-30')), (rc.INCONCLUSIVO, rc.INCONCLUSIVA))

    def test_an_empty_200_refutes_h30(self):
        self.driver.add_response('describe_images', {'imageDetails': [], 'ResponseMetadata': OK}, self.REQUEST)
        self.run.k03()
        self.assertEqual((self.result('K-03'), self.verdict('H-30')), (rc.DIVERGENTE, rc.REFUTADA))

    def test_access_denied_and_throttling_do_not_conclude(self):
        for code, status in (('AccessDeniedException', 403), ('ThrottlingException', 400), ('ServerException', 500)):
            with self.subTest(code=code):
                self.setUp()
                self.driver.add_client_error('describe_images', code, 'x', status, expected_params=self.REQUEST)
                self.run.k03()
                self.assertEqual(self.result('K-03'), rc.INCONCLUSIVO)


class K04Tests(StubberCase):
    REPOSITORIES = {'registryId': ACCOUNT, 'repositoryNames': [ABSENT]}

    def expect(self, describe, batch, repositories=(400, 'RepositoryNotFoundException')):
        self._expect_h31_reads(describe, batch)
        # the registry-level read of the absent name (TE-2) comes last, after the two H-31 reads
        if repositories[0] == 200:
            self.raw.add_response('describe_repositories', {'repositories': [{
                'registryId': ACCOUNT, 'repositoryName': ABSENT}]}, self.REPOSITORIES)
        else:
            self.raw.add_client_error('describe_repositories', repositories[1], 'x', repositories[0],
                                      expected_params=self.REPOSITORIES)

    def _expect_h31_reads(self, describe, batch):
        self.raw.add_client_error('describe_images', describe[1], 'x', describe[0], expected_params={
            'registryId': ACCOUNT, 'repositoryName': ABSENT, 'imageIds': [{'imageTag': 'stable'}]}) \
            if describe[0] != 200 else self.raw.add_response('describe_images', {'imageDetails': []}, {
                'registryId': ACCOUNT, 'repositoryName': ABSENT, 'imageIds': [{'imageTag': 'stable'}]})
        request = {'registryId': ACCOUNT, 'repositoryName': ABSENT, 'imageIds': [{'imageDigest': A.digest}],
                   'acceptedMediaTypes': list(rc.ACCEPTED_MEDIA_TYPES)}
        if batch[0] == 200:
            self.raw.add_response('batch_get_image', {'images': [], 'failures': []}, request)
        else:
            self.raw.add_client_error('batch_get_image', batch[1], 'x', batch[0], expected_params=request)

    def test_repository_not_found_twice_confirms_h31(self):
        # a Stubber answer carries no received bytes, so TE-2 cannot count: H-31 stands, the case does not conclude
        self.expect((400, 'RepositoryNotFoundException'), (400, 'RepositoryNotFoundException'))
        self.run.k04()
        self.assertEqual((self.result('K-04'), self.verdict('H-31')), (rc.INCONCLUSIVO, rc.CONFIRMADA))

    def test_image_not_found_or_a_200_refutes_h31(self):
        for describe, batch in (((400, 'ImageNotFoundException'), (400, 'RepositoryNotFoundException')),
                                ((400, 'RepositoryNotFoundException'), (200, None))):
            with self.subTest(describe=describe, batch=batch):
                self.setUp()
                self.expect(describe, batch)
                self.run.k04()
                self.assertEqual((self.result('K-04'), self.verdict('H-31')), (rc.DIVERGENTE, rc.REFUTADA))

    def test_access_denied_does_not_conclude(self):
        self.expect((403, 'AccessDeniedException'), (400, 'RepositoryNotFoundException'))
        self.run.k04()
        self.assertEqual((self.result('K-04'), self.verdict('H-31')), (rc.INCONCLUSIVO, rc.INCONCLUSIVA))

    # TE-2: DescribeRepositories of the absent name, the last step of the case

    def te2_note(self):
        return next(note for note in self.run.cases['K-04'].notes if note.startswith('TE-2'))

    def test_te2_a_typed_400_without_received_bytes_does_not_count_and_names_only_the_absent_repository(self):
        # the counting case, with real bytes, is pinned end to end in test_run (E5PairsTests)
        self.expect((400, 'RepositoryNotFoundException'), (400, 'RepositoryNotFoundException'))
        self.run.k04()
        self.assertEqual(self.result('K-04'), rc.INCONCLUSIVO)
        self.assertIn('does not carry', self.te2_note())
        step = self.run.cases['K-04'].steps[-1]
        self.assertEqual(step['step'], 'DescribeRepositories on the absent name (TE-2)')
        self.assertEqual([call['operation'] for call in step['calls']], ['DescribeRepositories'])
        self.assertEqual(step['calls'][0]['request']['repositoryNames'], [ABSENT])

    def test_te2_a_403_leaves_the_case_inconclusive_and_h31_untouched(self):
        self.expect((400, 'RepositoryNotFoundException'), (400, 'RepositoryNotFoundException'),
                    repositories=(403, 'AccessDeniedException'))
        self.run.k04()
        self.assertEqual((self.result('K-04'), self.verdict('H-31')), (rc.INCONCLUSIVO, rc.CONFIRMADA))
        self.assertIn('did not conclude', self.te2_note())

    def test_te2_another_400_does_not_count_either(self):
        for code in ('InvalidParameterException', 'ValidationException', 'ImageNotFoundException'):
            with self.subTest(code=code):
                self.setUp()
                self.expect((400, 'RepositoryNotFoundException'), (400, 'RepositoryNotFoundException'),
                            repositories=(400, code))
                self.run.k04()
                self.assertEqual(self.result('K-04'), rc.INCONCLUSIVO)

    def test_te2_a_repository_in_the_answer_means_the_absent_name_exists(self):
        self.expect((400, 'RepositoryNotFoundException'), (400, 'RepositoryNotFoundException'),
                    repositories=(200, None))
        self.run.k04()
        self.assertEqual(self.result('K-04'), rc.DIVERGENTE)
        self.assertIn('the name exists', self.te2_note())

    def test_te2_does_not_hide_a_divergence_of_the_two_h31_reads(self):
        self.expect((400, 'ImageNotFoundException'), (400, 'RepositoryNotFoundException'),
                    repositories=(403, 'AccessDeniedException'))
        self.run.k04()
        self.assertEqual((self.result('K-04'), self.verdict('H-31')), (rc.DIVERGENTE, rc.REFUTADA))


class Te2BoundTests(unittest.TestCase):
    """te2_bound: the one recorded call must carry valid bytes, status 400 and the same code in bytes and SDK."""
    GOOD = {'operation': 'DescribeRepositories', 'status': 400, 'wire_validation': 'VALID',
            'wire_error_code': 'RepositoryNotFoundException', 'code': 'RepositoryNotFoundException'}

    def bound(self, *calls):
        case = rc.CaseRecord('K-04')
        case.steps.append({'step': 'x', 'calls': [dict(call) for call in calls]})
        return rc.Run.te2_bound(case)

    def test_the_agreeing_call_binds(self):
        self.assertTrue(self.bound(self.GOOD))

    def test_each_field_that_disagrees_unbinds(self):
        for field, value in (('status', 200), ('status', 403), ('wire_validation', 'response bytes are not UTF-8'),
                             ('wire_error_code', 'FutureUnknownException'), ('wire_error_code', None),
                             ('code', 'ImageNotFoundException'), ('code', None)):
            with self.subTest(field=field, value=value):
                self.assertFalse(self.bound({**self.GOOD, field: value}))

    def test_exactly_one_describe_repositories_call_is_needed(self):
        self.assertFalse(self.bound())
        self.assertFalse(self.bound(self.GOOD, self.GOOD))
        self.assertFalse(self.bound({**self.GOOD, 'operation': 'DescribeImages'}))


class LayerCheckTests(StubberCase):
    """TE-1w: BatchCheckLayerAvailability of one layer of A, sent and confirmed by this run."""
    LAYER = json.loads(A.children[0].text)['layers'][0]['digest']      # a layer of the manifest, not its config
    CONFIG = json.loads(A.children[0].text)['config']['digest']

    def setUp(self):
        super().setUp()
        self.run.layers.append(self.LAYER)
        self.request = {'registryId': ACCOUNT, 'repositoryName': REPOSITORY, 'layerDigests': [self.LAYER]}
        self.case = self.run.cases['K-05']

    def answer(self, layers, failures=()):
        # a Stubber answer always carries the status 200: the exact-200 rule is pinned end to end in test_run
        self.raw.add_response('batch_check_layer_availability', {'layers': list(layers), 'failures': list(failures)},
                              self.request)

    def available(self, digest=None, availability='AVAILABLE'):
        return {'layerDigest': digest or self.LAYER, 'layerAvailability': availability}

    def test_a_200_with_the_layer_available_and_no_failure_counts(self):
        self.answer([self.available()])
        result, note = self.run.layer_check(self.case, A)
        self.assertEqual(result, rc.CONFORME)
        self.assertIn('AVAILABLE', note)
        step = self.case.steps[-1]
        self.assertEqual(step['step'], 'BatchCheckLayerAvailability of a layer of A (TE-1w)')
        self.assertEqual(step['calls'][0]['request']['repositoryName'], REPOSITORY)
        self.assertEqual(step['calls'][0]['request']['layerDigests'], [self.LAYER])

    def test_the_digest_asked_is_a_layer_of_the_manifest_and_never_its_config(self):
        self.assertNotEqual(self.LAYER, self.CONFIG)
        self.assertEqual(rc.Run.layer_digests(A)[0], self.LAYER)
        self.assertNotIn(self.CONFIG, rc.Run.layer_digests(A))
        self.run.layers[:] = [self.CONFIG]                    # only the config was confirmed
        self.assertEqual(self.run.layer_check(self.case, A)[0], rc.INCONCLUSIVO)
        self.assertEqual(self.case.steps, [])                 # and nothing was sent
        self.run.layers[:] = [self.CONFIG, self.LAYER]        # both confirmed: the layer is the one asked
        self.answer([self.available()])
        self.assertEqual(self.run.layer_check(self.case, A)[0], rc.CONFORME)
        self.assertEqual(self.case.steps[-1]['calls'][0]['request']['layerDigests'], [self.LAYER])

    def test_a_layer_reported_any_other_way_diverges(self):
        for label, layers, failures in (
                ('unavailable', [self.available(availability='UNAVAILABLE')], []),
                ('archived', [self.available(availability='ARCHIVED')], []),
                ('another digest', [self.available(digest='sha256:' + 'e' * 64)], []),
                ('two entries', [self.available(), self.available()], []),
                ('no entry', [], []),
                ('a failure', [self.available()], [{'layerDigest': self.LAYER, 'failureCode': 'MissingLayerDigest'}])):
            with self.subTest(label=label):
                self.setUp()
                self.answer(layers, failures)
                self.assertEqual(self.run.layer_check(self.case, A)[0], rc.DIVERGENTE)

    def test_an_answer_that_does_not_conclude_is_inconclusive(self):
        self.raw.add_client_error('batch_check_layer_availability', 'AccessDeniedException', 'x', 403,
                                  expected_params=self.request)
        self.assertEqual(self.run.layer_check(self.case, A)[0], rc.INCONCLUSIVO)

    def test_no_confirmed_layer_means_no_call_at_all(self):
        self.run.layers.clear()
        result, note = self.run.layer_check(self.case, A)
        self.assertEqual(result, rc.INCONCLUSIVO)
        self.assertIn('not made', note)
        self.assertEqual(self.case.steps, [])

    def test_the_check_names_a_layer_of_a_and_never_another_digest(self):
        self.run.layers[:] = ['sha256:' + 'f' * 64]       # confirmed, but not one of A's layers
        self.assertEqual(self.run.layer_check(self.case, A)[0], rc.INCONCLUSIVO)
        self.assertEqual(self.case.steps, [])

    def test_a_layer_the_repository_already_had_is_a_confirmed_layer(self):
        self.run.layers.clear()
        image = images.ConformanceImage('X', A.children[0], (), (A.blobs[0],))
        self.raw.add_response('initiate_layer_upload', {'uploadId': '00000000-0000-0000-0000-000000000001',
                                                        'partSize': 10485760},
                              {'registryId': ACCOUNT, 'repositoryName': REPOSITORY})
        blob = A.blobs[0]
        self.raw.add_response('upload_layer_part', {'lastByteReceived': blob.size - 1},
                              {'registryId': ACCOUNT, 'repositoryName': REPOSITORY,
                               'uploadId': '00000000-0000-0000-0000-000000000001', 'partFirstByte': 0,
                               'partLastByte': blob.size - 1, 'layerPartBlob': blob.data})
        self.raw.add_client_error('complete_layer_upload', 'LayerAlreadyExistsException', 'x', 400)
        self.raw.add_client_error('put_image', 'ServerException', 'x', 500)
        self.run.upload(self.case, image, tag='ki10-w-X')
        self.assertEqual(self.run.layers, [blob.digest])


class K10Tests(StubberCase):
    def setUp(self):
        super().setUp()
        self.run.stable_now = B.digest
        self.put = {'registryId': ACCOUNT, 'repositoryName': REPOSITORY, 'imageManifest': B.top.text,
                    'imageManifestMediaType': images.OCI_INDEX, 'imageTag': 'stable', 'imageDigest': A.digest}
        self.read = {'registryId': ACCOUNT, 'repositoryName': REPOSITORY, 'imageIds': [{'imageTag': 'stable'}]}

    def test_digest_does_not_match_and_stable_untouched_conform(self):
        self.raw.add_client_error('put_image', 'ImageDigestDoesNotMatchException', 'x', 400, expected_params=self.put)
        self.driver.add_response('describe_images', {'imageDetails': [detail(B.digest, ['stable'])]}, self.read)
        self.run.k10()
        self.assertEqual((self.result('K-10'), self.verdict('H-33')), (rc.CONFORME, rc.CONFIRMADA))

    def test_an_accepted_put_refutes_h33(self):
        self.raw.add_response('put_image', {'image': {'registryId': ACCOUNT, 'repositoryName': REPOSITORY,
                                                      'imageId': {'imageDigest': B.digest, 'imageTag': 'stable'},
                                                      'imageManifest': B.top.text,
                                                      'imageManifestMediaType': images.OCI_INDEX}},
                              self.put)
        self.driver.add_response('describe_images', {'imageDetails': [detail(B.digest, ['stable'])]}, self.read)
        self.run.k10()
        self.assertEqual((self.result('K-10'), self.verdict('H-33')), (rc.DIVERGENTE, rc.REFUTADA))


class K13Tests(StubberCase):
    def setUp(self):
        super().setUp()
        self.digest = images.absent_digest(support.WINDOW)
        self.request = {'registryId': ACCOUNT, 'repositoryName': REPOSITORY,
                        'imageIds': [{'imageDigest': self.digest}],
                        'acceptedMediaTypes': list(rc.ACCEPTED_MEDIA_TYPES)}

    def test_the_documented_shape_confirms_h35_and_no_put_is_sent(self):
        self.driver.add_response('batch_get_image', {'images': [], 'failures': [
            {'imageId': {'imageDigest': self.digest}, 'failureCode': 'ImageNotFound', 'failureReason': 'x'}],
            'ResponseMetadata': OK}, self.request)
        self.run.k13()
        self.assertEqual((self.result('K-13'), self.verdict('H-35'), self.verdict('H-12')),
                         (rc.CONFORME, rc.CONFIRMADA, rc.CONFIRMADA))

    def test_a_failure_without_the_digest_refutes_h35(self):
        self.driver.add_response('batch_get_image', {'images': [], 'failures': [
            {'failureCode': 'ImageNotFound'}], 'ResponseMetadata': OK}, self.request)
        self.run.k13()
        self.assertEqual(self.verdict('H-35'), rc.REFUTADA)
        self.assertEqual(self.result('K-13'), rc.INCONCLUSIVO)  # W3 makes the adapter Indeterminate

    def test_two_items_refute_h12(self):
        self.driver.add_response('batch_get_image', {'images': [], 'failures': [
            {'imageId': {'imageDigest': self.digest}, 'failureCode': 'ImageNotFound'},
            {'imageId': {'imageDigest': self.digest}, 'failureCode': 'ImageNotFound'}], 'ResponseMetadata': OK},
            self.request)
        self.run.k13()
        self.assertEqual(self.verdict('H-12'), rc.REFUTADA)

    # H-12 coherent with CL-13 W2 (#108): equal images of the one digest count as one item.

    def image(self, tag, **change):
        """One entry of the answer seen in K-07 of the DEV window (run 42735858377): the requested digest,
        an index, one tag."""
        entry = {'registryId': ACCOUNT, 'repositoryName': REPOSITORY,
                 'imageId': {'imageDigest': self.digest, 'imageTag': tag},
                 'imageManifestMediaType': images.OCI_INDEX, 'imageManifest': A.top.text}
        entry.update(change)
        return entry

    def h12(self, answer):
        """K-13 on a fresh run whose BatchGetImage answers 200 with ``answer``: the H-12 verdict, what it
        observed, and how many PutImage the case sent."""
        clock = support.Clock()
        run = rc.Run(support.config(), self.session(), now=clock.now, monotonic=clock.monotonic,
                     sleep=clock.sleep, log=lambda message: None)
        self.assertTrue(run.open_ecr())
        with Stubber(run.raw) as raw, Stubber(run.driver_client) as driver:
            driver.add_response('batch_get_image', {**answer, 'ResponseMetadata': OK}, self.request)
            run.k13()
            raw.assert_no_pending_responses()
            driver.assert_no_pending_responses()
        calls = run.cases['K-13'].steps[-1]['calls']
        puts = [call for call in calls if call['operation'] == 'PutImage']
        return run.verdict('H-12'), run.hypotheses['H-12']['observed'], len(puts)

    def test_equal_images_of_the_one_digest_confirm_h12_as_in_the_k07_window(self):
        for tags in (['stable', 'ki10-build'], ['stable', 'ki10-build', 'other'], [f't{n}' for n in range(100)],
                     ['stable', 'stable']):
            with self.subTest(images=len(tags), tags=tags[:2]):
                answer = {'images': [self.image(tag) for tag in tags], 'failures': []}
                self.assertEqual(self.h12(answer),
                                 (rc.CONFIRMADA, [f'CONFIRMADA: 1 items ({len(tags)} equal images)'], 0))
        untagged = {'images': [self.image('x'), self.image('x')], 'failures': []}
        for entry in untagged['images']:
            del entry['imageId']['imageTag']
        self.assertEqual(self.h12(untagged), (rc.CONFIRMADA, ['CONFIRMADA: 1 items (2 equal images)'], 0))

    def test_images_that_differ_in_any_of_the_five_fields_refute_h12(self):
        changes = {
            'registryId': {'registryId': 'another-registry'},
            'repositoryName': {'repositoryName': 'another-repository'},
            'imageId.imageDigest': {'imageId': {'imageDigest': B.digest, 'imageTag': 'ki10-build'}},
            'imageManifestMediaType': {'imageManifestMediaType': images.DOCKER_LIST},
            'imageManifest': {'imageManifest': A.top.text + '\n'},
        }
        for field, change in changes.items():
            for entries in ([self.image('stable'), self.image('ki10-build', **change)],
                            [self.image('stable'), self.image('stable'), self.image('ki10-build', **change)]):
                with self.subTest(field=field, images=len(entries)):
                    verdict, observed, puts = self.h12({'images': entries, 'failures': []})
                    self.assertEqual((verdict, observed, puts), (rc.REFUTADA, [f'REFUTADA: {len(entries)} items'], 0))

    def test_failures_or_no_item_keep_the_count_and_refute_h12(self):
        failure = {'imageId': {'imageDigest': self.digest}, 'failureCode': 'ImageNotFound'}
        equal = [self.image('stable'), self.image('ki10-build')]
        answers = {
            'equal images and a failure': ({'images': equal, 'failures': [failure]}, 3),
            'one image and a failure': ({'images': equal[:1], 'failures': [failure]}, 2),
            'two failures': ({'images': [], 'failures': [failure, failure]}, 2),
            'no item': ({'images': [], 'failures': []}, 0),
            'equal images and no failures list': ({'images': equal}, 2),
        }
        for name, (answer, items) in answers.items():
            with self.subTest(name):
                self.assertEqual(self.h12(answer), (rc.REFUTADA, [f'REFUTADA: {items} items'], 0))

    def test_one_image_alone_still_confirms_h12(self):
        self.assertEqual(self.h12({'images': [self.image('stable')], 'failures': []}),
                         (rc.CONFIRMADA, ['CONFIRMADA: 1 items'], 0))

    def test_entries_that_are_not_objects_and_fields_that_are_not_text_never_match(self):
        # The Stubber refuses these shapes, so they go to the count as the recorder would keep them.
        image = rc.sanitize(self.image('stable'))
        record = image['imageManifest']
        self.assertEqual(set(record), {'sha256', 'length'})
        pairs = {
            'two equal strings': ('x', 'x'),
            'two None': (None, None),
            'two equal lists': ([image], [image]),
            'an image and a string': (image, 'x'),
            'imageId a string': (dict(image, imageId='x'), dict(image, imageId='x')),
            'registryId a number': (dict(image, registryId=1), dict(image, registryId=1)),
            'repositoryName a list': (dict(image, repositoryName=['r']), dict(image, repositoryName=['r'])),
            'imageDigest a number': (dict(image, imageId={'imageDigest': 1}), dict(image, imageId={'imageDigest': 1})),
            'media type a boolean': (dict(image, imageManifestMediaType=True),
                                     dict(image, imageManifestMediaType=True)),
            'manifest a number': (dict(image, imageManifest=5), dict(image, imageManifest=5)),
            'manifest record with a numeric sha256': (dict(image, imageManifest={'sha256': 1, 'length': 2}),
                                                      dict(image, imageManifest={'sha256': 1, 'length': 2})),
            'manifest record with a boolean length': (dict(image, imageManifest=dict(record, length=True)),
                                                      dict(image, imageManifest=dict(record, length=True))),
            'manifest record with another key': (dict(image, imageManifest=dict(record, extra='x')),
                                                 dict(image, imageManifest=dict(record, extra='x'))),
            'manifest as text and as its record': (dict(image, imageManifest=A.top.text), image),
            # #110: only images whose imageId.imageDigest is text are "of the same digest".
            'no imageId': ({key: value for key, value in image.items() if key != 'imageId'},
                           {key: value for key, value in image.items() if key != 'imageId'}),
            'imageId null': (dict(image, imageId=None), dict(image, imageId=None)),
            'imageId without a digest': (dict(image, imageId={'imageTag': 'stable'}),
                                         dict(image, imageId={'imageTag': 'ki10-build'})),
            'imageDigest null': (dict(image, imageId={'imageDigest': None}),
                                 dict(image, imageId={'imageDigest': None})),
        }
        for name, entries in pairs.items():
            with self.subTest(name):
                self.assertEqual(rc.h12_items(list(entries), []), 2)
        other_tag = dict(image, imageId=dict(image['imageId'], imageTag='ki10-build'))
        self.assertEqual(rc.h12_items([image, other_tag], []), 1)
        as_text = dict(image, imageManifest=A.top.text)
        self.assertEqual(rc.h12_items([as_text, dict(as_text)], []), 1)
        # Unlike W2 of the adapter, which matches None with None and then refuses the image (W6 to W9), the
        # count joins only images whose digest is text (#110): images with no digest stay one item each.
        self.assertEqual(rc.h12_items([{}, {'imageId': {}}, {'imageId': None}], []), 3)
        self.assertEqual(rc.h12_items([{}, {}, {}], []), 3)
        # The owner's text says "text"; read literally, an empty or blank digest is text (declared in the IR).
        empty = dict(image, imageId={'imageDigest': ''})
        self.assertEqual(rc.h12_items([empty, dict(empty)], []), 1)
        self.assertEqual(rc.h12_items([empty, dict(image, imageId={'imageDigest': ' '})], []), 2)
        self.assertEqual(rc.h12_items(None, None), 0)
        self.assertEqual(rc.h12_items([image, image], ()), 2)

    def test_images_without_a_text_digest_refute_h12(self):
        # #110 (P3-1 of the review of #108): the finding's shape, live through K-13.
        def without_digest(tag):
            entry = self.image(tag)
            del entry['imageId']['imageDigest']
            return entry

        no_image_id = [{key: value for key, value in self.image(tag).items() if key != 'imageId'}
                       for tag in ('a', 'b', 'c')]
        answers = {
            'three images without imageId': ({'images': no_image_id, 'failures': []}, 3),
            'two images whose imageId has only a tag': (
                {'images': [without_digest('stable'), without_digest('ki10-build')], 'failures': []}, 2),
        }
        for name, (answer, items) in answers.items():
            with self.subTest(name):
                self.assertEqual(self.h12(answer), (rc.REFUTADA, [f'REFUTADA: {items} items'], 0))
        with_digest = {'images': [self.image('stable'), self.image('ki10-build')], 'failures': []}
        self.assertEqual(self.h12(with_digest), (rc.CONFIRMADA, ['CONFIRMADA: 1 items (2 equal images)'], 0))


class K14Tests(StubberCase):
    def setUp(self):
        super().setUp()
        self.run.stable_now = B.digest
        base = {'registryId': ACCOUNT, 'repositoryName': REPOSITORY, 'imageIds': [{'imageTag': 'stable'}]}
        self.with_max = dict(base, maxResults=1)
        self.with_filter = dict(base, filter={'imageStatus': 'ANY'})

    def test_refusal_and_acceptance_as_assumed(self):
        self.raw.add_client_error('describe_images', 'InvalidParameterException', 'x', 400,
                                  expected_params=self.with_max)
        self.raw.add_response('describe_images', {'imageDetails': [detail(B.digest, ['stable'])]}, self.with_filter)
        self.run.k14()
        self.assertEqual((self.result('K-14'), self.verdict('H-34/maxResults'), self.verdict('H-34/filter')),
                         (rc.OBSERVADO, rc.CONFIRMADA, rc.CONFIRMADA))

    def test_the_other_answers_are_recorded(self):
        self.raw.add_response('describe_images', {'imageDetails': [detail(B.digest, ['stable'])]}, self.with_max)
        self.raw.add_client_error('describe_images', 'InvalidParameterException', 'x', 400,
                                  expected_params=self.with_filter)
        self.run.k14()
        self.assertEqual((self.verdict('H-34/maxResults'), self.verdict('H-34/filter')), (rc.REFUTADA, rc.REFUTADA))


class K02Tests(StubberCase):
    REQUEST = {'registryId': ACCOUNT, 'repositoryNames': [REPOSITORY]}

    def repository(self, **changes):
        value = {'registryId': ACCOUNT, 'repositoryName': REPOSITORY,
                 'repositoryArn': f'arn:aws:ecr:us-east-1:{ACCOUNT}:repository/{REPOSITORY}',
                 'imageTagMutability': 'IMMUTABLE_WITH_EXCLUSION',
                 'imageTagMutabilityExclusionFilters': [{'filterType': 'WILDCARD', 'filter': 'stable'}]}
        value.update(changes)
        return {'repositories': [value], 'ResponseMetadata': OK}

    def test_the_documented_repository_conforms(self):
        self.driver.add_response('describe_repositories', self.repository(), self.REQUEST)
        self.run.k02()
        self.assertEqual(self.result('K-02'), rc.CONFORME)

    def test_another_mutability_or_a_missing_repository_diverges(self):
        self.driver.add_response('describe_repositories', self.repository(imageTagMutability='MUTABLE'), self.REQUEST)
        self.run.k02()
        self.assertEqual(self.result('K-02'), rc.DIVERGENTE)
        self.setUp()
        self.driver.add_client_error('describe_repositories', 'RepositoryNotFoundException', 'x', 400,
                                     expected_params=self.REQUEST)
        self.run.k02()
        self.assertEqual(self.result('K-02'), rc.DIVERGENTE)

    def test_access_denied_does_not_conclude(self):
        self.driver.add_client_error('describe_repositories', 'AccessDeniedException', 'x', 403,
                                     expected_params=self.REQUEST)
        self.run.k02()
        self.assertEqual(self.result('K-02'), rc.INCONCLUSIVO)


class UploadTests(StubberCase):
    """The layer API of §11.2 with its documented answers; an existing layer is already present."""

    def test_an_existing_layer_is_accepted_and_a_lost_child_is_a_residue(self):
        blob = A.blobs[0]
        image = images.ConformanceImage('X', A.children[0], (), (blob,))
        self.raw.add_response('initiate_layer_upload', {'uploadId': '00000000-0000-0000-0000-000000000001',
                                                        'partSize': 10485760},
                              {'registryId': ACCOUNT, 'repositoryName': REPOSITORY})
        self.raw.add_response('upload_layer_part', {'lastByteReceived': blob.size - 1},
                              {'registryId': ACCOUNT, 'repositoryName': REPOSITORY,
                               'uploadId': '00000000-0000-0000-0000-000000000001', 'partFirstByte': 0,
                               'partLastByte': blob.size - 1, 'layerPartBlob': blob.data})
        self.raw.add_client_error('complete_layer_upload', 'LayerAlreadyExistsException', 'x', 400)
        self.raw.add_client_error('put_image', 'ServerException', 'x', 500)
        case = self.run.cases['K-05']
        self.assertFalse(self.run.upload(case, image, tag='ki10-w-X'))
        self.assertEqual(self.run.owned, [])
        self.assertEqual([residue['digest'] for residue in self.run.residues], [A.children[0].digest])



class K07Tests(StubberCase):
    def setUp(self):
        super().setUp()
        self.run.stable_now = A.digest
        self.fetch = {'registryId': ACCOUNT, 'repositoryName': REPOSITORY, 'imageIds': [{'imageDigest': A.digest}],
                      'acceptedMediaTypes': list(rc.ACCEPTED_MEDIA_TYPES)}
        self.put = {'registryId': ACCOUNT, 'repositoryName': REPOSITORY, 'imageManifest': A.top.text,
                    'imageManifestMediaType': images.OCI_INDEX, 'imageTag': 'stable', 'imageDigest': A.digest}
        self.read = {'registryId': ACCOUNT, 'repositoryName': REPOSITORY, 'imageIds': [{'imageTag': 'stable'}]}
        self.driver.add_response('batch_get_image', {'images': [{
            'registryId': ACCOUNT, 'repositoryName': REPOSITORY, 'imageId': {'imageDigest': A.digest},
            'imageManifest': A.top.text, 'imageManifestMediaType': images.OCI_INDEX}], 'failures': [],
            'ResponseMetadata': OK}, self.fetch)

    def test_image_already_exists_is_the_path_and_stable_stays_on_a(self):
        self.driver.add_client_error('put_image', 'ImageAlreadyExistsException', 'x', 400, expected_params=self.put)
        self.driver.add_response('describe_images', {'imageDetails': [detail(A.digest, ['stable'])],
                                                     'ResponseMetadata': OK}, self.read)
        self.run.k07()
        self.assertEqual(self.result('K-07'), rc.CONFORME)

    def test_a_200_is_recorded_as_an_observation(self):
        self.driver.add_response('put_image', {'image': {'registryId': ACCOUNT, 'repositoryName': REPOSITORY,
                                                         'imageId': {'imageDigest': A.digest, 'imageTag': 'stable'},
                                                         'imageManifest': A.top.text,
                                                         'imageManifestMediaType': images.OCI_INDEX},
                                               'ResponseMetadata': OK}, self.put)
        self.driver.add_response('describe_images', {'imageDetails': [detail(A.digest, ['stable'])],
                                                     'ResponseMetadata': OK}, self.read)
        self.run.k07()
        self.assertEqual(self.result('K-07'), rc.OBSERVADO)

    def test_a_tag_already_exists_on_stable_diverges(self):
        self.driver.add_client_error('put_image', 'ImageTagAlreadyExistsException', 'x', 400, expected_params=self.put)
        self.driver.add_response('describe_images', {'imageDetails': [detail(A.digest, ['stable'])],
                                                     'ResponseMetadata': OK}, self.read)
        self.run.k07()
        self.assertEqual(self.result('K-07'), rc.DIVERGENTE)


class K09Tests(StubberCase):
    def setUp(self):
        super().setUp()
        self.run.uploaded.update(A=True, B=True)
        self.tag = rc.build_tag(support.WINDOW, 'A')

    def expect(self, name, code):
        manifest = IMAGES[name].top
        request = {'registryId': ACCOUNT, 'repositoryName': REPOSITORY, 'imageManifest': manifest.text,
                   'imageManifestMediaType': images.OCI_INDEX, 'imageTag': self.tag, 'imageDigest': manifest.digest}
        if code is None:
            self.raw.add_response('put_image', {'image': {'registryId': ACCOUNT, 'repositoryName': REPOSITORY,
                'imageId': {'imageDigest': manifest.digest, 'imageTag': self.tag},
                'imageManifest': manifest.text, 'imageManifestMediaType': manifest.media_type}}, request)
        else:
            self.raw.add_client_error('put_image', code, 'x', 400, expected_params=request)

    def test_both_readings_of_h06(self):
        for code, verdict in (('ImageAlreadyExistsException', rc.CONFIRMADA),
                              ('ImageTagAlreadyExistsException', rc.REFUTADA)):
            with self.subTest(code=code):
                self.setUp()
                self.expect('B', 'ImageTagAlreadyExistsException')
                self.expect('A', code)
                self.run.k09()
                self.assertEqual((self.result('K-09'), self.verdict('H-06')), (rc.OBSERVADO, verdict))

    def test_an_immutable_tag_that_accepts_another_image_diverges(self):
        self.expect('B', None)
        self.expect('A', 'ImageAlreadyExistsException')
        self.run.k09()
        self.assertEqual(self.result('K-09'), rc.DIVERGENTE)


class K11Wire:
    """Ordered HTTP bytes: K-11 needs a functional receipt, which Stubber omits.

    Keep the same request/response fixtures and assertions, but exercise the
    parser instead of inventing a wire_validation/ownership observation.
    """
    service = 'ecr'

    def __init__(self):
        self.pending = []

    def add_response(self, method, response, expected_params):
        self.pending.append((method, expected_params, 200, response))

    def add_client_error(self, method, code, message, status, *, expected_params):
        self.pending.append((method, expected_params, status, {'__type': code, 'message': message}))

    def __call__(self, request, **kwargs):
        assert self.pending, 'unexpected HTTP call'
        method, expected, status, response = self.pending.pop(0)
        target = request.headers['X-Amz-Target']
        target = target.decode() if isinstance(target, bytes) else target
        assert target.split('.')[-1] == ''.join(part.title() for part in method.split('_'))
        assert json.loads(request.body) == expected, 'request differs from the frozen K-11 fixture'
        return support.aws_response(status, json.dumps(response).encode())

    def assert_no_pending_responses(self):
        assert not self.pending, 'K-11 did not consume the expected HTTP responses'


class K11Tests(StubberCase):
    http_boundary = True

    def setUp(self):
        support.OfflineCase.setUp(self)
        self.raw = self.driver = K11Wire()
        clock = support.Clock()
        self.run = rc.Run(support.config(), self.session(self.raw), now=clock.now,
                          monotonic=clock.monotonic, sleep=clock.sleep, log=lambda message: None)
        self.assertTrue(self.run.open_ecr())
        self.addCleanup(self.run.raw.close)
        self.addCleanup(self.run.driver_client.close)
        self.run.uploaded['A'] = True
        self.nl = IMAGES['A-nl'].top
        self.first = {'registryId': ACCOUNT, 'repositoryName': REPOSITORY, 'imageManifest': self.nl.text,
                      'imageManifestMediaType': images.OCI_INDEX, 'imageDigest': A.digest}
        self.second = {'registryId': ACCOUNT, 'repositoryName': REPOSITORY, 'imageManifest': self.nl.text,
                       'imageManifestMediaType': images.OCI_INDEX, 'imageTag': rc.build_tag(support.WINDOW, 'nl')}

    def stored(self, digest, text):
        self.raw.add_response('put_image', {'image': {'registryId': ACCOUNT, 'repositoryName': REPOSITORY,
            'imageId': {'imageDigest': digest, 'imageTag': rc.build_tag(support.WINDOW, 'nl')},
            'imageManifest': text, 'imageManifestMediaType': images.OCI_INDEX}}, self.second)
        self.raw.add_response('batch_get_image', {'images': [{
            'registryId': ACCOUNT, 'repositoryName': REPOSITORY, 'imageId': {'imageDigest': digest},
            'imageManifest': text, 'imageManifestMediaType': images.OCI_INDEX}], 'failures': []}, {
            'registryId': ACCOUNT, 'repositoryName': REPOSITORY, 'imageIds': [{'imageDigest': digest}],
            'acceptedMediaTypes': list(rc.ACCEPTED_MEDIA_TYPES)})

    def test_the_bytes_sent_are_kept_with_their_own_digest(self):
        self.raw.add_client_error('put_image', 'ImageDigestDoesNotMatchException', 'x', 400, expected_params=self.first)
        self.stored(self.nl.digest, self.nl.text)
        self.run.k11()
        self.assertEqual((self.result('K-11'), self.verdict('H-33')), (rc.CONFORME, rc.CONFIRMADA))
        self.assertEqual(self.run.owned, [self.nl.digest])

    def test_the_digest_of_a_for_a_nl_refutes_h33(self):
        self.raw.add_client_error('put_image', 'ImageDigestDoesNotMatchException', 'x', 400, expected_params=self.first)
        self.stored(A.digest, A.top.text)
        self.run.k11()
        self.assertEqual((self.result('K-11'), self.verdict('H-33')), (rc.DIVERGENTE, rc.REFUTADA))
        self.assertEqual(self.run.owned, [])
        self.assertEqual([row['digest'] for row in self.run.residues], [self.nl.digest])
        self.assertEqual(self.run.residues[0]['reported_digest'], A.digest)

    def test_an_accepted_mismatch_refutes_h33(self):
        self.raw.add_response('put_image', {'image': {'registryId': ACCOUNT, 'repositoryName': REPOSITORY,
            'imageId': {'imageDigest': self.nl.digest}, 'imageManifest': self.nl.text,
            'imageManifestMediaType': images.OCI_INDEX}}, self.first)
        self.raw.add_client_error('put_image', 'ImageAlreadyExistsException', 'x', 400, expected_params=self.second)
        self.run.k11()
        self.assertEqual(self.verdict('H-33'), rc.REFUTADA)
        self.assertEqual(self.run.owned, [self.nl.digest])


class K01Tests(StubberCase):
    def test_a_retried_driver_answer_refutes_h01(self):
        request = {'registryId': ACCOUNT, 'repositoryName': REPOSITORY, 'imageIds': [{'imageTag': 'stable'}]}
        self.driver.add_client_error('describe_images', 'ImageNotFoundException', 'x', 400, expected_params=request,
                                     response_meta={'RetryAttempts': 1})
        self.run.k03()
        self.run.k01()
        self.assertEqual((self.result('K-01'), self.verdict('H-01')), (rc.DIVERGENTE, rc.REFUTADA))

    def test_no_driver_answer_is_inconclusive(self):
        self.run.k01()
        self.assertEqual((self.result('K-01'), self.verdict('H-01')), (rc.INCONCLUSIVO, rc.INCONCLUSIVA))

if __name__ == '__main__':
    unittest.main()
