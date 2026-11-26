"""CL-13 §10.4: the adapter-only scenarios S-01 to S-29, and the rows of §4.2, §5.2,
§6.2, §6.5 and §7.

"Model" runs through the KI-07 bridge (``EcrModelTransport``) in the ordinary world of
§10.1 (index media types accepted), unless a test says otherwise; "double" runs through
``ScriptedTransport`` and only produces the typed answers the model cannot produce
(§10.2). Every call checks the exact request and the number of transport operations, and
every error checks the report fields of §7.5. Results are observed through a separate
``ECRClient`` (R-M8), never through the bridge.

A green run proves the adapter over the reference model and the scripted answers; it
proves nothing about hosted ECR. The hypotheses the model switches (H-03, H-05, H-11)
are named where a test depends on them.
"""
import json
import unittest
from unittest import mock

from distroless_factory.adapters.ecr_registry import (
    ACCEPTED_MEDIA_TYPES, COPY_IMAGE_UNAVAILABLE, INDEX_MEDIA_TYPES, STABLE_TAG, DescribedImage,
    DescribedRepository, EcrImageRegistry, FetchedManifest, FetchFailure, ImageDescription,
    ManifestFetch, PutImageEcho, RegistryDestination, RepositoryCheck, RepositoryDescription,
    image_base_repositories,
)
from distroless_factory.adapters.s3_receipts import ResponseLost, StorageError
from distroless_factory.catalog.units import catalog_artifacts
from distroless_factory.lifecycle.model import Environment, StableObservation
from distroless_factory.lifecycle.ports import (
    AccessDenied, ImageRegistry, Indeterminate, PortError, RecordIntegrityError,
)
from tests.reference_ecr.model import (
    DOCKER_MANIFEST_V2, ECRError, FakeWorld, IMAGE_FAILURE_CODES, OCI_INDEX, OCI_MANIFEST,
)
from tests.reference_ecr.model import ResponseLost as ModelResponseLost
from tests.unit.adapters.ecr_model_transport import (
    ACCOUNT, OTHER_ACCOUNT, OTHER_REGION, REGION, EcrModelTransport, Publisher, candidate,
    index_document, ordinary_world, repository_of, sha256, stable_digests,
)
from tests.unit.adapters.scripted_transport import ScriptedTransport, Step

DEV, HOM = Environment.DEV, Environment.HOM
ARTIFACTS = catalog_artifacts()
GO, GO_DEV, PY13 = 'go1-26', 'go1-26-dev', 'python3-13'
REPO = repository_of(GO)
INDEX_TEXT = index_document([sha256('child-a'), sha256('child-b')], 'double')
INDEX_DIGEST = sha256(INDEX_TEXT)
OTHER_DIGEST = sha256('another index')
LOCATION = f'{ACCOUNT}/{REPO}'


def adapter(transport, *, registry_id=ACCOUNT, region=REGION, artifacts=ARTIFACTS, environment=DEV):
    return EcrImageRegistry((RegistryDestination(environment, registry_id, region,
                                                 image_base_repositories(artifacts), transport),))


class Recorder:
    """Logs every transport call and its outcome before returning it; delegates unchanged."""

    def __init__(self, inner):
        self.inner = inner
        self.region = inner.region
        self.calls, self.outcomes = [], []

    def _call(self, name, *args):
        self.calls.append((name, *args))
        try:
            result = getattr(self.inner, name)(*args)
        except BaseException as error:
            self.outcomes.append(error)
            raise
        self.outcomes.append(result)
        return result

    def describe_tag(self, *args):
        return self._call('describe_tag', *args)

    def get_manifest(self, *args):
        return self._call('get_manifest', *args)

    def put_image(self, *args):
        return self._call('put_image', *args)

    def describe_repository(self, *args):
        return self._call('describe_repository', *args)

    def count(self, name):
        return sum(call[0] == name for call in self.calls)


def entry(digest=INDEX_DIGEST, *, tags=(STABLE_TAG,), status='ACTIVE', registry_id=ACCOUNT, repository=REPO):
    return DescribedImage(registry_id, repository, digest, tags, status)


def described(*entries, next_token=None):
    return ImageDescription(tuple(entries), next_token)


def fetched(manifest=INDEX_TEXT, *, media_type=OCI_INDEX, digest=INDEX_DIGEST, registry_id=ACCOUNT,
            repository=REPO):
    return ManifestFetch((FetchedManifest(registry_id, repository, digest, media_type, manifest),), ())


def failed(code, *, digest=INDEX_DIGEST, reason='scripted'):
    return ManifestFetch((), (FetchFailure(digest, None, code, reason),))


def repository_answer(name=REPO, *, registry_id=ACCOUNT, arn=None, mutability='IMMUTABLE_WITH_EXCLUSION',
                      filters=(('WILDCARD', STABLE_TAG),), next_token=None):
    arn = f'arn:aws:ecr:{REGION}:{ACCOUNT}:repository/{name}' if arn is None else arn
    return RepositoryDescription((DescribedRepository(registry_id, name, arn, mutability, filters),), next_token)


def describe_step(answer, repository=REPO):
    return Step('describe_tag', (ACCOUNT, repository, STABLE_TAG), answer)


def get_step(answer, digest=INDEX_DIGEST, repository=REPO):
    return Step('get_manifest', (ACCOUNT, repository, digest, ACCEPTED_MEDIA_TYPES), answer)


def put_step(answer, manifest=INDEX_TEXT, media_type=OCI_INDEX, digest=INDEX_DIGEST, repository=REPO):
    return Step('put_image', (ACCOUNT, repository, manifest, media_type, STABLE_TAG, digest), answer)


def repository_step(answer, repository=REPO):
    return Step('describe_repository', (ACCOUNT, repository), answer)


class RegistryCase(unittest.TestCase):
    """Shared report assertions (CL-13 §7.5) and the two arrangements."""

    hypotheses = {}

    def model(self, *repositories, world=None):
        """The ordinary model world with ``repositories`` provisioned as P-MUT requires."""
        self.world = world if world is not None else ordinary_world(**self.hypotheses)
        self.publisher = Publisher(self.world)
        self.observer = self.world.client(ACCOUNT, REGION)
        for artifact in repositories:
            self.publisher.repository(repository_of(artifact))
        self.bridge = EcrModelTransport(self.world.client(ACCOUNT, REGION))
        self.transport = Recorder(self.bridge)
        self.registry = adapter(self.transport)
        return self.registry

    def scripted(self, *steps, artifacts=ARTIFACTS):
        transport = ScriptedTransport(steps, region=REGION)
        self.addCleanup(transport.assert_finished)
        return transport, adapter(transport, artifacts=artifacts)

    def assert_report(self, error, *, method, operation, subject, condition, artifact=GO,
                      location=LOCATION, put_sent=None, may=False, cause=None):
        text = str(error)
        self.assertTrue(text.startswith(f'{method} DEV/{artifact}: {operation} {location} {subject}: '), text)
        self.assertIn(condition, text)
        if put_sent is None:
            self.assertNotIn('put_sent=', text)
        else:
            self.assertIn(f'put_sent={put_sent}', text)
        self.assertEqual('the write may have occurred' in text, may, text)
        if cause is None:
            self.assertIsNone(error.__cause__)
        else:
            self.assertIsInstance(error.__cause__, cause)

    def read_fails(self, error_type, registry=None, artifact=GO):
        with self.assertRaises(error_type) as caught:
            (registry or self.registry).read_stable(DEV, artifact)
        return caught.exception

    def write_fails(self, error_type, image, registry=None):
        with self.assertRaises(error_type) as caught:
            (registry or self.registry).write_stable(DEV, image)
        return caught.exception


# --------------------------------------------------------------------------------------
# read_stable (§5; S-01 to S-09)
# --------------------------------------------------------------------------------------

class ReadStableTests(RegistryCase):
    def test_s01_e01_repository_without_stable_is_confirmed_absent(self):
        self.model(GO)
        self.assertEqual(self.registry.read_stable(DEV, GO), StableObservation(DEV, GO, None))
        self.assertEqual(self.transport.calls, [('describe_tag', ACCOUNT, REPO, STABLE_TAG)])
        self.assertEqual(self.transport.outcomes[0].code, 'ImageNotFoundException')  # §7.3, the only absence

    def test_s01_v1_to_v9_pass_returns_the_digest_of_the_single_entry(self):
        self.model(GO)
        _, digest = self.publisher.index(REPO, 'r99', tag=STABLE_TAG)
        self.assertEqual(self.registry.read_stable(DEV, GO), StableObservation(DEV, GO, digest))
        self.assertEqual(self.transport.calls, [('describe_tag', ACCOUNT, REPO, STABLE_TAG)])

    def test_s02_e02_5_4_missing_repository_is_indeterminate_never_absence(self):
        self.model(GO)
        error = self.read_fails(Indeterminate, artifact='java21')
        self.assert_report(error, method='read_stable', artifact='java21', operation='DescribeImages',
                           location=f'{ACCOUNT}/image-base-java21', subject='tag=stable',
                           condition=f"code='RepositoryNotFoundException'", cause=StorageError)
        self.assertIn(f'configured repository not found in {ACCOUNT}/{REGION}: not absence', str(error))
        self.assertEqual(self.transport.count('describe_tag'), 1)

    def test_s03_e03_5_6_denied_reads_are_access_denied(self):
        for code in ('AccessDeniedException', 'ExpiredTokenException', 'UnrecognizedClientException',
                     'NotAuthorized'):
            with self.subTest(code=code):
                self.model(GO)
                self.world.fail('describe_images', ECRError(code))
                error = self.read_fails(AccessDenied)
                self.assert_report(error, method='read_stable', operation='DescribeImages',
                                   subject='tag=stable', condition=f'code={code!r}', cause=StorageError)
                self.assertEqual(self.transport.count('describe_tag'), 1)

    def test_s04_e04_5_6_throttling_server_errors_and_lost_responses_are_indeterminate(self):
        for fault, condition in ((ECRError('ThrottlingException'), "status=400 code='ThrottlingException'"),
                                 (ECRError('ServerException'), "status=500 code='ServerException'"),
                                 (ECRError('InternalFailure'), "status=500 code='InternalFailure'"),
                                 (ECRError('ServiceUnavailable'), "status=503 code='ServiceUnavailable'"),
                                 (ECRError('InvalidParameterException'), "code='InvalidParameterException'"),
                                 (ECRError('ValidationException'), "code='ValidationException'"),
                                 (ECRError('ValidationError'), "code='ValidationError'"),
                                 (ECRError('RequestTimeoutException'), 'status=408'),
                                 (ModelResponseLost(False), 'response lost')):
            with self.subTest(fault=str(fault)):
                self.model(GO)
                self.publisher.index(REPO, 'r99', tag=STABLE_TAG)
                self.world.fail('describe_images', fault)
                error = self.read_fails(Indeterminate)
                self.assert_report(error, method='read_stable', operation='DescribeImages',
                                   subject='tag=stable', condition=condition,
                                   cause=ResponseLost if isinstance(fault, ModelResponseLost) else StorageError)
                self.assertEqual(self.transport.count('describe_tag'), 1)  # never repeated (§8)
                self.assertEqual(len(stable_digests(self.observer, REPO)), 1)

    def test_s05_e05_h03_archived_stable_returned_by_id_is_integrity(self):
        # H-03 alternative: DescribeImages by id returns non-ACTIVE images with their status.
        for status in ('ARCHIVED', 'ACTIVATING'):
            with self.subTest(status=status):
                self.model(GO, world=ordinary_world(describe_by_id_applies_status_filter=False))
                _, digest = self.publisher.index(REPO, 'r99', tag=STABLE_TAG)
                self.publisher.registry.set_image_status(REPO, digest, status)
                error = self.read_fails(RecordIntegrityError)
                self.assert_report(error, method='read_stable', operation='DescribeImages', subject='tag=stable',
                                   condition=f'V9: stable designates {digest} with imageStatus={status}; '
                                             f'archiving is excluded in V2 (P-ARC)')

    def test_s05_e05_h03_hidden_archive_reads_as_absence_which_only_p_arc_excludes(self):
        # H-03 default of the model: the status filter hides the archived image, so the
        # answer is ImageNotFoundException and the adapter concludes absence. This is the
        # dependency on P-ARC (CL-13 §4.3, §5.3): only IaC and IAM keep archiving out.
        self.model(GO)
        _, digest = self.publisher.index(REPO, 'r99', tag=STABLE_TAG)
        self.publisher.registry.set_image_status(REPO, digest, 'ARCHIVED')
        self.assertEqual(self.registry.read_stable(DEV, GO).digest, None)
        self.assertEqual(stable_digests(self.observer, REPO, any_status=True), [digest])

    def test_s05_v9_activating_and_archived_by_the_double_are_integrity(self):
        for status in ('ACTIVATING', 'ARCHIVED'):
            with self.subTest(status=status):
                _, registry = self.scripted(describe_step(described(entry(status=status))))
                error = self.read_fails(RecordIntegrityError, registry)
                self.assertIn(f'imageStatus={status}', str(error))

    def test_s06_e09_v1_to_v9_malformed_descriptions_are_indeterminate(self):
        good = entry()
        cases = [
            ('V1', 'a str', 'not a description'), ('V1', 'None', None),
            ('V1', 'other type', ManifestFetch((), ())),
            ('V2', 'next token', described(good, next_token='token')),
            ('V3', 'entries None', ImageDescription(None, None)),
            ('V3', 'entries list', ImageDescription([good], None)),
            ('V4', 'zero entries', described()),
            ('V4', 'two entries, same digest', described(good, good)),
            ('V4', 'two entries, two digests', described(good, entry(OTHER_DIGEST))),
            ('V5', 'dict entry', described({'imageDigest': INDEX_DIGEST})),
            ('V5', 'None entry', described(None)),
            ('V6', 'registry absent', described(entry(registry_id=None))),
            ('V6', 'repository absent', described(entry(repository=None))),
            ('V6', 'other registry', described(entry(registry_id=OTHER_ACCOUNT))),
            ('V6', 'other repository', described(entry(repository=repository_of(GO_DEV)))),
            ('V6', 'registry not text', described(entry(registry_id=111122223333))),
            ('V7', 'tags as characters', described(entry(tags=tuple('stable')))),
            ('V7', 'tags None', described(entry(tags=None))),
            ('V7', 'tags without stable', described(entry(tags=('latest',)))),
            ('V7', 'tags as list', described(entry(tags=['stable']))),
            ('V7', 'non-text tag', described(entry(tags=(STABLE_TAG, 5)))),
            ('V7', 'stable as substring', described(entry(tags=('stable-old',)))),
            ('V8', 'digest None', described(entry(None))),
            ('V8', 'short digest', described(entry('sha256:abc'))),
            ('V8', 'digest with suffix', described(entry(INDEX_DIGEST + 'x'))),
            ('V8', 'digest with newline', described(entry(INDEX_DIGEST + '\n'))),
            ('V8', 'upper-case digest', described(entry('sha256:' + 'A' * 64))),
            ('V8', 'digest not text', described(entry(5))),
            ('V9', 'unknown status', described(entry(status='SOMETHING'))),
            ('V9', 'lower-case status', described(entry(status='active'))),
            ('V9', 'status not text', described(entry(status=5))),
        ]
        for rule, label, answer in cases:
            with self.subTest(rule=rule, case=label):
                _, registry = self.scripted(describe_step(answer))
                error = self.read_fails(Indeterminate, registry)  # never None, never ValueError
                self.assert_report(error, method='read_stable', operation='DescribeImages', subject='tag=stable',
                                   condition=f'{rule}: ')

    def test_s06_v9_absent_status_is_accepted_as_active(self):
        for status in (None, 'ACTIVE'):
            for tags in ((STABLE_TAG,), ('r100', STABLE_TAG)):
                with self.subTest(status=status, tags=tags):
                    _, registry = self.scripted(describe_step(described(entry(tags=tags, status=status))))
                    self.assertEqual(registry.read_stable(DEV, GO), StableObservation(DEV, GO, INDEX_DIGEST))

    def test_s07_e13_e38_runtime_and_dev_pair_never_mix(self):
        self.model(GO, GO_DEV)
        _, runtime = self.publisher.index(REPO, 'runtime')
        _, dev = self.publisher.index(repository_of(GO_DEV), 'dev')
        self.registry.write_stable(DEV, candidate(GO_DEV, dev))
        self.assertEqual(self.registry.read_stable(DEV, GO).digest, None)
        self.assertEqual(self.registry.read_stable(DEV, GO_DEV).digest, dev)
        self.registry.write_stable(DEV, candidate(GO, runtime))
        self.assertEqual((self.registry.read_stable(DEV, GO).digest, self.registry.read_stable(DEV, GO_DEV).digest),
                         (runtime, dev))
        self.assertEqual([call[2] for call in self.transport.calls],
                         [repository_of(GO_DEV)] * 2 + [REPO, repository_of(GO_DEV)] + [REPO] * 2
                         + [REPO, repository_of(GO_DEV)])
        self.assertEqual((stable_digests(self.observer, REPO), stable_digests(self.observer, repository_of(GO_DEV))),
                         ([runtime], [dev]))

    def test_s09_e36_e37_wrong_account_or_region_is_never_absence(self):
        # H-11 both readings: another account's absent repository is 403 or RepositoryNotFound.
        for reading, expected in (('AccessDeniedException', AccessDenied),
                                  ('RepositoryNotFoundException', Indeterminate)):
            with self.subTest(destination='other account', h11=reading):
                world = ordinary_world(cross_account_absent_repository=reading)
                Publisher(world).repository(REPO)
                registry = adapter(EcrModelTransport(world.client(ACCOUNT, REGION)), registry_id=OTHER_ACCOUNT)
                with self.assertRaises(expected) as caught:
                    registry.read_stable(DEV, GO)
                self.assertIn(f'{OTHER_ACCOUNT}/{REPO}', str(caught.exception))
                with self.assertRaises(expected):
                    registry.write_stable(DEV, candidate(GO, INDEX_DIGEST))
        with self.subTest(destination='other region'):
            world = ordinary_world()
            Publisher(world).repository(REPO)
            Publisher(world).index(REPO, 'r99', tag=STABLE_TAG)
            registry = adapter(EcrModelTransport(world.client(ACCOUNT, OTHER_REGION)), region=OTHER_REGION)
            error = self.read_fails(Indeterminate, registry)
            self.assertIn(f'not found in {ACCOUNT}/{OTHER_REGION}: not absence', str(error))

    def test_s09_e36_echo_of_another_registry_or_repository_is_indeterminate(self):
        for answer in (described(entry(registry_id=OTHER_ACCOUNT)), described(entry(repository='image-base-java21'))):
            with self.subTest(answer=answer):
                _, registry = self.scripted(describe_step(answer))
                self.assertIn('V6: ', str(self.read_fails(Indeterminate, registry)))


# --------------------------------------------------------------------------------------
# The evaluation order and the defensive pairs (§7.1, §7.2, §10.2)
# --------------------------------------------------------------------------------------

DEFENSIVE_PAIRS = (
    ((404, 'ImageNotFoundException'), Indeterminate),
    ((403, 'IncompleteSignature'), AccessDenied),
    ((403, 'OptInRequired'), AccessDenied),
    ((401, 'ImageNotFoundException'), AccessDenied),
    ((413, 'RequestEntityTooLargeException'), Indeterminate),
    ((404, 'UnknownOperationException'), Indeterminate),
    ((302, ''), Indeterminate),
    ((0, ''), Indeterminate),
    ((True, 'ImageNotFoundException'), Indeterminate),   # bool is never a status
    ((400, ''), Indeterminate),
    ((400, 'imagenotfoundexception'), Indeterminate),
)


class EvaluationOrderTests(RegistryCase):
    def test_7_1_only_the_exact_pair_of_describe_tag_concludes_absence(self):
        _, registry = self.scripted(describe_step(StorageError(400, 'ImageNotFoundException')))
        self.assertEqual(registry.read_stable(DEV, GO).digest, None)

    def test_7_1_7_2_defensive_pairs_on_every_operation(self):
        image = candidate(GO, INDEX_DIGEST)
        for (status, code), expected in DEFENSIVE_PAIRS:
            error = StorageError(status, code, 'scripted')
            with self.subTest(pair=(status, code), method='read_stable'):
                _, registry = self.scripted(describe_step(error))
                self.assertIs(type(self.read_fails(expected, registry)), expected)
            with self.subTest(pair=(status, code), method='write_stable/get_manifest'):
                _, registry = self.scripted(get_step(error))
                failure = self.write_fails(expected, image, registry)
                self.assertIn('put_sent=False', str(failure))
            with self.subTest(pair=(status, code), method='write_stable/put_image'):
                _, registry = self.scripted(get_step(fetched()), put_step(error))
                failure = self.write_fails(expected, image, registry)
                self.assertIn('put_sent=True', str(failure))
            with self.subTest(pair=(status, code), method='check_destination'):
                _, registry = self.scripted(repository_step(error))
                check = registry.check_destination(DEV, (GO,))
                self.assertIsNone(check.passed)  # 401/403 and every pair without a row: not concluded

    def test_7_2_access_denied_on_put_says_the_write_was_refused(self):
        _, registry = self.scripted(get_step(fetched()), put_step(StorageError(403, 'AccessDeniedException')))
        error = self.write_fails(AccessDenied, candidate(GO, INDEX_DIGEST), registry)
        self.assert_report(error, method='write_stable', operation='PutImage',
                           subject=f'tag=stable digest={INDEX_DIGEST}', condition='the write was refused',
                           put_sent=True, cause=StorageError)

    def test_7_4_d_transport_exceptions_outside_the_two_propagate_untranslated(self):
        for raised in (RuntimeError('boom'), KeyError('k'), ValueError('transport defect'), TypeError('t')):
            for label, steps, call in (
                    ('read_stable', (describe_step(raised),), lambda r: r.read_stable(DEV, GO)),
                    ('get_manifest', (get_step(raised),), lambda r: r.write_stable(DEV, candidate(GO, INDEX_DIGEST))),
                    ('put_image', (get_step(fetched()), put_step(raised)),
                     lambda r: r.write_stable(DEV, candidate(GO, INDEX_DIGEST))),
                    ('check_destination', (repository_step(raised),), lambda r: r.check_destination(DEV, (GO,)))):
                with self.subTest(raised=type(raised).__name__, method=label):  # S-27
                    _, registry = self.scripted(*steps)
                    with self.assertRaises(type(raised)) as caught:
                        call(registry)
                    self.assertIs(caught.exception, raised)

    def test_7_4_c_value_error_only_before_the_first_transport_call(self):
        # Every malformed answer above ends as a PortError; a ValueError never follows a call.
        answers = (None, 'x', ImageDescription((entry('bad'),), None), ImageDescription((entry(status=5),), None))
        for answer in answers:
            with self.subTest(answer=answer):
                _, registry = self.scripted(describe_step(answer))
                with self.assertRaises(PortError):
                    registry.read_stable(DEV, GO)


# --------------------------------------------------------------------------------------
# Inputs and construction (§4.1, §7.4 C; S-08, S-28)
# --------------------------------------------------------------------------------------

class InputTests(RegistryCase):
    def test_s08_invalid_inputs_raise_value_error_before_any_call(self):
        transport, registry = self.scripted(artifacts=(GO, GO_DEV))
        image = candidate(GO, INDEX_DIGEST)
        calls = [
            lambda: registry.read_stable(HOM, GO), lambda: registry.read_stable('DEV', GO),
            lambda: registry.read_stable(None, GO), lambda: registry.read_stable(DEV, 'nope'),
            lambda: registry.read_stable(DEV, PY13), lambda: registry.read_stable(DEV, None),
            lambda: registry.read_stable(DEV, [GO]),
            lambda: registry.write_stable(HOM, image), lambda: registry.write_stable(DEV, 'image'),
            lambda: registry.write_stable(DEV, None), lambda: registry.write_stable(DEV, candidate(PY13, INDEX_DIGEST)),
            lambda: registry.check_destination(DEV, ()), lambda: registry.check_destination(DEV, [GO]),
            lambda: registry.check_destination(DEV, (GO, GO)), lambda: registry.check_destination(DEV, ('nope',)),
            lambda: registry.check_destination(HOM, (GO,)), lambda: registry.check_destination(DEV, (PY13,)),
            lambda: registry.check_destination(DEV, (GO, [GO_DEV])), lambda: registry.check_destination(DEV, None),
        ]
        for index, call in enumerate(calls):
            with self.subTest(case=index):
                with self.assertRaises(ValueError):
                    call()
        self.assertEqual(transport.calls, [])

    def test_s28_construction_refuses_every_invalid_destination(self):
        transport = ScriptedTransport((), region=REGION)
        mapping = image_base_repositories((GO,))
        valid = dict(environment=DEV, registry_id=ACCOUNT, region=REGION, repositories=mapping, transport=transport)
        no_region = type('NoRegion', (), {})()
        cases = {
            'environment text': dict(environment='DEV'),
            'account short': dict(registry_id='12345'), 'account long': dict(registry_id='1111222233334'),
            'account not text': dict(registry_id=111122223333), 'account padded': dict(registry_id=' 111122223333'),
            'account newline': dict(registry_id=ACCOUNT + '\n'),
            'region upper': dict(region='US-EAST-1'), 'region newline': dict(region='us-east-1\n'),
            'region two digits': dict(region='us-east-10'), 'region None': dict(region=None),
            'mapping empty': dict(repositories=()), 'mapping list': dict(repositories=list(mapping)),
            'pair of three': dict(repositories=((GO, REPO, 'x'),)),
            'artifact outside the catalog': dict(repositories=(('nope', 'image-base-nope'),)),
            'artifact twice': dict(repositories=((GO, REPO), (GO, 'image-base-other'))),
            'name twice': dict(repositories=((GO, REPO), (GO_DEV, REPO))),
            'name upper': dict(repositories=((GO, 'Image-Base-go1-26'),)),
            'name too short': dict(repositories=((GO, 'a'),)),
            'name too long': dict(repositories=((GO, 'a' * 257),)),
            'name not text': dict(repositories=((GO, 5),)),
            'name with trailing slash': dict(repositories=((GO, REPO + '/'),)),
            'transport region differs': dict(transport=ScriptedTransport((), region=OTHER_REGION)),
            'transport without region': dict(transport=no_region),
        }
        for label, change in cases.items():
            with self.subTest(case=label):
                with self.assertRaises(ValueError):
                    RegistryDestination(**{**valid, **change})
        for label, name in (('two characters', 'ab'), ('256 characters', 'a' * 256),
                            ('namespaced', 'team/image-base-go1-26'), ('separators', 'a.b_c__d--e')):
            with self.subTest(accepted=label):  # the edges of the RepositoryName pattern and length
                self.assertEqual(RegistryDestination(**{**valid, 'repositories': ((GO, name),)}).repository_of(GO),
                                 name)
        destination = RegistryDestination(**valid)
        for label, value in (('empty', ()), ('list', [destination]), ('not a destination', ('x',)),
                             ('same environment twice', (destination, destination))):
            with self.subTest(registry=label):
                with self.assertRaises(ValueError):
                    EcrImageRegistry(value)
        self.assertEqual(transport.calls, [])

    def test_s28_construction_names_every_violated_rule_at_once(self):
        with self.assertRaises(ValueError) as caught:
            RegistryDestination(DEV, '1', 'x', (('nope', 'A'),), ScriptedTransport((), region='y'))
        text = str(caught.exception)
        for fragment in ('registry_id', 'region must match', 'RepositoryName pattern', 'transport region'):
            self.assertIn(fragment, text)
        with self.assertRaises(ValueError) as caught:  # the catalog check, by the observation constructor
            RegistryDestination(DEV, ACCOUNT, REGION, (('nope', 'image-base-nope'),), ScriptedTransport((), region=REGION))
        self.assertIn("observation is not a catalog artifact: 'nope'", str(caught.exception))

    def test_4_1_image_base_repositories_maps_the_catalog_injectively(self):
        mapping = image_base_repositories(ARTIFACTS)
        self.assertEqual(mapping, tuple((name, 'image-base-' + name) for name in ARTIFACTS))
        self.assertEqual(len(mapping), 24)
        destination = RegistryDestination(DEV, ACCOUNT, REGION, mapping, ScriptedTransport((), region=REGION))
        self.assertEqual(destination.repositories, mapping)  # DR-04: every decided name is valid
        for value in ([GO], (GO, 5), None):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    image_base_repositories(value)


# --------------------------------------------------------------------------------------
# write_stable (§6; S-10 to S-24, S-29)
# --------------------------------------------------------------------------------------

class WriteStableTests(RegistryCase):
    def test_s10_p05_e15_write_sends_the_received_text_object_once(self):
        for media_type in INDEX_MEDIA_TYPES:  # I-6: the Docker manifest list is an index too
            with self.subTest(media_type=media_type):
                self.model(GO)
                text, digest = self.publisher.index(REPO, 'r100', media_type=media_type)
                self.assertIsNone(self.registry.write_stable(DEV, candidate(GO, digest)))
                (get, put) = self.transport.calls
                self.assertEqual(get, ('get_manifest', ACCOUNT, REPO, digest, ACCEPTED_MEDIA_TYPES))
                received = self.transport.outcomes[0].images[0].manifest
                self.assertEqual(put, ('put_image', ACCOUNT, REPO, received, media_type, STABLE_TAG, digest))
                self.assertIs(put[3], received)  # the same text object, never re-encoded or rebuilt
                self.assertEqual(received, text)
                self.assertEqual((self.transport.count('get_manifest'), self.transport.count('put_image')), (1, 1))
                self.assertEqual(self.registry.read_stable(DEV, GO).digest, digest)
                self.assertEqual(stable_digests(self.observer, REPO), [digest])

    def test_s11_e16_q_r3_stable_already_there_is_already_exists_and_returns(self):
        self.model(GO)
        text, digest = self.publisher.index(REPO, 'r100', tag=STABLE_TAG)
        self.assertIsNone(self.registry.write_stable(DEV, candidate(GO, digest)))
        self.assertEqual([call[0] for call in self.transport.calls], ['get_manifest', 'put_image'])
        refusal = self.transport.outcomes[1]
        self.assertEqual((refusal.status, refusal.code), (400, 'ImageAlreadyExistsException'))
        self.assertEqual(self.registry.read_stable(DEV, GO).digest, digest)

    def test_s12_e08_e12_bytes_that_do_not_prove_the_digest_send_no_put(self):
        compact = json.dumps(json.loads(INDEX_TEXT), separators=(',', ':'))
        other_index = index_document([sha256('child-a'), sha256('child-b')], 'same platforms, other index')
        for label, manifest in (('compact re-serialization', compact), ('other index, same platforms', other_index),
                                ('trailing newline removed', INDEX_TEXT.rstrip('\n')),
                                ('extra whitespace', INDEX_TEXT + ' ')):
            with self.subTest(case=label):
                self.assertEqual(json.loads(manifest)['manifests'], json.loads(INDEX_TEXT)['manifests'])
                _, registry = self.scripted(get_step(fetched(manifest)))
                error = self.write_fails(RecordIntegrityError, candidate(GO, INDEX_DIGEST), registry)
                self.assert_report(error, method='write_stable', operation='BatchGetImage',
                                   subject=f'digest={INDEX_DIGEST}',
                                   condition='do not prove the candidate digest; nothing written', put_sent=False)

    def test_s13_e07_w8_candidate_that_is_an_image_manifest_is_refused(self):
        for media_type in (OCI_MANIFEST, DOCKER_MANIFEST_V2):
            with self.subTest(media_type=media_type):
                self.model(GO)
                _, digest = self.publisher.image(REPO, 'single', media_type)
                error = self.write_fails(RecordIntegrityError, candidate(GO, digest))
                self.assert_report(error, method='write_stable', operation='BatchGetImage', subject=f'digest={digest}',
                                   condition=f'W8: the digest designates {media_type}', put_sent=False)
                self.assertEqual((self.transport.count('get_manifest'), self.transport.count('put_image')), (1, 0))

    def test_s14_e07_w7_w9_untyped_or_unencodable_text_is_indeterminate(self):
        cases = (('W7', 'media type absent', fetched(media_type=None)),
                 ('W7', 'media type not text', fetched(media_type=5)),
                 ('W9', 'manifest absent', fetched(None)),
                 ('W9', 'manifest not text', fetched(5)),
                 ('W9', 'manifest bytes', fetched(INDEX_TEXT.encode())),
                 ('W9', 'manifest empty', fetched('')))
        for rule, label, answer in cases:
            with self.subTest(rule=rule, case=label):
                _, registry = self.scripted(get_step(answer))
                error = self.write_fails(Indeterminate, candidate(GO, INDEX_DIGEST), registry)
                self.assert_report(error, method='write_stable', operation='BatchGetImage',
                                   subject=f'digest={INDEX_DIGEST}', condition=f'{rule}: ', put_sent=False)
        with self.subTest(case='isolated surrogate'):
            _, registry = self.scripted(get_step(fetched('{"x": "\ud800"}')))
            error = self.write_fails(Indeterminate, candidate(GO, INDEX_DIGEST), registry)  # never UnicodeEncodeError
            self.assert_report(error, method='write_stable', operation='BatchGetImage', subject=f'digest={INDEX_DIGEST}',
                               condition='cannot be encoded as UTF-8', put_sent=False, cause=UnicodeEncodeError)

    def test_s15_e23_w4_absent_candidate_is_integrity(self):
        self.model(GO)
        error = self.write_fails(RecordIntegrityError, candidate(GO, OTHER_DIGEST))
        self.assert_report(error, method='write_stable', operation='BatchGetImage', subject=f'digest={OTHER_DIGEST}',
                           condition='W4: the candidate approved in this environment is not in its repository',
                           put_sent=False)
        self.assertEqual([call[0] for call in self.transport.calls], ['get_manifest'])

    def test_s15_w4_w5_per_item_failures_of_the_model(self):
        for code in IMAGE_FAILURE_CODES:
            with self.subTest(code=code):
                self.model(GO)
                _, digest = self.publisher.index(REPO, 'r100')
                self.world.fail_item('batch_get_image', code)
                expected = RecordIntegrityError if code == 'ImageNotFound' else Indeterminate
                error = self.write_fails(expected, candidate(GO, digest))
                self.assertIn('W4: ' if code == 'ImageNotFound' else f'W5: failure code {code!r}', str(error))
                self.assertEqual(self.transport.count('put_image'), 0)

    def test_s15_w1_to_w6_malformed_fetches_are_indeterminate(self):
        image = FetchedManifest(ACCOUNT, REPO, INDEX_DIGEST, OCI_INDEX, INDEX_TEXT)
        other = FetchedManifest(ACCOUNT, REPO, OTHER_DIGEST, OCI_INDEX, 'another index')
        failure = FetchFailure(INDEX_DIGEST, None, 'ImageNotFound', 'x')
        cases = [
            ('W1', 'not a fetch', 'x'), ('W1', 'None', None), ('W1', 'other type', ImageDescription((), None)),
            ('W1', 'images None', ManifestFetch(None, ())), ('W1', 'failures None', ManifestFetch((image,), None)),
            ('W1', 'images list', ManifestFetch([image], ())),
            ('W2', 'nothing', ManifestFetch((), ())),
            ('W2', 'two different images', ManifestFetch((image, other), ())),  # two equal ones: W2RepeatedEntryTests
            ('W2', 'image and failure', ManifestFetch((image,), (failure,))),
            ('W2', 'two failures', ManifestFetch((), (failure, failure))),
            ('W3', 'failure of another digest', failed('ImageNotFound', digest=OTHER_DIGEST)),
            ('W3', 'failure without digest', failed('ImageNotFound', digest=None)),
            ('W3', 'failure not typed', ManifestFetch((), ({'failureCode': 'ImageNotFound'},))),
            ('W5', 'KmsError', failed('KmsError')), ('W5', 'ImageInaccessible', failed('ImageInaccessible')),
            ('W5', 'unknown code', failed('SomethingNew')), ('W5', 'code None', failed(None)),
            ('W5', 'code not text', failed(404)),
            ('W6', 'image of another digest', fetched(digest=OTHER_DIGEST)),
            ('W6', 'image without digest', fetched(digest=None)),
            ('W6', 'image of another registry', fetched(registry_id=OTHER_ACCOUNT)),
            ('W6', 'image of another repository', fetched(repository=repository_of(GO_DEV))),
            ('W6', 'image without echoes', fetched(registry_id=None, repository=None)),
            ('W6', 'image not typed', ManifestFetch(({'imageManifest': INDEX_TEXT},), ())),
        ]
        for rule, label, answer in cases:
            with self.subTest(rule=rule, case=label):
                _, registry = self.scripted(get_step(answer))
                error = self.write_fails(Indeterminate, candidate(GO, INDEX_DIGEST), registry)
                self.assert_report(error, method='write_stable', operation='BatchGetImage',
                                   subject=f'digest={INDEX_DIGEST}', condition=f'{rule}: ', put_sent=False)

    def test_s16_e10_e11_missing_child_or_layer_is_integrity(self):
        for code in ('ReferencedImagesNotFoundException', 'LayersNotFoundException'):
            with self.subTest(code=code, by='double'):
                _, registry = self.scripted(get_step(fetched()), put_step(StorageError(400, code, 'scripted')))
                error = self.write_fails(RecordIntegrityError, candidate(GO, INDEX_DIGEST), registry)
                self.assert_report(error, method='write_stable', operation='PutImage',
                                   subject=f'tag=stable digest={INDEX_DIGEST}',
                                   condition='the candidate is incomplete in its own repository', put_sent=True,
                                   cause=StorageError)
            with self.subTest(code=code, by='model fault, complement only'):
                self.model(GO)
                _, digest = self.publisher.index(REPO, 'r100')
                self.world.fail('put_image', ECRError(code))
                self.write_fails(RecordIntegrityError, candidate(GO, digest))
                self.assertEqual(stable_digests(self.observer, REPO), [])

    def test_s17_e14_e17_immutable_repository_refuses_the_move_and_fails_the_check(self):
        self.model()
        self.publisher.repository('image-base-java21', mutability='IMMUTABLE')
        _, old = self.publisher.index('image-base-java21', 'r99', tag=STABLE_TAG)
        _, new = self.publisher.index('image-base-java21', 'r100')
        error = self.write_fails(RecordIntegrityError, candidate('java21', new))
        self.assert_report(error, method='write_stable', artifact='java21', operation='PutImage',
                           location=f'{ACCOUNT}/image-base-java21', subject=f'tag=stable digest={new}',
                           condition='stable is immutable in this repository', put_sent=True, cause=StorageError)
        self.assertEqual(stable_digests(self.observer, 'image-base-java21'), [old])
        check = self.registry.check_destination(DEV, ('java21',))
        self.assertIs(check.passed, False)
        self.assertIn('D4: imageTagMutability is IMMUTABLE', check.findings[0])

    def test_s18_e08_digest_mismatch_reported_by_ecr_is_integrity(self):
        _, registry = self.scripted(get_step(fetched()),
                                    put_step(StorageError(400, 'ImageDigestDoesNotMatchException')))
        error = self.write_fails(RecordIntegrityError, candidate(GO, INDEX_DIGEST), registry)
        self.assertIn('ECR computed another digest for bytes the Factory proved', str(error))
        self.model(GO)
        _, digest = self.publisher.index(REPO, 'r100')
        self.world.fail('put_image', ECRError('ImageDigestDoesNotMatchException'))
        self.write_fails(RecordIntegrityError, candidate(GO, digest))

    def test_s19_e18_lost_put_without_effect_may_have_occurred_and_stable_stays(self):
        self.model(GO)
        _, old = self.publisher.index(REPO, 'r99', tag=STABLE_TAG)
        _, new = self.publisher.index(REPO, 'r100')
        self.world.fail('put_image', ModelResponseLost(False))
        error = self.write_fails(Indeterminate, candidate(GO, new))
        self.assert_report(error, method='write_stable', operation='PutImage', subject=f'tag=stable digest={new}',
                           condition='response lost', put_sent=True, may=True, cause=ResponseLost)
        self.assertEqual(self.registry.read_stable(DEV, GO).digest, old)

    def test_s20_e19_lost_put_after_effect_may_have_occurred_and_stable_moved(self):
        self.model(GO)
        self.publisher.index(REPO, 'r99', tag=STABLE_TAG)
        _, new = self.publisher.index(REPO, 'r100')
        self.world.fail('put_image', after=True)
        error = self.write_fails(Indeterminate, candidate(GO, new))
        self.assert_report(error, method='write_stable', operation='PutImage', subject=f'tag=stable digest={new}',
                           condition='response lost', put_sent=True, may=True, cause=ResponseLost)
        self.assertEqual(self.registry.read_stable(DEV, GO).digest, new)
        self.assertEqual(self.transport.count('put_image'), 1)

    def test_s21_e06_tag_translation_on_never_reaches_a_read_by_digest(self):
        self.model(GO, world=ordinary_world(translate_on_tag_read=True))
        text, digest = self.publisher.index(REPO, 'r100')
        client = self.bridge._client
        with mock.patch.object(client, 'batch_get_image', wraps=client.batch_get_image) as spy:
            self.registry.write_stable(DEV, candidate(GO, digest))
        spy.assert_called_once_with(registryId=ACCOUNT, repositoryName=REPO, imageIds=[{'imageDigest': digest}],
                                    acceptedMediaTypes=list(ACCEPTED_MEDIA_TYPES))
        self.assertEqual(self.transport.outcomes[0].images[0].manifest, text)
        self.assertEqual(stable_digests(self.observer, REPO), [digest])

    def test_s22_e15_e21_another_writer_between_write_and_read_wins_undetected(self):
        self.model(GO)
        self.publisher.index(REPO, 'r99', tag=STABLE_TAG)
        _, mine = self.publisher.index(REPO, 'r100')
        theirs_text, theirs = self.publisher.index(REPO, 'r101')
        client = self.bridge._client
        real_put = client.put_image

        def put_then_other_writer(**request):
            answer = real_put(**request)
            self.publisher.point(REPO, STABLE_TAG, theirs_text)  # interleaved through the public API
            return answer
        with mock.patch.object(client, 'put_image', wraps=client.put_image, side_effect=put_then_other_writer):
            self.assertIsNone(self.registry.write_stable(DEV, candidate(GO, mine)))
        self.assertEqual(self.registry.read_stable(DEV, GO).digest, theirs)
        self.assertEqual([call[0] for call in self.transport.calls], ['get_manifest', 'put_image', 'describe_tag'])

    def test_s23_6_5_put_echo_contradicting_the_request_is_indeterminate(self):
        cases = (('digest', PutImageEcho(ACCOUNT, REPO, OTHER_DIGEST, STABLE_TAG)),
                 ('tag', PutImageEcho(ACCOUNT, REPO, INDEX_DIGEST, 'latest')),
                 ('registry', PutImageEcho(OTHER_ACCOUNT, REPO, INDEX_DIGEST, STABLE_TAG)),
                 ('repository', PutImageEcho(ACCOUNT, repository_of(GO_DEV), INDEX_DIGEST, STABLE_TAG)))
        for label, echo in cases:
            with self.subTest(contradicts=label):
                _, registry = self.scripted(get_step(fetched()), put_step(echo))
                error = self.write_fails(Indeterminate, candidate(GO, INDEX_DIGEST), registry)
                self.assert_report(error, method='write_stable', operation='PutImage',
                                   subject=f'tag=stable digest={INDEX_DIGEST}',
                                   condition='write accepted; echo contradicts the request', put_sent=True, may=True)
        for label, echo in (('absent echo', PutImageEcho(None, None, None, None)),
                            ('matching echo', PutImageEcho(ACCOUNT, REPO, INDEX_DIGEST, STABLE_TAG)),
                            ('partial echo', PutImageEcho(None, REPO, INDEX_DIGEST, None))):
            with self.subTest(tolerated=label):
                _, registry = self.scripted(get_step(fetched()), put_step(echo))
                self.assertIsNone(registry.write_stable(DEV, candidate(GO, INDEX_DIGEST)))
        for label, answer in (('None', None), ('dict', {'image': {}}), ('other type', fetched())):
            with self.subTest(wrong_type=label):
                _, registry = self.scripted(get_step(fetched()), put_step(answer))
                error = self.write_fails(Indeterminate, candidate(GO, INDEX_DIGEST), registry)
                self.assertIn('not PutImageEcho; put_sent=True; the write may have occurred', str(error))

    def test_s24_e04_errors_on_the_read_send_no_put(self):
        for fault, expected, condition in (
                (ECRError('ThrottlingException'), Indeterminate, "code='ThrottlingException'"),
                (ECRError('ServerException'), Indeterminate, 'status=500'),
                (ECRError('AccessDeniedException'), AccessDenied, 'status=403'),
                (ECRError('LimitExceededException'), Indeterminate, 'LimitExceededException'),
                (ECRError('UnableToGetUpstreamImageException'), Indeterminate, 'UnableToGetUpstreamImage'),
                (ModelResponseLost(False), Indeterminate, 'response lost')):
            with self.subTest(fault=str(fault)):
                self.model(GO)
                _, digest = self.publisher.index(REPO, 'r100')
                self.world.fail('batch_get_image', fault)
                error = self.write_fails(expected, candidate(GO, digest))
                self.assert_report(error, method='write_stable', operation='BatchGetImage', subject=f'digest={digest}',
                                   condition=condition, put_sent=False,
                                   cause=ResponseLost if isinstance(fault, ModelResponseLost) else StorageError)
                self.assertEqual([call[0] for call in self.transport.calls], ['get_manifest'])
        with self.subTest(fault='repository absent'):
            self.model()
            error = self.write_fails(Indeterminate, candidate(GO, INDEX_DIGEST))
            self.assertIn('not absence; put_sent=False', str(error))

    def test_s24_6_5_put_errors_follow_their_rows_and_leave_stable(self):
        rows = (
            ('ThrottlingException', Indeterminate, False), ('InvalidParameterException', Indeterminate, False),
            ('LimitExceededException', Indeterminate, False), ('KmsException', Indeterminate, False),
            ('ValidationException', Indeterminate, False), ('RepositoryNotFoundException', Indeterminate, False),
            ('ServerException', Indeterminate, True), ('ServiceUnavailable', Indeterminate, True),
            ('InternalFailure', Indeterminate, True), ('RequestTimeoutException', Indeterminate, True),
            ('AccessDeniedException', AccessDenied, False), ('NotAuthorized', AccessDenied, False),
        )
        for code, expected, may in rows:
            with self.subTest(code=code):
                self.model(GO)
                _, old = self.publisher.index(REPO, 'r99', tag=STABLE_TAG)
                _, new = self.publisher.index(REPO, 'r100')
                self.world.fail('put_image', ECRError(code))
                error = self.write_fails(expected, candidate(GO, new))
                self.assert_report(error, method='write_stable', operation='PutImage',
                                   subject=f'tag=stable digest={new}', condition=f'code={code!r}', put_sent=True,
                                   may=may, cause=StorageError)
                if code == 'RepositoryNotFoundException':
                    self.assertIn('not absence', str(error))
                self.assertEqual((self.transport.count('get_manifest'), self.transport.count('put_image')), (1, 1))
                self.assertEqual(stable_digests(self.observer, REPO), [old])

    def test_s29_f1_h05_refuted_default_world_reads_once_and_never_puts(self):
        self.model(GO, world=FakeWorld())
        _, digest = self.publisher.index(REPO, 'r100')
        error = self.write_fails(Indeterminate, candidate(GO, digest))
        self.assert_report(error, method='write_stable', operation='BatchGetImage', subject=f'digest={digest}',
                           condition="status=400 code='InvalidParameterException'", put_sent=False,
                           cause=StorageError)
        self.assertEqual([call[0] for call in self.transport.calls], ['get_manifest'])
        self.assertEqual(ACCEPTED_MEDIA_TYPES, (
            'application/vnd.oci.image.index.v1+json',
            'application/vnd.docker.distribution.manifest.list.v2+json',
            'application/vnd.oci.image.manifest.v1+json',
            'application/vnd.docker.distribution.manifest.v2+json'))  # never reduced to fit the model


# --------------------------------------------------------------------------------------
# W2 with repeated entries (§6.2; K-07 of the DEV window of 2026-11-10)
# --------------------------------------------------------------------------------------

def fetched_image(manifest=INDEX_TEXT, *, media_type=OCI_INDEX, digest=INDEX_DIGEST, registry_id=ACCOUNT,
                  repository=REPO):
    """A new FetchedManifest per call, as the driver builds one per entry; the entry's tag is not kept."""
    return FetchedManifest(registry_id, repository, digest, media_type, manifest)


def repeated(*images, failures=()):
    return ManifestFetch(tuple(images), tuple(failures))


class RaisingEquality:
    """A field value whose __eq__ W2 must never call."""

    def __eq__(self, other):
        raise AssertionError('W2 compared a field that is not text')

    __hash__ = object.__hash__


class W2RepeatedEntryTests(RegistryCase):
    """Several images for the one digest asked are one image when all are equal in the five
    FetchedManifest fields and ``failures`` is empty; every other count stays W2.

    The K-07 answer of the window had two entries of one index, one per tag (``stable`` and the
    build tag), and the driver keeps no tag, so they reach the adapter as two equal objects. That
    the service answers so was observed once, not documented; these tests use the double and do
    not depend on how many entries the service returns."""

    echo = PutImageEcho(ACCOUNT, REPO, INDEX_DIGEST, STABLE_TAG)

    @staticmethod
    def already_exists():
        return StorageError(400, 'ImageAlreadyExistsException', 'scripted')

    def write_returns(self, answer, put_answer):
        """write_stable reaches exactly one PutImage and returns None; the recorded calls are returned."""
        transport = Recorder(ScriptedTransport((get_step(answer), put_step(put_answer)), region=REGION))
        self.addCleanup(transport.inner.assert_finished)
        self.assertIsNone(adapter(transport).write_stable(DEV, candidate(GO, INDEX_DIGEST)))
        self.assertEqual((transport.count('get_manifest'), transport.count('put_image')), (1, 1))
        return transport.calls

    def assert_w2(self, answer, images, failures):
        _, registry = self.scripted(get_step(answer))
        error = self.write_fails(Indeterminate, candidate(GO, INDEX_DIGEST), registry)
        self.assert_report(error, method='write_stable', operation='BatchGetImage', subject=f'digest={INDEX_DIGEST}',
                           condition=f'W2: expected one item for one id, or only equal images and no failure, '
                                     f'got {images} images and {failures} failures', put_sent=False)

    def test_w2_k07_window_answer_two_equal_entries_reach_one_put_image(self):
        first, second = fetched_image(), fetched_image(''.join(list(INDEX_TEXT)))
        self.assertIsNot(first, second)
        self.assertIsNot(first.manifest, second.manifest)
        self.assertEqual(first, second)
        for label, put_answer in (('ImageAlreadyExistsException returns (Q-R3)', self.already_exists()),
                                  ('200 with the right echo returns', self.echo)):
            with self.subTest(put=label):
                get, put = self.write_returns(repeated(first, second), put_answer)
                self.assertEqual(get, ('get_manifest', ACCOUNT, REPO, INDEX_DIGEST, ACCEPTED_MEDIA_TYPES))
                self.assertEqual(put, ('put_image', ACCOUNT, REPO, INDEX_TEXT, OCI_INDEX, STABLE_TAG, INDEX_DIGEST))
                self.assertIs(put[3], first.manifest)  # W3 to W9 and the proof ran on the first entry

    def test_w2_three_and_a_hundred_equal_entries_are_one_image(self):
        for count in (3, 100):
            with self.subTest(entries=count):
                self.write_returns(repeated(*(fetched_image() for _ in range(count))), self.already_exists())

    def test_w2_entries_that_differ_in_any_of_the_five_fields_stay_indeterminate(self):
        other_text = index_document([sha256('child-a'), sha256('child-b')], 'another index, same platforms')
        self.assertEqual(json.loads(other_text)['manifests'], json.loads(INDEX_TEXT)['manifests'])
        self.assertEqual(INDEX_MEDIA_TYPES, (OCI_INDEX, 'application/vnd.docker.distribution.manifest.list.v2+json'))
        variants = (
            ('digest', fetched_image(digest=OTHER_DIGEST)),
            ('manifest', fetched_image(other_text)),
            ('media type, both index types', fetched_image(media_type=INDEX_MEDIA_TYPES[1])),
            ('registry', fetched_image(registry_id=OTHER_ACCOUNT)),
            ('repository', fetched_image(repository=repository_of(GO_DEV))),
            ('registry absent in one', fetched_image(registry_id=None)),
            ('manifest absent in one', fetched_image(None)),
        )
        for field, other in variants:
            for order, entries in (('asked image first', (fetched_image(), other)),
                                   ('asked image last', (other, fetched_image())),
                                   ('only the third differs', (fetched_image(), fetched_image(), other))):
                with self.subTest(field=field, order=order):
                    self.assert_w2(repeated(*entries), len(entries), 0)

    def test_w2_fields_that_are_not_text_never_match(self):
        for label, field in (('equal bytes', dict(manifest=INDEX_TEXT.encode())), ('equal int', dict(digest=5)),
                             ('a value with its own __eq__', dict(manifest=RaisingEquality()))):
            with self.subTest(case=label):
                fields = dict(field)
                manifest = fields.pop('manifest', INDEX_TEXT)
                self.assert_w2(repeated(fetched_image(manifest, **fields), fetched_image(manifest, **fields)), 2, 0)

    def test_w2_equal_entries_with_a_failure_and_failures_alone_stay_indeterminate(self):
        not_found = FetchFailure(INDEX_DIGEST, None, 'ImageNotFound', 'scripted')
        kms = FetchFailure(INDEX_DIGEST, None, 'KmsError', 'scripted')
        cases = (
            ('equal entries and ImageNotFound', repeated(fetched_image(), fetched_image(), failures=(not_found,)), 2, 1),
            ('equal entries and KmsError', repeated(fetched_image(), fetched_image(), failures=(kms,)), 2, 1),
            ('one entry and one failure', repeated(fetched_image(), failures=(not_found,)), 1, 1),
            ('two failures', repeated(failures=(not_found, not_found)), 0, 2),
            ('three failures', repeated(failures=(not_found, kms, not_found)), 0, 3),
            ('nothing', repeated(), 0, 0),
        )
        for label, answer, images, failures in cases:
            with self.subTest(case=label):
                self.assert_w2(answer, images, failures)

    def test_w2_w6_to_w9_and_the_byte_proof_run_on_the_single_image(self):
        compact = json.dumps(json.loads(INDEX_TEXT), separators=(',', ':'))
        cases = (
            ('W6: ', Indeterminate, 'a digest other than the one asked', dict(digest=OTHER_DIGEST)),
            ('W6: ', Indeterminate, 'no registry echo', dict(registry_id=None)),
            ('W7: ', Indeterminate, 'no media type', dict(media_type=None)),
            ('W8: ', RecordIntegrityError, 'a manifest, not an index', dict(media_type=OCI_MANIFEST)),
            ('W9: ', Indeterminate, 'an empty manifest', dict(manifest='')),
            ('W9: ', Indeterminate, 'no manifest', dict(manifest=None)),
            ('the bytes received do not prove the candidate digest', RecordIntegrityError,
             'bytes that do not prove the digest (§6.3)', dict(manifest=compact)),
        )
        for condition, error_type, label, fields in cases:
            with self.subTest(case=label):
                _, registry = self.scripted(get_step(repeated(fetched_image(**fields), fetched_image(**fields))))
                error = self.write_fails(error_type, candidate(GO, INDEX_DIGEST), registry)
                self.assert_report(error, method='write_stable', operation='BatchGetImage',
                                   subject=f'digest={INDEX_DIGEST}', condition=condition, put_sent=False)

    def test_w2_untyped_entries_are_left_to_w6_and_never_reach_put_image(self):
        typed, raw = fetched_image(), {'imageManifest': INDEX_TEXT}
        cases = (
            ('two equal dictionaries', ({'imageManifest': INDEX_TEXT}, {'imageManifest': INDEX_TEXT}), 'W6: '),
            ('one dictionary twice', (raw, raw), 'W6: '),
            ('two different dictionaries', (raw, {'imageManifest': 'x'}), 'W6: '),
            ('a dictionary, then a FetchedManifest', (raw, typed), 'W2: '),
            ('a FetchedManifest, then a dictionary', (typed, raw), 'W2: '),
        )
        for label, entries, condition in cases:
            with self.subTest(case=label):
                _, registry = self.scripted(get_step(repeated(*entries)))
                error = self.write_fails(Indeterminate, candidate(GO, INDEX_DIGEST), registry)
                self.assert_report(error, method='write_stable', operation='BatchGetImage',
                                   subject=f'digest={INDEX_DIGEST}', condition=condition, put_sent=False)

    def test_w2_one_entry_and_one_failure_are_unchanged(self):
        self.write_returns(repeated(fetched_image()), self.echo)
        for code, error_type, condition in (('ImageNotFound', RecordIntegrityError, 'W4: '),
                                            ('KmsError', Indeterminate, "W5: failure code 'KmsError'")):
            with self.subTest(code=code):
                _, registry = self.scripted(get_step(failed(code)))
                error = self.write_fails(error_type, candidate(GO, INDEX_DIGEST), registry)
                self.assert_report(error, method='write_stable', operation='BatchGetImage',
                                   subject=f'digest={INDEX_DIGEST}', condition=condition, put_sent=False)


# --------------------------------------------------------------------------------------
# check_destination (§4.2; S-25) and copy_image (§1.2; S-26)
# --------------------------------------------------------------------------------------

class CheckDestinationTests(RegistryCase):
    def test_s25_d1_to_d6_conforming_repositories_pass_with_one_request_each(self):
        self.model(*ARTIFACTS)
        check = self.registry.check_destination(DEV, ARTIFACTS)
        self.assertEqual(check, RepositoryCheck(DEV, True, ()))
        self.assertEqual(self.transport.calls, [('describe_repository', ACCOUNT, repository_of(name))
                                                for name in ARTIFACTS])

    def test_s25_d1_d3_d4_d6_divergences_from_the_model_fail(self):
        self.model(GO)
        variants = {'java21': ('IMMUTABLE', (), 'D4'), 'java25': ('MUTABLE', (), 'D4'),
                    'dotnet10': ('MUTABLE_WITH_EXCLUSION', ('stable',), 'D4'),
                    'nodejs22': ('IMMUTABLE_WITH_EXCLUSION', ('stable', 'latest'), 'D6'),
                    'nodejs24': ('IMMUTABLE_WITH_EXCLUSION', ('*',), 'D6')}
        for artifact, (mutability, filters, _) in variants.items():
            self.publisher.repository(repository_of(artifact), mutability=mutability, filters=filters)
        for artifact, (_, _, rule) in {**variants, 'go1-25': (None, None, 'D1')}.items():
            with self.subTest(artifact=artifact):
                check = self.registry.check_destination(DEV, (artifact,))
                self.assertIs(check.passed, False)
                self.assertEqual(len(check.findings), 1)
                self.assertTrue(check.findings[0].startswith(
                    f'{artifact}: DescribeRepositories {ACCOUNT}/{repository_of(artifact)}: diverges: {rule}: '),
                    check.findings[0])

    def test_s25_d1_errors_that_do_not_conclude(self):
        for fault in (ECRError('AccessDeniedException'), ECRError('NotAuthorized'), ECRError('ThrottlingException'),
                      ECRError('ServerException'), ECRError('ServiceUnavailable'),
                      ECRError('InvalidParameterException'), ModelResponseLost(False)):
            with self.subTest(fault=str(fault)):
                self.model(GO)
                self.world.fail('describe_repositories', fault)
                check = self.registry.check_destination(DEV, (GO,))
                self.assertIsNone(check.passed)
                self.assertTrue(check.findings[0].startswith(f'{GO}: DescribeRepositories {LOCATION}: not concluded: D1'))
                self.assertEqual(self.transport.count('describe_repository'), 1)

    def test_s25_d2_to_d6_scripted_answers(self):
        arn_region = f'arn:aws:ecr:{OTHER_REGION}:{ACCOUNT}:repository/{REPO}'
        arn_account = f'arn:aws:ecr:{REGION}:{OTHER_ACCOUNT}:repository/{REPO}'
        arn_partition = f'arn:aws-cn:ecr:{REGION}:{ACCOUNT}:repository/{REPO}'
        cases = [
            (None, 'D2', 'None', None), (None, 'D2', 'other type', ImageDescription((), None)),
            (None, 'D2', 'next token', repository_answer(next_token='t')),
            (None, 'D2', 'zero repositories', RepositoryDescription((), None)),
            (None, 'D2', 'two repositories', RepositoryDescription(repository_answer().repositories * 2, None)),
            (None, 'D2', 'repositories None', RepositoryDescription(None, None)),
            (None, 'D2', 'repositories list', RepositoryDescription(list(repository_answer().repositories), None)),
            (None, 'D2', 'untyped repository', RepositoryDescription(({'repositoryName': REPO},), None)),
            (None, 'D2', 'name None', repository_answer(None)),
            (None, 'D2', 'arn None', RepositoryDescription((DescribedRepository(
                ACCOUNT, REPO, None, 'IMMUTABLE_WITH_EXCLUSION', (('WILDCARD', 'stable'),)),), None)),
            (None, 'D2', 'mutability None', repository_answer(mutability=None)),
            (False, 'D3', 'other name', repository_answer(repository_of(GO_DEV))),
            (False, 'D3', 'other registry', repository_answer(registry_id=OTHER_ACCOUNT)),
            (False, 'D3', 'arn of another region', repository_answer(arn=arn_region)),
            (False, 'D3', 'arn of another account', repository_answer(arn=arn_account)),
            (False, 'D3', 'arn of another partition', repository_answer(arn=arn_partition)),
            (False, 'D4', 'unknown mutability', repository_answer(mutability='SOMETHING')),
            (None, 'D5', 'filters None', repository_answer(filters=None)),
            (None, 'D5', 'filters list', repository_answer(filters=[('WILDCARD', 'stable')])),
            (None, 'D5', 'filter value None', repository_answer(filters=(('WILDCARD', None),))),
            (None, 'D5', 'filter not a pair', repository_answer(filters=(('WILDCARD',),))),
            (False, 'D6', 'filter of another type', repository_answer(filters=(('REGEX', 'stable'),))),
            (False, 'D6', 'one filter too many', repository_answer(filters=(('WILDCARD', 'stable'),
                                                                            ('WILDCARD', 'latest')))),
            (False, 'D6', 'no filter', repository_answer(filters=())),
            (False, 'D6', 'other filter', repository_answer(filters=(('WILDCARD', 'stable*'),))),
        ]
        for passed, rule, label, answer in cases:
            with self.subTest(rule=rule, case=label):
                _, registry = self.scripted(repository_step(answer))
                check = registry.check_destination(DEV, (GO,))
                self.assertIs(check.passed, passed)
                state = 'diverges' if passed is False else 'not concluded'
                self.assertTrue(check.findings[0].startswith(f'{GO}: DescribeRepositories {LOCATION}: {state}: {rule}: '),
                                check.findings[0])

    def test_s25_divergence_and_unconcluded_together_fail_and_keep_every_finding_in_order(self):
        self.model(GO)
        self.publisher.repository('image-base-java21', mutability='IMMUTABLE')
        self.publisher.repository('image-base-java25')
        self.world.fail('describe_repositories', ECRError('AccessDeniedException'),
                        when=lambda request: request['repositoryNames'] == ['image-base-java25'])
        check = self.registry.check_destination(DEV, ('java25', GO, 'java21'))
        self.assertIs(check.passed, False)
        self.assertEqual([finding.split(':')[0] for finding in check.findings], ['java25', 'java21'])
        self.assertIn('not concluded: D1', check.findings[0])
        self.assertIn('diverges: D4', check.findings[1])
        self.assertEqual([call[2] for call in self.transport.calls],
                         ['image-base-java25', REPO, 'image-base-java21'])  # never stops at the first problem
        _, registry = self.scripted(repository_step(repository_answer()),
                                    repository_step(StorageError(403, 'AccessDeniedException'), 'image-base-java21'))
        self.assertIsNone(registry.check_destination(DEV, (GO, 'java21')).passed)

    def test_s26_p08_copy_image_is_not_implemented_and_calls_nothing(self):
        transport, registry = self.scripted()
        self.assertIsInstance(registry, ImageRegistry)
        for arguments in ((candidate(GO, INDEX_DIGEST), DEV, HOM), (None, None, None)):
            with self.subTest(arguments=arguments):
                with self.assertRaises(NotImplementedError) as caught:
                    registry.copy_image(*arguments)
                self.assertNotIsInstance(caught.exception, PortError)
                self.assertEqual(str(caught.exception), COPY_IMAGE_UNAVAILABLE)
        self.assertEqual(transport.calls, [])


if __name__ == '__main__':
    unittest.main()
