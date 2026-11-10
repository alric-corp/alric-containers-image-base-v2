"""F1 of the REVIEW_RESULT of 6527aa5 and F1-R01 of that of bd68a0a over ``execute_promotion``, with the real ECR driver.

The scenarios of the reviewer's reproductions, kept as permanent regressions. The release,
the states and the receipts are those of test_ecr_usecase (``arrange``). The registry is
``EcrImageRegistry`` over ``Boto3EcrTransport``, whose client is answered in memory by a
``before-send`` handler: it decodes each request, runs the same public operation of the
KI-07 model and encodes the model's answer as the HTTP response, so botocore's parser runs
for real on every answer. Only the ``PutImage`` of python3-13 can be replaced by an injected
200 body, and each scenario says what happens to the write meanwhile:

- ``skip``: the write is not applied (stable stays on r99);
- ``apply``: the model applies the PutImage, then the injected body answers;
- ``other-writer``: another writer points stable at the candidate's text, then the body answers.

The isolation is the driver's (§10.7). A green run proves the use cases over the reference
models and botocore 1.43.114 offline; it proves nothing about what hosted ECR emits (KI-10).
"""
from dataclasses import replace
import datetime
import json

from distroless_factory.adapters.ecr_registry import EcrImageRegistry, RegistryDestination, image_base_repositories
from distroless_factory.lifecycle.model import OperationPhase
from distroless_factory.lifecycle.usecases import Attempt, EndCause, UnitOutcome, execute_promotion, plan_promotion
from tests.reference_ecr.model import ECRError
from tests.unit.adapters.ecr_model_transport import ACCOUNT, REGION, repository_of, stable_digests
from tests.unit.adapters.test_ecr_usecase import (
    MEMBERS, NEWER, OLDER, PUBLISHED, PY13, UNITS, arrange,
)
from tests.unit.drivers.test_ecr_driver import CONSTANT_REASON, CONSTANTS, JSON_HEADERS, EcrOfflineCase, canned
from tests.unit.lifecycle.usecase_fakes import DEV, GO, OP, PY, context

MODEL_OPERATIONS = {'DescribeImages': 'describe_images', 'BatchGetImage': 'batch_get_image',
                    'PutImage': 'put_image', 'DescribeRepositories': 'describe_repositories'}
TARGET = repository_of('python3-13')
HTML = b'<html>upstream failure</html>'
TRUNCATED = b'{"image":'
INVALID_STRUCTURE = b'{"image":12}'


def _encode(value):
    if isinstance(value, datetime.datetime):
        return value.isoformat()
    raise TypeError(f'cannot encode {type(value).__name__}')


class ModelOverHttp:
    """A before-send handler: the KI-07 model behind the real wire format, with one PutImage injectable."""

    def __init__(self, run, body, effect, target=TARGET):
        self.run, self.body, self.effect, self.target = run, body, effect, target
        self.requests = []

    def __call__(self, request, **kwargs):
        target = request.headers['X-Amz-Target']
        operation = (target.decode() if isinstance(target, bytes) else target).rsplit('.', 1)[-1]
        params = json.loads(request.body)
        repository = params['repositoryName'] if 'repositoryName' in params else params['repositoryNames'][0]
        self.requests.append((operation, repository))
        if operation == 'PutImage' and repository == self.target and self.body is not None:
            if self.effect == 'apply':
                self.run.client.put_image(**params)
            elif self.effect == 'other-writer':
                self.run.publisher.point(TARGET, 'stable', PUBLISHED['python3-13', 100][0])
            return canned(200, self.body, JSON_HEADERS)
        try:
            answer = getattr(self.run.client, MODEL_OPERATIONS[operation])(**params)
        except ECRError as error:
            return canned(error.status, json.dumps({'__type': error.code, 'message': error.message}).encode(),
                          JSON_HEADERS)
        return canned(200, json.dumps(answer, default=_encode).encode(), JSON_HEADERS)


def hold_shape(state):
    """A held state without its free-text detail, which carries the adapter's wording."""
    hold = state.hold
    return (state.artifact, state.current, state.digest, state.watermark,
            None if hold is None else (hold.cause, hold.pending, hold.operation))


class DriverPromotionTests(EcrOfflineCase):
    def promote(self, body=None, effect='skip', target=TARGET):
        run = arrange(True)
        client = self.client()
        handler = ModelOverHttp(run, body, effect, target)
        client.meta.events.register('before-send.ecr', handler)
        registry = EcrImageRegistry((RegistryDestination(
            DEV, ACCOUNT, REGION, image_base_repositories(MEMBERS), self.transport(client)),))
        ports = replace(run.ports, registry=registry)
        report = execute_promotion(ports, plan_promotion(ports, DEV, OP), context())
        stable = {name: stable_digests(run.observer, repository_of(name)) for name in MEMBERS}
        held = {name: hold_shape(ports.states.read(DEV, name)) for name in MEMBERS}
        return report, stable, held, handler.requests

    @staticmethod
    def shape(outcome):
        """What a scenario leaves, without the error texts: report, stable in the model, held states, requests."""
        report, stable, held, requests = outcome
        units = tuple((item.unit, item.outcome, item.phase, tuple(hold_shape(state) for state in item.holds))
                      for item in report.units)
        return (report.attempt, report.cause, report.aggregate_ready, units), stable, held, requests

    def assert_reasons_name_the_body(self, report):
        reasons = [reason for reason in report.unit(PY13).reasons if 'response lost' in reason]
        self.assertTrue(reasons, report.unit(PY13).reasons)
        for reason in reasons:
            self.assertIn('response lost: PutImage: the answer could not be parsed: the HTTP 200 body is not '
                          'a JSON object (', reason)
            self.assertIn('put_sent=True; the write may have occurred', reason)
            self.assertNotIn('upstream', reason)
            self.assertNotIn('html', reason)

    def test_control_an_intact_execution_promotes_every_unit(self):
        report, stable, _, _ = self.promote()
        self.assertEqual((report.attempt, report.cause, report.aggregate_ready), (Attempt.CONCLUDED, None, True))
        self.assertEqual(report.promoted, UNITS)
        for name in MEMBERS:
            self.assertEqual(stable[name], [NEWER.image(name).digest])

    def test_a_valid_json_object_without_echo_stays_tolerated_and_the_read_back_decides(self):
        report, stable, _, _ = self.promote(b'{}', 'skip')  # write not applied
        self.assertEqual((report.attempt, report.cause, report.aggregate_ready), (Attempt.CONCLUDED, None, False))
        python = report.unit(PY13)
        self.assertEqual((python.outcome, python.phase), (UnitOutcome.FAILED, OperationPhase.READ_BACK))
        self.assertEqual(report.unit(PY).outcome, UnitOutcome.PROMOTED)  # the witness runs
        self.assertEqual(stable['python3-13'], [OLDER.image('python3-13').digest])
        report, stable, _, _ = self.promote(b'{}', 'apply')  # write applied: the read-back confirms
        self.assertEqual((report.attempt, report.cause, report.aggregate_ready), (Attempt.CONCLUDED, None, True))
        self.assertEqual(stable['python3-13'], [NEWER.image('python3-13').digest])

    def test_the_invalid_structure_control_ends_the_attempt_with_the_holds(self):
        report, stable, held, _ = self.promote(INVALID_STRUCTURE, 'skip')  # write not applied
        self.assertEqual((report.attempt, report.cause, report.aggregate_ready),
                         (Attempt.ENDED, EndCause.PORT_ERROR, False))
        python = report.unit(PY13)
        self.assertEqual((python.outcome, python.phase), (UnitOutcome.FAILED, OperationPhase.REGISTRY_WRITE))
        self.assertIsNotNone(held['python3-13'][4])  # the hold stays in the stored state
        self.assertEqual(report.unit(PY).outcome, UnitOutcome.NOT_STARTED)  # the witness never starts
        self.assertEqual(stable['python3-13'], [OLDER.image('python3-13').digest])
        # Write applied. Until #122 python3-13 had one member, so its write was also the unit's last one.
        # Since #122 the first member's write ends the attempt before the -dev write: the unit fails there.
        report, stable, held, _ = self.promote(INVALID_STRUCTURE, 'apply')
        self.assertEqual((report.attempt, report.cause), (Attempt.ENDED, EndCause.PORT_ERROR))
        python = report.unit(PY13)
        self.assertEqual((python.outcome, python.phase), (UnitOutcome.FAILED, OperationPhase.REGISTRY_WRITE))
        self.assertIsNotNone(held['python3-13'][4])
        self.assertIsNotNone(held['python3-13-dev'][4])
        self.assertEqual(report.unit(PY).outcome, UnitOutcome.NOT_STARTED)
        self.assertEqual(stable['python3-13'], [NEWER.image('python3-13').digest])
        self.assertEqual(stable['python3-13-dev'], [OLDER.image('python3-13-dev').digest])
        # The same control on the unit's last write, python3-13-dev: what the one-member unit showed before #122.
        report, stable, held, _ = self.promote(INVALID_STRUCTURE, 'apply', repository_of('python3-13-dev'))
        self.assertEqual((report.attempt, report.cause), (Attempt.ENDED, EndCause.PORT_ERROR))
        python = report.unit(PY13)
        self.assertEqual((python.outcome, python.phase), (UnitOutcome.PROMOTED, OperationPhase.EVIDENCE))
        self.assertIsNotNone(held['python3-13-dev'][4])
        self.assertEqual(report.unit(PY).outcome, UnitOutcome.NOT_STARTED)
        self.assertEqual(stable['python3-13'], [NEWER.image('python3-13').digest])
        self.assertEqual(stable['python3-13-dev'], [NEWER.image('python3-13-dev').digest])
        self.assertEqual(report.unit(GO).outcome, UnitOutcome.PROMOTED)  # the unit before is untouched

    def test_f1_a_put_image_body_that_is_not_a_json_object_ends_like_the_invalid_structure(self):
        # HTML and truncated JSON are the two bodies of F1; the empty one is the owner's addition.
        for effect in ('skip', 'apply', 'other-writer'):
            control = self.shape(self.promote(INVALID_STRUCTURE, effect))
            for label, body in (('HTML', HTML), ('truncated JSON', TRUNCATED), ('empty', b''),
                                ('JSON array', b'[]')):
                with self.subTest(body=label, effect=effect):
                    outcome = self.promote(body, effect)
                    self.assertEqual(self.shape(outcome), control)
                    report = outcome[0]
                    self.assertEqual((report.attempt, report.cause), (Attempt.ENDED, EndCause.PORT_ERROR))
                    self.assertEqual(report.unit(PY).outcome, UnitOutcome.NOT_STARTED)
                    self.assert_reasons_name_the_body(report)
                    applied = effect != 'skip'
                    self.assertEqual(outcome[1]['python3-13'],
                                     [(NEWER if applied else OLDER).image('python3-13').digest])

    # F1-R01 of the REVIEW_RESULT of bd68a0a: NaN, Infinity and -Infinity are not JSON.
    @staticmethod
    def puts(requests):
        """The PutImage requests of an execution: in all, and on the witness's repositories."""
        witness = {repository_of(name) for name in PY.unit.members}
        writes = [repository for operation, repository in requests if operation == 'PutImage']
        return len(writes), sum(repository in witness for repository in writes)

    def test_f1_r01_a_put_image_body_with_a_token_ends_like_the_invalid_structure(self):
        for effect in ('skip', 'apply', 'other-writer'):
            control = self.shape(self.promote(INVALID_STRUCTURE, effect))
            for token in CONSTANTS:
                for position, body in (('alone in an object', ('{"unused":%s}' % token).encode()),
                                       ('nested in the echo', ('{"image":{"unused":[0,{"deep":%s}]}}' % token).encode())):
                    with self.subTest(token=token, position=position, effect=effect):
                        outcome = self.promote(body, effect)
                        self.assertEqual(self.shape(outcome), control)
                        report = outcome[0]
                        self.assertEqual((report.attempt, report.cause), (Attempt.ENDED, EndCause.PORT_ERROR))
                        self.assertEqual(report.unit(PY).outcome, UnitOutcome.NOT_STARTED)
                        self.assert_reasons_name_the_body(report)
                        self.assertTrue(any(f'({CONSTANT_REASON}, {len(body)} bytes)' in reason
                                            for reason in report.unit(PY13).reasons), report.unit(PY13).reasons)
                        applied = effect != 'skip'
                        self.assertEqual(outcome[1]['python3-13'],
                                         [(NEWER if applied else OLDER).image('python3-13').digest])

    def test_f1_r01_the_promotion_effects_match_the_corrected_html_case(self):
        # The reviewer's comparison: with HTML, three PutImage in the arrangement and none on the
        # witness; with a token, before this correction, four, the witness's included.
        for effect in ('skip', 'apply', 'other-writer'):
            html = self.puts(self.promote(HTML, effect)[3])
            self.assertEqual(html, (3, 0))
            for token in CONSTANTS:
                with self.subTest(token=token, effect=effect):
                    self.assertEqual(self.puts(self.promote(('{"unused":%s}' % token).encode(), effect)[3]), html)

    def test_f1_r01_valid_lookalikes_end_like_the_empty_object(self):
        for effect in ('skip', 'apply', 'other-writer'):
            control = self.shape(self.promote(b'{}', effect))
            for value in ('"NaN"', '1e400', '{"a": [null, true, 1.5]}'):
                with self.subTest(value=value, effect=effect):
                    self.assertEqual(self.shape(self.promote(('{"unused":%s}' % value).encode(), effect)), control)
