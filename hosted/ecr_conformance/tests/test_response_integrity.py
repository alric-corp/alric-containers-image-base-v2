"""Owner A+U1: real SDK/parser, synthetic wire/effects, no hosted claims.

The logical expected outcomes come from #21/6689139766, not a verdict-producing
fake. All original test IDs remain in their original modules.
"""
import json
from unittest import mock

import botocore.exceptions
import botocore.endpoint
import botocore.parsers

from hosted.ecr_conformance import images
from hosted.ecr_conformance import run_conformance as rc
from hosted.ecr_conformance.tests import support as s

CATALOG = images.build(s.WINDOW)
A, B, S, NL = (CATALOG[name] for name in ('A', 'B', 'S', 'A-nl'))


def result(report, case):
    return next(item['result'] for item in report['cases'] if item['id'] == case)


def hypothesis(report, name):
    return next(item['result'] for item in report['hypotheses'] if item['id'] == name)


class ChangedPut(s.FakeEcr):
    """Apply a normal model operation, then replace its response bytes once."""
    def __init__(self, change, predicate=lambda params: True):
        super().__init__()
        self.change, self.predicate = change, predicate
        self.changed = False
        self.target = None

    def __call__(self, request, **kwargs):
        target = request.headers['X-Amz-Target']
        operation = (target.decode() if isinstance(target, bytes) else target).split('.')[-1]
        params = json.loads(request.body)
        reply = super().__call__(request, **kwargs)
        if operation == 'PutImage' and not self.changed and self.predicate(params):
            self.changed = True
            self.target = images.sha256_digest(params['imageManifest'].encode())
            assert reply.status_code == 200 and self.has(self.target)
            body = self.change(json.loads(reply.content))
            return s.aws_response(200, body if isinstance(body, bytes) else json.dumps(body).encode())
        return reply


class WireTests(s.OfflineCase):
    def test_real_sdk_parser_controls_fail_on_the_original_bad_wire_inputs(self):
        class BytesOnly:
            service = 'ecr'
            def __init__(self, body):
                self.body, self.calls = body, 0
            def __call__(self, request, **kwargs):
                self.calls += 1
                return s.aws_response(200, self.body)
        for body, exception in ((b'\xff', UnicodeDecodeError), (b'{"image":1}', AttributeError)):
            with self.subTest(body=body):
                wire = BytesOnly(body)
                client = self.session(wire).client('ecr', config=rc.client_config(s.REGION))
                with self.assertRaises(exception):
                    client.put_image(registryId=s.ACCOUNT, repositoryName=s.REPOSITORY,
                                     imageManifest=A.children[0].text)
                self.assertEqual(wire.calls, 1)

    def test_invalid_wire_after_effect_keeps_the_sent_target_without_adoption_or_false_cleanup(self):
        bodies = [b'\xff', b'{"image":1}', b'<html>bad gateway</html>', b'', b'{}', b'[]',
                  b'{"image":null}', b'{"image":{},"extra":NaN}', b'{"extra":Infinity}',
                  b'{"extra":-Infinity}', b'{"extra":1e999}']
        for body in bodies:
            with self.subTest(body=body):
                ecr = ChangedPut(lambda reply: body)
                code, report, _ = self.run_main(ecr)
                self.assertEqual(code, rc.EXIT_CLEANUP)
                self.assertIsNone(report['fault'])
                self.assertFalse(report['cleanup']['complete'])
                self.assertIn(ecr.target, [row['digest'] for row in report['cleanup']['residues']])
                self.assertNotIn(ecr.target, report['owned'])
                self.assertNotIn(ecr.target, report['cleanup']['deleted'])
                self.assertTrue(ecr.has(ecr.target))
                self.assertEqual(result(report, 'K-08'), rc.NAO_EXECUTADO)
                self.assertEqual(report['write_attempts'][0]['result'], 'UNCONFIRMED')
                self.assertEqual(sum(op == 'PutImage' for op, _ in ecr.calls), 1)

    def test_each_confirmation_member_and_content_is_required(self):
        def changed(path, value, remove=False):
            def edit(reply):
                target = reply
                for key in path[:-1]:
                    target = target[key]
                if remove:
                    target.pop(path[-1])
                else:
                    target[path[-1]] = value
                return reply
            return edit
        changes = {
            'registry': changed(('image', 'registryId'), '111122223333'),
            'repository': changed(('image', 'repositoryName'), 'another-repository'),
            'digest': changed(('image', 'imageId', 'imageDigest'), 'sha256:' + '0' * 64),
            'unsolicited-tag': changed(('image', 'imageId', 'imageTag'), 'foreign-reference'),
            'media': changed(('image', 'imageManifestMediaType'), images.DOCKER_MANIFEST),
            'bytes': changed(('image', 'imageManifest'), '{}'),
            'missing-image': changed(('image',), None, True),
            'missing-id': changed(('image', 'imageId'), None, True),
            'missing-manifest': changed(('image', 'imageManifest'), None, True),
            'missing-registry': changed(('image', 'registryId'), None, True),
            'missing-repository': changed(('image', 'repositoryName'), None, True),
            'missing-media': changed(('image', 'imageManifestMediaType'), None, True),
        }
        for name, edit in changes.items():
            with self.subTest(member=name):
                ecr = ChangedPut(edit)
                code, report, _ = self.run_main(ecr)
                self.assertEqual(code, rc.EXIT_CLEANUP)
                self.assertNotIn(ecr.target, report['owned'])
                self.assertTrue(ecr.has(ecr.target))
                self.assertIn(ecr.target, [r['digest'] for r in report['cleanup']['residues']])

    def test_a_tagged_top_requires_the_tag_it_sent(self):
        def remove_tag(reply):
            reply['image']['imageId'].pop('imageTag')
            return reply
        ecr = ChangedPut(remove_tag, lambda params: params.get('imageTag') == rc.build_tag(s.WINDOW, 'A'))
        code, report, _ = self.run_main(ecr)
        self.assertEqual(code, rc.EXIT_CLEANUP)
        self.assertTrue(ecr.has(A.digest))
        self.assertNotIn(A.digest, report['owned'])

    def test_valid_envelope_preserves_u1_and_the_complete_control(self):
        ecr = ChangedPut(lambda reply: reply)
        code, report, _ = self.run_main(ecr)
        self.assertEqual(code, rc.EXIT_OK)
        self.assertEqual(ecr.images, {})
        self.assertTrue(report['cleanup']['complete'])
        initial = [params for op, params in ecr.calls if op == 'PutImage' and
                   params.get('imageTag') == rc.build_tag(s.WINDOW, 'A')]
        self.assertEqual(initial[0]['imageDigest'], A.digest)
        self.assertFalse(any(op == 'PutImage' and p.get('imageManifest') == A.top.text and 'imageTag' not in p
                             for op, p in ecr.calls))
        self.assertEqual(report['image_generation']['top_digests']['A'], A.digest)
        self.assertFalse(report['ownership_basis']['verified_by_harness'])

    def test_invalid_response_from_driver_stable_is_also_a_residue(self):
        ecr = ChangedPut(lambda reply: b'{"image":1}', lambda params: params.get('imageTag') == 'stable')
        code, report, _ = self.run_main(ecr)
        self.assertEqual(code, rc.EXIT_CLEANUP)
        self.assertIsNone(report['fault'])
        self.assertIn(A.digest, [r['digest'] for r in report['cleanup']['residues']])
        self.assertTrue(ecr.has(A.digest))
        self.assertEqual(result(report, 'K-08'), rc.NAO_EXECUTADO)

    def test_program_errors_before_dispatch_do_not_become_remote_failures(self):
        original = rc.Run._raw
        errors = [TypeError('program control'), botocore.parsers.ResponseParserError('program control'),
                  botocore.exceptions.BotoCoreError(), UnicodeDecodeError('utf8', b'\xff', 0, 1, 'control')]
        for error in errors:
            with self.subTest(error=type(error).__name__):
                def broken(run, method, **params):
                    if method == 'put_image':
                        raise error
                    return original(run, method, **params)
                ecr = s.FakeEcr()
                with mock.patch.object(rc.Run, '_raw', broken):
                    code, report, _ = self.run_main(ecr)
                self.assertEqual(code, rc.EXIT_FAULT)
                self.assertIn(type(error).__name__, report['fault'])
                self.assertEqual(report['write_attempts'], [])
                self.assertEqual(report['cleanup']['residues'], [])
                self.assertFalse(any(op == 'PutImage' for op, _ in ecr.calls))

    def test_converter_bug_after_valid_bytes_is_not_relabelled_or_replayed(self):
        original = botocore.parsers.BaseJSONParser._handle_structure
        for stage, error in ((stage, error) for stage in ('raw', 'driver-stable')
                             for error in (TypeError('converter program control'),
                                           botocore.parsers.ResponseParserError('converter program control'),
                                           botocore.exceptions.BotoCoreError())):
            with self.subTest(stage=stage, error=type(error).__name__):
                conversions = []
                def broken(parser, shape, value):
                    if shape.name == 'PutImageResponse' and (stage == 'raw' or
                            value['image']['imageId'].get('imageTag') == 'stable'):
                        conversions.append(shape.name)
                        raise error
                    return original(parser, shape, value)
                ecr = s.FakeEcr()
                with mock.patch.object(botocore.parsers.BaseJSONParser, '_handle_structure', broken):
                    code, report, _ = self.run_main(ecr)
                self.assertEqual(conversions, ['PutImageResponse'])
                self.assertIsNotNone(report['fault'])
                self.assertIn(type(error).__name__, report['fault'])
                self.assertEqual(code, rc.EXIT_CLEANUP)  # residue takes precedence over the recorded program fault
                self.assertEqual(report['write_attempts'][-1]['wire_validation'], 'VALID')
                self.assertTrue(ecr.has(A.children[0].digest if stage == 'raw' else A.digest))
                self.assertFalse(report['cleanup']['complete'])


class AdmissionAndCleanupTests(s.OfflineCase):
    def test_preflight_checks_stable_and_all_four_window_tags_before_writes(self):
        foreign = 'sha256:' + 'f' * 64
        for tag in ['stable', *[rc.build_tag(s.WINDOW, name) for name in ('A', 'B', 'S', 'nl')]]:
            with self.subTest(tag=tag):
                ecr = s.FakeEcr()
                ecr.images[s.REPOSITORY, foreign] = {'manifest': '{}', 'type': images.OCI_MANIFEST, 'tags': {tag}}
                code, report, _ = self.run_main(ecr)
                self.assertEqual(code, rc.EXIT_NO_GO)
                self.assertTrue(ecr.has(foreign))
                self.assertFalse(set(ecr.operations()) - rc.READS)
                self.assertEqual(len(report['preexistence']['checks']), 13)

    def test_unknown_stable_preflight_does_not_write(self):
        ecr = s.FakeEcr()
        ecr.faults.append(('DescribeImages', lambda p: p['imageIds'][0].get('imageTag') == 'stable',
                           (500, 'ServerException')))
        code, report, _ = self.run_main(ecr)
        self.assertEqual(code, rc.EXIT_NO_GO)
        self.assertFalse(set(ecr.operations()) - rc.READS)

    def test_already_exists_does_not_adopt_or_proceed_as_a_created_child(self):
        ecr = s.FakeEcr()
        original = ecr.PutImage
        def interleave(params):
            digest = params.get('imageDigest')
            if digest == A.children[0].digest:
                ecr.images[s.REPOSITORY, digest] = {'manifest': params['imageManifest'],
                                                   'type': images.OCI_MANIFEST, 'tags': {'foreign-reference'}}
            return original(params)
        ecr.PutImage = interleave
        code, report, _ = self.run_main(ecr)
        self.assertEqual(code, rc.EXIT_INCONCLUSIVE)
        self.assertNotIn(A.children[0].digest, report['owned'])
        self.assertTrue(ecr.has(A.children[0].digest))
        self.assertFalse(any(op == 'PutImage' and p.get('imageDigest') == A.digest for op, p in ecr.calls))

    def test_valid_200_on_existing_image_is_not_assumed_universally_exclusive(self):
        ecr = s.FakeEcr()
        original = ecr.PutImage
        def interleave(params):
            if params.get('imageDigest') == A.digest and params.get('imageTag') == rc.build_tag(s.WINDOW, 'A'):
                ecr.images[s.REPOSITORY, A.digest] = {'manifest': A.top.text, 'type': images.OCI_INDEX,
                                                     'tags': {'foreign-reference'}}
            return original(params)  # actual model retag returns 200, never forced to AlreadyExists
        ecr.PutImage = interleave
        code, report, _ = self.run_main(ecr)
        self.assertEqual(code, rc.EXIT_CLEANUP)
        self.assertTrue(ecr.has(A.digest))
        self.assertIn('foreign-reference', ecr.images[s.REPOSITORY, A.digest]['tags'])
        self.assertTrue(all(ecr.has(child.digest) for child in A.children))
        self.assertIn(A.digest, report['cleanup']['not_deleted'])
        forbidden = {A.digest, *[child.digest for child in A.children]}
        self.assertFalse(any(op == 'BatchDeleteImage' and p['imageIds'][0]['imageDigest'] in forbidden
                             for op, p in ecr.calls))

    def test_tags_added_after_the_last_read_remain_an_explicit_accepted_limit(self):
        ecr = s.FakeEcr()
        original = ecr.BatchDeleteImage
        late = []
        def interleave(params):
            if params['imageIds'] == [{'imageDigest': A.digest}]:
                self.assertEqual(ecr.calls[-2][0], 'DescribeImages')
                ecr.images[s.REPOSITORY, A.digest]['tags'].add('late-external-reference')
                late.append(True)
            return original(params)
        ecr.BatchDeleteImage = interleave
        code, report, _ = self.run_main(ecr)
        self.assertEqual(late, [True])
        self.assertEqual(code, rc.EXIT_OK)
        self.assertFalse(ecr.has(A.digest))
        self.assertFalse(report['ownership_basis']['verified_by_harness'])
        self.assertIn('no preservation guarantee', report['ownership_basis']['limitation'])

    def test_untagged_existing_200_does_not_hide_a_visible_external_reference(self):
        ecr = s.FakeEcr(untagged_exists=None)
        original = ecr.PutImage
        def interleave(params):
            if params.get('imageDigest') == A.children[0].digest:
                ecr.images[s.REPOSITORY, A.children[0].digest] = {
                    'manifest': params['imageManifest'], 'type': images.OCI_MANIFEST,
                    'tags': {'foreign-reference'}}
            return original(params)
        ecr.PutImage = interleave
        code, report, _ = self.run_main(ecr)
        self.assertEqual(code, rc.EXIT_CLEANUP)
        self.assertTrue(ecr.has(A.children[0].digest))
        self.assertIn(A.children[0].digest, report['cleanup']['not_deleted'])
        self.assertEqual(report['write_attempts'][0]['result'], 'CONFIRMED_RESPONSE')
        self.assertFalse(report['ownership_basis']['verified_by_harness'])

    def predelete(self, change):
        """The run with ``change`` applied to the pre-delete reading of S, once the cleanup started deleting."""
        ecr = s.FakeEcr()
        deleting = []
        delete = ecr.BatchDeleteImage
        def started(params):
            deleting.append(True)
            return delete(params)
        ecr.BatchDeleteImage = started
        describe = ecr.DescribeImages
        def changed(params):
            status, answer = describe(params)
            if deleting and params['imageIds'] == [{'imageDigest': S.digest}] and status == 200:
                if change == '500':
                    return ecr._err(500, 'ServerException')
                if change == 'missing-tags':
                    answer['imageDetails'][0].pop('imageTags')
                elif change == 'empty-tags':
                    answer['imageDetails'][0]['imageTags'] = []
                elif change == 'wrong-account':
                    answer['imageDetails'][0]['registryId'] = '111122223333'
                else:
                    answer['imageDetails'] *= 2
            return status, answer
        ecr.DescribeImages = changed
        code, report, _ = self.run_main(ecr)
        return ecr, code, report

    def test_insufficient_predelete_read_preserves_target(self):
        for change in ('wrong-account', 'extra-entry', '500'):
            with self.subTest(change=change):
                ecr, code, report = self.predelete(change)
                self.assertEqual(code, rc.EXIT_CLEANUP)
                self.assertTrue(ecr.has(S.digest))
                self.assertIn(S.digest, report['cleanup']['not_deleted'])

    def test_a_predelete_read_without_tags_deletes_the_owned_target(self):
        # Owner item 13 on #98: the service leaves imageTags out of an untagged image, so an absent key is no tag,
        # as an empty list already was; no tag outside the expected ones, so the run deletes what it wrote.
        for change in ('missing-tags', 'empty-tags'):
            with self.subTest(change=change):
                ecr, code, report = self.predelete(change)
                self.assertEqual(code, rc.EXIT_OK)
                self.assertFalse(ecr.has(S.digest))
                self.assertIn(S.digest, report['cleanup']['confirmed_absent'])


class ObservationTests(s.OfflineCase):
    def test_identical_a_200_refutes_h06_without_inventing_an_operational_failure(self):
        ecr = s.FakeEcr(identical_push=None)
        code, report, _ = self.run_main(ecr)
        self.assertEqual(code, rc.EXIT_OK)
        self.assertEqual(result(report, 'K-09'), rc.OBSERVADO)
        self.assertEqual(hypothesis(report, 'H-06'), rc.REFUTADA)
        self.assertTrue(report['cleanup']['complete'])

    def test_every_inconclusive_b_blocks_success_without_erasing_a(self):
        faults = [(400, 'ThrottlingException'), (403, 'AccessDeniedException'), (500, 'ServerException'),
                  (400, 'InvalidParameterException'), 'lost-before', 'lost-after']
        for fault in faults:
            with self.subTest(fault=fault):
                ecr = s.FakeEcr()
                ecr.faults.append(('PutImage', lambda p: p.get('imageDigest') == B.digest and
                                   p.get('imageTag') == rc.build_tag(s.WINDOW, 'A'), fault))
                code, report, _ = self.run_main(ecr)
                self.assertEqual(result(report, 'K-09'), rc.INCONCLUSIVO)
                self.assertEqual(hypothesis(report, 'H-06'), rc.CONFIRMADA)
                self.assertEqual(code, rc.EXIT_CLEANUP if fault in ('lost-before', 'lost-after') or
                                 (isinstance(fault, tuple) and fault[0] >= 500) else rc.EXIT_INCONCLUSIVE)

    def test_each_metadata_observation_must_support_single_send_and_zero_retries(self):
        for retry, sends in ((None, 1), (-1, 1), (True, 1), (False, 1), ('0', 1), (0.0, 1), (0, 0)):
            with self.subTest(retry=retry, sends=sends):
                clock = s.Clock()
                run = rc.Run(s.config(), self.session(), now=clock.now, monotonic=clock.monotonic,
                             sleep=clock.sleep, log=lambda text: None)
                recorder = rc.Recorder('driver', clock.now, clock.monotonic)
                recorder.calls = [{'retry_attempts': 0, 'sends': 1}, {'retry_attempts': retry, 'sends': sends}]
                run.recorders['driver'] = recorder
                run.k01()
                self.assertEqual(run.cases['K-01'].result, rc.INCONCLUSIVO)
                self.assertEqual(run.verdict('H-01'), rc.INCONCLUSIVA)

    def test_known_retry_dominates_an_unknown_observation(self):
        clock = s.Clock()
        run = rc.Run(s.config(), self.session(), now=clock.now, monotonic=clock.monotonic,
                     sleep=clock.sleep, log=lambda text: None)
        recorder = rc.Recorder('driver', clock.now, clock.monotonic)
        recorder.calls = [{'retry_attempts': None, 'sends': 0}, {'retry_attempts': 1, 'sends': 2}]
        run.recorders['driver'] = recorder
        run.k01()
        self.assertEqual(run.cases['K-01'].result, rc.DIVERGENTE)


class HttpPut(s.FakeEcr):
    """One response at the actual HTTP transport, optionally after a model effect."""
    def __init__(self, status, body, *, effect=True, override=None):
        super().__init__()
        self.status, self.body, self.effect, self.override = status, body, effect, override
        self.changed, self.target, self.events = False, None, []

    def __call__(self, request, **kwargs):
        target = request.headers['X-Amz-Target']
        operation = (target.decode() if isinstance(target, bytes) else target).split('.')[-1]
        params = json.loads(request.body)
        if operation != 'PutImage' or self.changed:
            return super().__call__(request, **kwargs)
        self.changed = True
        self.target = images.sha256_digest(params['imageManifest'].encode())
        if self.effect:
            original = super().__call__(request, **kwargs)
            assert original.status_code == 200 and self.has(self.target)
        else:
            self.calls.append((operation, params))
        self.events.append({'operation': operation, 'target': self.target, 'effect': self.has(self.target),
                            'status': self.status, 'body': self.body})
        response = s.aws_response(self.status, self.body)
        if self.override is not None:
            response.headers['x-amzn-query-error'] = self.override
        return response


class HttpMetadata(s.FakeEcr):
    def __init__(self, member, value):
        super().__init__()
        self.member, self.value, self.changed = member, value, False

    def DescribeImages(self, params):
        status, body = super().DescribeImages(params)
        if status == 200 and not self.changed and params.get('imageIds') == [{'imageTag': 'stable'}]:
            self.changed = True
            body['imageDetails'][0][self.member] = self.value
        return status, body


class HttpIntegrityTests(s.OfflineCase):
    """F01-R1/F03: Endpoint._send and SDK parsing stay real; only HTTP is synthetic."""
    http_boundary = True

    def assert_uncertain(self, ecr, report, code, *, fault=None):
        self.assertEqual(code, rc.EXIT_CLEANUP)
        if fault is None:
            self.assertIsNone(report['fault'])
        else:
            self.assertIsNotNone(report['fault'])
            self.assertIn(fault, report['fault'])
        attempt = report['write_attempts'][-1]
        self.assertEqual(attempt['result'], 'UNCONFIRMED')
        self.assertEqual(attempt['sends'], 1)
        self.assertIn(attempt['digest'], [r['digest'] for r in report['cleanup']['residues']])
        self.assertNotIn(attempt['digest'], report['owned'])
        self.assertNotIn(attempt['digest'], report['cleanup']['deleted'])
        self.assertFalse(report['cleanup']['complete'])
        self.assertEqual(result(report, 'K-08'), rc.NAO_EXECUTADO)
        self.assertEqual(sum(op == 'PutImage' for op, _ in ecr.calls), 1)
        self.assertFalse(any(op == 'BatchDeleteImage' for op, _ in ecr.calls))

    def test_applied_4xx_without_a_functional_envelope_stops_writes_and_keeps_target(self):
        for status, body in ((400, b'{}'), (400, b'{"message":"proxy error"}'), (404, b'{}'),
                             (400, b'<html>proxy</html>'), (500, b'{}')):
            with self.subTest(status=status, body=body):
                ecr = HttpPut(status, body)
                code, report, _ = self.run_main(ecr)
                self.assert_uncertain(ecr, report, code)
                self.assertTrue(ecr.has(ecr.target))
                self.assertEqual(ecr.events, [{'operation': 'PutImage', 'target': ecr.target,
                                               'effect': True, 'status': status, 'body': body}])
                self.assertEqual(report['write_attempts'][0]['digest'], ecr.target)

    def test_unknown_numeric_and_empty_error_codes_are_not_functional_refusals(self):
        for code in ('400', '', '#', 'FutureUnknownException', 'RequestTimeoutException', 'InternalFailure'):
            with self.subTest(code=code):
                ecr = HttpPut(400, json.dumps({'__type': code, 'message': 'synthetic'}).encode())
                exit_code, report, _ = self.run_main(ecr)
                self.assert_uncertain(ecr, report, exit_code)
                self.assertTrue(ecr.has(ecr.target))

    def test_functional_negative_controls_have_no_artificial_residue(self):
        for status, error in ((400, 'InvalidParameterException'), (400, 'ThrottlingException'),
                               (403, 'AccessDeniedException'),
                               (400, 'com.amazonaws.ecr#InvalidParameterException:suffix')):
            with self.subTest(status=status, error=error):
                ecr = HttpPut(status, json.dumps({'__type': error, 'message': 'synthetic'}).encode(), effect=False)
                code, report, _ = self.run_main(ecr)
                self.assertEqual(code, rc.EXIT_INCONCLUSIVE)
                self.assertIsNone(report['fault'])
                self.assertFalse(ecr.has(ecr.target))
                self.assertTrue(report['cleanup']['complete'])
                self.assertEqual(report['cleanup']['residues'], [])
                self.assertEqual(report['write_attempts'][0]['result'], 'REFUSED')
                self.assertEqual(report['write_attempts'][0]['sends'], 1)
                self.assertEqual(report['write_attempts'][0]['wire_error_code'], error.split(':')[0].split('#')[-1])

    def test_error_header_override_cannot_supply_missing_functional_proof(self):
        ecr = HttpPut(400, b'{"__type":"FutureUnknownException"}',
                      override='InvalidParameterException;Sender')
        code, report, _ = self.run_main(ecr)
        self.assert_uncertain(ecr, report, code)
        self.assertEqual(report['write_attempts'][0]['code'], 'InvalidParameterException')
        self.assertEqual(report['write_attempts'][0]['wire_error_code'], 'FutureUnknownException')

    def test_valid_complete_control_keeps_native_endpoint_and_cleans(self):
        endpoint_send = botocore.endpoint.Endpoint._send
        self.assertEqual(endpoint_send.__module__, 'botocore.endpoint')
        ecr = s.FakeEcr()
        code, report, _ = self.run_main(ecr)
        self.assertIs(botocore.endpoint.Endpoint._send, endpoint_send)
        self.assertEqual(code, rc.EXIT_OK)
        self.assertIsNone(report['fault'])
        self.assertTrue(report['cleanup']['complete'])
        self.assertEqual(ecr.images, {})
        self.assertEqual(result(report, 'K-15'), rc.NAO_EXECUTADO)
        self.assertEqual(result(report, 'K-16'), rc.NAO_EXECUTADO)

    def test_native_parser_control_really_fails_on_bad_remote_map_and_timestamp(self):
        for member, value, expected in (
                ('imageScanFindingsSummary', {'findingSeverityCounts': 1}, AttributeError),
                ('imagePushedAt', 'not-a-timestamp', ValueError)):
            with self.subTest(member=member):
                body = json.dumps({'imageDetails': [{member: value}]}).encode()
                class Server:
                    service = 'ecr'
                    calls = 0
                    def __call__(self, request, **kwargs):
                        self.calls += 1
                        return s.aws_response(200, body)
                server = Server()
                client = self.session(server).client('ecr', config=rc.client_config(s.REGION))
                self.addCleanup(client.close)
                with self.assertRaises(expected):
                    client.describe_images(registryId=s.ACCOUNT, repositoryName=s.REPOSITORY,
                                           imageIds=[{'imageTag': 'stable'}])
                self.assertEqual(server.calls, 1)

    def test_remote_map_and_timestamp_are_inconclusive_reads_not_program_faults(self):
        for member, value in (('imageScanFindingsSummary', {'findingSeverityCounts': 1}),
                              ('imageScanFindingsSummary', {'findingSeverityCounts': {'HIGH': '1'}}),
                              ('imagePushedAt', 'not-a-timestamp'), ('imagePushedAt', []),
                              ('imagePushedAt', '9999999999999999999999'), ('imagePushedAt', True)):
            with self.subTest(member=member, value=value):
                ecr = HttpMetadata(member, value)
                code, report, _ = self.run_main(ecr)
                self.assertTrue(ecr.changed)
                self.assertEqual(code, rc.EXIT_INCONCLUSIVE)
                self.assertIsNone(report['fault'])
                self.assertEqual(result(report, 'K-06'), rc.INCONCLUSIVO)
                self.assertTrue(report['cleanup']['complete'])
                self.assertEqual(report['cleanup']['residues'], [])
                self.assertEqual(ecr.images, {})

    def test_valid_map_and_timestamp_forms_reach_the_native_converter_once(self):
        original = botocore.parsers.BaseJSONParser._handle_timestamp
        for value in (1793880000, 1793880000.5, '1793880000', '2026-11-05T12:00:00Z',
                      'Thu, 05 Nov 2026 12:00:00 GMT'):
            with self.subTest(value=value):
                calls = []
                def convert(parser, shape, data):
                    calls.append(data)
                    return original(parser, shape, data)
                ecr = HttpMetadata('imagePushedAt', value)
                with mock.patch.object(botocore.parsers.BaseJSONParser, '_handle_timestamp', convert):
                    code, report, _ = self.run_main(ecr)
                self.assertEqual(calls, [value])
                self.assertEqual(code, rc.EXIT_OK)
                self.assertIsNone(report['fault'])
                self.assertTrue(report['cleanup']['complete'])
        code, report, _ = self.run_main(HttpMetadata('imageScanFindingsSummary', {'findingSeverityCounts': {'HIGH': 1}}))
        self.assertEqual(code, rc.EXIT_OK)
        self.assertTrue(report['cleanup']['complete'])

    def test_program_exception_before_response_bytes_preserves_fault_and_uncertainty(self):
        for error in (KeyError('program control'), botocore.parsers.ResponseParserError('program control')):
            with self.subTest(error=type(error).__name__):
                class Program(s.FakeEcr):
                    def __call__(self, request, **kwargs):
                        target = request.headers['X-Amz-Target']
                        operation = (target.decode() if isinstance(target, bytes) else target).split('.')[-1]
                        if operation == 'PutImage':
                            self.calls.append((operation, json.loads(request.body)))
                            raise error
                        return super().__call__(request, **kwargs)
                ecr = Program()
                code, report, _ = self.run_main(ecr)
                self.assert_uncertain(ecr, report, code, fault=type(error).__name__)
                self.assertEqual(ecr.images, {})  # possible effect, not an invented observed effect

    def test_validator_defect_after_real_valid_bytes_preserves_fault_and_effect(self):
        original = rc.wire_problem
        for error in (KeyError('validator control'), botocore.parsers.ResponseParserError('validator control')):
            with self.subTest(error=type(error).__name__):
                inputs = []
                def broken(body, shape):
                    if shape is not None and shape.name == 'PutImageResponse':
                        inputs.append(body)
                        raise error
                    return original(body, shape)
                ecr = s.FakeEcr()
                with mock.patch.object(rc, 'wire_problem', broken):
                    code, report, _ = self.run_main(ecr)
                self.assert_uncertain(ecr, report, code, fault=type(error).__name__)
                self.assertEqual(len(inputs), 1)
                self.assertEqual(json.loads(inputs[0])['image']['imageId']['imageDigest'], A.children[0].digest)
                self.assertTrue(ecr.has(A.children[0].digest))

    def test_converter_defect_after_valid_bytes_is_not_replayed_or_lost_by_driver(self):
        original = botocore.parsers.BaseJSONParser._handle_structure
        for target in ('raw', 'driver'):
            with self.subTest(target=target):
                calls = []
                def broken(parser, shape, value):
                    if shape.name == 'PutImageResponse' and (target == 'raw' or
                            value['image']['imageId'].get('imageTag') == 'stable'):
                        calls.append(value)
                        raise botocore.parsers.ResponseParserError('converter control')
                    return original(parser, shape, value)
                ecr = s.FakeEcr()
                with mock.patch.object(botocore.parsers.BaseJSONParser, '_handle_structure', broken):
                    code, report, _ = self.run_main(ecr)
                self.assertEqual(len(calls), 1)
                self.assertEqual(code, rc.EXIT_CLEANUP)
                self.assertIsNotNone(report['fault'])
                self.assertIn('ResponseParserError', report['fault'])
                self.assertFalse(report['cleanup']['complete'])
                self.assertTrue(ecr.has(A.children[0].digest if target == 'raw' else A.digest))

    def test_program_exception_before_sdk_is_fault_without_a_write_attempt(self):
        original = rc.Run._raw
        def broken(run, method, **params):
            if method == 'put_image':
                raise botocore.parsers.ResponseParserError('before SDK control')
            return original(run, method, **params)
        ecr = s.FakeEcr()
        with mock.patch.object(rc.Run, '_raw', broken):
            code, report, _ = self.run_main(ecr)
        self.assertEqual(code, rc.EXIT_FAULT)
        self.assertIn('ResponseParserError', report['fault'])
        self.assertEqual(report['write_attempts'], [])
        self.assertEqual(report['cleanup']['residues'], [])
        self.assertFalse(any(op == 'PutImage' for op, _ in ecr.calls))

    def test_transport_loss_before_and_after_effect_is_still_uncertain(self):
        for kind in ('lost-before', 'lost-after'):
            with self.subTest(kind=kind):
                ecr = s.FakeEcr()
                ecr.faults.append(('PutImage', lambda params: True, kind))
                code, report, _ = self.run_main(ecr)
                self.assert_uncertain(ecr, report, code)
                self.assertEqual(ecr.has(A.children[0].digest), kind == 'lost-after')


class ResidualIntegrityTests(s.OfflineCase):
    """F01-R2/F03-R1: contractual negatives and the pinned timestamp parser."""
    http_boundary = True
    REJECTED_TIMESTAMPS = (
        '2026-11-05X12:00:00Z', '2026-W45-4T12:00:00Z', '2026-11-05T12:00:00+00:00:01',
        '2026-11-05Q12:00:00Z', '2026-11-05\u260312:00:00Z', '2026-11-05T12:00:00+00:00:00.5',
    )
    VALID_TIMESTAMPS = (
        '2026-11-05T12:00:00Z', '2026-11-05 12:00:00Z', '2026-11-05t12:00:00z',
        '2026-11-05T12:00:00.123456+03:30', '2026-11-05T12:00:00-0300',
        '2026-11-05T12Z', '2026-11-05T12',
        '20261105T120000Z', '2026-11-05T120000Z', '2026-11-05\t12:00:00Z',
        'Thu, 05 Nov 2026 12:00:00 GMT', '05 Nov 2026 12:00:00 +0000',
        'Thu, 05 Nov 26 12:00:00 GMT', 'Thu, 05 Nov 2026 12:00:00 EST',
        1793880000, 1793880000.5, '1793880000',
    )

    def assert_functional_negative(self, status, error):
        body = json.dumps({'__type': error, 'message': 'synthetic functional refusal'}).encode()
        ecr = HttpPut(status, body, effect=False)
        code, report, _ = self.run_main(ecr)
        self.assertEqual(code, rc.EXIT_INCONCLUSIVE)
        self.assertIsNone(report['fault'])
        self.assertTrue(report['cleanup']['complete'])
        self.assertEqual(report['cleanup']['residues'], [])
        self.assertEqual(ecr.images, {})
        self.assertEqual(ecr.events[0]['effect'], False)
        self.assertEqual(ecr.events[0]['body'], body)
        attempt = report['write_attempts'][0]
        self.assertEqual(attempt['result'], 'REFUSED')
        self.assertEqual(attempt['sends'], 1)
        self.assertEqual(attempt['status'], status)
        self.assertEqual(attempt['wire_error_code'], error.split(':')[0].rsplit('#', 1)[-1])
        self.assertNotIn(ecr.target, report['owned'])
        self.assertNotIn(ecr.target, report['cleanup']['deleted'])

    def test_all_six_named_auth_negatives_preserve_refusal_without_artificial_residue(self):
        # Independent oracle from CL-13 §5.6; deliberately not imported from the runtime set.
        codes = ('AccessDeniedException', 'ExpiredTokenException', 'UnrecognizedClientException',
                 'IncompleteSignature', 'OptInRequired', 'NotAuthorized')
        for status in (401, 403):
            for error in codes:
                with self.subTest(status=status, error=error):
                    self.assert_functional_negative(status, error)
        self.assert_functional_negative(403, 'com.amazonaws.ecr#ExpiredTokenException:suffix')

    def test_named_request_negatives_include_both_validation_spellings(self):
        for error in ('InvalidParameterException', 'ValidationException', 'ValidationError',
                      'ThrottlingException', 'LimitExceededException', 'KmsException', 'RepositoryNotFoundException'):
            with self.subTest(error=error):
                self.assert_functional_negative(400, error)

    def test_status_alone_unknown_codes_and_wrong_pairs_do_not_prove_a_refusal(self):
        cases = [(401, b'{}'), (403, b'{"message":"proxy error"}')]
        for status, error in ((401, 'FutureUnknownException'), (403, 'FutureUnknownException'),
                              (400, 'FutureUnknownException'), (400, 'ExpiredTokenException'),
                              (404, 'InvalidParameterException'), (403, 'ThrottlingException'),
                              (503, 'ExpiredTokenException')):
            cases.append((status, json.dumps({'__type': error, 'message': 'synthetic'}).encode()))
        for status, body in cases:
            with self.subTest(status=status, body=body):
                ecr = HttpPut(status, body)
                code, report, _ = self.run_main(ecr)
                self.assertEqual(code, rc.EXIT_CLEANUP)
                self.assertIsNone(report['fault'])
                self.assertFalse(report['cleanup']['complete'])
                self.assertTrue(ecr.has(ecr.target))
                self.assertEqual(len(report['write_attempts']), 1)
                self.assertEqual(report['write_attempts'][0]['result'], 'UNCONFIRMED')
                self.assertEqual(report['write_attempts'][0]['sends'], 1)
                self.assertNotIn(ecr.target, report['owned'])
                self.assertNotIn(ecr.target, report['cleanup']['deleted'])

    def test_received_native_rejected_timestamps_are_inconclusive_reads_with_real_cleanup(self):
        for value in self.REJECTED_TIMESTAMPS:
            with self.subTest(value=value):
                ecr = HttpMetadata('imagePushedAt', value)
                code, report, _ = self.run_main(ecr)
                self.assertEqual(code, rc.EXIT_INCONCLUSIVE)
                self.assertIsNone(report['fault'])
                self.assertEqual(result(report, 'K-06'), rc.INCONCLUSIVO)
                self.assertTrue(report['cleanup']['complete'])
                self.assertEqual(report['cleanup']['residues'], [])
                self.assertEqual(ecr.images, {})

    def test_supported_timestamps_keep_one_native_conversion_and_complete_control(self):
        original = botocore.parsers.BaseJSONParser._handle_timestamp
        for value in self.VALID_TIMESTAMPS:
            with self.subTest(value=value):
                conversions = []
                def convert(parser, shape, data):
                    conversions.append(data)
                    return original(parser, shape, data)
                ecr = HttpMetadata('imagePushedAt', value)
                with mock.patch.object(botocore.parsers.BaseJSONParser, '_handle_timestamp', convert):
                    code, report, _ = self.run_main(ecr)
                self.assertEqual(code, rc.EXIT_OK)
                self.assertEqual(conversions, [value])
                self.assertIsNone(report['fault'])
                self.assertTrue(report['cleanup']['complete'])
                self.assertEqual(ecr.images, {})

    def test_wire_checks_and_actual_native_parser_discriminate_remote_inputs(self):
        shape = self.core().get_service_model('ecr').operation_model('DescribeImages').output_shape
        for value in self.VALID_TIMESTAMPS + self.REJECTED_TIMESTAMPS:
            with self.subTest(value=value):
                body = json.dumps({'imageDetails': [{'imagePushedAt': value}]}).encode()
                parser = botocore.parsers.create_parser('json')
                response = {'status_code': 200, 'headers': {}, 'body': body}
                if value in self.REJECTED_TIMESTAMPS:
                    with self.assertRaises(ValueError):
                        parser.parse(response, shape)  # exactly one native call, no injected exception
                    self.assertIsNotNone(rc.wire_problem(body, shape)[0])
                else:
                    parsed = parser.parse(response, shape)
                    self.assertIn('imagePushedAt', parsed['imageDetails'][0])
                    self.assertIsNone(rc.wire_problem(body, shape)[0])

    def test_timestamp_validator_and_converter_program_errors_keep_fault(self):
        for stage in ('validator', 'converter'):
            with self.subTest(stage=stage):
                def broken(*args, **kwargs):
                    raise ValueError('deliberate timestamp program defect')
                patcher = mock.patch.object(rc, 'timestamp_problem', broken) if stage == 'validator' else \
                    mock.patch.object(botocore.parsers.BaseJSONParser, '_handle_timestamp', broken)
                ecr = HttpMetadata('imagePushedAt', '2026-11-05T12:00:00Z')
                with patcher:
                    code, report, _ = self.run_main(ecr)
                self.assertEqual(code, rc.EXIT_FAULT)
                self.assertIsNotNone(report['fault'])
                self.assertIn('ValueError: deliberate timestamp program defect', report['fault'])
                self.assertTrue(report['cleanup']['complete'])
                self.assertEqual(report['cleanup']['residues'], [])
                self.assertEqual(ecr.images, {})
