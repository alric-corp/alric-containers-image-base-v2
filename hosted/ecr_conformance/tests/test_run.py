"""The harness end to end over the fake ECR: cases, hypotheses, ownership, cleanup and exit codes."""
import copy
import hashlib
import itertools
import json
import unittest
from unittest import mock

import botocore.exceptions

from hosted.ecr_conformance import images
from hosted.ecr_conformance import run_conformance as rc
from hosted.ecr_conformance.tests import support

IMAGES = images.build(support.WINDOW)
A, B, S, NL = (IMAGES[name] for name in ('A', 'B', 'S', 'A-nl'))
WRITES = {'PutImage', 'InitiateLayerUpload', 'UploadLayerPart', 'CompleteLayerUpload', 'BatchDeleteImage'}


def results(report):
    return {case['id']: case['result'] for case in report['cases']}


def verdicts(report):
    return {item['id']: item['result'] for item in report['hypotheses']}


class E5PairsTests(support.OfflineCase):
    """The three E-5 pairs: only the observed answer of each counts, and an answer that does not conclude
    leaves the case that carries it INCONCLUSIVO, never CONFORME."""

    def only_absent(self, params):
        return params.get('repositoryNames') == [support.ABSENT]

    def test_te2_403_leaves_k04_inconclusive_and_exits_5(self):
        ecr = support.FakeEcr()
        ecr.faults.append(('DescribeRepositories', self.only_absent, (403, 'AccessDeniedException')))
        code, report, out = self.run_main(ecr)
        self.assertEqual((code, results(report)['K-04']), (rc.EXIT_INCONCLUSIVE, rc.INCONCLUSIVO), out)
        self.assertEqual(verdicts(report)['H-31'], rc.CONFIRMADA)

    def test_te2_counts_only_when_the_received_bytes_carry_the_typed_code(self):
        # the SDK types the answer from the query-error header, the registered bytes name another code:
        # the typed 400 RepositoryNotFoundException is not carried by the bytes, so the read does not count
        for wire in (('FutureUnknownException', 'RepositoryNotFoundException'),
                     ('ImageNotFoundException', 'RepositoryNotFoundException')):
            with self.subTest(wire=wire):
                ecr = support.FakeEcr(te2_wire=wire)
                code, report, out = self.run_main(ecr)
                self.assertEqual((code, results(report)['K-04']), (rc.EXIT_INCONCLUSIVE, rc.INCONCLUSIVO), out)
                self.assertEqual(verdicts(report)['H-31'], rc.CONFIRMADA)
                k04 = next(c for c in report['cases'] if c['id'] == 'K-04')
                self.assertTrue(any('does not carry' in note for note in k04['notes']), k04['notes'])
                call = k04['steps'][-1]['calls'][0]
                self.assertEqual((call['status'], call['code']), (400, 'RepositoryNotFoundException'))
                self.assertNotEqual(call['wire_error_code'], 'RepositoryNotFoundException')
                self.assertFalse(any(note.startswith('TE-2: DescribeRepositories of the absent name answered')
                                     for note in k04['notes']))

    def test_te2_a_body_that_names_it_while_the_sdk_types_another_code_does_not_count(self):
        ecr = support.FakeEcr(te2_wire=('RepositoryNotFoundException', 'ImageNotFoundException'))
        code, report, out = self.run_main(ecr)
        self.assertEqual((code, results(report)['K-04']), (rc.EXIT_INCONCLUSIVE, rc.INCONCLUSIVO), out)

    def test_te2_agreeing_bytes_and_header_count_with_or_without_the_namespace(self):
        for wire in (('RepositoryNotFoundException', 'RepositoryNotFoundException'),
                     ('com.amazonaws.ecr#RepositoryNotFoundException', None)):
            with self.subTest(wire=wire):
                ecr = support.FakeEcr(te2_wire=wire)
                code, report, out = self.run_main(ecr)
                self.assertEqual((code, results(report)['K-04']), (rc.EXIT_OK, rc.CONFORME), out)

    def test_te2_an_existing_absent_name_diverges_k04(self):
        ecr = support.FakeEcr(repositories=(support.REPOSITORY, support.ABSENT))
        code, report, _ = self.run_main(ecr)
        self.assertNotEqual(code, rc.EXIT_OK)
        self.assertNotEqual(results(report)['K-04'], rc.CONFORME)

    def test_te1w_a_layer_not_reported_available_diverges_k05(self):
        ecr = support.FakeEcr()
        ecr.layer_availability = 'ARCHIVED'
        code, report, _ = self.run_main(ecr)
        self.assertEqual((code, results(report)['K-05']), (rc.EXIT_DIVERGENT, rc.DIVERGENTE))

    def test_te1w_only_a_status_of_exactly_200_counts(self):
        ecr = support.FakeEcr()
        ecr.layer_status = 201          # the layer is reported AVAILABLE, with no failure, but the status is 201
        code, report, _ = self.run_main(ecr)
        self.assertEqual((code, results(report)['K-05']), (rc.EXIT_DIVERGENT, rc.DIVERGENTE))
        k05 = next(c for c in report['cases'] if c['id'] == 'K-05')
        self.assertIn('not exactly 200', ' '.join(k05['notes']))
        self.assertEqual(k05['steps'][-1]['calls'][0]['status'], 201)

    def test_te1w_403_leaves_k05_inconclusive_and_exits_5(self):
        ecr = support.FakeEcr()
        ecr.faults.append(('BatchCheckLayerAvailability', lambda params: True, (403, 'AccessDeniedException')))
        code, report, out = self.run_main(ecr)
        self.assertEqual((code, results(report)['K-05']), (rc.EXIT_INCONCLUSIVE, rc.INCONCLUSIVO), out)

    def test_te1w_does_not_hide_a_divergence_of_k05(self):
        ecr = support.FakeEcr(index_types_accepted=False)
        ecr.faults.append(('BatchCheckLayerAvailability', lambda params: True, (403, 'AccessDeniedException')))
        _, report, _ = self.run_main(ecr)
        self.assertEqual(results(report)['K-05'], rc.DIVERGENTE)


class HappyPathTests(support.OfflineCase):
    def setUp(self):
        super().setUp()
        self.ecr = support.FakeEcr()
        self.code, self.report, self.out = self.run_main(self.ecr)

    def test_every_case_of_the_scope_conforms_and_the_run_exits_0(self):
        self.assertEqual(self.code, rc.EXIT_OK, self.out)
        expected = {case: rc.CONFORME for case in ('K-01', 'K-02', 'K-03', 'K-04', 'K-05', 'K-06', 'K-07', 'K-08',
                                                    'K-10', 'K-11', 'K-12', 'K-13', 'K-18')}
        expected.update({'K-09': rc.OBSERVADO, 'K-14': rc.OBSERVADO, 'K-17': rc.OBSERVADO,
                         'K-15': rc.NAO_EXECUTADO, 'K-16': rc.NAO_EXECUTADO})
        self.assertEqual(results(self.report), expected)

    def test_every_hypothesis_is_classified(self):
        expected = {name: rc.CONFIRMADA for name in rc.HYPOTHESES}
        expected.update({'H-03': rc.INCONCLUSIVA, 'H-11': rc.INCONCLUSIVA})
        self.assertEqual(verdicts(self.report), expected)
        for item in self.report['hypotheses']:
            self.assertTrue(item['observed'], item['id'])
            self.assertTrue(item['rule'])

    def test_k15_and_k16_are_never_counted_as_conformance(self):
        for case in self.report['cases']:
            if case['id'] in ('K-15', 'K-16'):
                self.assertEqual((case['result'], case['steps']), (rc.NAO_EXECUTADO, []))
        self.assertEqual(self.report['m3_06']['k15_k16'], rc.NAO_EXECUTADO)
        self.assertNotIn('UpdateImageStorageClass', self.ecr.operations())

    def test_the_cleanup_deletes_only_what_the_run_created_and_reads_it_back(self):
        created = {A.digest, *[c.digest for c in A.children], B.digest, *[c.digest for c in B.children], S.digest,
                   NL.digest}
        self.assertEqual(set(self.report['owned']), created)
        deleted = [params['imageIds'][0]['imageDigest'] for op, params in self.ecr.calls if op == 'BatchDeleteImage']
        self.assertEqual(sorted(deleted), sorted(created))
        self.assertEqual(deleted[:4], [NL.digest, A.digest, B.digest, S.digest])  # indexes before their children
        self.assertTrue(self.report['cleanup']['complete'])
        self.assertEqual(sorted(self.report['cleanup']['confirmed_absent']), sorted(created))
        self.assertFalse([key for key in self.ecr.images])

    def test_te2_describe_repositories_of_the_absent_name_is_one_signed_400_in_k04(self):
        calls = [(index, params) for index, (operation, params) in enumerate(self.ecr.calls)
                 if operation == 'DescribeRepositories' and params.get('repositoryNames') == [support.ABSENT]]
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][1], {'registryId': support.ACCOUNT, 'repositoryNames': [support.ABSENT]})
        k04 = next(c for c in self.report['cases'] if c['id'] == 'K-04')
        step = k04['steps'][-1]
        self.assertEqual(step['step'], 'DescribeRepositories on the absent name (TE-2)')
        call = step['calls'][0]
        self.assertEqual((call['operation'], call['status'], call['sends'], call['code']),
                         ('DescribeRepositories', 400, 1, 'RepositoryNotFoundException'))
        self.assertEqual(call['request']['repositoryNames'], ['<ABSENT_REPOSITORY>'])
        self.assertIn('TE-2', ' '.join(k04['notes']))
        first_write = next(index for index, (operation, _) in enumerate(self.ecr.calls)
                           if operation in ('InitiateLayerUpload', 'PutImage'))
        self.assertLess(calls[0][0], first_write)       # a read of the absent name, before the first write

    def test_te1w_one_layer_of_a_is_checked_after_its_upload_and_before_the_cleanup(self):
        indexes = [index for index, (operation, _) in enumerate(self.ecr.calls)
                   if operation == 'BatchCheckLayerAvailability']
        self.assertEqual(len(indexes), 1)
        params = self.ecr.calls[indexes[0]][1]
        self.assertEqual(set(params), {'registryId', 'repositoryName', 'layerDigests'})
        self.assertEqual((params['registryId'], params['repositoryName']), (support.ACCOUNT, support.REPOSITORY))
        self.assertEqual(len(params['layerDigests']), 1)
        layers = [descriptor['digest'] for child in A.children for descriptor in json.loads(child.text)['layers']]
        configs = [json.loads(child.text)['config']['digest'] for child in A.children]
        self.assertIn(params['layerDigests'][0], layers)        # a layer of the manifest ...
        self.assertNotIn(params['layerDigests'][0], configs)    # ... never its config
        operations = [operation for operation, _ in self.ecr.calls]
        last_layer = max(index for index, operation in enumerate(operations) if operation == 'CompleteLayerUpload'
                         and index < indexes[0])
        self.assertLess(last_layer, indexes[0])
        self.assertLess(indexes[0], operations.index('BatchDeleteImage'))
        k05 = next(c for c in self.report['cases'] if c['id'] == 'K-05')
        step = k05['steps'][-1]
        self.assertEqual(step['step'], 'BatchCheckLayerAvailability of a layer of A (TE-1w)')
        self.assertEqual((step['calls'][0]['status'], step['calls'][0]['sends']), (200, 1))
        self.assertIn('TE-1w: the layer is reported AVAILABLE', ' '.join(k05['notes']))

    def test_nothing_outside_the_conformance_repository_is_touched(self):
        for operation, params in self.ecr.calls:
            with self.subTest(operation=operation):
                self.assertEqual(params.get('registryId'), support.ACCOUNT)
                names = params.get('repositoryNames') or [params.get('repositoryName')]
                self.assertEqual(len(names), 1)
                allowed = {support.REPOSITORY, support.ABSENT} if operation in rc.READS else {support.REPOSITORY}
                self.assertIn(names[0], allowed)
                self.assertNotIn('nextToken', params)

    def test_every_driver_call_is_one_send_with_no_retry(self):
        calls = [call for case in self.report['cases'] for step in case['steps'] for call in step.get('calls', [])
                 if call['client'] == 'driver']
        self.assertTrue(calls)
        for call in calls:
            self.assertEqual((call['sends'], call['retry_attempts']), (1, 0))

    def test_k06_reads_at_once_and_twenty_times_at_each_spacing(self):
        series = [step for step in next(c for c in self.report['cases'] if c['id'] == 'K-06')['steps']
                  if step['step'] == 'read series'][0]
        self.assertEqual(len(series['reads']), 1 + 4 * 20)
        self.assertEqual([read['spacing_ms'] for read in series['reads']][:2], [0, 0])
        self.assertEqual({read['spacing_ms'] for read in series['reads']}, {0, 100, 500, 1000})
        self.assertEqual((series['fresh'], series['stale'], series['unconcluded']), (81, 0, 0))

    def test_identity_comes_before_any_ecr_call_and_keeps_only_results(self):
        self.assertEqual(self.report['identity']['result'], 'GO')
        for check in self.report['identity']['checks']:
            self.assertEqual(set(check) - {'problems'}, {'check', 'result'})

    def test_the_report_has_the_request_answer_and_time_of_each_step(self):
        step = next(c for c in self.report['cases'] if c['id'] == 'K-04')['steps'][0]
        call = step['calls'][0]
        self.assertEqual(set(call) >= {'operation', 'request', 'answer', 'at', 'status', 'sends'}, True)
        self.assertEqual(call['request']['repositoryName'], '<ABSENT_REPOSITORY>')
        self.assertNotIn('RequestId', str(call['answer']))


class NoGoTests(support.OfflineCase):
    def test_a_divergent_identity_stops_before_any_ecr_call(self):
        for case, sts in {'other session': support.FakeSts(arn=support.CALLER_ARN.replace('20261105', '20261104')),
                          'other role': support.FakeSts(arn=support.CALLER_ARN.replace('example-pipeline', 'other')),
                          'other account': support.FakeSts(account='111122223333'),
                          'user': support.FakeSts(arn=f'arn:aws:iam::{support.ACCOUNT}:user/someone'),
                          'refused': support.FakeSts(status=403)}.items():
            with self.subTest(case=case):
                ecr = support.FakeEcr()
                code, report, out = self.run_main(ecr, sts)
                self.assertEqual(code, rc.EXIT_NO_GO, out)
                self.assertEqual(ecr.calls, [])
                self.assertEqual(report['identity']['result'], 'NO_GO')
                self.assertNotIn('111122223333', self.last_texts['report.json'])

    def test_an_image_of_an_earlier_window_stops_before_any_write(self):
        ecr = support.FakeEcr()
        ecr.images[(support.REPOSITORY, B.children[1].digest)] = {'manifest': B.children[1].text,
                                                                  'type': images.OCI_MANIFEST, 'tags': set()}
        code, report, out = self.run_main(ecr)
        self.assertEqual(code, rc.EXIT_NO_GO, out)
        self.assertFalse(WRITES & set(ecr.operations()))
        self.assertEqual(report['preexistence']['result'], 'NO_GO')
        self.assertIn('PRESENT', [check['result'] for check in report['preexistence']['checks']])
        self.assertTrue(ecr.has(B.children[1].digest))

    def test_an_unconfirmed_absence_also_stops(self):
        ecr = support.FakeEcr()
        ecr.faults.append(('DescribeImages', lambda p: p['imageIds'][0].get('imageDigest') == S.digest,
                           (500, 'ServerException')))
        code, report, _ = self.run_main(ecr)
        self.assertEqual(code, rc.EXIT_NO_GO)
        self.assertIn('NOT_CONFIRMED', [check['result'] for check in report['preexistence']['checks']])
        self.assertFalse(WRITES & set(ecr.operations()))


class OwnershipTests(support.OfflineCase):
    """KI-11 review F1: a write without an answer proves nothing; it is a residue, never deleted."""

    def test_a_lost_answer_after_the_write_leaves_a_residue_and_no_delete(self):
        ecr = support.FakeEcr()
        ecr.faults.append(('PutImage', lambda p: p.get('imageTag') == rc.build_tag(support.WINDOW, 'B'), 'lost-after'))
        code, report, out = self.run_main(ecr)
        self.assertEqual(code, rc.EXIT_CLEANUP, out)
        self.assertNotIn(B.digest, report['owned'])
        self.assertIn(B.digest, [residue['digest'] for residue in report['cleanup']['residues']])
        deleted = [p['imageIds'][0]['imageDigest'] for op, p in ecr.calls if op == 'BatchDeleteImage']
        self.assertNotIn(B.digest, deleted)
        self.assertTrue(ecr.has(B.digest))
        self.assertFalse(report['cleanup']['complete'])
        self.assertEqual(results(report)['K-08'], rc.INCONCLUSIVO)
        self.assertEqual(results(report)['K-09'], rc.NAO_EXECUTADO)

    def test_a_lost_answer_before_the_write_is_also_a_residue(self):
        ecr = support.FakeEcr()
        ecr.faults.append(('PutImage', lambda p: p.get('imageTag') == rc.build_tag(support.WINDOW, 'S'), 'lost-before'))
        code, report, _ = self.run_main(ecr)
        self.assertEqual(code, rc.EXIT_CLEANUP)
        self.assertIn(S.digest, [residue['digest'] for residue in report['cleanup']['residues']])
        self.assertFalse(ecr.has(S.digest))

    def test_an_image_of_another_origin_is_never_deleted(self):
        ecr = support.FakeEcr()
        other = images.sha256_digest(b'{"schemaVersion":2}')
        ecr.images[(support.REPOSITORY, other)] = {'manifest': '{"schemaVersion":2}', 'type': images.OCI_MANIFEST,
                                                   'tags': {'keep-me'}}
        code, report, _ = self.run_main(ecr)
        self.assertEqual(code, rc.EXIT_OK)
        self.assertTrue(ecr.has(other))
        self.assertNotIn(other, [p['imageIds'][0]['imageDigest'] for op, p in ecr.calls if op == 'BatchDeleteImage'])

    def test_a_delete_refused_by_the_service_is_a_cleanup_failure(self):
        ecr = support.FakeEcr()
        ecr.faults.append(('BatchDeleteImage', lambda p: p['imageIds'][0]['imageDigest'] == S.digest,
                           (500, 'ServerException')))
        code, report, _ = self.run_main(ecr)
        self.assertEqual(code, rc.EXIT_CLEANUP)
        self.assertIn(S.digest, report['cleanup']['not_deleted'])

    def test_a_child_the_service_already_removed_reads_back_absent(self):
        ecr = support.FakeEcr()
        original = ecr.BatchDeleteImage

        def with_children(params):
            status, answer = original(params)
            digest = params['imageIds'][0]['imageDigest']
            if digest == A.digest:  # the service removes the children of A with it
                for child in A.children:
                    if not any('"' + child.digest + '"' in image['manifest'] for key, image in ecr.images.items()
                               if key[1] != child.digest):
                        ecr.images.pop((support.REPOSITORY, child.digest), None)
            return status, answer
        ecr.BatchDeleteImage = with_children
        code, report, _ = self.run_main(ecr)
        self.assertEqual(code, rc.EXIT_OK)
        self.assertTrue(report['cleanup']['complete'])
        self.assertTrue(set(report['cleanup']['already_absent']) <= {child.digest for child in A.children})

    def test_a_read_back_that_does_not_confirm_is_a_cleanup_failure(self):
        ecr = support.FakeEcr()
        deleted = []
        ecr.faults.append(('DescribeImages', lambda p: p['imageIds'][0].get('imageDigest') in deleted and
                           p['imageIds'][0].get('imageDigest') == S.digest, (500, 'ServerException')))
        original = ecr.BatchDeleteImage

        def recording(params):
            deleted.extend(item['imageDigest'] for item in params['imageIds'])
            return original(params)
        ecr.BatchDeleteImage = recording
        code, report, _ = self.run_main(ecr)
        self.assertEqual(code, rc.EXIT_CLEANUP)
        self.assertIn(S.digest, report['cleanup']['not_confirmed'])


class ReadingTests(support.OfflineCase):
    """The other readings of the hypotheses, through the same fake."""

    def test_old_reads_after_write_stable_refute_h07(self):
        code, report, _ = self.run_main(support.FakeEcr(stale_reads=3))
        self.assertEqual(code, rc.EXIT_DIVERGENT)
        self.assertEqual(verdicts(report)['H-07'], rc.REFUTADA)
        self.assertEqual(results(report)['K-08'], rc.DIVERGENTE)
        self.assertEqual(report['m3_06']['h07_old_reads'], 3)

    def test_index_types_refused_refute_h05_a_premise_of_cl13(self):
        code, report, _ = self.run_main(support.FakeEcr(index_types_accepted=False))
        self.assertEqual(code, rc.EXIT_DIVERGENT)
        self.assertEqual(verdicts(report)['H-05'], rc.REFUTADA)
        self.assertIn('H-05', report['m3_06']['cl13_premises_refuted'])
        self.assertEqual(results(report)['K-05'], rc.DIVERGENTE)

    def test_the_other_reading_of_h06_is_recorded_not_assumed(self):
        code, report, _ = self.run_main(support.FakeEcr(identical_push='ImageTagAlreadyExistsException'))
        self.assertEqual(verdicts(report)['H-06'], rc.REFUTADA)
        self.assertEqual(code, rc.EXIT_OK)  # H-06 is not a premise of CL-13; K-09 stays an observation

    def test_entries_without_image_status_are_recorded(self):
        code, report, _ = self.run_main(support.FakeEcr(image_status=False))
        self.assertEqual(code, rc.EXIT_OK)
        note = next(c for c in report['cases'] if c['id'] == 'K-17')['notes'][0]
        self.assertIn('imageStatus in 0', note)

    def test_a_repository_in_another_mutability_diverges_k02(self):
        code, report, _ = self.run_main(support.FakeEcr(mutability='IMMUTABLE', exclusions=()))
        self.assertEqual(results(report)['K-02'], rc.DIVERGENTE)
        self.assertEqual(code, rc.EXIT_CLEANUP if not report['cleanup']['complete'] else rc.EXIT_DIVERGENT)

    def test_throttling_is_one_send_and_inconclusive(self):
        ecr = support.FakeEcr()
        ecr.faults.append(('DescribeImages', lambda p: p['imageIds'][0].get('imageTag') == 'stable' and
                           not any(op == 'PutImage' for op, _ in ecr.calls) and
                           sum(op == 'DescribeImages' and q['imageIds'][0].get('imageTag') == 'stable'
                               for op, q in ecr.calls) == 2, (400, 'ThrottlingException')))
        code, report, _ = self.run_main(ecr)
        k03 = next(c for c in report['cases'] if c['id'] == 'K-03')
        self.assertEqual(k03['result'], rc.INCONCLUSIVO)
        driver = [call for call in k03['steps'][0]['calls'] if call['client'] == 'driver']
        self.assertEqual([(call['sends'], call['status'], call['code']) for call in driver],
                         [(1, 400, 'ThrottlingException')])
        self.assertEqual(verdicts(report)['H-30'], rc.INCONCLUSIVA)
        self.assertEqual(code, rc.EXIT_INCONCLUSIVE)

    def test_a_500_on_a_write_is_sent_once(self):
        ecr = support.FakeEcr()
        ecr.faults.append(('PutImage', lambda p: p.get('imageTag') == 'stable', (500, 'ServerException')))
        code, report, _ = self.run_main(ecr)
        puts = [p for op, p in ecr.calls if op == 'PutImage' and p.get('imageTag') == 'stable']
        self.assertEqual(len(puts), 1)  # K-06 tried once; its dependants did not run
        self.assertEqual(results(report)['K-06'], rc.INCONCLUSIVO)
        self.assertEqual(results(report)['K-07'], rc.NAO_EXECUTADO)


class FaultTests(support.OfflineCase):
    def test_a_refused_call_stops_the_cases_runs_the_cleanup_and_exits_6(self):
        ecr = support.FakeEcr()
        original = rc.Run.k12

        def outside(run):
            run.raw.describe_images(registryId=support.ACCOUNT, repositoryName='image-base-go1-26',
                                    imageIds=[{'imageTag': 'stable'}])
        rc.Run.k12 = lambda run: outside(run) if run.step(run.begin('K-12'), 'outside', lambda: outside(run)) else None
        self.addCleanup(setattr, rc.Run, 'k12', original)
        code, report, out = self.run_main(ecr)
        self.assertEqual(code, rc.EXIT_FAULT, out)
        self.assertIn('BoundaryRefused', report['fault'])
        self.assertTrue(report['cleanup']['complete'])
        self.assertNotIn('image-base-go1-26', [p.get('repositoryName') for _, p in ecr.calls])
        self.assertEqual(results(report)['K-13'], rc.NAO_EXECUTADO)


CHILDREN = [child.digest for image in (A, B) for child in image.children]
CHILD = A.children[0].digest
RECORDED_KEYS = {'artifactMediaType', 'imageDigest', 'imageManifestMediaType', 'imagePushedAt', 'imageSizeInBytes',
                 'imageStatus', 'registryId', 'repositoryName'}
UNCONFIRMED = 'before-delete read unconfirmed or external reference detected'
NO_AUTHORITY = 'unconfirmed write or retained parent: no deletion authority'


def deleted(ecr):
    return [params['imageIds'][0]['imageDigest'] for operation, params in ecr.calls if operation == 'BatchDeleteImage']


def cleanup_steps(report, digest):
    k18 = next(case for case in report['cases'] if case['id'] == 'K-18')
    return [step for step in k18['steps'] if step['step'] == f'before-delete {digest[:19]}']


class UntaggedCleanupTests(support.OfflineCase):
    """Owner item 13 on #98: the service leaves imageTags out of an untagged image, so an absent key is no tag and
    the run deletes the child it wrote; everything else the guard retained, it still retains (K-18, CL-13 §11.3)."""

    def parsed_reading(self, digest, change, ecr=None):
        """The run with ``change(ok, answer)`` applied to the before-delete reading of ``digest`` as the guard gets
        it, after botocore; the fake gives every untagged image in the recorded shape."""
        original = rc.Run.describe_digest

        def describe(run, case, target, label):
            ok, answer = original(run, case, target, label)
            if target == digest and label.startswith('before-delete'):
                return change(ok, copy.deepcopy(answer))
            return ok, answer
        ecr = ecr or support.FakeEcr(recorded_untagged=True)
        with mock.patch.object(rc.Run, 'describe_digest', describe):
            return (ecr, *self.run_main(ecr))

    def wire_reading(self, digest, change):
        """The run with ``change(answer)`` applied to the JSON the fake sends for the before-delete reading of
        ``digest``, before botocore parses it."""
        ecr = support.FakeEcr(recorded_untagged=True)
        original, cleanup, cleaning = ecr.DescribeImages, rc.Run.run_cleanup, []

        def describe(params):
            status, answer = original(params)
            ids = params.get('imageIds') or []
            if cleaning and status == 200 and ids and ids[0].get('imageDigest') == digest:
                answer = change(copy.deepcopy(answer))
            return status, answer

        def flagged(run):
            cleaning.append(True)
            return cleanup(run)
        ecr.DescribeImages = describe
        with mock.patch.object(rc.Run, 'run_cleanup', flagged):
            return (ecr, *self.run_main(ecr))

    def assert_deleted(self, ecr, report, code, digests):
        self.assertEqual(code, rc.EXIT_OK)
        self.assertEqual(results(report)['K-18'], rc.CONFORME)
        self.assertTrue(report['cleanup']['complete'])
        self.assertEqual(report['cleanup']['retained'], [])
        self.assertTrue(set(digests) <= set(deleted(ecr)) & set(report['cleanup']['confirmed_absent']))
        self.assertFalse(ecr.images)

    def assert_retained(self, ecr, report, code, digest, reason=UNCONFIRMED):
        self.assertEqual(code, rc.EXIT_CLEANUP)
        self.assertEqual(results(report)['K-18'], rc.DIVERGENTE)
        self.assertFalse(report['cleanup']['complete'])
        self.assertIn({'digest': digest, 'reason': reason}, report['cleanup']['retained'])
        self.assertNotIn(digest, deleted(ecr))
        self.assertTrue(ecr.has(digest))

    def test_the_recorded_answer_of_an_untagged_child_is_deleted_and_read_back_absent(self):
        ecr = support.FakeEcr(recorded_untagged=True)
        code, report, out = self.run_main(ecr)
        self.assertEqual(len(CHILDREN), 4)
        for digest in CHILDREN:
            with self.subTest(child=digest[:19]):
                entry = cleanup_steps(report, digest)[0]['calls'][0]['answer']['imageDetails'][0]
                self.assertEqual(set(entry), RECORDED_KEYS)  # the reading the window had: no imageTags
        self.assert_deleted(ecr, report, code, CHILDREN)
        self.assertEqual(code, rc.EXIT_OK, out)

    def test_an_absent_key_and_an_empty_list_are_both_no_tag(self):
        for name, change in {'absent': lambda ok, answer: (ok, answer),
                             'empty list': lambda ok, answer: (ok, {**answer, 'imageDetails': [
                                 {**answer['imageDetails'][0], 'imageTags': []}]})}.items():
            with self.subTest(reading=name):
                ecr, code, report, _ = self.parsed_reading(CHILD, change)
                self.assert_deleted(ecr, report, code, [CHILD])

    def test_a_null_on_the_wire_reaches_the_guard_as_an_absent_key(self):
        # The wire check skips null members (wire_problem) and botocore leaves them out of the parsed answer, so the
        # guard cannot tell a null from the recorded shape: it is no tag too.
        ecr, code, report, _ = self.wire_reading(CHILD, lambda answer: {**answer, 'imageDetails': [
            {**answer['imageDetails'][0], 'imageTags': None}]})
        self.assertNotIn('imageTags', cleanup_steps(report, CHILD)[0]['calls'][0]['answer']['imageDetails'][0])
        self.assert_deleted(ecr, report, code, [CHILD])

    def test_a_wire_imagetags_that_is_not_a_list_is_an_unusable_reading_and_retained(self):
        for name, value in {'text': 'stable', 'number': 7}.items():
            with self.subTest(wire=name):
                ecr, code, report, _ = self.wire_reading(CHILD, lambda answer: {**answer, 'imageDetails': [
                    {**answer['imageDetails'][0], 'imageTags': value}]})
                step = cleanup_steps(report, CHILD)[0]
                self.assertEqual((step['outcome'], step['calls'][0]['wire_validation']),
                                 ('UnusableResponse', 'response collection is not an array'))
                self.assert_retained(ecr, report, code, CHILD)

    def test_every_other_reading_is_still_retained(self):
        def tags(value):
            return lambda ok, answer: (ok, {**answer, 'imageDetails': [{**answer['imageDetails'][0],
                                                                         'imageTags': value}]})

        def entry(**values):
            return lambda ok, answer: (ok, {**answer, 'imageDetails': [{**answer['imageDetails'][0], **values}]})

        error = botocore.exceptions.ClientError({'Error': {'Code': 'ServerException', 'Message': 'x'},
                                                 'ResponseMetadata': {'HTTPStatusCode': 500}}, 'DescribeImages')
        cases = {
            'imageTags null': tags(None),
            'imageTags empty text': tags(''),
            'imageTags text': tags('stable'),
            'imageTags number': tags(7),
            'an empty tag': tags(['']),
            'a tag that is not text': tags([1]),
            'a null tag': tags([None]),
            'a tag outside the expected': tags(['keep-me']),
            'another registry': entry(registryId='another-registry'),
            'another repository': entry(repositoryName='another-repository'),
            'another digest': entry(imageDigest='sha256:' + '0' * 64),
            'two entries': lambda ok, answer: (ok, {**answer, 'imageDetails': answer['imageDetails'] * 2}),
            'no entry': lambda ok, answer: (ok, {**answer, 'imageDetails': []}),
            'an entry that is not an object': lambda ok, answer: (ok, {**answer, 'imageDetails': ['x']}),
            'a read error': lambda ok, answer: ('error', error),
        }
        for name, change in cases.items():
            with self.subTest(reading=name):
                ecr, code, report, _ = self.parsed_reading(CHILD, change)
                self.assert_retained(ecr, report, code, CHILD)

    def test_the_children_of_a_retained_index_are_retained_unread(self):
        ecr, code, report, _ = self.parsed_reading(A.digest, lambda ok, answer: (ok, {
            **answer, 'imageDetails': [{**answer['imageDetails'][0], 'imageTags': ['keep-me']}]}))
        self.assert_retained(ecr, report, code, A.digest)
        for child in A.children:
            with self.subTest(child=child.digest[:19]):
                self.assert_retained(ecr, report, code, child.digest, NO_AUTHORITY)
                self.assertEqual(cleanup_steps(report, child.digest), [])

    def test_an_untagged_image_the_run_did_not_write_is_never_read_or_deleted(self):
        # A child another writer pushed just before this run did: the run's PutImage is refused, so it does not own it.
        ecr = support.FakeEcr(recorded_untagged=True)
        original = ecr.PutImage

        def racing(params):
            digest = 'sha256:' + hashlib.sha256(params['imageManifest'].encode('utf-8')).hexdigest()
            if digest == CHILD and not ecr.has(CHILD):
                ecr.images[(support.REPOSITORY, CHILD)] = {'manifest': params['imageManifest'], 'tags': set(),
                                                           'type': params.get('imageManifestMediaType')}
            return original(params)
        ecr.PutImage = racing
        other = images.sha256_digest(b'{"schemaVersion":2,"other":true}')
        ecr.images[(support.REPOSITORY, other)] = {'manifest': '{"schemaVersion":2,"other":true}', 'tags': set(),
                                                   'type': images.OCI_MANIFEST}
        code, report, out = self.run_main(ecr)
        self.assertIsNone(report['fault'], out)
        for digest in (CHILD, other):
            with self.subTest(digest=digest[:19]):
                self.assertNotIn(digest, report['owned'])
                self.assertEqual(cleanup_steps(report, digest), [])
                self.assertNotIn(digest, deleted(ecr))
                self.assertTrue(ecr.has(digest))


PLANTED_TEXT = f'{support.ACCOUNT} {support.ROLE_ARN} {support.REPOSITORY}'


def caused(cause):
    error = rc.Indeterminate(f'the read did not conclude {PLANTED_TEXT}')
    error.__cause__ = cause
    return error


class ReadReasonTests(support.OfflineCase):
    """Owner item 13 on #98: a read of a series that did not conclude says why, by the status and code of the remote
    answer and the class of the deepest cause, masked and never the free text; the concluded reads, ``value`` and
    the counts do not change."""

    UNCONCLUDED = {
        2: (caused(botocore.exceptions.ClientError(
            {'Error': {'Code': 'ServiceUnavailableException', 'Message': PLANTED_TEXT},
             'ResponseMetadata': {'HTTPStatusCode': 503}}, 'BatchGetImage')),
            (503, 'ServiceUnavailableException', 'ClientError')),
        3: (caused(rc.StorageError(500, 'ServerException', PLANTED_TEXT)), (500, 'ServerException', 'StorageError')),
        5: (rc.Indeterminate(f'W2: expected exactly one item {PLANTED_TEXT}'), (None, 'Indeterminate', 'Indeterminate')),
        7: (caused(rc.ResponseLost(PLANTED_TEXT)), (None, 'Indeterminate', 'ResponseLost')),
    }

    def setUp(self):
        super().setUp()
        errors = {index: error for index, (error, _) in self.UNCONCLUDED.items()}
        original = rc.Run.read_series

        def series(run, case, expected, old):
            if case.id != 'K-06':
                return original(run, case, expected, old)
            registry, counter = type(run.registry), itertools.count()
            read = registry.read_stable

            def failing(this, *args, **kwargs):
                index = next(counter)
                if index in errors:
                    raise errors[index]
                return read(this, *args, **kwargs)
            with mock.patch.object(registry, 'read_stable', failing):
                return original(run, case, expected, old)
        with mock.patch.object(rc.Run, 'read_series', series):
            self.code, self.report, self.out = self.run_main(support.FakeEcr())
        k06 = next(case for case in self.report['cases'] if case['id'] == 'K-06')
        self.series = next(step for step in k06['steps'] if step['step'] == 'read series')

    def test_each_unconcluded_read_has_its_status_code_and_class(self):
        for index, (_, reason) in self.UNCONCLUDED.items():
            with self.subTest(index=index):
                read = self.series['reads'][index]
                self.assertEqual(set(read), {'index', 'spacing_ms', 'at', 'value', 'status', 'code', 'class'})
                self.assertEqual(read['value'], 'Indeterminate')
                self.assertEqual((read['status'], read['code'], read['class']), reason)

    def test_the_concluded_reads_and_the_counts_do_not_change(self):
        for read in self.series['reads']:
            if read['index'] not in self.UNCONCLUDED:
                self.assertEqual(set(read), {'index', 'spacing_ms', 'at', 'value'})
                self.assertEqual(read['value'], 'NEW')
        self.assertEqual((self.series['fresh'], self.series['stale'], self.series['unconcluded']), (77, 0, 4))
        self.assertEqual(results(self.report)['K-06'], rc.INCONCLUSIVO)
        self.assertEqual(verdicts(self.report)['H-07'], rc.INCONCLUSIVA)

    def test_the_free_text_never_comes_out_and_the_report_has_no_residue(self):
        self.assertIn('report.json', self.last_texts)  # write_report found no residue
        self.assertNotIn('report-refused.json', self.last_texts)
        for name, text in self.last_texts.items():
            for value in (support.ACCOUNT, support.ROLE_ARN, support.REPOSITORY, 'the read did not conclude',
                          'W2: expected exactly one item'):
                with self.subTest(output=name, value=value[:16]):
                    self.assertNotIn(value, text)


if __name__ == '__main__':
    unittest.main()
