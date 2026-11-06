"""The harness end to end over the fake ECR: cases, hypotheses, ownership, cleanup and exit codes."""
import unittest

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


if __name__ == '__main__':
    unittest.main()
