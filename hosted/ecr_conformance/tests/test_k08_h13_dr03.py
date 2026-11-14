"""K-08 of the harness: the negative branches of H-13 and DR-03, over the fake ECR.

Characterisation of what ``run_conformance.py`` does today; nothing here changes or hardens it.

* H-13 (raw ``DescribeImages imageIds=[stable]`` after ``stable`` moved to B): any ``ok`` answer that is not one
  entry, with the digest of B and exactly ``[stable, build tag of B]`` (compared sorted) is REFUTADA and makes K-08
  DIVERGENTE; a read error is INCONCLUSIVA and makes a CONFORME K-08 INCONCLUSIVO.
* DR-03 (raw ``DescribeImages`` of A by digest): ``stable`` still among the tags of A makes K-08 DIVERGENTE.

Arming: :class:`ArmedEcr` arms after the ``PutImage`` of ``stable`` that points at B. The raw read by tag is
the call that follows the read series of H-07, i.e. the ``len(series) + 1``-th ``DescribeImages`` by tag after
the arming (the series uses the same request shape, so only the position tells them apart); the raw read of A is the
first ``DescribeImages`` by digest of A after the arming. The tests assert the position of both calls, so a change
in the K-08 call sequence breaks them on purpose.

Corrective (#165). DR-03 no longer treats a missing proof as a confirmation. The ``stable`` tag leaving A is
accepted (K-08 stays CONFORME) only from a valid answer about the expected resource: ``imageDetails`` is a list of
exactly one object whose ``imageDigest`` is the digest of A and whose ``imageTags`` is absent (an untagged image) or a
list of texts without ``stable``. A read of A that fails, or an answer of another shape, makes a CONFORME K-08
INCONCLUSIVO. ``stable`` found on an entry of A is a proven DIVERGENTE, judged first and kept even with strange
entries around it; a DIVERGENTE or INCONCLUSIVO reached earlier (H-07, H-13) is never lowered or replaced.

R1 keeps an explicit imageTags:null distinct from a missing key before the SDK drops null members. Only
DR-03 uses that received-byte fact; other reads retain their classification. The tests pin the raw-body hash,
the normalized answer and the absence of extra writes, including controls for null in unrelated members.
"""
import copy
import hashlib
import json
import unittest

from hosted.ecr_conformance import images
from hosted.ecr_conformance import run_conformance as rc
from hosted.ecr_conformance.tests import support

IMAGES = images.build(support.WINDOW)
A, B = IMAGES['A'], IMAGES['B']
TAG_B = rc.build_tag(support.WINDOW, 'B')
SERIES = 1 + len(rc.READ_SCHEDULE_MS) * rc.READS_PER_STEP
WRITES = {'PutImage', 'InitiateLayerUpload', 'UploadLayerPart', 'CompleteLayerUpload', 'BatchDeleteImage'}
TAG_ID = [{'imageTag': 'stable'}]


def results(report):
    return {case['id']: case['result'] for case in report['cases']}


def verdicts(report):
    return {item['id']: item['result'] for item in report['hypotheses']}


class ArmedEcr(support.FakeEcr):
    """A FakeEcr that rewrites one DescribeImages answer of K-08.

    ``by_tag(answer)`` rewrites the raw read of ``stable`` and ``by_digest(answer)`` the raw read of A; either may
    return a tuple ``(status, code)`` to answer with that service error. Indices of the touched calls are kept.
    """

    def __init__(self, *, by_tag=None, by_digest=None, **kwargs):
        super().__init__(**kwargs)
        self.by_tag, self.by_digest = by_tag, by_digest
        self.armed = False
        self.tag_reads = 0
        self.digest_done = False
        self.digest_answer = None
        self.tag_target = self.digest_target = None   # indices in self.calls
        self.armed_at = None

    def PutImage(self, params):
        status, answer = super().PutImage(params)
        if status == 200 and params.get('imageTag') == 'stable' and params.get('imageDigest') == B.digest:
            self.armed, self.armed_at = True, len(self.calls) - 1
        return status, answer

    def DescribeImages(self, params):
        status, answer = super().DescribeImages(params)
        ids = params.get('imageIds') or []
        if not self.armed or status != 200:
            return status, answer
        if ids == TAG_ID:
            self.tag_reads += 1
            if self.tag_reads == SERIES + 1:
                self.tag_target = len(self.calls) - 1
                if self.by_tag is not None:
                    return self._rewrite(self.by_tag, answer)
        elif ids == [{'imageDigest': A.digest}] and not self.digest_done:
            self.digest_done = True
            self.digest_target = len(self.calls) - 1
            self.digest_answer = copy.deepcopy(answer)
            if self.by_digest is not None:
                return self._rewrite(self.by_digest, answer)
        return status, answer

    def _rewrite(self, rewrite, answer):
        changed = rewrite(copy.deepcopy(answer))
        if isinstance(changed, tuple):
            return self._err(*changed)
        return 200, changed


def entry(digest, tags):
    value = {'registryId': support.ACCOUNT, 'repositoryName': support.REPOSITORY, 'imageDigest': digest,
             'imageSizeInBytes': 1, 'imageManifestMediaType': rc.INDEX_MEDIA_TYPES[0]}
    if tags is not None:
        value['imageTags'] = tags
    return value


class K08Case(support.OfflineCase):
    def baseline(self):
        ecr = support.FakeEcr()
        code, report, _ = self.run_main(ecr)
        self.assertEqual(code, rc.EXIT_OK)
        return ecr, report

    def armed_run(self, **kwargs):
        ecr = ArmedEcr(**kwargs)
        code, report, out = self.run_main(ecr)
        self.assertIsNotNone(report, out)
        return ecr, code, report

    def assert_only_the_target_changed(self, ecr, target, report, base_ecr, base_report):
        """The arming reached only the raw read: the calls before it, the writes and the earlier cases are the same."""
        self.assertIsNotNone(target, 'the targeted read was not reached')
        self.assertEqual(ecr.calls[:target], base_ecr.calls[:target])
        self.assertEqual([c for c in ecr.calls if c[0] in WRITES][:len([c for c in base_ecr.calls[:target]
                                                                       if c[0] in WRITES])],
                         [c for c in base_ecr.calls[:target] if c[0] in WRITES])
        self.assertEqual(ecr.operations().count('PutImage') + ecr.operations().count('BatchDeleteImage'),
                         base_ecr.operations().count('PutImage') + base_ecr.operations().count('BatchDeleteImage'))
        for case in ('K-01', 'K-02', 'K-03', 'K-04', 'K-05', 'K-06', 'K-07'):
            self.assertEqual(results(report)[case], results(base_report)[case], case)
        self.assertEqual(verdicts(report)['H-07'], verdicts(base_report)['H-07'])

    def assert_tag_read(self, ecr, base_ecr):
        """The target is the raw read by tag that follows the series, and the series itself was not touched."""
        self.assertEqual(ecr.tag_target, ecr.armed_at + 1 + SERIES)
        self.assertEqual(ecr.calls[ecr.tag_target], ('DescribeImages', {
            'registryId': support.ACCOUNT, 'repositoryName': support.REPOSITORY, 'imageIds': TAG_ID}))
        self.assertEqual(base_ecr.calls[ecr.tag_target][0], 'DescribeImages')  # the same slot exists in the baseline


class H13RefutedTests(K08Case):
    def refuted(self, rewrite):
        base_ecr, base_report = self.baseline()
        ecr, code, report = self.armed_run(by_tag=rewrite)
        self.assertEqual(code, rc.EXIT_DIVERGENT)
        self.assertEqual(verdicts(report)['H-13'], rc.REFUTADA)
        self.assertEqual(results(report)['K-08'], rc.DIVERGENTE)
        self.assertIn('H-13', report['m3_06']['cl13_premises_refuted'])
        self.assertEqual(verdicts(report)['H-07'], rc.CONFIRMADA)  # the series is not what diverged
        self.assert_tag_read(ecr, base_ecr)
        self.assert_only_the_target_changed(ecr, ecr.tag_target, report, base_ecr, base_report)

    def test_each_wrong_shape_of_the_answer_by_tag_refutes_h13(self):
        shapes = {
            'two entries, one per tag': lambda a: {'imageDetails': [entry(B.digest, ['stable']),
                                                                     entry(B.digest, [TAG_B])]},
            'two identical entries, the first one correct': lambda a: {'imageDetails': [
                entry(B.digest, ['stable', TAG_B]), entry(B.digest, ['stable', TAG_B])]},
            'the correct entry followed by one of A': lambda a: {'imageDetails': [
                entry(B.digest, ['stable', TAG_B]), entry(A.digest, [])]},
            'one entry with stable only': lambda a: {'imageDetails': [entry(B.digest, ['stable'])]},
            'one entry with the build tag only': lambda a: {'imageDetails': [entry(B.digest, [TAG_B])]},
            'one entry with an extra tag': lambda a: {'imageDetails': [entry(B.digest, ['stable', TAG_B, 'extra'])]},
            'one entry of another digest (A)': lambda a: {'imageDetails': [entry(A.digest, ['stable', TAG_B])]},
            'imageDetails absent': lambda a: {},
            'imageDetails null': lambda a: {'imageDetails': None},
            'imageDetails empty': lambda a: {'imageDetails': []},
            'imageTags absent in the only entry': lambda a: {'imageDetails': [entry(B.digest, None)]},
            'imageTags empty': lambda a: {'imageDetails': [entry(B.digest, [])]},
        }
        for name, rewrite in shapes.items():
            with self.subTest(shape=name):
                self.refuted(rewrite)

    def test_the_same_tags_in_another_order_do_not_refute_h13(self):
        base_ecr, base_report = self.baseline()
        reverse = sorted([TAG_B, 'stable'], reverse=True)  # the order the harness sorts away
        self.assertNotEqual(reverse, sorted(reverse))
        ecr, code, report = self.armed_run(by_tag=lambda a: {'imageDetails': [entry(B.digest, reverse)]})
        self.assertEqual((code, verdicts(report)['H-13'], results(report)['K-08']),
                         (rc.EXIT_OK, rc.CONFIRMADA, rc.CONFORME))
        self.assert_tag_read(ecr, base_ecr)
        self.assert_only_the_target_changed(ecr, ecr.tag_target, report, base_ecr, base_report)

    def test_the_answer_of_the_fake_unchanged_is_the_confirmed_shape(self):
        ecr, code, report = self.armed_run(by_tag=lambda a: a)
        self.assertEqual((code, verdicts(report)['H-13'], results(report)['K-08']),
                         (rc.EXIT_OK, rc.CONFIRMADA, rc.CONFORME))


class H13InconclusiveTests(K08Case):
    def test_a_service_error_on_the_raw_read_by_tag_is_inconclusive_not_refuted(self):
        base_ecr, base_report = self.baseline()
        for status, code_name in ((500, 'ServerException'), (400, 'ThrottlingException')):
            with self.subTest(error=code_name):
                ecr, code, report = self.armed_run(by_tag=lambda a: (status, code_name))
                self.assertEqual(verdicts(report)['H-13'], rc.INCONCLUSIVA)
                self.assertEqual(results(report)['K-08'], rc.INCONCLUSIVO)
                self.assertEqual(code, rc.EXIT_INCONCLUSIVE)
                self.assertNotEqual(verdicts(report)['H-13'], rc.REFUTADA)
                self.assertNotEqual(results(report)['K-08'], rc.DIVERGENTE)
                self.assertNotIn('H-13', report['m3_06']['cl13_premises_refuted'])
                self.assertEqual(verdicts(report)['H-07'], rc.CONFIRMADA)  # the series was not affected
                self.assert_tag_read(ecr, base_ecr)
                self.assert_only_the_target_changed(ecr, ecr.tag_target, report, base_ecr, base_report)


class Dr03Tests(K08Case):
    def test_stable_still_on_a_makes_k08_divergent_with_h13_confirmed(self):
        base_ecr, base_report = self.baseline()

        def keeps_stable(answer):
            answer['imageDetails'][0]['imageTags'] = sorted(answer['imageDetails'][0].get('imageTags', []) +
                                                            ['stable'])
            return answer
        ecr, code, report = self.armed_run(by_digest=keeps_stable)
        self.assertEqual(code, rc.EXIT_DIVERGENT)
        self.assertEqual(results(report)['K-08'], rc.DIVERGENTE)
        self.assertEqual(verdicts(report)['H-13'], rc.CONFIRMADA)  # the divergence is DR-03 alone
        self.assertEqual(verdicts(report)['H-07'], rc.CONFIRMADA)
        self.assertEqual(report['m3_06']['cl13_premises_refuted'], [])
        self.assertEqual(ecr.digest_target, ecr.tag_target + 1)  # the read of A follows the raw read by tag
        self.assertEqual(ecr.calls[ecr.digest_target], ('DescribeImages', {
            'registryId': support.ACCOUNT, 'repositoryName': support.REPOSITORY,
            'imageIds': [{'imageDigest': A.digest}]}))
        self.assert_only_the_target_changed(ecr, ecr.tag_target, report, base_ecr, base_report)

    def test_a_without_stable_keeps_k08_conforming(self):
        base_ecr, base_report = self.baseline()
        ecr, code, report = self.armed_run(by_digest=lambda a: a)
        self.assertEqual((code, results(report)['K-08'], verdicts(report)['H-13']),
                         (rc.EXIT_OK, rc.CONFORME, rc.CONFIRMADA))
        self.assertEqual(ecr.digest_target, ecr.tag_target + 1)
        self.assertNotIn('stable', ecr.digest_answer['imageDetails'][0]['imageTags'])  # A read without stable
        self.assert_only_the_target_changed(ecr, ecr.tag_target, report, base_ecr, base_report)


def raises(status, code):
    return lambda a: (status, code)


class Dr03InsufficientTests(K08Case):
    def insufficient(self, rewrite, *, exit_code=rc.EXIT_INCONCLUSIVE, case_result=rc.INCONCLUSIVO):
        base_ecr, base_report = self.baseline()
        ecr, code, report = self.armed_run(by_digest=rewrite)
        self.assertEqual(code, exit_code)
        self.assertEqual(results(report)['K-08'], case_result)
        self.assertEqual(verdicts(report)['H-13'], rc.CONFIRMADA)
        self.assertEqual(report['m3_06']['cl13_premises_refuted'], [])
        self.assertEqual(ecr.digest_target, ecr.tag_target + 1)
        self.assertEqual(ecr.calls[ecr.digest_target], ('DescribeImages', {
            'registryId': support.ACCOUNT, 'repositoryName': support.REPOSITORY,
            'imageIds': [{'imageDigest': A.digest}]}))
        self.assert_only_the_target_changed(ecr, ecr.tag_target, report, base_ecr, base_report)
        return report

    def test_a_failed_read_of_a_is_inconclusive(self):
        for status, name in ((500, 'ServerException'), (400, 'ThrottlingException'),
                             (400, 'ImageNotFoundException')):
            with self.subTest(error=name):
                report = self.insufficient(raises(status, name))
                notes = next(c for c in report['cases'] if c['id'] == 'K-08')['notes']
                self.assertTrue(any('DR-03' in n and name in n for n in notes), notes)

    def test_an_answer_that_is_not_proof_about_a_is_inconclusive(self):
        bad = 'x'
        shapes = {
            'imageDetails absent': lambda a: {},
            'imageDetails null': lambda a: {'imageDetails': None},
            'imageDetails empty': lambda a: {'imageDetails': []},
            'imageDetails an object': lambda a: {'imageDetails': entry(A.digest, [])},
            # the raw layer refuses a non-object entry (UnusableResponse): it reaches DR-03 as a failed read
            'entry not an object': lambda a: {'imageDetails': ['text']},
            'entry of another digest, no tags': lambda a: {'imageDetails': [entry(B.digest, None)]},
            'entry without imageDigest': lambda a: {'imageDetails': [
                {k: v for k, v in entry(A.digest, []).items() if k != 'imageDigest'}]},
            'imageDigest not a text': lambda a: {'imageDetails': [entry(5, [])]},
            'two entries of A, no stable': lambda a: {'imageDetails': [entry(A.digest, []), entry(A.digest, [])]},
            # the raw layer (response parsing) also refuses the next two before DR-03 sees them
            'imageTags not a list': lambda a: {'imageDetails': [entry(A.digest, bad)]},
            'imageTags with an item that is not a text': lambda a: {'imageDetails': [entry(A.digest, [1])]},
        }
        for name, rewrite in shapes.items():
            with self.subTest(shape=name):
                if name == 'entry without imageDigest':
                    # Measured on ded06cd4 and R1: H-32 stays CONFIRMADA; K-08 alone is inconclusive (exit 5).
                    base_ecr, base_report = self.baseline()
                    ecr, code, report = self.armed_run(by_digest=rewrite)
                    self.assertEqual(results(report)['K-08'], rc.INCONCLUSIVO)
                    self.assertEqual(verdicts(report)['H-13'], rc.CONFIRMADA)
                    self.assertEqual(verdicts(report)['H-32'], rc.CONFIRMADA)
                    self.assertEqual(code, rc.EXIT_INCONCLUSIVE)
                    self.assertEqual(report['m3_06']['cl13_premises_refuted'], [])
                    self.assertEqual(ecr.digest_target, ecr.tag_target + 1)
                else:
                    self.insufficient(rewrite)


class Dr03PreservedTests(K08Case):
    def test_stable_on_a_stays_divergent_with_strange_entries(self):
        base_ecr, base_report = self.baseline()
        shapes = {
            'stable plus an entry of another digest': lambda a: {'imageDetails': [
                entry(A.digest, ['stable']), entry(B.digest, None)]},
            'stable among other tags': lambda a: {'imageDetails': [entry(A.digest, ['x', 'stable'])]},
        }
        for name, rewrite in shapes.items():
            with self.subTest(shape=name):
                ecr, code, report = self.armed_run(by_digest=rewrite)
                self.assertEqual((code, results(report)['K-08']), (rc.EXIT_DIVERGENT, rc.DIVERGENTE))
                self.assertEqual(ecr.digest_target, ecr.tag_target + 1)

    def test_stable_in_a_later_entry_of_a_is_divergent(self):
        # new with the corrective: the base read only the first entry and concluded CONFORME here
        ecr, code, report = self.armed_run(by_digest=lambda a: {'imageDetails': [
            entry(A.digest, []), entry(A.digest, ['stable'])]})
        self.assertEqual((code, results(report)['K-08']), (rc.EXIT_DIVERGENT, rc.DIVERGENTE))
        self.assertEqual(ecr.digest_target, ecr.tag_target + 1)

    def test_a_valid_read_without_stable_keeps_conforming_with_and_without_tags(self):
        base_ecr, base_report = self.baseline()
        shapes = {
            'with the build tag of A': lambda a: a,
            'imageTags key absent': lambda a: {'imageDetails': [entry(A.digest, None)]},
            'imageTags empty': lambda a: {'imageDetails': [entry(A.digest, [])]},
        }
        for name, rewrite in shapes.items():
            with self.subTest(shape=name):
                ecr, code, report = self.armed_run(by_digest=rewrite)
                self.assertEqual((code, results(report)['K-08']), (rc.EXIT_OK, rc.CONFORME))
                self.assert_only_the_target_changed(ecr, ecr.tag_target, report, base_ecr, base_report)


class Dr03PrecedenceTests(K08Case):
    def run_both(self, by_tag, by_digest):
        ecr, code, report = self.armed_run(by_tag=by_tag, by_digest=by_digest)
        self.assertEqual(ecr.digest_target, ecr.tag_target + 1)
        return code, results(report)['K-08'], verdicts(report)['H-13']

    def test_insufficient_dr03_does_not_lower_a_refuted_h13(self):
        wrong = lambda a: {'imageDetails': []}
        for name, by_digest in (('error', raises(500, 'ServerException')), ('empty', lambda a: {})):
            with self.subTest(dr03=name):
                self.assertEqual(self.run_both(wrong, by_digest),
                                 (rc.EXIT_DIVERGENT, rc.DIVERGENTE, rc.REFUTADA))

    def test_insufficient_dr03_with_inconclusive_h13_is_inconclusive(self):
        for name, by_digest in (('error', raises(500, 'ServerException')), ('empty', lambda a: {})):
            with self.subTest(dr03=name):
                self.assertEqual(self.run_both(raises(500, 'ServerException'), by_digest),
                                 (rc.EXIT_INCONCLUSIVE, rc.INCONCLUSIVO, rc.INCONCLUSIVA))

    def test_stable_on_a_with_inconclusive_h13_is_divergent(self):
        keeps = lambda a: {'imageDetails': [entry(A.digest, ['stable'])]}
        self.assertEqual(self.run_both(raises(500, 'ServerException'), keeps),
                         (rc.EXIT_DIVERGENT, rc.DIVERGENTE, rc.INCONCLUSIVA))


class Dr03NullWireTests(K08Case):
    """Distinguish the received null, absent key and list without changing the fake or the SDK."""

    @staticmethod
    def null_tags(digest):
        # entry(digest, None) omits the key; this response must carry JSON null on the wire.
        return {**entry(digest, []), 'imageTags': None}

    def check_read(self, baseline, document, result, code, note=None, *, by_tag=None, h13=rc.CONFIRMADA):
        base_ecr, base_report = baseline
        ecr, actual_code, report = self.armed_run(by_digest=lambda a: document, by_tag=by_tag)
        self.assertEqual((results(report)['K-08'], verdicts(report)['H-13'], actual_code), (result, h13, code))
        self.assertEqual(report['m3_06']['cl13_premises_refuted'], ['H-13'] if h13 == rc.REFUTADA else [])
        case = next(c for c in report['cases'] if c['id'] == 'K-08')
        if note is None:
            self.assertTrue(any(n.startswith('DR-03:') for n in case['notes']))
        else:
            self.assertIn(note, case['notes'])
        self.assertEqual(verdicts(report)['H-07'], rc.CONFIRMADA)
        self.assert_tag_read(ecr, base_ecr)
        self.assertEqual(ecr.digest_target, ecr.tag_target + 1)
        self.assertEqual(ecr.calls[ecr.digest_target], ('DescribeImages', {
            'registryId': support.ACCOUNT, 'repositoryName': support.REPOSITORY,
            'imageIds': [{'imageDigest': A.digest}]}))
        self.assert_only_the_target_changed(ecr, ecr.tag_target, report, base_ecr, base_report)
        self.assertEqual([c for c in ecr.calls if c[0] in WRITES],
                         [c for c in base_ecr.calls if c[0] in WRITES])
        step = next(s for s in case['steps'] if s['step'] == 'raw DescribeImages of A (DR-03)')
        calls = [c for c in step['calls'] if c['client'] == 'raw' and c['operation'] == 'DescribeImages']
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]['wire_sha256'], hashlib.sha256(json.dumps(document).encode()).hexdigest())
        self.assertEqual(self.network_attempts, [])
        return calls[0]

    def test_a_null_on_the_wire_is_not_proof_from_an_absent_key(self):
        document = {'imageDetails': [self.null_tags(A.digest)]}
        call = self.check_read(self.baseline(), document, rc.INCONCLUSIVO, rc.EXIT_INCONCLUSIVE,
                               'DR-03: imageTags is null on the wire (insufficient evidence)')
        self.assertNotIn('imageTags', call['answer']['imageDetails'][0])  # the SDK already discarded it
        self.assertIs(call['image_tags_null_on_wire'], True)  # the fact belongs to this very read

    def test_null_with_additional_entries_preserves_cardinality_and_proven_divergence(self):
        baseline = self.baseline()
        insufficient = 'DR-03: the answer is not proof about A (no single valid entry of its digest)'
        shapes = (
            ('null then another A', [self.null_tags(A.digest), entry(A.digest, [])],
             rc.INCONCLUSIVO, rc.EXIT_INCONCLUSIVE, insufficient),
            ('null then stable on A', [self.null_tags(A.digest), entry(A.digest, ['stable'])],
             rc.DIVERGENTE, rc.EXIT_DIVERGENT, 'DR-03: stable left A: False'),
            ('stable on A then foreign null', [entry(A.digest, ['stable']), self.null_tags(B.digest)],
             rc.DIVERGENTE, rc.EXIT_DIVERGENT, 'DR-03: stable left A: False'),
            ('valid A then foreign null', [entry(A.digest, []), self.null_tags(B.digest)],
             rc.INCONCLUSIVO, rc.EXIT_INCONCLUSIVE, insufficient),
            ('null digest and null tags', [self.null_tags(None)],
             rc.INCONCLUSIVO, rc.EXIT_INCONCLUSIVE, insufficient),
        )
        for name, entries, result, code, note in shapes:
            with self.subTest(shape=name):
                self.check_read(baseline, {'imageDetails': entries}, result, code, note)

    def test_absent_empty_and_text_tags_remain_distinct_valid_controls(self):
        baseline = self.baseline()
        for name, tags in (('absent', None), ('empty', []), ('build tag', [rc.build_tag(support.WINDOW, 'A')])):
            with self.subTest(shape=name):
                call = self.check_read(baseline, {'imageDetails': [entry(A.digest, tags)]},
                                       rc.CONFORME, rc.EXIT_OK, 'DR-03: stable left A: True')
                parsed = call['answer']['imageDetails'][0]
                self.assertEqual('imageTags' in parsed, tags is not None)
                if tags is not None:
                    self.assertEqual(parsed['imageTags'], tags)
                self.assertFalse(call.get('image_tags_null_on_wire', False))

    def test_null_on_a_does_not_lower_a_refuted_or_replace_an_inconclusive_h13(self):
        baseline = self.baseline()
        for name, by_tag, h13, result, code in (
                ('refuted', lambda a: {'imageDetails': []}, rc.REFUTADA, rc.DIVERGENTE, rc.EXIT_DIVERGENT),
                ('inconclusive', raises(500, 'ServerException'), rc.INCONCLUSIVA,
                 rc.INCONCLUSIVO, rc.EXIT_INCONCLUSIVE)):
            with self.subTest(h13=name):
                self.check_read(baseline, {'imageDetails': [self.null_tags(A.digest)]}, result, code,
                                by_tag=by_tag, h13=h13)

    def test_null_on_the_raw_tag_read_does_not_change_h13_or_the_next_read(self):
        baseline = self.baseline()
        for tags in (None, []):
            with self.subTest(a_tags=tags):
                call = self.check_read(baseline, {'imageDetails': [entry(A.digest, tags)]},
                                       rc.DIVERGENTE, rc.EXIT_DIVERGENT, 'DR-03: stable left A: True',
                                       by_tag=lambda a: {'imageDetails': [self.null_tags(B.digest)]}, h13=rc.REFUTADA)
                self.assertFalse(call.get('image_tags_null_on_wire', False))

    def test_null_in_another_member_does_not_make_valid_a_inconclusive(self):
        baseline = self.baseline()
        for field in ('imageSizeInBytes', 'imagePushedAt'):
            with self.subTest(field=field):
                document = {'imageDetails': [{**entry(A.digest, []), field: None}]}
                call = self.check_read(baseline, document, rc.CONFORME, rc.EXIT_OK, 'DR-03: stable left A: True')
                self.assertFalse(call.get('image_tags_null_on_wire', False))

    def test_stable_on_another_digest_is_not_a_contradiction_about_a(self):
        baseline = self.baseline()
        for name, entries in (
                ('foreign only', [entry(B.digest, ['stable'])]),
                ('valid A plus foreign stable', [entry(A.digest, []), entry(B.digest, ['stable'])])):
            with self.subTest(shape=name):
                self.check_read(baseline, {'imageDetails': entries}, rc.INCONCLUSIVO, rc.EXIT_INCONCLUSIVE,
                                'DR-03: the answer is not proof about A (no single valid entry of its digest)')


if __name__ == '__main__':
    unittest.main()
