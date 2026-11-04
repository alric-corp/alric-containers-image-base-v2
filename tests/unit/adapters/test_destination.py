"""CL-09 §6.4 and §6.2: the records bucket checks over a scripted transport, and their aggregation.

Every row of the §6.4 matrix, for both checks, plus ``gates_passed`` for every combination
of results. The transport is scripted: nothing here proves the behaviour of the real
bucket, IAM or a redirect (CL-09 §11.4).
"""
from itertools import product
import json
from pathlib import Path
import unittest

from distroless_factory.adapters import destination
from distroless_factory.adapters.destination import (
    CheckResult, DestinationCheck, check_records_bucket, gates_passed,
)
from distroless_factory.adapters.s3_receipts import ResponseLost, StorageError

ROOT = Path(__file__).resolve().parents[3]
SIDS = ('DenyInsecureTransport', 'DenyUnconditionalRecordWrite', 'DenyRecordWriteWithOtherCondition',
        'DenyRecordDeletion', 'DenyVersioningChange', 'DenyLifecycleConfiguration')
P, F, N = CheckResult.PASSED, CheckResult.FAILED, CheckResult.NOT_CONCLUDED


def policy(*statements):
    return json.dumps({'Version': '2012-10-17', 'Statement': list(statements)})


def deny(sid, effect='Deny'):
    return {'Sid': sid, 'Effect': effect, 'Principal': '*', 'Action': 's3:*', 'Resource': '*'}


GOOD_POLICY = policy(*(deny(sid) for sid in SIDS), {'Sid': 'AllowOperator', 'Effect': 'Allow'})


class Scripted:
    """BucketConfigurationTransport answering each read with a value or raising an error."""

    def __init__(self, versioning='Enabled', document=GOOD_POLICY):
        self.answers = {'versioning_status': versioning, 'policy_document': document}
        self.calls = []

    def _answer(self, name):
        self.calls.append(name)
        answer = self.answers[name]
        if isinstance(answer, BaseException):
            raise answer
        return answer

    def versioning_status(self):
        return self._answer('versioning_status')

    def policy_document(self):
        return self._answer('policy_document')


def results(transport, sids=SIDS):
    versioning, policy_check = check_records_bucket(transport, sids)
    return versioning.result, policy_check.result


class VersioningRowsTests(unittest.TestCase):
    def check(self, answer):
        return check_records_bucket(Scripted(versioning=answer), SIDS)[0]

    def test_returned_values(self):
        for answer, expected in (('Enabled', P), ('Suspended', F), (None, F), ('enabled', N), ('', N),
                                 ('Enabled ', N), (True, N), (1, N), (b'Enabled', N), ({'Status': 'Enabled'}, N)):
            with self.subTest(answer=answer):
                found = self.check(answer)
                self.assertEqual(found.result, expected)
                self.assertEqual((found.check, found.permission),
                                 ('records-bucket-versioning', 's3:GetBucketVersioning'))
                self.assertTrue(found.detail.strip())

    def test_text_subclass_is_not_text(self):
        class Text(str):
            pass
        self.assertEqual(self.check(Text('Enabled')).result, N)


class StoreAnswerRowsTests(unittest.TestCase):
    """The same error rows for both checks, with the one difference of 405."""

    ROWS = (
        (StorageError(401, 'Unauthorized'), N, N),
        (StorageError(403, 'AccessDenied', 'Access Denied'), N, N),
        (StorageError(403, ''), N, N),
        (StorageError(403, 'AllAccessDisabled'), N, N),
        (StorageError(404, 'NoSuchBucket'), F, F),
        (StorageError(404, 'NoSuchBucketPolicy'), F, F),
        (StorageError(404, ''), F, F),
        (StorageError(405, 'MethodNotAllowed'), N, F),
        (StorageError(301, 'PermanentRedirect'), F, F),
        (StorageError(500, 'InternalError'), N, N),
        (StorageError(503, 'SlowDown'), N, N),
        (StorageError(599, 'X'), N, N),
        (StorageError(400, 'InvalidRequest'), N, N),
        (StorageError(409, 'OperationAborted'), N, N),
        (StorageError(200, 'DriverRefusedResponse'), N, N),
        (StorageError(302, 'Found'), N, N),
        (StorageError(600, 'X'), N, N),
        (StorageError(True, 'X'), N, N),
        (StorageError('403', 'AccessDenied'), N, N),
        (ResponseLost('versioning: ReadTimeoutError'), N, N),
        (ResponseLost('the body botocore cannot parse'), N, N),
    )

    def test_each_row_for_each_check(self):
        for error, versioning, policy_result in self.ROWS:
            with self.subTest(status=error.args[0] if error.args else None, error=repr(error)):
                found = check_records_bucket(Scripted(versioning=error, document=error), SIDS)
                self.assertEqual((found[0].result, found[1].result), (versioning, policy_result))
                for item in found:
                    self.assertTrue(item.detail.strip())

    def test_any_other_exception_propagates_as_a_defect(self):
        for error in (TypeError('x'), ValueError('x'), KeyError('x'), RuntimeError('x'), Exception('x')):
            for name in ('versioning', 'document'):
                with self.subTest(error=error, read=name), self.assertRaises(type(error)):
                    check_records_bucket(Scripted(**{name: error}), SIDS)

    def test_both_checks_always_run(self):
        transport = Scripted(versioning=StorageError(403, 'AccessDenied'), document=StorageError(503, 'SlowDown'))
        check_records_bucket(transport, SIDS)
        self.assertEqual(transport.calls, ['versioning_status', 'policy_document'])


class PolicyRowsTests(unittest.TestCase):
    def check(self, document, sids=SIDS):
        return check_records_bucket(Scripted(document=document), sids)[1]

    def test_every_expected_sid_in_exactly_one_deny_statement_passes(self):
        found = self.check(GOOD_POLICY)
        self.assertEqual((found.result, found.check, found.permission),
                         (P, 'records-bucket-policy', 's3:GetBucketPolicy'))

    def test_the_cl10_records_policy_fixture_passes_with_the_six_sids(self):
        text = (ROOT / 'infra' / 'dev' / 'tests' / 'expected' / 'records-bucket-policy.json').read_text()
        self.assertEqual(self.check(text).result, P)
        self.assertEqual(tuple(item['Sid'] for item in json.loads(text)['Statement']
                               if item['Effect'] == 'Deny'), SIDS)

    def test_statement_object_or_list(self):
        single = json.dumps({'Statement': deny('DenyInsecureTransport')})
        self.assertEqual(self.check(single, ('DenyInsecureTransport',)).result, P)
        self.assertEqual(self.check(json.dumps({'Statement': []}), ('DenyInsecureTransport',)).result, F)

    def test_failed_rows(self):
        cases = {
            'absent sid': policy(*(deny(sid) for sid in SIDS[1:])),
            'repeated sid': policy(*(deny(sid) for sid in SIDS), deny(SIDS[0])),
            'repeated with another effect': policy(*(deny(sid) for sid in SIDS), deny(SIDS[0], 'Allow')),
            'allow effect': policy(*(deny(sid) for sid in SIDS[1:]), deny(SIDS[0], 'Allow')),
            'case of the effect': policy(*(deny(sid) for sid in SIDS[1:]), deny(SIDS[0], 'deny')),
            'case of the sid': policy(*(deny(sid) for sid in SIDS[1:]), deny(SIDS[0].lower())),
            'statement without sid counts for none': policy(*(deny(sid) for sid in SIDS[1:]),
                                                            {'Effect': 'Deny', 'Action': 's3:*'}),
        }
        for name, document in cases.items():
            with self.subTest(case=name):
                found = self.check(document)
                self.assertEqual(found.result, F, found.detail)

    def test_not_concluded_rows(self):
        cases = {
            'not json': '{"Statement": [',
            'json constant': '{"Statement": NaN}',
            'not an object': json.dumps([deny(sid) for sid in SIDS]),
            'statement absent': json.dumps({'Version': '2012-10-17'}),
            'statement text': json.dumps({'Statement': 'Deny'}),
            'statement null': json.dumps({'Statement': None}),
            'list with a non-object': json.dumps({'Statement': [deny(SIDS[0]), 'x']}),
            'sid not text': policy(*(deny(sid) for sid in SIDS), {'Sid': 7, 'Effect': 'Deny'}),
            'effect not text': policy(*(deny(sid) for sid in SIDS), {'Sid': 'Other', 'Effect': ['Deny']}),
            'effect absent': policy(*(deny(sid) for sid in SIDS), {'Sid': 'Other'}),
            'repeated member': '{"Statement": [], "Statement": []}',
            'value not text': None,
            'value bytes': GOOD_POLICY.encode(),
            'value number': 3,
        }
        for name, document in cases.items():
            with self.subTest(case=name):
                found = self.check(document)
                self.assertEqual(found.result, N, found.detail)
                self.assertTrue(found.detail.strip())

    def test_the_sids_are_required(self):
        for sids in ((), ['DenyInsecureTransport'], ('',), (None,)):
            with self.subTest(sids=sids), self.assertRaises(ValueError):
                check_records_bucket(Scripted(), sids)


class GatesPassedTests(unittest.TestCase):
    def test_no_check_is_never_an_empty_approval(self):
        self.assertIsNone(gates_passed(()))

    def test_every_combination_up_to_three_checks(self):
        for size in (1, 2, 3):
            for combination in product((P, F, N), repeat=size):
                checks = tuple(DestinationCheck(f'check-{index}', result, 's3:Get', 'seen')
                               for index, result in enumerate(combination))
                expected = False if F in combination else None if N in combination else True
                with self.subTest(results=combination):
                    self.assertIs(gates_passed(checks), expected)

    def test_only_destination_checks_in_a_tuple(self):
        check = DestinationCheck('c', P, 's3:Get', 'seen')
        for value in ([check], (check, 'PASSED'), None):
            with self.subTest(value=value), self.assertRaises(TypeError):
                gates_passed(value)


class DestinationCheckTests(unittest.TestCase):
    def test_fields_are_checked(self):
        for fields in (('', P, 'p', 'd'), ('c', 'PASSED', 'p', 'd'), ('c', P, '', 'd'), ('c', P, 'p', ' ')):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                DestinationCheck(*fields)

    def test_module_names_and_values(self):
        self.assertEqual([item.value for item in CheckResult], ['PASSED', 'FAILED', 'NOT_CONCLUDED'])
        self.assertEqual((destination.VERSIONING_CHECK, destination.POLICY_CHECK),
                         ('records-bucket-versioning', 'records-bucket-policy'))


if __name__ == '__main__':
    unittest.main()
