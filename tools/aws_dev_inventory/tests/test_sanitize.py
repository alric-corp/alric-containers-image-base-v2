"""What may reach a file: the account masked, session identifiers dropped, documents as hashes."""

import datetime
import json
import unittest
import urllib.parse

from tools.aws_dev_inventory import ACCOUNT, ACCOUNT_MARKER, OTHER_ACCOUNT_MARKER
from tools.aws_dev_inventory.canonical import document_sha256
from tools.aws_dev_inventory.sanitize import mask_text, sanitize, sanitized_sha256


class SanitizeTests(unittest.TestCase):

    def test_the_account_is_masked_inside_arns_bucket_names_and_keys(self):
        value = {f'{ACCOUNT}-bucket': f'arn:aws:iam::{ACCOUNT}:role/x', 'list': [f'{ACCOUNT}-distroless-v2-tfstate']}
        out = json.dumps(sanitize(value))
        self.assertNotIn(ACCOUNT, out)
        self.assertIn(f'{ACCOUNT_MARKER}-bucket', out)
        self.assertIn(f'arn:aws:iam::{ACCOUNT_MARKER}:role/x', out)

    def test_other_twelve_digit_numbers_get_another_marker_and_other_lengths_stay(self):
        self.assertEqual(mask_text('arn:aws:iam::111122223333:root'), f'arn:aws:iam::{OTHER_ACCOUNT_MARKER}:root')
        self.assertEqual(mask_text('b-111122223333-us-east-1'), f'b-{OTHER_ACCOUNT_MARKER}-us-east-1')
        self.assertEqual(mask_text('12345678901 and 1234567890123'), '12345678901 and 1234567890123')

    def test_a_digest_is_kept_only_where_this_tool_declares_a_hash(self):
        digest = 'a' * 10 + ACCOUNT + 'b' * (64 - 10 - len(ACCOUNT))  # a digest-shaped text that holds the account
        masked = digest.replace(ACCOUNT, ACCOUNT_MARKER)
        self.assertEqual(sanitize({'sha256': digest, 'trust_sha256': digest}), {'sha256': digest, 'trust_sha256': digest})
        self.assertEqual(sanitize({'inline_sha256': {'name': digest}, 'roles': {'n': digest}}),
                         {'inline_sha256': {'name': digest}, 'roles': {'n': digest}})
        # the same text anywhere else is AWS data: a name, a key, a list item, a list under a mapping key
        self.assertEqual(sanitize({'Name': digest, 'roles': [digest], 'x': [digest]}),
                         {'Name': masked, 'roles': [masked], 'x': [masked]})
        self.assertEqual(sanitize({'inline_sha256': {digest: digest}}), {'inline_sha256': {masked: digest}})
        self.assertEqual(mask_text(digest), masked)
        self.assertEqual(mask_text(f'x{ACCOUNT}y'), f'x{ACCOUNT_MARKER}y')

    def test_session_identifiers_are_dropped_at_any_depth(self):
        value = {'ResponseMetadata': {'RequestId': 'r'}, 'Role': {'RoleId': 'AROAX', 'RoleName': 'n'},
                 'User': {'UserId': 'AIDAX'}, 'Credentials': {'SessionToken': 't'}, 'nested': [{'RequestId': 'r2', 'HostId': 'h'}],
                 'AccessKeyId': 'AKIA', 'SecretAccessKey': 's'}
        out = sanitize(value)
        text = json.dumps(out)
        for gone in ('AROAX', 'AIDAX', 'AKIA', '"t"', 'r2', '"h"', 'RequestId', 'ResponseMetadata'):
            self.assertNotIn(gone, text)
        self.assertEqual(out['Role'], {'RoleName': 'n'})

    def test_iam_documents_become_their_hash_and_nothing_of_their_content_is_kept(self):
        document = {'Version': '2012-10-17', 'Statement': [{'Sid': 'S', 'Effect': 'Allow', 'Action': 'secret:Action'}]}
        out = sanitize({'Role': {'AssumeRolePolicyDocument': document}, 'PolicyDocument': urllib.parse.quote(json.dumps(document))})
        self.assertEqual(out['Role']['AssumeRolePolicyDocument']['sha256'], document_sha256(document))
        self.assertEqual(out['PolicyDocument']['sha256'], document_sha256(document))
        self.assertNotIn('secret:Action', json.dumps(out))
        unreadable = sanitize({'PolicyDocument': '%7Bbroken'})
        self.assertIsNone(unreadable['PolicyDocument']['sha256'])

    def test_resource_policy_texts_become_a_hash_but_a_policy_structure_is_kept(self):
        out = sanitize({'Policy': '{"Statement": [{"Sid": "Hidden"}]}', 'lifecyclePolicyText': '{"rules": []}',
                        'policyText': 'not json'})
        self.assertNotIn('Hidden', json.dumps(out))
        self.assertRegex(out['Policy']['sha256'], r'^[0-9a-f]{64}$')
        self.assertIsNone(out['policyText']['sha256'])
        structure = sanitize({'Policy': {'PolicyName': 'p', 'Arn': f'arn:aws:iam::{ACCOUNT}:policy/p'}})
        self.assertEqual(structure['Policy']['PolicyName'], 'p')

    def test_datetimes_are_utc_text_and_the_hash_is_canonical(self):
        when = datetime.datetime(2026, 11, 5, 3, 0, tzinfo=datetime.timezone(datetime.timedelta(hours=-3)))
        self.assertEqual(sanitize({'t': when})['t'], '2026-11-05T06:00:00+00:00')
        self.assertEqual(sanitized_sha256({'b': 1, 'a': [1, 'ç']}), sanitized_sha256({'a': [1, 'ç'], 'b': 1}))


if __name__ == '__main__':
    unittest.main()
