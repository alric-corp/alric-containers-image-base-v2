"""The hash representation (amendment §4.10, version cl10-4.10-v1) and the CL-10 §4.1 comparison."""

import copy
import json
import unittest
import urllib.parse

from tools.aws_dev_inventory.canonical import (DocumentError, decode_document, document_bytes, document_sha256,
                                               policy_comparison_form, shape_problem, wildcard_match)

TRUST = {'Version': '2012-10-17', 'Statement': [{
    'Sid': 'GitHub', 'Effect': 'Allow', 'Principal': {'Federated': 'arn:aws:iam::111122223333:oidc-provider/x'},
    'Action': 'sts:AssumeRoleWithWebIdentity',
    'Condition': {'StringEquals': {'x:aud': 'sts.amazonaws.com'}, 'StringLike': {'x:sub': 'repo:o/r:ref:refs/heads/*'}}}]}
INLINE = {'Version': '2012-10-17', 'Statement': [
    {'Sid': 'B', 'Effect': 'Allow', 'Action': ['s3:PutObject', 's3:GetObject'], 'Resource': ['arn:aws:s3:::b/x/*', 'arn:aws:s3:::b/a/*']},
    {'Sid': 'A', 'Effect': 'Allow', 'Action': 'ecr:PutImage', 'Resource': 'arn:aws:ecr:us-east-1:111122223333:repository/r'}]}


class HashRepresentationTests(unittest.TestCase):

    def test_step1_scalars_of_action_resource_and_principal_are_one_item_lists(self):
        lists = copy.deepcopy(TRUST)
        lists['Statement'][0]['Action'] = ['sts:AssumeRoleWithWebIdentity']
        lists['Statement'][0]['Principal'] = {'Federated': ['arn:aws:iam::111122223333:oidc-provider/x']}
        self.assertEqual(document_sha256(TRUST), document_sha256(lists))
        star = {'Version': '2012-10-17', 'Statement': [{'Sid': 'S', 'Effect': 'Allow', 'Principal': '*', 'Action': 'a:b'}]}
        star_list = copy.deepcopy(star)
        star_list['Statement'][0]['Principal'] = ['*']
        self.assertEqual(document_sha256(star), document_sha256(star_list))

    def test_step1_leaves_condition_scalars_as_they_are(self):
        # Version 1 converts only Action, Resource and Principal (the three elements step 1 names); a
        # condition value given as a list is a different document. This pins the reading that
        # reproduces the B1 hashes (see the IMPLEMENTATION_REPORT); a new version would change it.
        listed = copy.deepcopy(TRUST)
        listed['Statement'][0]['Condition']['StringEquals']['x:aud'] = ['sts.amazonaws.com']
        self.assertNotEqual(document_sha256(TRUST), document_sha256(listed))

    def test_step2_lists_are_sorted_by_utf8_bytes_and_deduplicated_also_inside_conditions(self):
        a = copy.deepcopy(INLINE)
        b = copy.deepcopy(INLINE)
        b['Statement'][0]['Action'] = ['s3:GetObject', 's3:PutObject', 's3:GetObject']
        b['Statement'][0]['Resource'] = list(reversed(a['Statement'][0]['Resource']))
        self.assertEqual(document_sha256(a), document_sha256(b))
        c = copy.deepcopy(TRUST)
        c['Statement'][0]['Condition']['StringLike']['x:sub'] = ['repo:o/r:ref:refs/heads/b', 'repo:o/r:ref:refs/heads/a']
        d = copy.deepcopy(c)
        d['Statement'][0]['Condition']['StringLike']['x:sub'] = ['repo:o/r:ref:refs/heads/a', 'repo:o/r:ref:refs/heads/b',
                                                                 'repo:o/r:ref:refs/heads/a']
        self.assertEqual(document_sha256(c), document_sha256(d))

    def test_step3_statements_are_ordered_by_sid(self):
        reordered = copy.deepcopy(INLINE)
        reordered['Statement'].reverse()
        self.assertEqual(document_sha256(INLINE), document_sha256(reordered))
        text = document_bytes(INLINE).decode('utf-8')
        self.assertLess(text.index('"Sid":"A"'), text.index('"Sid":"B"'))

    def test_statements_without_sid_get_a_deterministic_order(self):
        doc = {'Version': '2012-10-17', 'Statement': [{'Effect': 'Allow', 'Action': 'b:b'}, {'Effect': 'Allow', 'Action': 'a:a'}]}
        flipped = copy.deepcopy(doc)
        flipped['Statement'].reverse()
        self.assertEqual(document_sha256(doc), document_sha256(flipped))

    def test_a_single_statement_object_equals_a_list_of_one(self):
        single = copy.deepcopy(TRUST)
        single['Statement'] = single['Statement'][0]
        self.assertEqual(document_sha256(TRUST), document_sha256(single))

    def test_step4_and_step5_sorted_keys_compact_utf8_without_escaping_non_ascii(self):
        doc = {'Version': '2012-10-17', 'Statement': [{'Sid': 'Ação', 'Effect': 'Allow', 'Action': 'a:b', 'Resource': 'r/çé'}]}
        data = document_bytes(doc)
        self.assertIn('Ação'.encode('utf-8'), data)
        self.assertNotIn(b'\\u', data)
        self.assertNotIn(b' ', data)
        self.assertFalse(data.startswith(b'\xef\xbb\xbf'))
        self.assertTrue(data.startswith(b'{"Statement"'))
        reordered = json.loads(json.dumps(doc))
        reordered['Statement'][0] = dict(reversed(list(reordered['Statement'][0].items())))
        self.assertEqual(document_sha256(doc), document_sha256(reordered))

    def test_step6_is_64_lower_hex(self):
        self.assertRegex(document_sha256(INLINE), r'^[0-9a-f]{64}$')

    def test_any_change_of_content_changes_the_hash(self):
        for mutate in (lambda d: d['Statement'][0].update(Effect='Deny'),
                       lambda d: d['Statement'][0]['Action'].append('s3:DeleteObject'),
                       lambda d: d['Statement'][0].update(Condition={'Bool': {'aws:SecureTransport': 'true'}}),
                       lambda d: d['Statement'].append({'Sid': 'C', 'Effect': 'Allow', 'Action': 'x:y', 'Resource': '*'})):
            changed = copy.deepcopy(INLINE)
            mutate(changed)
            self.assertNotEqual(document_sha256(INLINE), document_sha256(changed))

    def test_url_encoded_text_is_decoded_and_repeated_keys_are_refused(self):
        self.assertEqual(document_sha256(urllib.parse.quote(json.dumps(TRUST))), document_sha256(TRUST))
        with self.assertRaises(DocumentError):
            decode_document('{"Version": "1", "Version": "2"}')
        with self.assertRaises(DocumentError):
            decode_document('[1, 2]')
        with self.assertRaises(DocumentError):
            decode_document('not json')
        with self.assertRaises(DocumentError):
            document_sha256({'Version': '2012-10-17', 'Statement': 'text'})


class PolicyComparisonTests(unittest.TestCase):

    def test_scalars_count_as_one_item_lists_and_order_does_not_matter(self):
        listed = copy.deepcopy(INLINE)
        listed['Statement'][1]['Action'] = ['ecr:PutImage']
        listed['Statement'][1]['Resource'] = ['arn:aws:ecr:us-east-1:111122223333:repository/r']
        listed['Statement'][0]['Action'].reverse()
        listed['Statement'].reverse()
        self.assertEqual(policy_comparison_form(INLINE), policy_comparison_form(listed))

    def test_condition_values_and_principal_identifiers_ignore_order(self):
        a = {'Version': '1', 'Statement': [{'Sid': 'S', 'Effect': 'Deny', 'Principal': {'AWS': ['b', 'a']},
                                            'Condition': {'Null': {'k': ['true', 'false']}}, 'Action': 's3:*'}]}
        b = copy.deepcopy(a)
        b['Statement'][0]['Principal']['AWS'] = ['a', 'b']
        b['Statement'][0]['Condition']['Null']['k'] = ['false', 'true']
        self.assertEqual(policy_comparison_form(a), policy_comparison_form(b))

    def test_extra_content_makes_the_forms_differ(self):
        for mutate in (lambda d: d['Statement'][0].update(Condition={'Bool': {'aws:SecureTransport': 'false'}}),
                       lambda d: d['Statement'].append({'Sid': 'C', 'Effect': 'Allow', 'Action': 'x:y'}),
                       lambda d: d.update(Id='extra')):
            changed = copy.deepcopy(INLINE)
            mutate(changed)
            self.assertNotEqual(policy_comparison_form(INLINE), policy_comparison_form(changed))

    def test_statements_are_matched_by_sid_which_must_exist_and_be_unique(self):
        with self.assertRaises(DocumentError):
            policy_comparison_form({'Statement': [{'Effect': 'Allow'}]})
        with self.assertRaises(DocumentError):
            policy_comparison_form({'Statement': [{'Sid': 'A'}, {'Sid': 'A'}]})


def one(statement, **document):
    return dict({'Version': '2012-10-17', 'Statement': [statement]}, **document)


class OpenChoicesTests(unittest.TestCase):
    """The choices of cl10-4.10-v1 where the text of §4.10 leaves room (C1 to C6 in canonical.py).

    Each test pins one choice; another reading gives another hash, so it is a new version. The B1
    documents do not exercise these cases.
    """

    def test_c1_not_elements_keep_their_scalar(self):
        scalar = one({'Sid': 'S', 'Effect': 'Deny', 'NotAction': 's3:GetObject', 'Resource': '*'})
        listed = copy.deepcopy(scalar)
        listed['Statement'][0]['NotAction'] = ['s3:GetObject']
        self.assertNotEqual(document_sha256(scalar), document_sha256(listed))
        not_principal = one({'Sid': 'S', 'Effect': 'Deny', 'NotPrincipal': {'AWS': 'arn:aws:iam::111122223333:root'},
                             'Action': 'a:b'})
        listed = copy.deepcopy(not_principal)
        listed['Statement'][0]['NotPrincipal']['AWS'] = ['arn:aws:iam::111122223333:root']
        self.assertNotEqual(document_sha256(not_principal), document_sha256(listed))

    def test_c2_a_list_of_mixed_values_has_one_byte_order(self):
        doc = one({'Sid': 'S', 'Effect': 'Allow', 'Action': 'a:b', 'Condition': {'Bool': {'k': [True, 'a', 1]}}})
        reordered = copy.deepcopy(doc)
        reordered['Statement'][0]['Condition']['Bool']['k'] = [1, True, 'a', 'a']
        self.assertEqual(document_sha256(doc), document_sha256(reordered))
        self.assertIn(b'"k":[1,"a",true]', document_bytes(doc))

    def test_c3_a_repeated_statement_counts_once(self):
        statement = {'Sid': 'S', 'Effect': 'Allow', 'Action': 'a:b', 'Resource': '*'}
        twice = {'Version': '2012-10-17', 'Statement': [statement, copy.deepcopy(statement)]}
        self.assertEqual(document_sha256(twice), document_sha256(one(statement)))

    def test_c4_keys_follow_their_code_points(self):
        doc = one({'Sid': 'S', 'Effect': 'Allow', 'Action': 'a:b', 'Condition': {'StringEquals': {
            'é': 'x', 'b': 'x', 'B': 'x'}}})
        text = document_bytes(doc).decode('utf-8')
        self.assertLess(text.index('"B"'), text.index('"b"'))
        self.assertLess(text.index('"b"'), text.index('"é"'))

    def test_c5_json_escapes_stay_text_outside_ascii_does_not_and_a_lone_surrogate_is_unreadable(self):
        doc = one({'Sid': 'S', 'Effect': 'Allow', 'Action': 'a:b',
                   'Condition': {'StringEquals': {'k': 'quote " backslash \\ line\nend ação'},
                                 'NumericLessThan': {'n': 1.0}}})
        data = document_bytes(doc)
        self.assertIn(b'quote \\" backslash \\\\ line\\nend ' + 'ação'.encode('utf-8'), data)
        self.assertIn(b'"n":1.0', data)
        with self.assertRaises(DocumentError) as caught:
            document_sha256(json.loads('{"Version": "2012-10-17", "Statement": [{"Sid": "\\ud800"}]}'))
        self.assertEqual(str(caught.exception), 'a text that UTF-8 cannot encode')

    def test_c6_every_key_besides_statement_is_kept(self):
        statement = {'Sid': 'S', 'Effect': 'Allow', 'Action': 'a:b'}
        for other in ({'Statement': [statement]}, one(statement, Id='policy-id'),
                      {'Version': '2008-10-17', 'Statement': [statement]}):
            self.assertNotEqual(document_sha256(one(statement)), document_sha256(other), other)


class ShapeTests(unittest.TestCase):

    def test_the_grammar_of_the_b1_documents_and_of_policies_with_principals_and_conditions_is_readable(self):
        self.assertIsNone(shape_problem(TRUST))
        self.assertIsNone(shape_problem(INLINE))
        self.assertIsNone(shape_problem(one({'Sid': 'S', 'Effect': 'Deny', 'Principal': '*', 'Action': 's3:*',
                                             'Resource': ['r'], 'Condition': {'Bool': {'k': False},
                                                                               'NumericLessThan': {'n': [1, 2.5]}}})))

    def test_another_shape_is_named_by_element_and_position_never_by_value(self):
        marker = 'PLANTED-7f3a9c'
        cases = {
            'statement 2: Action is neither text nor a list of text': {'Action': {marker: marker}},
            'statement 2: Resource is neither text nor a list of text': {'Resource': [marker, 7]},
            'statement 2: Principal has an unexpected shape': {'Principal': [marker]},
            'statement 2: NotPrincipal has an unexpected shape': {'NotPrincipal': {marker: [1]}},
            'statement 2: Condition has an unexpected shape': {'Condition': {marker: [marker]}},
            'statement 2: Effect is not text': {'Effect': [marker]},
            'statement 2: Sid is not text': {'Sid': 7},
        }
        for expected, element in cases.items():
            doc = {'Statement': [{'Sid': 'A', 'Effect': 'Allow'}, dict({'Sid': 'B', 'Effect': 'Allow'}, **element)]}
            self.assertEqual(shape_problem(doc), expected)
            with self.assertRaises(DocumentError) as caught:
                policy_comparison_form(doc)
            self.assertEqual(str(caught.exception), expected)
        self.assertEqual(shape_problem({'Statement': marker}), 'Statement is neither an object nor a list of objects')


class WildcardTests(unittest.TestCase):

    def test_iam_wildcards(self):
        self.assertTrue(wildcard_match('arn:aws:s3:::b/v2/*', 'arn:aws:s3:::b/v2/DEV/state/x.json'))
        self.assertFalse(wildcard_match('arn:aws:s3:::b/v2/*', 'arn:aws:s3:::b/v3/x'))
        self.assertTrue(wildcard_match('a?c', 'abc'))
        self.assertFalse(wildcard_match('a?c', 'abbc'))
        self.assertTrue(wildcard_match('S3:put*', 's3:PutObject', ignore_case=True))
        self.assertFalse(wildcard_match('S3:put*', 's3:PutObject'))
        self.assertTrue(wildcard_match('a.b', 'a.b'))
        self.assertFalse(wildcard_match('a.b', 'axb'))


if __name__ == '__main__':
    unittest.main()
