"""Regressions of the review BLOCKED 6670863031 of 9d89632 (KI-09 slice 1): F1, F2, F3, O1 and O2.

F4 (the supported recipe) is in ``test_guards.InvocationTests``. Each test here fails on 9d89632 and
passes on the corrected tree; the controls pass on both.
"""

import contextlib
import copy
import io
import itertools
import json
import pathlib
import tempfile
import unittest

import botocore.exceptions

from tools.aws_dev_inventory import (ACCOUNT, CONFORMANCE_REPOSITORY, OPERATOR_ROLE, RECORDS_BUCKET)
from tools.aws_dev_inventory import __main__ as cli
from tools.aws_dev_inventory import canonical
from tools.aws_dev_inventory.canonical import (DocumentError, decode_document, document_bytes, document_sha256,
                                               policy_comparison_form)
from tools.aws_dev_inventory.phases import FAIL, NOT_PROVEN, PASS
from tools.aws_dev_inventory.sanitize import sanitize
from tools.aws_dev_inventory.tests.world import (CALLER, SYNTHETIC_TABLE, Answer, Clock, Sandbox, World, b1_trust,
                                                full_inline, repositories, run_phase)


def one(statement):
    return {'Version': '2012-10-17', 'Statement': [statement]}


def condition(values):
    return one({'Sid': 'S', 'Effect': 'Allow', 'Action': 'a:b', 'Resource': '*',
                'Condition': {'StringEquals': {'synthetic:key': values}}})


class F1BucketPolicyIsJsonTests(unittest.TestCase):
    """The ``Policy`` of GetBucketPolicy is JSON text; ``%2A`` in a string stays ``%2A``."""

    FIXTURE = {'Version': '2012-10-17', 'Statement': [{
        'Sid': 'Synthetic', 'Effect': 'Deny', 'Principal': '*', 'Action': ['s3:DeleteObject'],
        'Resource': ['arn:aws:s3:::synthetic/v2/*']}]}

    def encoded_stars(self):
        changed = copy.deepcopy(self.FIXTURE)
        changed['Statement'][0]['Resource'][0] = 'arn:aws:s3:::synthetic/v2/%2A'
        return changed

    def test_a_percent_sequence_in_json_text_is_not_decoded(self):
        text = json.dumps(self.encoded_stars())
        self.assertNotEqual(policy_comparison_form(text), policy_comparison_form(self.FIXTURE))
        self.assertEqual(policy_comparison_form(text), policy_comparison_form(self.encoded_stars()))  # as an object
        self.assertEqual(policy_comparison_form(json.dumps(self.FIXTURE)), policy_comparison_form(self.FIXTURE))
        self.assertIn('%2A', json.dumps(policy_comparison_form(text)))  # the literal content is kept

    def test_the_whole_text_is_not_unquoted_either(self):
        # A text made only of percent sequences is not JSON: it is refused, not decoded into a document.
        with self.assertRaises(DocumentError):
            policy_comparison_form(canonical.urllib.parse.quote(json.dumps(self.FIXTURE)))
        with self.assertRaises(DocumentError):
            policy_comparison_form('{"a": 1, "a": 2}')

    def test_the_encoded_iam_representation_is_still_decoded_where_iam_gives_it(self):
        encoded = canonical.urllib.parse.quote(json.dumps(self.FIXTURE))
        self.assertEqual(decode_document(encoded), self.FIXTURE)
        self.assertEqual(document_sha256(encoded), document_sha256(self.FIXTURE))

    def test_the_stored_resource_policy_hash_follows_the_literal_content(self):
        star = sanitize({'Policy': json.dumps(self.FIXTURE)})['Policy']['sha256']
        percent = sanitize({'Policy': json.dumps(self.encoded_stars())})['Policy']['sha256']
        self.assertRegex(star, r'^[0-9a-f]{64}$')
        self.assertNotEqual(star, percent)

    def test_the_real_evaluator_fails_r01_policy_for_percent_stars_and_passes_the_control(self):
        for mode in ('control', 'percent'):
            world = World(applied=True)
            if mode == 'percent':
                policy = json.loads(world.buckets[RECORDS_BUCKET]['policy'])
                changed = 0
                for statement in policy['Statement']:
                    changed += sum(r.count('*') for r in statement['Resource'])
                    statement['Resource'] = [r.replace('*', '%2A') for r in statement['Resource']]
                self.assertGreater(changed, 0)
                world.buckets[RECORDS_BUCKET]['policy'] = json.dumps(policy)
            _, lines, _ = run_phase(self, 'readback', world)
            line = lines['R-01-policy']
            self.assertEqual((line.result, line.divergent), (PASS, False) if mode == 'control' else (FAIL, True), mode)


class F2TypedIdentityTests(unittest.TestCase):
    """Duplicates leave by typed identity; the order and the hash do not depend on the order of the list."""

    PAIRS = ((1, '1'), (1.0, '1.0'), (True, 'true'), (False, 'false'))

    def test_a_value_and_its_text_are_two_values_in_every_order(self):
        for value, text in self.PAIRS:
            both = document_sha256(condition([value, text]))
            self.assertEqual(both, document_sha256(condition([text, value])), (value, text))
            self.assertNotEqual(both, document_sha256(condition([value])), (value, text))
            self.assertNotEqual(both, document_sha256(condition([text])), (value, text))
            self.assertNotEqual(document_sha256(condition([value])), document_sha256(condition([text])))
            self.assertEqual(both, document_sha256(condition([text, value, text, value])), (value, text))

    def test_every_permutation_of_a_list_of_mixed_types_gives_one_hash(self):
        values = [1, '1', True, 'true', 1.0, '1.0', False, 'false', 0, '0']
        hashes = {document_sha256(condition(list(p))) for p in itertools.islice(itertools.permutations(values), 0, None, 5003)}
        self.assertEqual(len(hashes), 1)
        # one byte order: the sort key first, the typed identity for a tie (the text, with its quotes, first)
        self.assertIn(b'"synthetic:key":["0",0,"1",1,"1.0",1.0,"false",false,"true",true]',
                      document_bytes(condition(values)))

    def test_the_generic_step_two_keeps_a_structure_and_its_text_apart(self):
        items = [{'a': 1}, '{"a":1}', [1], '[1]', 1, '1']
        forward = canonical._sorted_unique(items)
        self.assertEqual(len(forward), 6)
        self.assertEqual(forward, canonical._sorted_unique(list(reversed(items))))
        self.assertEqual(len(canonical._sorted_unique(items + copy.deepcopy(items))), 6)

    def test_text_duplicates_and_equal_numbers_still_collapse(self):
        self.assertEqual(document_sha256(condition(['a', 'a', 'b'])), document_sha256(condition(['b', 'a'])))
        self.assertEqual(document_sha256(condition([1, 1])), document_sha256(condition([1])))

    def test_the_c1_elements_dedupe_and_order_for_every_permutation(self):
        statement = {'Sid': 'S', 'Effect': 'Allow', 'Principal': {'AWS': ['b', 'a', 'b']}, 'Action': ['y:y', 'x:x'],
                     'Resource': ['r2', 'r1', 'r1']}
        other = copy.deepcopy(statement)
        other['Principal']['AWS'] = ['a', 'b']
        other['Action'] = ['x:x', 'y:y', 'x:x']
        other['Resource'] = ['r1', 'r2']
        self.assertEqual(document_sha256(one(statement)), document_sha256(one(other)))

    def test_the_comparison_form_is_stable_under_permutation_of_a_tie(self):
        self.assertEqual(policy_comparison_form(condition([1, '1'])), policy_comparison_form(condition(['1', 1])))
        self.assertNotEqual(policy_comparison_form(condition([1, '1'])), policy_comparison_form(condition([1])))

    def test_the_hash_representation_has_a_new_version_and_the_unaffected_documents_keep_their_hash(self):
        self.assertEqual(canonical.HASH_REPRESENTATION, 'cl10-4.10-v2')
        # Without a pair of values that share a sort key the bytes are those of cl10-4.10-v1.
        self.assertEqual(document_bytes(condition(['b', 'a', 2, 1])),
                         b'{"Statement":[{"Action":["a:b"],"Condition":{"StringEquals":{"synthetic:key":'
                         b'[1,2,"a","b"]}},"Effect":"Allow","Resource":["*"],"Sid":"S"}],"Version":"2012-10-17"}')

    def test_the_role_hash_flow_gives_the_singleton_pass_and_a_permutation_the_same_result_as_its_twin(self):
        reference = b1_trust()
        reference['Statement'][0]['Condition']['StringEquals']['synthetic:key'] = [1]
        expected = document_sha256(reference)
        results = {}
        for mode, value in (('singleton', [1]), ('both', [1, '1']), ('permuted', ['1', 1])):
            world = World()
            trust = copy.deepcopy(reference)
            trust['Statement'][0]['Condition']['StringEquals']['synthetic:key'] = value
            world.roles[OPERATOR_ROLE]['trust'] = trust
            _, lines, _ = run_phase(self, 'role', world, expected_trust_sha256=expected)
            line = lines['ROLE-HASH-TRUST']
            results[mode] = (line.result, line.observed['sha256'])
            self.assertEqual(lines['ROLE-REQ'].result, NOT_PROVEN)  # the shipped table is empty
        self.assertEqual(results['singleton'][0], PASS)
        self.assertEqual(results['both'], results['permuted'])
        self.assertEqual(results['both'][0], NOT_PROVEN)  # the extra value is a different document
        self.assertNotEqual(results['both'][1], results['singleton'][1])


class F3PrefixIsBlockingTests(unittest.TestCase):

    def i03(self, *names):
        world = World()
        for name in names:
            world.repositories[name] = {}
        _, lines, _ = run_phase(self, 'inventory', world)
        return lines['I-03']

    def test_an_image_base_name_outside_the_catalog_blocks_and_is_still_enumerated(self):
        name = 'image-base-not-in-catalog-synthetic'
        line = self.i03(name)
        self.assertEqual((line.result, line.divergent), (FAIL, True))
        self.assertIn(name, line.observed['repositories'])
        self.assertIn(name, line.detail)

    def test_the_conformance_name_and_a_contracted_name_block(self):
        for name in (CONFORMANCE_REPOSITORY, repositories()[0]):
            self.assertEqual(self.i03(name).result, FAIL, name)

    def test_the_empty_account_and_names_that_do_not_match_the_predicate_pass_and_are_registered(self):
        self.assertEqual(self.i03().result, PASS)
        edges = ('other-synthetic', 'image-base', 'image-basement', 'my-image-base-x', 'Image-Base-x',
                 'distroless-v2-conformance-extra', 'distroless-v2', 'xdistroless-v2-conformance')
        for name in edges:
            line = self.i03(name)
            self.assertEqual(line.result, PASS, name)
            self.assertIn(name, line.observed['repositories'])

    def test_the_bare_prefix_and_a_mix_of_names_block(self):
        self.assertEqual(self.i03('image-base-').result, FAIL)
        line = self.i03('other-synthetic', 'image-base-zz-synthetic')
        self.assertEqual(line.result, FAIL)
        self.assertNotIn('other-synthetic', line.detail)


class O1DigestLikeNamesAreMaskedTests(unittest.TestCase):

    def evidence(self, policy_name):
        sandbox = Sandbox(self)
        world = World()
        world.roles[OPERATOR_ROLE]['inline'] = {policy_name: full_inline()}
        with tempfile.TemporaryDirectory() as base:
            out = pathlib.Path(base) / 'evidence'
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                cli.main(['role', '--profile', 'owner', '--expected-arn', CALLER, '--out', str(out)], environ={},
                         session_factory=sandbox.session_factory(world), state=lambda root: ('a' * 40, True),
                         clock=Clock(), table_path=SYNTHETIC_TABLE)
            return (out / 'role.json').read_text(encoding='utf-8')

    def test_a_digest_shaped_policy_name_with_the_account_is_masked_and_the_tools_hash_is_not(self):
        name = 'a' * 10 + ACCOUNT + 'b' * (64 - 10 - len(ACCOUNT))
        text = self.evidence(name)
        self.assertNotIn(ACCOUNT, text)
        document = json.loads(text)
        req = next(check for check in document['checks'] if check['id'] == 'ROLE-REQ')
        (key, value), = req['observed']['inline_sha256'].items()
        self.assertIn('<conta-dev>', key)
        self.assertEqual(value, document_sha256(full_inline()))

    def test_the_control_with_an_ordinary_name_is_masked_the_same_way(self):
        self.assertNotIn(ACCOUNT, self.evidence('synthetic-' + ACCOUNT))


class O2ScanningDeniedWithAnotherInconclusiveReadTests(unittest.TestCase):

    def test_denied_scanning_plus_an_inconclusive_registry_read_is_a_fail_that_names_the_denied_read(self):
        world = World()
        # two rounds of two attempts each: the faults must last through both, or the rounds would differ
        world.fault('ecr', 'GetRegistryScanningConfiguration', *[Answer('AccessDeniedException', 400) for _ in range(4)])
        failure = botocore.exceptions.EndpointConnectionError(endpoint_url='https://api.ecr.us-east-1.amazonaws.com')
        world.fault('ecr', 'DescribeRegistry', *[copy.copy(failure) for _ in range(4)])
        _, lines, _ = run_phase(self, 'inventory', world)
        line = lines['I-05']
        self.assertEqual(line.result, FAIL)
        self.assertEqual(line.denied, ['I-05:scanning'])
        self.assertIn('access denied', line.detail)

    def test_the_inconclusive_registry_read_alone_is_not_proven(self):
        world = World()
        failure = botocore.exceptions.EndpointConnectionError(endpoint_url='https://api.ecr.us-east-1.amazonaws.com')
        world.fault('ecr', 'DescribeRegistry', *[copy.copy(failure) for _ in range(4)])
        _, lines, _ = run_phase(self, 'inventory', world)
        self.assertEqual((lines['I-05'].result, lines['I-05'].denied), (NOT_PROVEN, []))


if __name__ == '__main__':
    unittest.main()
