"""No content of a document read reaches the evidence, also when a requirement fails.

The marker is planted in the fields a failing row used to repeat in its detail: the ``Sid``, the
``Effect``, the principal kind, the condition operator, an action name, and a repeated key of a
document read as text. Condition keys and values and a resource carry it too.
"""

import contextlib
import io
import json
import pathlib
import tempfile
import unittest

from tools.aws_dev_inventory import OPERATOR_ROLE, RECORDS_BUCKET
from tools.aws_dev_inventory import __main__ as cli
from tools.aws_dev_inventory import requirements as req
from tools.aws_dev_inventory.canonical import DocumentError, decode_document, policy_comparison_form
from tools.aws_dev_inventory.sanitize import sanitize
from tools.aws_dev_inventory.tests.world import CALLER, PLANTED, SYNTHETIC_TABLE, Clock, Sandbox, World

M = PLANTED

# Each field below made a row repeat the marker in its detail before this change (reproduced).
LEAKY_INLINE = {'Version': '2012-10-17', 'Statement': [
    {'Sid': f'Sid{M}', 'Effect': 'Allow', 'Action': ['s3:PutBucketPolicy', f's3:Get{M}', 'iam:*'], 'Resource': '*'},
    {'Sid': f'Deny{M}', 'Effect': f'{M}', 'Action': 's3:GetObject', 'Resource': f'arn:aws:s3:::{M}/*',
     'Condition': {f'String{M}': {f'aws:{M}': f'{M}'}}}]}
LEAKY_TRUST = {'Version': '2012-10-17', 'Statement': [{
    'Sid': f'T{M}', 'Effect': 'Allow', 'Action': ['sts:AssumeRoleWithWebIdentity', f'sts:{M}'],
    'Principal': {f'Kind{M}': f'arn:aws:iam::111122223333:oidc-provider/{M}'},
    'Condition': {f'Op{M}': {f'k{M}': f'v{M}'}}}]}
REPEATED_KEY = '{"Version": "2012-10-17", "' + M + '": 1, "' + M + '": 2, "Statement": []}'


def leaky_world(applied=True):
    world = World(applied=applied)
    world.roles[OPERATOR_ROLE]['inline'] = {OPERATOR_ROLE: LEAKY_INLINE}
    world.roles[OPERATOR_ROLE]['trust'] = LEAKY_TRUST
    return world


class RowDetailTests(unittest.TestCase):

    def test_no_row_of_the_synthetic_table_repeats_what_it_read(self):
        table, _ = req.load(SYNTHETIC_TABLE)
        role = {'Path': '/', 'MaxSessionDuration': 3600, 'AssumeRolePolicyDocument': LEAKY_TRUST}
        facts = req.RoleFacts(OPERATOR_ROLE, True, role=role, inline_names=[OPERATOR_ROLE],
                              inline_documents={OPERATOR_ROLE: LEAKY_INLINE}, attached=[])
        failed = set()
        for row in table['rows']:
            if 'I-07' in row['applies_to']:
                continue
            result, detail = req.evaluate_row(row, facts, OPERATOR_ROLE)
            self.assertNotIn(M, detail, row['id'])
            if result == req.FAIL:
                failed.add(row['id'])
        # the rows whose detail carried the marker before: they still fail, without it
        self.assertTrue({'T-R2', 'T-R5', 'T-R6', 'RG-3-allow', 'PR-1', 'PR-3', 'PR-7', 'DEC-14(a)',
                         'DEC-14(a)-family'} <= failed, failed)

    def test_the_position_of_the_statement_replaces_its_sid(self):
        table, _ = req.load(SYNTHETIC_TABLE)
        row = next(r for r in table['rows'] if r['id'] == 'DEC-14(a)')
        facts = req.RoleFacts(OPERATOR_ROLE, True, role={}, inline_names=[OPERATOR_ROLE],
                              inline_documents={OPERATOR_ROLE: LEAKY_INLINE}, attached=[])
        self.assertEqual(req.evaluate_row(row, facts, OPERATOR_ROLE), (req.FAIL, 'statement 1 grants a forbidden action'))


class DocumentErrorTests(unittest.TestCase):

    def test_a_repeated_key_or_sid_is_named_without_its_text(self):
        with self.assertRaises(DocumentError) as caught:
            decode_document(REPEATED_KEY)
        self.assertNotIn(M, str(caught.exception))
        twice = {'Statement': [{'Sid': f'S{M}', 'Effect': 'Allow'}, {'Sid': f'S{M}', 'Effect': 'Allow'}]}
        with self.assertRaises(DocumentError) as caught:
            policy_comparison_form(twice)
        self.assertEqual(str(caught.exception), 'a Sid repeats')

    def test_an_unreadable_document_text_is_summarised_without_its_text(self):
        summary = sanitize({'Policy': REPEATED_KEY, 'PolicyDocument': REPEATED_KEY})
        self.assertNotIn(M, json.dumps(summary))
        self.assertEqual(summary['PolicyDocument'], {'sha256': None, 'unreadable': 'an object repeats a key'})


class EvidenceFileTests(unittest.TestCase):

    def run_cli(self, phase, world, table=SYNTHETIC_TABLE):
        sandbox = Sandbox(self)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        out = pathlib.Path(directory.name) / 'evidence'
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = cli.main([phase, '--profile', 'owner', '--expected-arn', CALLER, '--out', str(out)], environ={},
                            session_factory=sandbox.session_factory(world), state=lambda root: ('a' * 40, True),
                            clock=Clock(), table_path=table)
        return code, out, stdout.getvalue() + stderr.getvalue()

    def test_failing_rows_in_the_three_phases_write_no_content_of_the_documents(self):
        for phase in ('inventory', 'readback', 'role'):
            code, out, text = self.run_cli(phase, leaky_world())
            self.assertEqual(code, 1, phase)
            document = json.loads((out / f'{phase}.json').read_text(encoding='utf-8'))
            rows = [row for check in document['checks'] for row in check['requirement_rows']]
            self.assertTrue(any(row['result'] == 'FAIL' for row in rows), phase)
            for path in out.iterdir():
                self.assertNotIn(M, path.read_text(encoding='utf-8'), (phase, path.name))
            self.assertNotIn(M, text, phase)

    def test_a_bucket_policy_with_a_repeated_key_is_not_comparable_and_its_key_is_not_written(self):
        world = World(applied=True)
        world.buckets[RECORDS_BUCKET]['policy'] = REPEATED_KEY
        code, out, text = self.run_cli('readback', world, table=None)
        document = json.loads((out / 'readback.json').read_text(encoding='utf-8'))
        line = next(check for check in document['checks'] if check['id'] == 'R-01-policy')
        self.assertEqual((line['result'], line['divergent']), ('FAIL', True))
        self.assertIn('not comparable with the fixture', line['detail'])
        for path in out.iterdir():
            self.assertNotIn(M, path.read_text(encoding='utf-8'), path.name)
        self.assertNotIn(M, text)


if __name__ == '__main__':
    unittest.main()
