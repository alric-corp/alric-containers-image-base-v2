"""Offline verification of the protected D57 reader. Every pin and observation here is synthetic."""
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('d57_reader', ROOT / 'pipeline/scripts/identity_d57_receipt.py')
reader = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reader)


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def comment_for(body):
    cid = 1234567
    return {'user': {'id': 27, 'type': 'User'}, 'performed_via_github_app': None, 'id': cid,
            'url': reader.API + '/issues/comments/' + str(cid), 'issue_url': reader.API + '/issues/41',
            'html_url': reader.ISSUE + '#issuecomment-' + str(cid), 'body': body,
            'created_at': '2026-11-30T13:45:00Z', 'updated_at': '2026-11-30T13:45:00Z'}


class Contract(unittest.TestCase):
    def setUp(self):
        self.expected = {k: digest('independent ' + k) for k in reader.PROJECTION}
        self.receipt = dict(self.expected, schema='factory-d57-readback-v1', environment='HOM',
                            source='IAM_IDENTITY_CENTER', started_at='2026-11-30T13:15:00Z',
                            ended_at='2026-11-30T13:30:00Z', hash_representation='cl10-4.10-v2',
                            reads=dict.fromkeys(reader.READS, 'PASS'), inline_count=1, managed_count=0)
        self.body = json.dumps(self.receipt, indent=2) + '\n'
        self.comment = comment_for(self.body)
        self.pin = dict(self.expected, author_id=27, issue_comment=1234567, body_sha256=digest(self.body),
                        applied_at='2026-11-30T13:00:00Z', window_end='2026-11-30T13:30:00Z',
                        hash_representation='cl10-4.10-v2', apply_session_sha256=digest('writer session'))
        self.now = reader.utc('2026-11-30T14:00:00Z')

    def test_complete_receipt_returns_only_the_bound_reference(self):
        pin = reader.check_authorization({'authorization': self.pin})
        result = reader.verify(pin, self.comment, self.now)
        self.assertEqual(result['read_back'], {'issue_comment': 1234567, 'trust_sha256': self.expected['trust_sha256'],
                                               'policy_sha256': self.expected['policy_sha256']})
        self.assertEqual(result['body_sha256'], digest(self.body))

    def test_cli_returns_binding_from_the_single_expected_get(self):
        sha = 'a' * 40
        with patch.object(reader, 'base_config', return_value={'authorization': self.pin}), \
                patch.object(reader, 'github_comment', return_value=self.comment) as get, \
                patch.object(reader, 'datetime', wraps=reader.datetime) as clock, \
                contextlib.redirect_stdout(io.StringIO()) as out:
            clock.now.return_value = self.now
            self.assertEqual(reader.main(['--base-sha', sha]), 0)
        get.assert_called_once_with(1234567)
        result = json.loads(out.getvalue())
        self.assertEqual((result['result'], result['base_sha'], result['read_back']['issue_comment']),
                         ('PASS', sha, 1234567))

    def test_unpinned_and_malformed_authority_refused_before_network(self):
        for config in ({'authorization': None}, {'authorization': {}}, {'authorization': self.pin, 'override': True}):
            with self.subTest(config=list(config)), patch.object(reader, 'base_config', return_value=config), \
                    patch.object(reader, 'github_comment') as get, contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(reader.main(['--base-sha', '1' * 40]), 1)
                self.assertEqual(json.loads(out.getvalue())['result'], 'HOLD')
                get.assert_not_called()

    def test_pin_origin_identity_and_time_constraints(self):
        for key, value in [('author_id', True), ('issue_comment', 45), ('policy_sha256', 'f' * 63),
                           ('apply_session_sha256', self.pin['read_session_sha256']), ('window_end', self.pin['applied_at']),
                           ('hash_representation', 'sort-keys')]:
            with self.subTest(key=key), self.assertRaises(reader.Hold):
                reader.check_authorization({'authorization': dict(self.pin, **{key: value})})

    def test_github_comment_coordinates_author_and_content(self):
        cases = [('id', self.pin['issue_comment'] + 1), ('user', {'id': 28, 'type': 'User'}),
                 ('user', {'id': 27, 'type': 'Bot'}),
                 ('url', self.comment['url'].replace('/repos/', '/other/')),
                 ('html_url', self.comment['html_url'].replace('issues/41', 'issues/42')),
                 ('issue_url', reader.API + '/issues/42'), ('body', self.body.rstrip()),
                 ('updated_at', '2026-11-30T13:46:00Z')]
        for key, value in cases:
            with self.subTest(key=key), self.assertRaises(reader.Hold):
                reader.verify(self.pin, dict(self.comment, **{key: value}), self.now)

    def test_cli_holds_on_unrepresentable_number_and_preserves_duplicate_key_reason(self):
        original_limit = sys.get_int_max_str_digits()
        self.addCleanup(sys.set_int_max_str_digits, original_limit)
        sys.set_int_max_str_digits(sys.int_info.default_max_str_digits)
        large = '9' * (sys.get_int_max_str_digits() + 1)
        for text, reason in [('{"inline_count": ' + large + '}', 'UNREADABLE_JSON'),
                             ('{"reads": {}, "reads": {}}', 'DUPLICATE_JSON_KEY')]:
            pin = dict(self.pin, body_sha256=digest(text))
            with self.subTest(reason=reason), patch.object(reader, 'base_config', return_value={'authorization': pin}), \
                    patch.object(reader, 'github_comment', return_value=comment_for(text)), \
                    patch.object(reader, 'datetime', wraps=reader.datetime) as clock, \
                    contextlib.redirect_stdout(io.StringIO()) as out:
                clock.now.return_value = self.now
                self.assertEqual(reader.main(['--base-sha', '1' * 40]), 1)
                self.assertEqual(json.loads(out.getvalue()), {'result': 'HOLD', 'reason': reason})

    def test_github_confirms_an_explicitly_app_free_comment(self):
        field = 'performed_via_github_app'
        missing = self.comment.copy()
        del missing[field]
        for label, comment in [('missing', missing), ('app', dict(self.comment, **{field: {'id': 27}}))]:
            with self.subTest(label=label), self.assertRaisesRegex(reader.Hold, 'COMMENT_AUTHOR'):
                reader.verify(self.pin, comment, self.now)
        self.assertIsNone(self.comment[field])
        self.assertEqual(reader.verify(self.pin, self.comment, self.now)['read_back']['issue_comment'],
                         self.pin['issue_comment'])

    def verify_pinned_body(self, body):
        # Re-pin the test body to exercise content semantics beyond digest and source validation.
        return reader.verify(dict(self.pin, body_sha256=digest(body)), comment_for(body), self.now)

    def test_canonical_hashes_plan_role_and_separate_session_cannot_be_replaced(self):
        for key in reader.PROJECTION:
            with self.subTest(key=key), self.assertRaisesRegex(reader.Hold, 'PROJECTION_MISMATCH'):
                self.verify_pinned_body(json.dumps(dict(self.receipt, **{key: digest('other')})))

    def test_identity_method_windows_and_policy_counts(self):
        cases = [('schema', 'simulation'), ('environment', 'DEV'), ('source', 'IAM_USER'),
                 ('hash_representation', 'bootstrap'), ('started_at', '2026-11-30T13:14:59Z'),
                 ('started_at', '2026-11-30T13:31:00Z'), ('ended_at', '2026-11-30T13:30:01Z'),
                 ('ended_at', '2026-11-30T13:26:00+00:00'), ('ended_at', '2026-13-30T10:00:00Z'),
                 ('inline_count', 0), ('inline_count', True), ('managed_count', 1), ('managed_count', False),
                 ('extra_document', 'not permitted')]
        for key, value in cases:
            with self.subTest(key=key), self.assertRaises(reader.Hold):
                self.verify_pinned_body(json.dumps(dict(self.receipt, **{key: value})))
        with self.assertRaises(reader.Hold):
            reader.verify(self.pin, self.comment, reader.utc('2026-11-30T13:44:59Z'))
        premature = dict(self.comment, created_at='2026-11-30T13:29:59Z', updated_at='2026-11-30T13:29:59Z')
        with self.assertRaises(reader.Hold):
            reader.verify(self.pin, premature, self.now)

    def test_four_complete_reads_all_required(self):
        for name in reader.READS:
            for outcome in (None, 'INCONCLUSIVE', 'DENIED'):
                x = copy.deepcopy(self.receipt)
                if outcome is None:
                    del x['reads'][name]
                else:
                    x['reads'][name] = outcome
                with self.subTest(name=name, outcome=outcome), self.assertRaisesRegex(reader.Hold, 'INCOMPLETE_READBACK'):
                    self.verify_pinned_body(json.dumps(x))
        self.receipt['reads']['ListRoles'] = 'PASS'
        with self.assertRaises(reader.Hold):
            self.verify_pinned_body(json.dumps(self.receipt))

    def test_duplicate_json_keys_and_markdown_rejected(self):
        for body in (self.body.replace('"reads": {','"reads": {}, "reads": {'), '```json\n' + self.body + '```'):
            with self.subTest(prefix=body[:10]), self.assertRaises(reader.Hold):
                self.verify_pinned_body(body)

    def test_get_is_bounded_to_fixed_github_url_and_never_follows_redirects(self):
        opener = Mock()
        response = io.BytesIO(json.dumps(self.comment).encode())
        response.status, response.url = 200, self.comment['url']
        opener.open.return_value = response
        with patch.dict(os.environ, {'GITHUB_TOKEN': 'test-only'}, clear=True), \
                patch.object(reader.urllib.request, 'build_opener', return_value=opener) as factory:
            self.assertEqual(reader.github_comment(1234567), self.comment)
        req = opener.open.call_args.args[0]
        self.assertEqual((req.full_url, req.get_method()), (self.comment['url'], 'GET'))
        self.assertIsNone(factory.call_args.args[0].redirect_request(req, None, 302, '', {}, 'https://other.invalid/'))
        for body, url, status in ((b'{}', self.comment['url'], 404), (b'{}', 'https://other.invalid/', 200),
                                   (b'x' * (reader.MAX_RESPONSE + 1), self.comment['url'], 200)):
            response = io.BytesIO(body)
            response.status, response.url = status, url
            opener.open.return_value = response
            with patch.dict(os.environ, {'GITHUB_TOKEN': 'test-only'}, clear=True), \
                    patch.object(reader.urllib.request, 'build_opener', return_value=opener), self.assertRaises(reader.Hold):
                reader.github_comment(1234567)

    def test_committed_authorization_and_exact_base_reader(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            def git(*args):
                return subprocess.check_output(['git', '-C', tmp, *args], stderr=subprocess.DEVNULL)

            git('init', '-q')
            for path in (reader.SCRIPT, reader.PIN):
                (root / path).parent.mkdir(parents=True, exist_ok=True)
            (root / reader.SCRIPT).write_bytes(Path(reader.__file__).read_bytes())
            (root / reader.PIN).write_text(json.dumps({'authorization': None}))
            git('add', reader.SCRIPT, reader.PIN)
            git('-c', 'user.name=fixture', '-c', 'user.email=fixture@example.invalid', 'commit', '-qm', 'fixture')
            sha = git('rev-parse', 'HEAD').decode().strip()
            git('update-ref', 'refs/remotes/origin/develop', sha)
            (root / reader.PIN).write_text(json.dumps({'authorization': self.pin}))
            with patch.object(reader, 'ROOT', root):
                self.assertEqual(reader.base_config(sha), {'authorization': None})
                with self.assertRaisesRegex(reader.Hold, 'BASE_CHECKOUT_MISMATCH'):
                    reader.base_config('a' * 40)
                with patch.object(reader, '__file__', str(root / reader.PIN)), self.assertRaisesRegex(reader.Hold, 'BASE_READER_MISMATCH'):
                    reader.base_config(sha)
            git('-c', 'user.name=fixture', '-c', 'user.email=fixture@example.invalid', 'commit', '--allow-empty', '-qm', 'ahead')
            with patch.object(reader, 'ROOT', root), self.assertRaisesRegex(reader.Hold, 'DEVELOP_REF_MISMATCH'):
                reader.base_config(git('rev-parse', 'HEAD').decode().strip())
