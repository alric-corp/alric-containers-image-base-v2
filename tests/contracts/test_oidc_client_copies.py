"""The OIDC token client of #139 in its four other copies (#140).

promote-dev.yml carries the client that retries a transient failure of the token request (at most 3 requests,
only HTTP 408, 425, 429, 500, 502, 503, 504, network errors and timeouts; fail closed otherwise). The same client
is embedded in release-register-dev.yml and ki08-s3-conformance.yml and is a module in hosted/ecr_conformance
and hosted/ecr_model_conformance. The fifth copy, embedded in approve-dev.yml, left with that workflow (#219,
slice 1b-2). These tests run every copy offline, with injected
``urlopen``, ``stderr`` and ``sleep``, and require its code to be that of promote-dev.yml (so the copies cannot drift).
Standard library only.
"""
import ast
import email.message
import io
import json
import os
import re
import stat
import tempfile
import textwrap
import unittest
import urllib.error
from pathlib import Path

from tests.contracts.test_promote_dev_workflow import OIDC_SOURCE as PROMOTE_SOURCE

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / '.github' / 'workflows'
HEREDOCS = {
    'release-register-dev.yml': 'cat > "$base/identity/register/oidc_token.py" <<\'PY\'\n',
    'ki08-s3-conformance.yml': 'cat > "$base/identity/oidc_token.py" <<\'PY\'\n',
    'aws-readonly-proof.yml': 'cat > "$base/identity/oidc_token.py" <<\'PY\'\n',
}
MODULES = ('hosted/ecr_conformance/oidc_token.py', 'hosted/ecr_model_conformance/oidc_token.py')
CALLERS = ('release-register-dev.yml', 'ki08-s3-conformance.yml', 'aws-readonly-proof.yml', 'ki10-ecr-conformance.yml',
           'ki11-ecr-model-conformance.yml')


def _heredoc(name):
    text = (WORKFLOWS / name).read_text(encoding='utf-8')
    opener = HEREDOCS[name]
    start = text.index(opener) + len(opener)
    return textwrap.dedent(text[start:text.index('\n          PY\n', start) + 1])


def _sources():
    sources = {name: _heredoc(name) for name in HEREDOCS}
    sources.update({path: (ROOT / path).read_text(encoding='utf-8') for path in MODULES})
    return sources


def _code(source):
    """The syntax tree without any docstring: what the copies must share."""
    tree = ast.parse(source)
    for node in ast.walk(tree):
        body = getattr(node, 'body', None)
        if isinstance(body, list) and body and isinstance(body[0], ast.Expr) \
                and isinstance(body[0].value, ast.Constant) and isinstance(body[0].value.value, str):
            node.body = body[1:] or [ast.Pass()]
    return ast.dump(tree)


def _jwt(seed='a'):
    return f'{seed * 20}.{seed * 30}.{seed * 40}'


_OPEN = []  # the HTTPError objects of a test, closed in tearDown (they hold a temporary file)


def _http_error(code, headers=None, body=b''):
    message = email.message.Message()
    for name, value in (headers or {}).items():
        message[name] = value
    error = urllib.error.HTTPError('https://token.example/request?api-version=2.0', code, 'reason', message,
                                   io.BytesIO(body) if body else None)
    _OPEN.append(error)
    return error


class _Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


class CopiesAreTheClientOf139Tests(unittest.TestCase):
    def test_every_copy_has_the_code_of_promote_dev(self):
        expected = _code(PROMOTE_SOURCE)
        for name, source in _sources().items():
            with self.subTest(copy=name):
                self.assertEqual(_code(source), expected)

    def test_the_four_copies_are_the_four_this_item_names(self):
        # Five until #219, slice 1b-2, which retired approve-dev.yml and its copy; the read-only proof
        # of #207 (aws-readonly-proof.yml) adds one.
        self.assertEqual(set(_sources()), set(HEREDOCS) | set(MODULES))
        self.assertEqual(len(_sources()), 5)

    def test_no_call_site_masks_the_exit_status(self):
        calls = 0
        for name in CALLERS:
            text = (WORKFLOWS / name).read_text(encoding='utf-8')
            self.assertNotIn('set +e', text, name)
            for line in text.split('\n'):
                if 'oidc_token.py' in line and 'cat >' not in line and line.lstrip().startswith('python3 -I'):
                    calls += 1
                    self.assertNotIn('||', line, name)
                    self.assertNotIn(';', line, name)
        self.assertEqual(calls, 6)  # register 2, ki08 1, proof 1, ki10 1, ki11 1 (approve 1 until #219, slice 1b-2)


class EveryCopyRetriesTests(unittest.TestCase):
    ENVIRON = {'ACTIONS_ID_TOKEN_REQUEST_URL': 'https://token.example/request?api-version=2.0',
               'ACTIONS_ID_TOKEN_REQUEST_TOKEN': 'request-token-value'}
    URL = 'https://token.example/request?api-version=2.0&audience=sts.amazonaws.com'

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.directory.name, 'oidc-token')
        self.requests, self.sleeps = [], []
        self.out, self.err = io.StringIO(), io.StringIO()

    def tearDown(self):
        self.directory.cleanup()
        while _OPEN:
            _OPEN.pop().close()

    def _each(self):
        for name, source in _sources().items():
            namespace = {'__name__': 'oidc_token'}
            exec(compile(source, f'<{name}>', 'exec'), namespace)
            self.requests.clear()
            self.sleeps.clear()
            self.out, self.err = io.StringIO(), io.StringIO()
            Path(self.path).unlink(missing_ok=True)
            yield name, namespace['main']

    def _urlopen(self, *steps):
        pending = list(steps)

        def urlopen(request, timeout):
            self.requests.append((request, request.full_url, dict(request.header_items()), timeout))
            step = pending.pop(0) if len(pending) > 1 else pending[0]
            if isinstance(step, BaseException):
                raise step
            return _Response(json.dumps(step).encode())
        return urlopen

    def _call(self, main, *steps, environ=None):
        return main([self.path], self.ENVIRON if environ is None else environ, self._urlopen(*steps), self.out, self.err,
                    self.sleeps.append)

    def test_a_first_success_is_one_request_and_the_file_is_private(self):
        for name, main in self._each():
            with self.subTest(copy=name):
                self.assertIsNone(self._call(main, {'value': _jwt()}))
                self.assertEqual((len(self.requests), self.sleeps, self.err.getvalue()), (1, [], ''))
                self.assertEqual(self.requests[0][1:], (self.URL, {'Authorization': 'bearer request-token-value'}, 30))
                self.assertEqual(self.out.getvalue(), f'::add-mask::{_jwt()}\n')
                self.assertEqual(Path(self.path).read_bytes(), _jwt().encode())
                self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)

    def test_each_transient_status_is_retried_with_a_new_request(self):
        for name, main in self._each():
            for code in (408, 425, 429, 500, 502, 503, 504):
                with self.subTest(copy=name, code=code):
                    self.requests.clear()
                    self.sleeps.clear()
                    self.out, self.err = io.StringIO(), io.StringIO()
                    Path(self.path).unlink(missing_ok=True)
                    self.assertIsNone(self._call(main, _http_error(code), {'value': _jwt()}))
                    self.assertEqual(len(self.requests), 2)
                    self.assertIsNot(self.requests[0][0], self.requests[1][0])
                    self.assertEqual(self.sleeps, [2])
                    self.assertEqual(self.err.getvalue(),
                                     f'OIDC token request attempt 1 of 3 failed: HTTPError {code}; retrying\n')
                    self.assertEqual(self.out.getvalue(), f'::add-mask::{_jwt()}\n')

    def test_three_transient_failures_fail_closed_with_status_and_attempts(self):
        for name, main in self._each():
            with self.subTest(copy=name):
                self.assertEqual(self._call(main, _http_error(503)),
                                 'the OIDC token request failed: HTTPError 503 after 3 attempts')
                self.assertEqual((len(self.requests), self.sleeps, self.out.getvalue()), (3, [2, 6], ''))
                self.assertFalse(os.path.exists(self.path))

    def test_a_definitive_status_is_one_request(self):
        for name, main in self._each():
            for code in (400, 401, 403, 404):
                with self.subTest(copy=name, code=code):
                    self.requests.clear()
                    self.assertEqual(self._call(main, _http_error(code)), f'the OIDC token request failed: HTTPError {code}')
                    self.assertEqual((len(self.requests), self.sleeps, self.err.getvalue()), (1, [], ''))
                    self.assertFalse(os.path.exists(self.path))

    def test_network_errors_and_timeouts_are_retried_and_other_errors_are_not(self):
        for name, main in self._each():
            for error in (urllib.error.URLError('refused'), TimeoutError(), ConnectionResetError()):
                with self.subTest(copy=name, retried=type(error).__name__):
                    self.requests.clear()
                    self.sleeps.clear()
                    Path(self.path).unlink(missing_ok=True)
                    self.assertIsNone(self._call(main, error, {'value': _jwt()}))
                    self.assertEqual((len(self.requests), self.sleeps), (2, [2]))
            for error in (OSError('x'), ValueError('x'), KeyError('x')):
                with self.subTest(copy=name, refused=type(error).__name__):
                    self.requests.clear()
                    self.assertEqual(self._call(main, error), f'the OIDC token request failed: {type(error).__name__}')
                    self.assertEqual(len(self.requests), 1)

    def test_a_200_without_a_token_and_an_existing_file_are_refused_at_once(self):
        for name, main in self._each():
            with self.subTest(copy=name, case='no token'):
                self.assertEqual(self._call(main, {'value': 'not a jwt'}), 'the OIDC token response has no usable token')
                self.assertEqual((len(self.requests), self.out.getvalue()), (1, ''))
            with self.subTest(copy=name, case='existing file'):
                Path(self.path).write_text('old')
                self.assertEqual(self._call(main, {'value': _jwt()}), 'cannot create the token file: FileExistsError')
                self.assertEqual(Path(self.path).read_text(), 'old')

    def test_retry_after_is_bounded(self):
        for name, main in self._each():
            with self.subTest(copy=name):
                self._call(main, _http_error(503, {'Retry-After': '999'}))
                self.assertEqual(self.sleeps, [10, 10])
                self.assertEqual(len(self.requests), 3)

    def test_no_message_carries_the_token_the_url_or_a_header(self):
        secrets = ('request-token-value', _jwt(), 'token.example', 'api-version', 'Authorization')
        leaking = _http_error(503, {'X-Echo': _jwt(), 'Authorization': 'bearer request-token-value'},
                              json.dumps({'value': _jwt(), 'url': self.URL}).encode())
        for name, main in self._each():
            for steps in ((leaking,), (_http_error(403, {'X-Echo': _jwt()}),),
                          (urllib.error.URLError(f'{self.URL} {_jwt()} request-token-value'),)):
                with self.subTest(copy=name, first=type(steps[0]).__name__):
                    self.out, self.err = io.StringIO(), io.StringIO()
                    message = self._call(main, *steps)
                    for secret in secrets:
                        self.assertNotIn(secret, (message or '') + self.err.getvalue() + self.out.getvalue())

    def test_the_old_four_argument_call_still_works(self):
        for name, main in self._each():
            with self.subTest(copy=name):
                self.assertIsNone(main([self.path], self.ENVIRON, self._urlopen({'value': _jwt()}), self.out))
                self.assertEqual(Path(self.path).read_bytes(), _jwt().encode())


if __name__ == '__main__':
    unittest.main()
