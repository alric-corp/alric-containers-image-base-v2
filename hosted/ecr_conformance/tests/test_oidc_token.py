"""The OIDC token helper of the workflow, with a fake token endpoint (no network)."""
import io
import json
import os
import stat
import tempfile
import unittest

from hosted.ecr_conformance import oidc_token

TOKEN = 'eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJyZXBvIn0.c2lnbmF0dXJl'
ENVIRON = {'ACTIONS_ID_TOKEN_REQUEST_URL': 'https://token.invalid/request?x=1',
           'ACTIONS_ID_TOKEN_REQUEST_TOKEN': 'request-secret'}


class Endpoint:
    def __init__(self, answer=None, error=None):
        self.answer, self.error, self.requests = answer, error, []

    def __call__(self, request, timeout):
        self.requests.append((request.full_url, request.headers, timeout))
        if self.error:
            raise self.error
        return io.BytesIO(json.dumps(self.answer).encode())


class OidcTokenTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.mkdtemp(prefix='ki10-oidc-')
        self.addCleanup(lambda: __import__('shutil').rmtree(self.directory, ignore_errors=True))
        self.path = os.path.join(self.directory, 'oidc-token')

    def test_the_token_is_masked_first_and_written_to_a_new_private_file(self):
        endpoint, out = Endpoint({'value': TOKEN}), io.StringIO()
        self.assertIsNone(oidc_token.main([self.path], ENVIRON, endpoint, out))
        self.assertEqual(out.getvalue(), f'::add-mask::{TOKEN}\n')
        with open(self.path, encoding='ascii') as handle:
            self.assertEqual(handle.read(), TOKEN)
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)
        url, headers, timeout = endpoint.requests[0]
        self.assertTrue(url.endswith('&audience=sts.amazonaws.com'))
        self.assertEqual(headers['Authorization'], 'bearer request-secret')
        self.assertEqual(timeout, 30)

    def test_an_existing_file_or_a_link_is_never_overwritten(self):
        with open(self.path, 'w') as handle:
            handle.write('old')
        self.assertIn('cannot create', oidc_token.main([self.path], ENVIRON, Endpoint({'value': TOKEN}), io.StringIO()))
        with open(self.path) as handle:
            self.assertEqual(handle.read(), 'old')
        link = os.path.join(self.directory, 'link')
        os.symlink(os.path.join(self.directory, 'elsewhere'), link)
        self.assertIn('cannot create', oidc_token.main([link], ENVIRON, Endpoint({'value': TOKEN}), io.StringIO()))
        self.assertFalse(os.path.exists(os.path.join(self.directory, 'elsewhere')))

    def test_errors_name_only_the_type(self):
        out = io.StringIO()
        message = oidc_token.main([self.path], ENVIRON, Endpoint(error=OSError('https://token.invalid request-secret')),
                                  out)
        self.assertEqual(message, 'the OIDC token request failed: OSError')
        self.assertEqual(out.getvalue(), '')
        self.assertIn('failed: KeyError', oidc_token.main([self.path], {}, Endpoint({'value': TOKEN}), out))
        for answer in ({'value': 'not a token'}, {}, {'value': 7}):
            with self.subTest(answer=answer):
                self.assertEqual(oidc_token.main([self.path], ENVIRON, Endpoint(answer), out),
                                 'the OIDC token response has no usable token')
        self.assertFalse(os.path.exists(self.path))
        self.assertEqual(oidc_token.main([], ENVIRON, Endpoint(), out), 'usage: oidc_token.py <token file>')


if __name__ == '__main__':
    unittest.main()
