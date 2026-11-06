"""Write a fresh GitHub OIDC token for the KI-10 dispatch workflow.

Usage: python3 -I oidc_token.py <token file>

The mechanism of the KI-21 dispatch workflow and of the KI-11 phase-1 workflow, written here again (this
package imports neither): the token is requested from the job's OIDC endpoint with the audience
``sts.amazonaws.com``, registered as a log mask before anything else can print it, and written without a
trailing newline (botocore sends the whole file) to a NEW file of mode 0600; an existing file or a
symbolic link is refused, never overwritten. Nothing else is printed. An error names only the exception
type, never the URL, a header or a token. It imports only the stdlib, so it runs under ``python3 -I``.
"""
import json
import os
import re
import sys
import urllib.parse
import urllib.request

AUDIENCE = 'sts.amazonaws.com'
_JWT = re.compile(r'[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+')


def main(argv, environ, urlopen, stdout):
    """Return None on success, or the error message (the process exits non-zero with it)."""
    if len(argv) != 1:
        return 'usage: oidc_token.py <token file>'
    try:
        url = environ['ACTIONS_ID_TOKEN_REQUEST_URL'] + '&audience=' + urllib.parse.quote(AUDIENCE, safe='')
        request = urllib.request.Request(url, headers={
            'Authorization': 'bearer ' + environ['ACTIONS_ID_TOKEN_REQUEST_TOKEN']})
        with urlopen(request, timeout=30) as response:
            value = json.load(response).get('value')
    except Exception as error:  # noqa: BLE001 - the message could carry the URL or a header
        return f'the OIDC token request failed: {type(error).__name__}'
    if not isinstance(value, str) or _JWT.fullmatch(value) is None:
        return 'the OIDC token response has no usable token'
    stdout.write(f'::add-mask::{value}\n')
    stdout.flush()
    try:
        descriptor = os.open(argv[0], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except OSError as error:  # an existing file is refused, never overwritten
        return f'cannot create the token file: {type(error).__name__}'
    with os.fdopen(descriptor, 'w', encoding='ascii') as handle:
        handle.write(value)
    return None


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:], os.environ, urllib.request.urlopen, sys.stdout))
