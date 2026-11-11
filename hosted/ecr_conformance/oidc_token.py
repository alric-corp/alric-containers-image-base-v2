"""Write a fresh GitHub OIDC token for the KI-10 dispatch workflow.

Usage: python3 -I oidc_token.py <token file>

The mechanism of the KI-21 dispatch workflow and of the KI-11 phase-1 workflow, written here again (this
package imports neither): the token is requested from the job's OIDC endpoint with the audience
``sts.amazonaws.com``, registered as a log mask before anything else can print it, and written without a
trailing newline (botocore sends the whole file) to a NEW file of mode 0600; an existing file or a
symbolic link is refused, never overwritten. A transient failure of the request (HTTP 408, 425, 429, 500,
502, 503 or 504, a network error or a timeout) is retried with a new request, up to 3 requests in all, with
a pause of 2 s and then 6 s (a Retry-After of whole seconds is honoured up to 10 s); any other failure, and
the last transient one, is returned at once (#140; the client of #139). stdout carries only the mask, stderr
one line per retried attempt, and an error names only the exception type and the HTTP status, never the
URL, a header or a token. It imports only the stdlib, so it runs under ``python3 -I``.
"""
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

AUDIENCE = 'sts.amazonaws.com'
ATTEMPTS = 3
PAUSES = (2, 6)
MAX_RETRY_AFTER = 10
RETRYABLE_STATUS = frozenset({408, 425, 429, 500, 502, 503, 504})
_JWT = re.compile(r'[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+')
_SECONDS = re.compile(r'[0-9]{1,6}')


def _name(error):
    if isinstance(error, urllib.error.HTTPError):
        return f'HTTPError {error.code}'
    return type(error).__name__


def _transient(error):
    if isinstance(error, urllib.error.HTTPError):
        return error.code in RETRYABLE_STATUS
    return isinstance(error, (urllib.error.URLError, TimeoutError, ConnectionError))


def _pause(error, attempt):
    headers = getattr(error, 'headers', None)
    value = headers.get('Retry-After') if headers is not None else None
    if isinstance(value, str) and _SECONDS.fullmatch(value.strip()):
        return min(int(value.strip()), MAX_RETRY_AFTER)
    return PAUSES[attempt - 1]


def main(argv, environ, urlopen, stdout, stderr=None, sleep=time.sleep):
    if len(argv) != 1:
        return 'usage: oidc_token.py <token file>'
    stderr = sys.stderr if stderr is None else stderr
    for attempt in range(1, ATTEMPTS + 1):
        try:
            url = environ['ACTIONS_ID_TOKEN_REQUEST_URL'] + '&audience=' + urllib.parse.quote(AUDIENCE, safe='')
            request = urllib.request.Request(
                url, headers={'Authorization': 'bearer ' + environ['ACTIONS_ID_TOKEN_REQUEST_TOKEN']})
            with urlopen(request, timeout=30) as response:
                value = json.load(response).get('value')
            break
        except Exception as error:  # the message could carry the URL or a header
            if not _transient(error) or attempt == ATTEMPTS:
                after = f' after {attempt} attempts' if attempt > 1 else ''
                return f'the OIDC token request failed: {_name(error)}{after}'
            stderr.write(f'OIDC token request attempt {attempt} of {ATTEMPTS} failed: {_name(error)}; retrying\n')
            stderr.flush()
            sleep(_pause(error, attempt))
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
    sys.exit(main(sys.argv[1:], os.environ, urllib.request.urlopen, sys.stdout, sys.stderr, time.sleep))
