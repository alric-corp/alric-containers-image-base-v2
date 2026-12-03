"""Verify the independent HOM D57 read-back recorded on GitHub issue 41, from a trusted base."""
import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import urllib.error
import urllib.request


REPO = 'alric-corp/alric-containers-image-base-v2'
API = 'https://api.github.com/repos/' + REPO
ISSUE = 'https://github.com/' + REPO + '/issues/41'
PIN = 'pipeline/identity/d57-readback.json'
SCRIPT = 'pipeline/scripts/identity_d57_receipt.py'
ROOT = Path(__file__).resolve().parents[2]
MAX_RESPONSE = 128 * 1024
READS = ('GetRole', 'ListRolePolicies', 'GetRolePolicy', 'ListAttachedRolePolicies')
PROJECTION = ('applied_plan_sha256', 'role_sha256', 'policy_sha256', 'trust_sha256', 'read_session_sha256')
AUTH_FIELDS = {*PROJECTION, 'issue_comment', 'author_id', 'body_sha256', 'apply_session_sha256',
               'applied_at', 'window_end', 'hash_representation'}
BODY_FIELDS = {*PROJECTION, 'schema', 'environment', 'source', 'started_at', 'ended_at',
               'hash_representation', 'reads', 'inline_count', 'managed_count'}


class Hold(ValueError):
    """Safe reason code; never include free text from credentials, the API or the receipt."""


def require(condition, code):
    if not condition:
        raise Hold(code)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'DUPLICATE_JSON_KEY')
        result[key] = value
    return result


def parse(text):
    try:
        return json.loads(text, object_pairs_hook=unique_object)
    except Hold:
        raise
    except (ValueError, RecursionError):
        raise Hold('UNREADABLE_JSON') from None


def utc(value):
    require(isinstance(value, str) and re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z', value),
            'INVALID_UTC')
    try:
        return datetime.strptime(value, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)
    except ValueError:
        raise Hold('INVALID_UTC') from None


def check_authorization(config):
    require(isinstance(config, dict) and set(config) == {'authorization'}, 'INVALID_BASE_AUTHORIZATION')
    pin = config['authorization']
    require(pin is not None, 'NO_D57_AUTHORIZATION')
    require(isinstance(pin, dict) and set(pin) == AUTH_FIELDS, 'INVALID_BASE_AUTHORIZATION')
    require(type(pin['issue_comment']) is int and pin['issue_comment'] >= 1_000_000
            and type(pin['author_id']) is int and pin['author_id'] > 0, 'INVALID_GITHUB_ID')
    for name in (*PROJECTION, 'body_sha256', 'apply_session_sha256'):
        require(isinstance(pin[name], str) and re.fullmatch('[0-9a-f]{64}', pin[name]), 'INVALID_PIN_DIGEST')
    require(pin['hash_representation'] == 'cl10-4.10-v2', 'HASH_REPRESENTATION')
    require(pin['apply_session_sha256'] != pin['read_session_sha256'], 'SAME_SSO_SESSION')
    require(utc(pin['applied_at']) + timedelta(minutes=15) <= utc(pin['window_end']), 'INVALID_AUTHORIZED_WINDOW')
    return pin


def verify(pin, comment, now):
    cid = pin['issue_comment']
    url = ISSUE + '#issuecomment-' + str(cid)
    require(isinstance(comment, dict) and type(comment.get('id')) is int and comment['id'] == cid
            and comment.get('url') == API + '/issues/comments/' + str(cid)
            and comment.get('html_url') == url and comment.get('issue_url') == API + '/issues/41',
            'COMMENT_ORIGIN')
    author = comment.get('user')
    require(isinstance(author, dict) and type(author.get('id')) is int and author['id'] == pin['author_id']
            and author.get('type') == 'User' and 'performed_via_github_app' in comment
            and comment['performed_via_github_app'] is None,
            'COMMENT_AUTHOR')
    posted = utc(comment.get('created_at'))
    require(posted == utc(comment.get('updated_at')) and posted <= now, 'COMMENT_PUBLICATION_TIME')
    body = comment.get('body')
    require(isinstance(body, str), 'RECEIPT_BODY')
    try:
        digest = hashlib.sha256(body.encode('utf-8')).hexdigest()
    except UnicodeEncodeError:
        raise Hold('RECEIPT_ENCODING') from None
    require(digest == pin['body_sha256'], 'COMMENT_BODY_DIGEST')
    receipt = parse(body)
    require(isinstance(receipt, dict) and set(receipt) == BODY_FIELDS, 'RECEIPT_FIELDS')
    require(receipt['schema'] == 'factory-d57-readback-v1' and receipt['source'] == 'IAM_IDENTITY_CENTER'
            and receipt['environment'] == 'HOM', 'RECEIPT_PROVENANCE')
    require(receipt['hash_representation'] == pin['hash_representation'], 'HASH_REPRESENTATION')
    require(all(receipt[k] == pin[k] for k in PROJECTION), 'INDEPENDENT_PROJECTION_MISMATCH')
    began, ended = utc(receipt['started_at']), utc(receipt['ended_at'])
    require(began - utc(pin['applied_at']) >= timedelta(minutes=15)
            and began <= ended <= min(posted, utc(pin['window_end'])), 'READBACK_WINDOW')
    require(receipt['reads'] == dict.fromkeys(READS, 'PASS'), 'INCOMPLETE_READBACK')
    require(type(receipt['inline_count']) is int and receipt['inline_count'] == 1
            and type(receipt['managed_count']) is int and receipt['managed_count'] == 0, 'ROLE_POLICY_COUNTS')
    return {'issue_url': url, 'body_sha256': digest, 'ended_at': receipt['ended_at'],
            'read_back': {'issue_comment': cid, 'policy_sha256': pin['policy_sha256'], 'trust_sha256': pin['trust_sha256']}}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def github_comment(comment_id):
    token = os.environ.get('GITHUB_TOKEN')
    require(token, 'READ_TOKEN_REQUIRED')
    request = urllib.request.Request(API + '/issues/comments/' + str(comment_id), method='GET',
                                     headers={'Authorization': 'Bearer ' + token, 'Accept': 'application/vnd.github+json',
                                              'X-GitHub-Api-Version': '2022-11-28'})
    try:
        with urllib.request.build_opener(NoRedirect()).open(request, timeout=30) as response:
            require(response.status == 200 and response.url == request.full_url, 'COMMENT_UNAVAILABLE')
            raw = response.read(MAX_RESPONSE + 1)
    except Hold:
        raise
    except (OSError, ValueError, http.client.HTTPException):
        raise Hold('COMMENT_UNAVAILABLE') from None
    require(len(raw) <= MAX_RESPONSE, 'RESPONSE_TOO_LARGE')
    try:
        return parse(raw.decode('utf-8'))
    except UnicodeError:
        raise Hold('UNREADABLE_JSON') from None


def base_config(sha):
    require(isinstance(sha, str) and re.fullmatch('[0-9a-f]{40}', sha), 'INVALID_TRUSTED_BASE')

    def git(*args):
        # Resolve committed blobs only. Ignore inherited git-directory and replace-object overrides.
        env = {'PATH': os.environ['PATH'], 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': os.devnull,
               'GIT_NO_REPLACE_OBJECTS': '1'}
        return subprocess.check_output(['git', '-C', str(ROOT), *args], env=env, stderr=subprocess.DEVNULL)

    require(git('rev-parse', 'HEAD').decode().strip() == sha, 'BASE_CHECKOUT_MISMATCH')
    require(git('rev-parse', 'refs/remotes/origin/develop').decode().strip() == sha, 'DEVELOP_REF_MISMATCH')
    require(git('show', sha + ':' + SCRIPT) == Path(__file__).read_bytes(), 'BASE_READER_MISMATCH')
    return parse(git('show', sha + ':' + PIN).decode('utf-8'))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--base-sha', required=True, help='reviewed and integrated develop commit verified by the caller')
    args = parser.parse_args(argv)
    try:
        pin = check_authorization(base_config(args.base_sha))
        comment = github_comment(pin['issue_comment'])
        link = verify(pin, comment, datetime.now(timezone.utc))
    except Hold as err:
        print(json.dumps({'result': 'HOLD', 'reason': str(err)}))
        return 1
    except (OSError, subprocess.SubprocessError, UnicodeError, OverflowError):
        print(json.dumps({'result': 'HOLD', 'reason': 'INPUT_UNAVAILABLE'}))
        return 1
    print(json.dumps({'result': 'PASS', 'base_sha': args.base_sha, **link}, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
