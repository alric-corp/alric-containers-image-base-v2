"""Protected identity gate of the #234 (D60 5): judge a pull request with the code of the BASE, the PR as data.

Run by ``.github/workflows/identity-gate.yml`` (``pull_request_target``, definition from the default branch).
This file, the verifier it calls and the matrix it reads come from the checkout of the BASE; the pull request
is never checked out and nothing that comes from it is executed:

  1. the event is read as data and every identifier in it is validated;
  2. the PR is read again by the API (head SHA, open, base branch, the head contains the base);
  3. the tree of the head is fetched into an EMPTY bare repository, listed with ``git ls-tree`` and read with
     ``git cat-file blob`` (raw bytes: no filter, no attribute, no ``export-ignore``); a submodule anywhere, and
     a symlink under a guarded folder, is refused;
  4. only the files the verifier reads are written to a data folder and the verifier of the BASE runs on it
     (absolute interpreter, ``-I -B``, empty working folder, an environment without the token);
  5. the files of the PR decide whether it touches a protected path (verifier, gate, matrix, workflows, trust
     policies, CODEOWNERS and the tests that pin them); if so a valid approval is required;
  6. a homonymous check on the head SHA is refused;
  7. the result is written as the check ``identity-gate`` on the HEAD SHA of the PR, because a job of
     ``pull_request_target`` is recorded on the commit of the default branch, not on the PR.

Any error is a failure (fail closed) and is written as ``failure`` on the SHA of the event. A valid approval is a
review APPROVED on the exact head SHA, by someone other than the author, whose association is OWNER, MEMBER or
COLLABORATOR, not dismissed, with no later change request. The gate cannot read the members of a code owners team:
that the approver is a code owner is enforced by the native review of the branch protection, not proved here.

Standard library only. No secret other than the token of the run, used for the API and for one ``git fetch``.
"""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request

CHECK_NAME = 'identity-gate'
MATRIX = 'pipeline/identity/matriz-identidades-autonomia.json'
VERIFIER = 'pipeline/scripts/identity_policy_check.py'
# What the PR may not change without a valid approval. The same list is in .github/CODEOWNERS (a contract test
# equates them).
PROTECTED_PREFIXES = ('.github/workflows/', 'pipeline/identity/', 'policies/',
                      'build_tests/test_identity_', 'tests/contracts/test_identity_')
PROTECTED_FILES = ('.github/CODEOWNERS', 'pipeline/scripts/identity_policy_check.py', 'pipeline/scripts/identity_gate.py')
# Folders in which a symlink is refused (the verifier reads there, a link would point out of the data).
GUARDED_PREFIXES = ('.github/', 'pipeline/', 'policies/')
MAX_BLOB_BYTES = 1024 * 1024
MAX_READ_FILES = 300
MAX_PR_FILES = 3000
APPROVER_ASSOCIATIONS = ('OWNER', 'MEMBER', 'COLLABORATOR')
EVENT_ACTIONS = ('opened', 'reopened', 'synchronize', 'ready_for_review')
_SHA = re.compile(r'[0-9a-f]{40}')
_REPO = re.compile(r'[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}')
_LOGIN = re.compile(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})(?:\[bot\])?')
_REF = re.compile(r'[A-Za-z0-9._/-]{1,200}')
_GIT_ENV = {'GIT_CONFIG_GLOBAL': os.devnull, 'GIT_CONFIG_SYSTEM': os.devnull, 'GIT_CONFIG_NOSYSTEM': '1',
            'GIT_TERMINAL_PROMPT': '0', 'GIT_ATTR_NOSYSTEM': '1', 'LC_ALL': 'C.UTF-8'}


class GateError(Exception):
    """A reason the pull request cannot pass; the text is written to the check, so it carries no secret."""


# ---------------------------------------------------------------------------------------------------- the event

def parse_event(payload):
    """The identifiers of the event, validated. The payload is data: nothing in it is run or interpolated."""
    try:
        pull = payload['pull_request']
        number = pull['number']
        event = {'action': payload['action'], 'number': number, 'head_sha': pull['head']['sha'],
                 'base_sha': pull['base']['sha'], 'base_ref': pull['base']['ref'], 'author': pull['user']['login'],
                 'repo': payload['repository']['full_name']}
    except (KeyError, TypeError) as error:
        raise GateError(f'the event has no {error}') from None
    if event['action'] not in EVENT_ACTIONS:
        raise GateError(f'unexpected event action {event["action"]!r}')
    if type(number) is not int or number < 1:
        raise GateError('the pull request number is not a positive integer')
    for key in ('head_sha', 'base_sha'):
        if not isinstance(event[key], str) or not _SHA.fullmatch(event[key]):
            raise GateError(f'{key} is not a full SHA')
    if not isinstance(event['repo'], str) or not _REPO.fullmatch(event['repo']):
        raise GateError('the repository name is not valid')
    if not isinstance(event['author'], str) or not _LOGIN.fullmatch(event['author']):
        raise GateError('the author login is not valid')
    if not isinstance(event['base_ref'], str) or not _REF.fullmatch(event['base_ref']) or '..' in event['base_ref']:
        raise GateError('the base ref is not valid')
    return event


# ------------------------------------------------------------------------------------------------------ the tree

def parse_tree(raw):
    """``git ls-tree -r -z --full-tree`` output -> [(mode, type, sha, path)]."""
    entries = []
    for chunk in raw.split(b'\0'):
        if not chunk:
            continue
        head, tab, path = chunk.partition(b'\t')
        fields = head.split(b' ')
        if not tab or len(fields) != 3:
            raise GateError('the tree listing is not in the expected form')
        try:
            text = path.decode('utf-8')
        except UnicodeDecodeError:
            raise GateError('a path of the tree is not UTF-8') from None
        mode, kind, sha = (field.decode('ascii', 'replace') for field in fields)
        if not re.fullmatch(r'[0-7]{6}', mode) or kind not in ('blob', 'commit') or not _SHA.fullmatch(sha):
            raise GateError('the tree listing has an entry that is not a mode, a type and a SHA')
        entries.append((mode, kind, sha, text))
    return entries


def check_paths(entries):
    """Refusals for the shape of the tree: a path outside the repository, a submodule, a guarded symlink."""
    findings = []
    for mode, kind, _sha, path in entries:
        parts = path.split('/')
        if path.startswith('/') or '' in parts or '.' in parts or '..' in parts or '\0' in path:
            findings.append(f'path outside the repository: {path!r}')
        if mode == '160000' or kind == 'commit':
            findings.append(f'submodule: {path}')
        elif mode == '120000' and path.startswith(GUARDED_PREFIXES):
            findings.append(f'symlink in a guarded folder: {path}')
        elif mode not in ('100644', '100755', '120000'):
            findings.append(f'unexpected mode {mode}: {path}')
    return findings


def read_set(entries):
    """The files the verifier reads: the matrix, the workflows of the top folder and the local actions."""
    chosen = []
    for mode, kind, sha, path in entries:
        if kind != 'blob':
            continue
        name = path.rsplit('/', 1)[-1]
        top_workflow = path.startswith('.github/workflows/') and path.count('/') == 2 and name.lower().endswith(('.yml', '.yaml'))
        action = path.startswith('.github/actions/') and name.lower().endswith(('.yml', '.yaml'))
        if path == MATRIX or top_workflow or action:
            chosen.append((mode, sha, path))
    return chosen


def check_read_set(chosen):
    findings = []
    if MATRIX not in {path for _mode, _sha, path in chosen}:
        findings.append(f'{MATRIX} is not in the pull request')
    if len(chosen) > MAX_READ_FILES:
        findings.append(f'{len(chosen)} files to read, more than {MAX_READ_FILES}')
    for mode, _sha, path in chosen:
        if mode not in ('100644', '100755'):
            findings.append(f'not a regular file: {path}')
    return findings


# ------------------------------------------------------------------------------------------------- protected paths

def is_protected(path):
    return path in PROTECTED_FILES or path.startswith(PROTECTED_PREFIXES)


def protected_touched(files):
    """The protected paths a PR changes. ``files`` are the items of the API: renames count both names."""
    touched = set()
    for item in files:
        for name in (item.get('filename'), item.get('previous_filename')):
            if isinstance(name, str) and is_protected(name):
                touched.add(name)
    return sorted(touched)


def valid_approval(reviews, author, head_sha):
    """True when the latest decisive review of some reviewer is an approval of the exact head, by another person
    of a trusted association, and no reviewer's latest decisive review is a change request."""
    latest = {}
    for review in sorted(reviews, key=lambda item: (item.get('submitted_at') or '', item.get('id') or 0)):
        state, user = review.get('state'), (review.get('user') or {}).get('login')
        if not isinstance(user, str) or state not in ('APPROVED', 'CHANGES_REQUESTED', 'DISMISSED'):
            continue
        latest[user.lower()] = review
    approved = False
    for user, review in latest.items():
        if review['state'] == 'CHANGES_REQUESTED':
            return False
        if (review['state'] == 'APPROVED' and review.get('commit_id') == head_sha and user != author.lower()
                and review.get('author_association') in APPROVER_ASSOCIATIONS):
            approved = True
    return approved


# ----------------------------------------------------------------------------------------------------------- git

def git(args, cwd, token=None, extra_env=None, label=None):
    """Run git on the data repository with a fixed environment; the token only as a header of one command."""
    command = ['git']
    if token is not None:
        import base64
        header = 'AUTHORIZATION: basic ' + base64.b64encode(f'x-access-token:{token}'.encode()).decode()
        command += ['-c', f'http.extraheader={header}']
    env = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'HOME': tempfile.gettempdir(), **_GIT_ENV, **(extra_env or {})}
    done = subprocess.run(command + args, cwd=cwd, env=env, capture_output=True, check=False)
    if done.returncode != 0:
        raise GateError(f'git {label or args[0]} failed')
    return done.stdout


def fetch_head(repo_dir, remote, number, expected_sha, token):
    """Fetch refs/pull/<n>/head into an empty bare repository and check that it is the SHA of the event."""
    git(['init', '-q', '--bare', str(repo_dir)], cwd=tempfile.gettempdir())
    git(['-c', 'transfer.fsckObjects=true', 'fetch', '-q', '--no-tags', '--depth=1', remote,
         f'+refs/pull/{number}/head:refs/gate/head'], cwd=repo_dir, token=token, label='fetch')
    resolved = git(['rev-parse', '--verify', 'refs/gate/head^{commit}'], cwd=repo_dir).decode().strip()
    if resolved != expected_sha:
        raise GateError('the head of the pull request is not the SHA of the event')


def list_tree(repo_dir):
    return parse_tree(git(['ls-tree', '-r', '-z', '--full-tree', 'refs/gate/head'], cwd=repo_dir))


def _cat_file(repo_dir, mode, shas):
    """One ``git cat-file`` process for many objects: ``--batch-check`` (sizes) or ``--batch`` (raw contents)."""
    env = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'HOME': tempfile.gettempdir(), **_GIT_ENV}
    done = subprocess.run(['git', 'cat-file', mode], cwd=repo_dir, env=env, input=''.join(f'{sha}\n' for sha in shas).encode(),
                          capture_output=True, check=False)
    if done.returncode != 0:
        raise GateError('git cat-file failed')
    return done.stdout


def materialize(repo_dir, chosen, destination):
    """Write the files of the read set as raw blobs under ``destination``; refuse a blob that is too large."""
    shas = [sha for _mode, sha, _path in chosen]
    sizes = {}
    for line in _cat_file(repo_dir, '--batch-check', shas).decode('ascii', 'replace').splitlines():
        fields = line.split(' ')
        if len(fields) != 3 or fields[1] != 'blob' or not fields[2].isdigit():
            raise GateError('an object of the read set is not a blob')
        sizes[fields[0]] = int(fields[2])
    for _mode, sha, path in chosen:
        if sizes.get(sha, MAX_BLOB_BYTES + 1) > MAX_BLOB_BYTES:
            raise GateError(f'{path} is larger than {MAX_BLOB_BYTES} bytes')
    stream, at = _cat_file(repo_dir, '--batch', shas), 0
    for _mode, sha, path in chosen:
        end = stream.index(b'\n', at)
        header = stream[at:end].decode('ascii', 'replace').split(' ')
        if len(header) != 3 or header[0] != sha or header[1] != 'blob':
            raise GateError('git cat-file answered with something else than the blob asked')
        size = int(header[2])
        data, at = stream[end + 1:end + 1 + size], end + 1 + size + 1
        target = Path(destination) / path
        if Path(destination).resolve() not in target.resolve().parents:
            raise GateError(f'{path} would be written outside the data folder')
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)


def run_verifier(python, base_dir, data_dir):
    """The verifier of the BASE on the data, in an empty working folder and an environment without the token."""
    if not os.path.isabs(python) or not os.access(python, os.X_OK):
        raise GateError('the interpreter is not an absolute executable path')
    with tempfile.TemporaryDirectory(prefix='gate-cwd-') as cwd:
        done = subprocess.run(
            [python, '-I', '-B', str(Path(base_dir) / VERIFIER), '--repo-root', str(data_dir),
             '--base-matrix', str(Path(base_dir) / MATRIX)],
            cwd=cwd, env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C.UTF-8'}, capture_output=True, text=True, check=False, timeout=120)
    lines = [line[len('VIOLATION '):] for line in done.stdout.splitlines() if line.startswith('VIOLATION ')]
    return done.returncode, lines, done.stderr.strip()[:300]


# ----------------------------------------------------------------------------------------------------------- API

class HttpApi:
    """The GitHub REST API of the repository, with the token of the run. ``base`` must be https."""

    def __init__(self, base, repo, token):
        if not base.startswith('https://'):
            raise GateError('the API url is not https')
        self.base, self.repo, self.token = base.rstrip('/'), repo, token

    def _call(self, method, path, body=None):
        request = urllib.request.Request(f'{self.base}/repos/{self.repo}{path}', method=method,
                                         data=None if body is None else json.dumps(body).encode(),
                                         headers={'Authorization': f'Bearer {self.token}', 'Accept': 'application/vnd.github+json',
                                                  'X-GitHub-Api-Version': '2022-11-28', 'Content-Type': 'application/json'})
        try:
            with urllib.request.urlopen(request, timeout=30) as answer:
                return json.loads(answer.read().decode('utf-8'))
        except (urllib.error.URLError, ValueError) as error:
            raise GateError(f'API {method} {path.split("?")[0]} failed: {type(error).__name__}') from None

    def pull(self, number):
        return self._call('GET', f'/pulls/{number}')

    def compare(self, base_sha, head_sha):
        return self._call('GET', f'/compare/{base_sha}...{head_sha}')

    def pull_files(self, number):
        return self._pages(f'/pulls/{number}/files', MAX_PR_FILES // 100)

    def reviews(self, number):
        return self._pages(f'/pulls/{number}/reviews', 10)

    def check_runs(self, sha):
        answer = self._call('GET', f'/commits/{sha}/check-runs?check_name={urllib.parse.quote(CHECK_NAME)}&per_page=100')
        return answer.get('check_runs', [])

    def create_check(self, head_sha, conclusion, title, summary):
        return self._call('POST', '/check-runs', {'name': CHECK_NAME, 'head_sha': head_sha, 'status': 'completed',
                                                  'conclusion': conclusion, 'output': {'title': title, 'summary': summary}})

    def _pages(self, path, limit):
        items = []
        for page in range(1, limit + 1):
            chunk = self._call('GET', f'{path}?per_page=100&page={page}')
            items += chunk
            if len(chunk) < 100:
                return items
        raise GateError(f'more than {limit * 100} items at {path.rsplit("/", 1)[-1]}')


# --------------------------------------------------------------------------------------------------------- verdict

def judge(event, api, run, work_dir):
    """The list of reasons the PR cannot pass (empty means it passes). ``run`` carries the base dir, the python,
    the data remote and the token."""
    problems = []
    pull = api.pull(event['number'])
    if pull['head']['sha'] != event['head_sha']:
        raise GateError('the head of the pull request moved after the event')
    if pull.get('state') != 'open':
        raise GateError('the pull request is not open')
    if pull['base']['ref'] != event['base_ref'] or event['base_ref'] != run['default_branch']:
        raise GateError('the base of the pull request is not the protected branch')
    behind = api.compare(event['base_sha'], event['head_sha']).get('behind_by')
    if behind != 0:
        problems.append(f'the head does not contain the base (behind_by {behind}): update the branch')
    repo_dir, data_dir = Path(work_dir) / 'pr.git', Path(work_dir) / 'data'
    fetch_head(repo_dir, run['remote'], event['number'], event['head_sha'], run['token'])
    entries = list_tree(repo_dir)
    problems += check_paths(entries)
    chosen = read_set(entries)
    problems += check_read_set(chosen)
    if not problems:
        materialize(repo_dir, chosen, data_dir)
        code, lines, stderr = run_verifier(run['python'], run['base_dir'], data_dir)
        if code == 0:
            pass
        elif code == 1:
            problems += [f'verifier: {line}' for line in lines[:20]] or ['verifier: violations']
        else:
            problems.append(f'verifier input error: {stderr or code}')
    files = api.pull_files(event['number'])
    touched = protected_touched(files)
    if touched and not valid_approval(api.reviews(event['number']), event['author'], event['head_sha']):
        problems.append('protected path changed without a valid approval of the head (' + ', '.join(touched[:10])
                        + (', ...' if len(touched) > 10 else '') + ')')
    if api.check_runs(event['head_sha']):
        problems.append(f'a check named {CHECK_NAME} already exists on the head: homonymous check')
    if api.pull(event['number'])['head']['sha'] != event['head_sha']:
        raise GateError('the head of the pull request moved while the gate ran')
    return problems, touched


def report(event, api, problems, touched):
    if problems:
        title = f'{CHECK_NAME}: {len(problems)} reason(s) to block'
        summary = '\n'.join(f'- {item}' for item in problems[:30])
        return api.create_check(event['head_sha'], 'failure', title, summary)
    note = 'protected paths changed with a valid approval' if touched else 'no protected path changed'
    return api.create_check(event['head_sha'], 'success', f'{CHECK_NAME}: pass', note)


def main(environ=None, api=None):
    environ = os.environ if environ is None else environ
    token = environ.get('GATE_TOKEN', '')
    try:
        payload = json.loads(Path(environ['GITHUB_EVENT_PATH']).read_text(encoding='utf-8'))
        event = parse_event(payload)
    except (KeyError, OSError, ValueError, GateError) as error:
        print(f'gate input error: {error}', file=sys.stderr)
        return 2
    api = api or HttpApi(environ.get('GITHUB_API_URL', 'https://api.github.com'), event['repo'], token)
    run = {'base_dir': environ.get('GITHUB_WORKSPACE', ''), 'python': environ.get('GATE_PYTHON', ''), 'token': token,
           'default_branch': environ.get('GITHUB_REF_NAME', ''),
           'remote': environ.get('GATE_REMOTE') or f'{environ.get("GITHUB_SERVER_URL", "https://github.com")}/{event["repo"]}.git'}
    try:
        with tempfile.TemporaryDirectory(prefix='gate-') as work:
            problems, touched = judge(event, api, run, work)
    except GateError as error:
        problems, touched = [str(error)], []
    except Exception as error:  # fail closed: any other error is a failure without its text
        problems, touched = [f'unexpected error: {type(error).__name__}'], []
    try:
        report(event, api, problems, touched)
    except GateError as error:
        print(f'gate could not write the check: {error}', file=sys.stderr)
        return 3
    for item in problems:
        print(f'BLOCK {item}')
    print(f'{CHECK_NAME}: {"block" if problems else "pass"}')
    # The verdict is the check written on the head SHA, not the exit of this job: a job of pull_request_target is
    # recorded on the commit of the default branch, where a red job would only be noise.
    return 0


if __name__ == '__main__':
    sys.exit(main())
