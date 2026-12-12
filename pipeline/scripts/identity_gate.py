"""Protected identity gate of the #234 (D60 5): judge a pull request with the code of the BASE, the PR as data.

Run by ``.github/workflows/identity-gate.yml`` (``pull_request_target``, definition from the default branch).
This file, the verifier it calls and the matrix it reads come from the checkout of the BASE; the pull request
is never checked out and nothing that comes from it is executed:

  1. the event is read as data and every identifier in it is validated;
  2. the PR is read again by the API (head SHA, open, base branch, the head contains the base);
  3. the tree of the head is fetched into an EMPTY bare repository, listed with ``git ls-tree`` and read with
     ``git cat-file`` (raw bytes: no filter, no attribute, no ``export-ignore``); a submodule anywhere, and a
     symlink whose first component is a guarded folder, is refused;
  4. only the files the verifier reads are written to a data folder and the verifier of the BASE runs on it
     (absolute interpreter, ``-I -B``, empty working folder, an environment without the token);
  5. the files of the PR are listed to NOTE in the summary which protected paths it touches; the gate does not
     judge the review: the approval of a code owner is imposed by the native review of the branch protection;
  6. the result is written as the existing check ``identity-gate`` and the commit status
     ``identity-gate/verdict`` on the HEAD SHA of the PR. The status is independent of check suites.

The evaluation is IDEMPOTENT: the same head SHA, with the same base, gives the same verdict in any event
(``opened``, ``ready_for_review``, ``reopened``, a re-run). The gate does not look at the checks already on the
SHA, because the one it wrote before is indistinguishable from a forged one. Any error is a failure (fail
closed) written as ``failure`` on the SHA of the event. The API and repository hosts, and the protected branch,
are constants of this file: no environment variable changes where the token goes. Every line printed or written
to the check goes through ``clean``: no raw text of the PR, no runner command, no temporary path.

Standard library only. The only secret is the token of the run, used for the API and, as the environment of that
one process, for one ``git fetch``.
"""
import base64
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request

CHECK_NAME = 'identity-gate'
VERDICT_CONTEXT = 'identity-gate/verdict'
MATRIX = 'pipeline/identity/matriz-identidades-autonomia.json'
VERIFIER = 'pipeline/scripts/identity_policy_check.py'
# Constants, not configuration: nothing in the environment of the job changes where the token goes.
API_URL = 'https://api.github.com'
SERVER_URL = 'https://github.com'
DEFAULT_BRANCH = 'develop'
# What the PR may not change without the review of a code owner (S2 of the design document): the definition of the
# trust (verifier, gate, matrix, workflows, local actions, trust policies, CODEOWNERS, the tests that pin them) and
# what the PRIVILEGED workflows (the ones with an OIDC token) execute or read from the repository: every script of
# pipeline/scripts (they import each other), the pinned requirements, the recipes, the frameworks and the pinned
# releases the build reads, the hosted conformance tests and the consumer smoke they run with the role, the tools
# packages and the reference model the scripts import, the two data documents the cycle reads (the structural
# schedule and the reevaluation requests) and the project root that `python -m build` and `pip install` of the
# checkout execute and read in the job with the token (setup.py, pyproject.toml). Also the policy of the mechanical
# update (pipeline/mechanical-update/): it defines what is merged without a human. Also the two documents of the route
# origins the cycle reads (pipeline/route-origins.json and its evidence) and the architecture tests that the scripts and
# the package name (tests/architecture/: protected because the recompute reaches them, per the coordination). The same list is in
# .github/CODEOWNERS and a contract test equates them and recomputes the privileged part from the workflows (relative
# paths, working directories, the project root and the closure of the imports of the scripts). src/distroless_factory
# and the contract of CL-09 that promote-dev only hashes are NOT protected (it would put almost every PR under a code
# owner): declared limits (design document, section 7).
PROTECTED_PREFIXES = (
    '.github/workflows/', '.github/actions/', 'pipeline/identity/', 'pipeline/requirements/', 'pipeline/scripts/',
    'pipeline/melange/', 'pipeline/frameworks/', 'pipeline/release/', 'pipeline/reports/', 'pipeline/upload-layouts/',
    'pipeline/recipe_generator/', 'pipeline/hom/', 'pipeline/upload-sbom/', 'pipeline/mechanical-update/', 'policies/', 'hosted/', 'tools/smoke/',
    'tools/catalog_support/', 'tools/wolfi_monitor/', 'tests/reference_ecr/', 'tests/architecture/',
    'build_tests/baseline_real/', 'build_tests/test_identity_', 'tests/contracts/test_identity_')
PROTECTED_FILES = ('.github/CODEOWNERS', 'pipeline/reports-version.txt', 'pipeline/cycle-schedule-structural.json',
                   'pipeline/reevaluation.json', 'pipeline/cycle-baselines.json', 'pipeline/route-origins.json',
                   'pipeline/route-origins-evidence.json', 'build_tests/test_cycle_baseline.py', 'build_tests/test_cycle_schedule.py',
                   'build_tests/test_cycle_runner.py', 'pipeline/cycle-finops.json',
                   'tests/contracts/test_node_release_no_rollback.py',
                   'tests/contracts/test_apko_pair_closed_model.py',
                   'tests/contracts/test_npm_faixa_d_f.py',
                   'tests/unit/test_verifier_conformance_entry.py',
                   'tests/contracts/test_verifier_conformance_workflow.py',
                   'pipeline/s3-records-foundation-dev.json', 'pipeline/distroless/runtime.yaml', 'pipeline/distroless/image-base.yaml',
                   'setup.py', 'pyproject.toml',
                   'setup.cfg', 'MANIFEST.in')
# The one exception inside the protected directories: the exact files the mechanical update (D19, #218) rewrites. They
# are DERIVED, not listed here: the expansion per unit of the ``paths`` of pipeline/mechanical-update/D19.json, read from
# the checkout of the base (this script runs from there), so the same file that says what is merged without a human says
# what has no code owner. A contract test equates the two. They are covered by the mechanical contract of #218
# (allowlist, generator, downstream trust binding), not by a code owner. The exception is by PATH, not by author: a
# human PR that changes only these files has no code owner either. Anything the document does not state cleanly gives
# no exception at all (every path stays protected).
MECHANICAL_POLICY = 'pipeline/mechanical-update/D19.json'
# The CEILING of the exception, in code (not in the document it is derived from): a widened D19 must not open it to any file.
# Only a recipe of ONE level of pipeline/melange, ending in .yaml, can be exempt: never a deeper path (so never keys/ or
# certificates/), never a dot file, never the mechanical policy itself. One entry outside the ceiling voids the WHOLE exception.
MECHANICAL_CEILING = re.compile(r'pipeline/melange/[A-Za-z0-9_][A-Za-z0-9_.-]*\.yaml')


def mechanical_exception(document=None):
    """``(paths, reason)``: the files of the mechanical update, each ``paths`` pattern of D19 with ``{major}`` replaced by
    the value of each of its units, and why the exception is EMPTY when it is (``None`` when it is not, or when D19 states
    no path). A missing or malformed document, or ONE path outside ``MECHANICAL_CEILING``, gives ``((), reason)``."""
    try:
        if document is None:
            document = json.loads((Path(__file__).resolve().parents[2] / MECHANICAL_POLICY).read_text(encoding='utf-8'))
        found = []
        for pattern, entry in document['paths'].items():
            for major in entry['units'].values():
                path = pattern.replace('{major}', major)
                if not isinstance(path, str) or not MECHANICAL_CEILING.fullmatch(path) or path.startswith(
                        ('pipeline/melange/keys/', 'pipeline/melange/certificates/', 'pipeline/mechanical-update/')):
                    return (), f'D19 names {clean(path)}, outside the ceiling of the exception (one level of pipeline/melange, .yaml)'
                found.append(path)
        return tuple(sorted(set(found))), None
    except OSError:
        return (), 'D19 is missing or unreadable'
    except ValueError:
        return (), 'D19 is not valid JSON'
    except (KeyError, TypeError, AttributeError):
        return (), 'D19 does not have the expected structure'


def mechanical_paths(document=None):
    return mechanical_exception(document)[0]

# A symlink whose FIRST component is one of these is refused (the verifier reads there, a link would point out of the
# data), and so is a symlink that IS one of these names.
GUARDED_FIRST = ('.github', 'pipeline', 'policies')
MAX_BLOB_BYTES = 1024 * 1024
MAX_READ_FILES = 300
MAX_PR_FILES = 3000
GIT_TIMEOUT = 120
LINE_LIMIT = 300
EVENT_ACTIONS = ('opened', 'reopened', 'synchronize', 'ready_for_review')
_SHA = re.compile(r'[0-9a-f]{40}')
_REPO = re.compile(r'[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}')
_LOGIN = re.compile(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})(?:\[bot\])?')
_REF = re.compile(r'[A-Za-z0-9._/-]{1,200}')
_GIT_ENV = {'GIT_CONFIG_GLOBAL': os.devnull, 'GIT_CONFIG_SYSTEM': os.devnull, 'GIT_CONFIG_NOSYSTEM': '1',
            'GIT_TERMINAL_PROMPT': '0', 'GIT_ATTR_NOSYSTEM': '1', 'LC_ALL': 'C.UTF-8'}


class GateError(Exception):
    """A reason the pull request cannot pass; the text is written to the check, so it carries no secret."""


class NotJudged(GateError):
    """The pull request was closed or merged at the time of judgment, so there is no verdict to publish."""


def clean(text, work_dir=None, limit=LINE_LIMIT):
    """Text of the PR (a file name, a violation, a stderr) made safe to print and to write to the check: no line
    break, no control character, no ``::`` (a runner command), no temporary path of the runner, and a length limit."""
    text = str(text)
    for folder in {str(work_dir), tempfile.gettempdir(), os.path.realpath(tempfile.gettempdir())} - {'None', ''}:
        text = text.replace(folder, '<tmp>')
    text = re.sub(r'[\x00-\x1f\x7f\u2028\u2029\u202a-\u202e\u2066-\u2069]+', ' ', text)
    while '::' in text:
        text = text.replace('::', ': :')
    text = text.replace('`', "'").replace('|', '/')
    return text if len(text) <= limit else text[:limit - 3] + '...'


MECHANICAL_PATHS, MECHANICAL_NOTE = mechanical_exception()     # after ``clean``: the reason is cleaned text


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
        if any(part.lower() == '.git' for part in parts):
            findings.append(f'a .git component in the tree: {path}')
        if mode == '160000' or kind == 'commit':
            findings.append(f'submodule: {path}')
        elif mode == '120000' and parts[0] in GUARDED_FIRST:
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
    return path not in MECHANICAL_PATHS and (path in PROTECTED_FILES or path.startswith(PROTECTED_PREFIXES))


def protected_touched(files):
    """The protected paths a PR changes. ``files`` are the items of the API: renames count both names."""
    touched = set()
    for item in files:
        for name in (item.get('filename'), item.get('previous_filename')):
            if isinstance(name, str) and is_protected(name):
                touched.add(name)
    return sorted(touched)


# ----------------------------------------------------------------------------------------------------------- git

def _git_env(token=None):
    """The environment of a ``git`` child: fixed. The token exists only for the one process that fetches, as
    configuration in ITS environment (never on a command line, never in the other children)."""
    env = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'HOME': tempfile.gettempdir(), **_GIT_ENV}
    if token is not None:
        header = 'AUTHORIZATION: basic ' + base64.b64encode(f'x-access-token:{token}'.encode()).decode()
        env.update({'GIT_CONFIG_COUNT': '1', 'GIT_CONFIG_KEY_0': 'http.extraheader', 'GIT_CONFIG_VALUE_0': header})
    return env


def git(args, cwd, token=None, label=None, data=None):
    """Run git on the data repository with a fixed environment and a time limit."""
    try:
        done = subprocess.run(['git'] + args, cwd=cwd, env=_git_env(token), input=data, capture_output=True,
                              check=False, timeout=GIT_TIMEOUT)
    except subprocess.TimeoutExpired:
        raise GateError(f'git {label or args[0]} timed out') from None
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
    try:
        return git(['cat-file', mode], cwd=repo_dir, data=''.join(f'{sha}\n' for sha in shas).encode(), label='cat-file')
    except GateError:
        raise GateError('git cat-file failed') from None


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
        try:
            done = subprocess.run(
                [python, '-I', '-B', str(Path(base_dir) / VERIFIER), '--repo-root', str(data_dir),
                 '--base-matrix', str(Path(base_dir) / MATRIX)],
                cwd=cwd, env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C.UTF-8'}, capture_output=True, text=True,
                check=False, timeout=GIT_TIMEOUT)
        except subprocess.TimeoutExpired:
            raise GateError('the verifier of the base timed out') from None
    lines = [line[len('VIOLATION '):] for line in done.stdout.splitlines() if line.startswith('VIOLATION ')]
    return done.returncode, lines, done.stderr.strip()[:300]


# ----------------------------------------------------------------------------------------------------------- API

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """The token is sent to the API host and nowhere else: a redirect is an error, not a second request that would carry
    the Authorization header along (urllib copies the headers when it follows one)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect())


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
            with _OPENER.open(request, timeout=30) as answer:
                return json.loads(answer.read().decode('utf-8'))
        except (urllib.error.URLError, ValueError) as error:
            raise GateError(f'API {method} {path.split("?")[0]} failed: {type(error).__name__}') from None

    def pull(self, number):
        return self._call('GET', f'/pulls/{number}')

    def compare(self, base_sha, head_sha):
        return self._call('GET', f'/compare/{base_sha}...{head_sha}')

    def pull_files(self, number):
        return self._pages(f'/pulls/{number}/files', MAX_PR_FILES // 100)

    def create_check(self, head_sha, conclusion, title, summary):
        return self._call('POST', '/check-runs', {'name': CHECK_NAME, 'head_sha': head_sha, 'status': 'completed',
                                                  'conclusion': conclusion, 'output': {'title': title, 'summary': summary}})

    def create_verdict_status(self, head_sha, state, run_id):
        body = {'context': VERDICT_CONTEXT, 'state': state, 'description': 'Protected identity gate verdict'}
        if re.fullmatch(r'[1-9][0-9]{0,19}', run_id):
            body['target_url'] = f'{SERVER_URL}/{self.repo}/actions/runs/{run_id}'
        return self._call('POST', f'/statuses/{head_sha}', body)

    def _pages(self, path, limit):
        items = []
        for page in range(1, limit + 1):
            chunk = self._call('GET', f'{path}?per_page=100&page={page}')
            items += chunk
            if len(chunk) < 100:
                return items
        raise GateError(f'more than {limit * 100} items at {path.rsplit("/", 1)[-1]}')


# --------------------------------------------------------------------------------------------------------- verdict

def verify_current_pull(event, api):
    pull = api.pull(event['number'])
    state = pull.get('state')
    if state == 'closed':
        raise NotJudged('the pull request is not open')
    if state != 'open':
        raise GateError('the pull request state is missing or invalid')
    if pull['head']['sha'] != event['head_sha']:
        raise GateError('the head of the pull request moved after the event')
    if pull['base']['ref'] != event['base_ref'] or event['base_ref'] != DEFAULT_BRANCH:
        raise GateError('the base of the pull request is not the protected branch')


def judge(event, api, run, work_dir):
    """The list of reasons the PR cannot pass (empty means it passes) and the protected paths it touches.

    ``run`` carries the base dir, the python, the data remote and the token. Nothing here reads the reviews or the
    checks already on the SHA: the verdict is a function of the head SHA and of the base."""
    problems = []
    verify_current_pull(event, api)
    # against the CURRENT tip of the protected branch (by name), not the base sha the event carries, which may be old
    behind = api.compare(DEFAULT_BRANCH, event['head_sha']).get('behind_by')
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
    touched = protected_touched(api.pull_files(event['number']))
    verify_current_pull(event, api)
    return problems, touched


def summary_lines(problems, touched, work_dir=None):
    """The summary of the check: only cleaned text, never the raw text of the PR."""
    lines = [f'- {clean(item, work_dir)}' for item in problems[:30]]
    if len(problems) > 30:
        lines.append(f'- and {len(problems) - 30} more')
    if touched is None:
        # an error while judging: the paths were never looked at, so the summary must not say anything about them
        lines.append('The paths of this pull request were not examined.')
    elif touched:
        shown = ', '.join(clean(item, work_dir, 120) for item in touched[:10]) + (', ...' if len(touched) > 10 else '')
        lines.append(f'Protected paths touched: {shown}. The review of a code owner is imposed by the branch protection, '
                     f'not by this check.')
    else:
        lines.append('No protected path touched.')
    if MECHANICAL_NOTE:
        lines.append(f'The mechanical exception is EMPTY, every path is protected: {clean(MECHANICAL_NOTE, work_dir)}.')
    return '\n'.join(lines)


def report(event, api, problems, touched, work_dir=None, *, run_id=''):
    summary = summary_lines(problems, touched, work_dir)
    conclusion = 'failure' if problems else 'success'
    if problems:
        title = f'{CHECK_NAME}: {len(problems)} reason(s) to block'
    else:
        title = f'{CHECK_NAME}: pass' + (' (protected paths touched)' if touched else '')
    # A failure in one endpoint must not prevent reporting the same verdict to the other endpoint.
    try:
        api.create_check(event['head_sha'], conclusion, title, summary)
    finally:
        api.create_verdict_status(event['head_sha'], conclusion, run_id)


def main(environ=None, api=None, remote=None):
    """``api`` and ``remote`` are parameters for the tests; in production neither comes from the environment."""
    environ = os.environ if environ is None else environ
    token = environ.get('GATE_TOKEN', '')
    try:
        payload = json.loads(Path(environ['GITHUB_EVENT_PATH']).read_text(encoding='utf-8'))
        event = parse_event(payload)
    except (KeyError, OSError, ValueError, GateError) as error:
        print(f'gate input error: {clean(error)}', file=sys.stderr)
        return 2
    run = {'base_dir': environ.get('GITHUB_WORKSPACE', ''), 'python': environ.get('GATE_PYTHON', ''), 'token': token,
           'remote': remote or f'{SERVER_URL}/{event["repo"]}.git'}
    work_dir = None
    try:
        api = api or HttpApi(API_URL, event['repo'], token)
        with tempfile.TemporaryDirectory(prefix='gate-') as work:
            work_dir = work
            problems, touched = judge(event, api, run, work)
            problems = [clean(item, work) for item in problems]
    except NotJudged as error:
        # Both reports belong to the SHA. A closed pull request sharing an open pull request's head leaves its verdict intact.
        print(f'{CHECK_NAME}: not judged ({clean(error, work_dir)}); no verdict published')
        return 0
    except GateError as error:
        problems, touched = [clean(error, work_dir)], None
    except Exception as error:  # fail closed: any other error is a failure without its text
        problems, touched = [f'unexpected error: {type(error).__name__}'], None
    try:
        if api is None:
            api = HttpApi(API_URL, event['repo'], token)
        report(event, api, problems, touched, work_dir, run_id=environ.get('GITHUB_RUN_ID', ''))
    except GateError as error:
        print(f'gate could not publish both reports: {clean(error)}', file=sys.stderr)
        return 3
    for item in problems:
        print(f'BLOCK {clean(item, work_dir)}')
    print(f'{CHECK_NAME}: {"block" if problems else "pass"}')
    # The explicit reports on the PR head carry the verdict. The job exit code reports whether publication worked.
    return 0


if __name__ == '__main__':
    sys.exit(main())
