#!/usr/bin/env python3
"""GitHub Actions adapter of the automatic cycle (#179, slice OP 3): it translates, it never decides.

The adapter takes steps a plan has already resolved and prepares the `workflow_dispatch` request
of each one for the workflows that exist in `.github/workflows/`. It does not choose units, does
not resolve inputs, does not read the catalog or a policy, and does not import the cycle core or
the plan resolver: the only format it consumes is declared below, in one place.

Dry-run is the default: the command line prepares and reports, offline, unless one option asks
for more. Importing the module has no effect. Every read and every dispatch goes through an
object (`Reader`, `Transport`); the real ones (`HttpReader`, `HttpTransport`) use the standard
library, as the other HTTP client of this repository does, and are built only by the options
that name them: `--read` and `--run` read with GET only, and `--reconcile` reads again an
earlier attempt. The command line never dispatches: `--execute` is refused, because nothing
the adapter can read is a verifiable authorization (see Authorization). The credential is the
token of the environment (`GITHUB_TOKEN`, or `GH_TOKEN`), read when a request is about to
leave; it is never taken from a step, an argument or a file, and never written anywhere.

What each part guarantees, by which mechanism, and what it does not cover:

- Workflow conformance. Each step names a workflow file that is read from disk: it must exist,
  have the `workflow_dispatch` trigger, have no `schedule` trigger and declare every input sent.
  Mechanism: a minimal reader of the YAML shapes these files use; a shape it does not recognise
  is refused, never guessed. Not covered: it is not a YAML parser, and it reads the files of the
  local checkout, which is the dispatched commit only when the caller says so.
- Identity and permissions. The request body carries `ref` and `inputs` and nothing else. A step
  that brings `permissions`, `environment`, an OIDC role, `concurrency` or a secret is refused;
  what the workflow file declares is echoed read-only under `workflow_declares`.
- Input shapes. The shape guards of each workflow are mirrored here so a request the workflow
  would refuse is not prepared. The workflow stays the authority: the mirror only refuses earlier.
- Correlation. No workflow of the chain has a correlation input, and none is invented. A dispatch
  is correlated by the run id of the dispatch response, read back, and otherwise by the run title
  the workflow's `run-name` renders from the inputs. Inputs that are not in the title are named.
- Dispatch answers. The request is sent with REST version 2022-11-28 and `return_run_details`,
  the form in which that version answers 200 with the run id; without it the answer is 204 and
  names no run. A 200 with a run id is read back before it is trusted; a 204, a 5xx, a timeout
  or no answer are reconciled by listing; a 4xx is a rejection. Exactly-once is not promised.
- Dispatch without an answer. A timeout does not prove that nothing started. The adapter
  reconciles by listing and never dispatches twice; an ambiguous result blocks repetition. The
  attempt is recorded in a journal before it is sent, and a key with a recorded attempt is
  never sent again by the adapter. Not covered: the journal is a local directory, so it does
  not see an attempt made from another machine; one operator per destination is the rule.
- Which run is the run of a dispatch. Never the title alone: the workflow path, the branch, the
  commit, the event, the title, the time of creation against the window of the call, the
  triggering actor when the credential can name itself, and the run ids that existed before.
  More than one candidate, or none, is ambiguity, never a licence to send again.
- Authorization. The adapter builds no authorization and takes none from what it reads. The
  library asks the authorizer of its caller twice, the second time immediately before the
  dispatch, and that caller answers for the real decision. The command line has no such
  caller, so autonomous execution is closed: the operator who is trusted today dispatches the
  prepared request under the real authorization. A record of an Owner decision can be read
  (`--read --decision`) to say whether it binds a key: an unedited OWNER_DECISION comment of
  the repository whose decision does not refuse and whose field `dispatch_autorizado` is the
  exact key. That reading is never an authorization: the accounts of the project are shared
  with agents, so a record shows that it exists, not that a person decided.
- One operator per destination. The journal is the memory of one operator and never the
  exclusion between two: two journals would let two operators through. What stands between
  operators is read from the service, the runs that exist and the group of the destination,
  before the dispatch and again after it, and a reading is not a lock. This is one more reason
  the command line does not execute.
- Exclusion by destination. Every workflow that writes to a destination shares one concurrency
  group with `queue: single` semantics: at most one pending run, and a newer one cancels it. The
  adapter dispatches only when no run of the group is active, and refuses to run while its own
  caller holds that group. Not covered: the check is not a lock; a dispatch from elsewhere can
  arrive between the check and the dispatch, and the read-back is what detects it.
- A reader of the chain outside that group. The consumer smoke writes nothing to the
  destination: it declares one group of its own, at the top of the file, with `queue: max`
  (pending runs are kept, not replaced), and no job of it is in the group of the destination
  (READER_GROUPS). The adapter takes it only in that exact form, and applies the same rule to
  it inside its own group: one dispatch at a time, and only when no run of that group is
  active, so nothing depends on how many pending runs the service keeps. A writer of the
  destination that is running does not hold a consumer smoke, and the reverse.
- The consumer smoke and the approval. One consumer smoke run is of one unit and one release;
  the approval by policy names the release, its units and one consumer smoke run for each unit
  (`smoke_runs`). The adapter checks the form of those inputs and the rules across them: the
  units are the ones of the step, there is exactly one run for each unit, no run is named for
  two units, and no run is the build run of the release. Not covered: that a named run is a
  consumer smoke of that unit and release, that it passed, and which of two runs of one unit
  is the right one. The approval workflow reads each run by itself and decides.
- Queries. Run, attempt, jobs, conclusion and artifacts are read with exact identity: the run id,
  the attempt, the repository, the workflow path and the commit are compared, and a mixture of
  origins is refused. An unreadable answer is UNKNOWN, never failure and never success.

The adapter approves nothing by itself: the approval is a workflow of the chain like the
others (`approve-policy-dev.yml`, owner decisions D20 and D51), whose gates decide inside its
own run, and the adapter only prepares its dispatch. The workflow of the human approver is not
a workflow of the chain and is refused as any other file outside it. The adapter never runs a
repair or a resume, never cancels a run and never enables a recurring trigger. It has one write
to GitHub: the dispatch of a prepared step.
"""
import argparse
import calendar
import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Protocol
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener

SCHEMA = 1
REPOSITORY = 'alric-corp/alric-containers-image-base-v2'
WORKFLOWS_DIRECTORY = '.github/workflows'
ADMITTED_REF = 'develop'
ADMITTED_DESTINATION = 'DEV'
REFUSED_DESTINATIONS = ('stable', 'hom', 'prod', 'production', 'recovery')
DESTINATION_GROUP = 'factory-v2-destination-{destination}'
BUILD_WORKFLOW = 'build-scan-publish-dev.yml'

# The format this adapter consumes, declared once. A document is one preparation:
#   {"schema": 1, "repository": "<owner>/<name>", "source_sha": "<40 hex>", "steps": [<step>...]}
# and a step is exactly:
#   {"units": ["<unit id>", ...], "workflow": "<file>.yml", "ref": "develop",
#    "source_sha": "<40 hex>", "destination": "DEV", "inputs": {"<name>": "<value>" | bool}}
# `source_sha` is the build origin of the plan. The commit a consumer workflow runs at is the
# `sha` input of that workflow, a different role: only the build workflow builds what it checks
# out, so only there the two must be equal.
DOCUMENT_KEYS = ('repository', 'schema', 'source_sha', 'steps')
STEP_KEYS = ('destination', 'inputs', 'ref', 'source_sha', 'units', 'workflow')
FORBIDDEN_PROPERTIES = ('concurrency', 'env', 'environment', 'id-token', 'oidc', 'permissions',
                        'role', 'role-arn', 'role-to-assume', 'secret', 'secrets', 'token')

# The workflows of the chain, in the order of the chain, with the stages one run of each covers.
# Build, scan and publication are jobs and steps of one run, never three dispatches.
CHAIN = (
    (BUILD_WORKFLOW, ('build', 'scan', 'publish')),
    ('sign-dev.yml', ('sign',)),
    ('release-register-dev.yml', ('register',)),
    ('consumer-smoke-dev.yml', ('consumer_smoke',)),
    ('approve-policy-dev.yml', ('approve',)),
    ('promote-dev.yml', ('promote',)),
    ('independent-read-dev.yml', ('independent_read',)),
)
# A workflow of the chain that writes nothing to the destination: the one group it declares, at
# the top of the file, and its `queue`. Every other workflow of the chain is a writer, with one
# job in the group of the destination.
READER_GROUPS = {'consumer-smoke-dev.yml': ('factory-v2-consumer-smoke-{destination}', 'max')}

NAME = r'[a-z0-9][a-z0-9-]{0,62}'
SHA = r'[0-9a-f]{40}'
SHA256 = r'[0-9a-f]{64}'
WINDOW = r'[a-z0-9][a-z0-9-]{2,62}'
SHORT = r'r[1-9][0-9]*-a[1-9][0-9]*'
NUMBER = r'[1-9][0-9]*'
PAIR = NAME + r'=sha256:[0-9a-f]{64}'
SMOKE_RUN = NAME + r'=' + SHORT
REFERENCE = r'[!-~]{1,512}'
RELEASE = SHORT + r'|[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+@' + SHORT

# Shape guards mirrored from the "Check the dispatch inputs" step of each workflow.
INPUT_SHAPES = {
    BUILD_WORKFLOW: {'sha': SHA, 'window': WINDOW, 'unit': NAME, 'units': NAME + r'( +' + NAME + r')+'},
    'sign-dev.yml': {'sha': SHA, 'unit': NAME, 'units': NAME + r'( +' + NAME + r')+',
                     'digests': PAIR + r'( +' + PAIR + r')*', 'build_run': NUMBER},
    'release-register-dev.yml': {
        'sha': SHA, 'release': SHORT, 'unit': NAME, 'units': NAME + r'( +' + NAME + r')+',
        'source_run': NUMBER, 'source_attempt': NUMBER, 'build_evidence': REFERENCE,
        'scan_evidence': REFERENCE, 'signature': REFERENCE,
        'signatures': NAME + r'=[!-~]+( +' + NAME + r'=[!-~]+)+'},
    'consumer-smoke-dev.yml': {'sha': SHA, 'window': WINDOW, 'config_sha256': SHA256, 'release': SHORT,
                               'unit': NAME},
    'approve-policy-dev.yml': {'sha': SHA, 'release': SHORT, 'units': NAME + r'( ' + NAME + r')*',
                               'smoke_runs': SMOKE_RUN + r'( ' + SMOKE_RUN + r')*', 'window': WINDOW,
                               'config_sha256': SHA256},
    'promote-dev.yml': {'sha': SHA, 'release': RELEASE, 'window': WINDOW, 'config_sha256': SHA256},
    'independent-read-dev.yml': {
        'sha': SHA, 'window': WINDOW, 'config_sha256': SHA256, 'release': SHORT, 'source_sha': SHA,
        'units': r'[a-z0-9][a-z0-9 -]*', 'operation': r'op-promote-' + SHORT, 'operation_sha': SHA},
}

MAX_INPUTS = 25            # documented limit of top-level inputs of a dispatch
MAX_INPUT_PAYLOAD = 65535  # documented limit of the inputs payload, in characters
MAX_PAGES = 50
PAGE_SIZE = 100

# The real client: the standard library, in the form of the other HTTP client of this
# repository (one request, no redirect, no retry). REST version 2022-11-28 is the one that
# client sends; `return_run_details` belongs to it (version 2026-03-10 has no such parameter
# and always answers 200). The token comes from the environment, as in the workflows.
API_HOST = 'github.com'
API = f'https://api.{API_HOST}'
API_VERSION = '2022-11-28'
ACCEPT = 'application/vnd.github+json'
USER_AGENT = 'factory-cycle-actions-adapter'
CREDENTIAL_VARIABLES = ('GITHUB_TOKEN', 'GH_TOKEN')
MAX_BODY = 4_000_000       # bytes of one answer; a larger one is not read
CLIENT_TIMEOUT = 60        # seconds one call of the client may take
CLOCK_SKEW = 300           # seconds the local clock may differ from the one that dates a run
DISPATCH_PATH = (r'/repos/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+'
                 r'/actions/workflows/[a-z0-9][a-z0-9-]*\.yml/dispatches')
DECISION_MARKER = r'<!-- factory-distroless:v1 msg=OWNER_DECISION task=[A-Za-z0-9._-]+ sha=[0-9a-f]{40} -->'
DECISION_AUTHORS = ('MEMBER', 'OWNER')
# The record of a decision, in the grammar the handoff parser of this repository reads: the
# header on the second line, then the block of `- name: value` fields. The decision must be
# one of the protocol that does not refuse, and one field must say, by its name, that the
# dispatch is authorized, with the key as its whole value. Prose is never read as assent.
DECISION_HEADER = '## HANDOFF — OWNER_DECISION'
DECISION_FIELD = 'dispatch_autorizado'
DECISIONS = ('aceite', 'rejeicao', 'mudanca_de_escopo', 'excecao_contratual', 'publicacao',
             'operacao_aws', 'cutover', 'confirmacao_de_parecer')
DECISIONS_THAT_REFUSE = ('rejeicao',)
ACTIVE_STATUSES = ('in_progress', 'pending', 'queued', 'requested', 'waiting')

NOT_VERIFIED = (
    'the authorization of any dispatch: this report authorizes nothing',
    'the catalog: unit ids and member names are checked by the installed CLI inside each workflow',
    'that ref still points at the sha input when a dispatch is sent',
    'that the workflow files read are the ones of the dispatched commit',
    'the state of the destination and of earlier runs: no network read is made in dry-run',
    'would_send is the request of REST version 2022-11-28; no answer to it is presumed',
    'boolean inputs are sent as the strings true and false, the form of the manual dispatches',
    'that a consumer smoke run an approval names is of that unit and release and passed: the approval workflow reads each run',
)


class ShapeError(Exception):
    """A workflow file uses a shape the minimal reader does not recognise."""


class DispatchRefused(Exception):
    """The transport was asked to dispatch and does not dispatch."""


class ClientError(Exception):
    """There is no credential, or no answer of the REST version that was asked for was read."""


class Reader(Protocol):
    """Read-only access to the GitHub REST API: one GET, the status and the decoded body."""

    def get(self, path: str, query: dict) -> tuple: ...


class Transport(Protocol):
    """How a prepared request leaves the adapter. `prepare` has no effect; `dispatch` has."""

    def prepare(self, request: dict) -> dict: ...

    def dispatch(self, request: dict) -> dict: ...


class Journal(Protocol):
    """Where an attempt is recorded before it is sent. `begin` is exclusive: False when one exists."""

    def begin(self, key: str, record: dict) -> bool: ...

    def finish(self, key: str, result: dict) -> None: ...

    def read(self, key: str) -> tuple: ...


def wire(request):
    """A prepared request as the real transport sends it: the same bytes for the same request.

    The headers shown are the ones that say what is asked; the credential, the agent and the
    content type go in headers of their own and are never part of a report.
    """
    return {'method': request['method'], 'path': request['path'],
            'headers': {'Accept': ACCEPT, 'X-GitHub-Api-Version': API_VERSION},
            'body': dict(json.loads(json.dumps(request['body'])), return_run_details=True)}


class DryRunTransport:
    """The default transport: it says what it would send and never sends it."""

    def prepare(self, request):
        return wire(request)

    def dispatch(self, request):
        raise DispatchRefused('the dry-run transport never dispatches')


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *_arguments, **_options):
        return None


def _credential():
    """The token of the environment, read when a request is about to leave and never kept."""
    for name in CREDENTIAL_VARIABLES:
        value = os.environ.get(name)
        if value:
            return value
    raise ClientError('no credential in the environment')


def _http(opener, credential, timeout, method, path, query=None, body=None):
    """One HTTPS request to the API: the status, the headers in lower case and the decoded body.

    No redirect is followed and nothing is retried. The credential is asked for here, goes in
    one header of this request and is kept nowhere. An answer with an error status is an answer;
    a connection that fails or times out raises, and so does an answer that is too large.
    """
    url = API + path + ('?' + urlencode(sorted(query.items())) if query else '')
    headers = {'Authorization': 'Bearer ' + credential(), 'Accept': ACCEPT,
               'X-GitHub-Api-Version': API_VERSION, 'User-Agent': USER_AGENT}
    data = None
    if body is not None:
        data = json.dumps(body, sort_keys=True, ensure_ascii=True).encode('ascii')
        headers['Content-Type'] = 'application/json'
    request = Request(url, data=data, method=method, headers=headers)
    try:
        with opener(request, timeout=timeout) as response:
            status, received, raw = response.status, response.headers, response.read(MAX_BODY + 1)
    except HTTPError as error:
        with error:
            status, received, raw = error.code, error.headers, error.read(MAX_BODY + 1)
    if len(raw) > MAX_BODY:
        raise ClientError('the answer is larger than the adapter reads')
    try:
        decoded = json.loads(raw.decode('utf-8')) if raw.strip() else None
    except ValueError:
        decoded = None
    return status, {name.lower(): value for name, value in received.items()}, decoded


class HttpReader:
    """The real reader: GET, and only GET, with the standard library. Every call is recorded."""

    def __init__(self, opener=None, credential=None, timeout=CLIENT_TIMEOUT):
        self._opener = build_opener(_NoRedirect()).open if opener is None else opener
        self._credential = _credential if credential is None else credential
        self._timeout = timeout
        self.calls = []

    def get(self, path, query):
        status, headers, body = _http(self._opener, self._credential, self._timeout, 'GET', path, query)
        selected = headers.get('x-github-api-version-selected')
        self.calls.append({'path': path, 'query': dict(query), 'status': status, 'api_version': selected})
        if selected != API_VERSION:
            raise ClientError('the answer is not of the REST version that was asked for')
        return status, body


class HttpTransport(DryRunTransport):
    """The real transport: one POST of one workflow dispatch, with the standard library.

    It sends exactly what `prepare` shows and nothing else: a request that is not the dispatch
    of a workflow file is refused before any connection is opened, so it cannot cancel, re-run
    or approve. A timeout or a broken answer is returned as no answer, never as "not sent".
    """

    def __init__(self, opener=None, credential=None, timeout=CLIENT_TIMEOUT):
        self._opener = build_opener(_NoRedirect()).open if opener is None else opener
        self._credential = _credential if credential is None else credential
        self._timeout = timeout
        self.calls = 0

    def dispatch(self, request):
        sent = wire(request)
        if sent['method'] != 'POST' or not _full(DISPATCH_PATH, sent['path']) \
                or set(sent['body']) != {'inputs', 'ref', 'return_run_details'}:
            raise DispatchRefused('this transport sends the dispatch of a workflow and nothing else')
        self.calls += 1
        try:
            status, headers, body = _http(self._opener, self._credential, self._timeout, 'POST',
                                          sent['path'], body=sent['body'])
        except (ClientError, OSError) as error:  # a failed connection and a timeout are OSError
            late = isinstance(error, TimeoutError) or isinstance(getattr(error, 'reason', None), TimeoutError)
            return {'status': None, 'body': None, 'api_version': None,
                    'error': 'timeout' if late else 'no HTTP answer'}
        return {'status': status, 'body': body, 'error': None,
                'api_version': headers.get('x-github-api-version-selected')}


class FileJournal:
    """A journal in one directory: one attempt per key, never overwritten, never removed here."""

    def __init__(self, directory):
        self.directory = Path(directory)

    def _create(self, name, value):
        try:
            handle = os.open(self.directory / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            return False
        with os.fdopen(handle, 'w', encoding='utf-8') as stream:
            stream.write(canonical(value))
        return True

    def _load(self, name):
        path = self.directory / name
        if not path.exists():
            return None
        try:
            return json.loads(path.read_text(encoding='utf-8'))
        except (OSError, ValueError):
            return {}  # there is a record and it is not readable: never the same as no record

    def begin(self, key, record):
        return self._create(f'{key}.attempt.json', record)

    def finish(self, key, result):
        self._create(f'{key}.result.json', result)

    def read(self, key):
        return self._load(f'{key}.attempt.json'), self._load(f'{key}.result.json')


class RetryJournal:
    """A separate create-once journal key for a retry admitted against an exact set of failed runs."""

    def __init__(self, parent, failed_runs):
        self.parent, self.failed_runs = parent, sorted(failed_runs)

    def _key(self, key):
        return digest({'step': key, 'failed_runs': self.failed_runs})

    def begin(self, key, record):
        return self.parent.begin(self._key(key), record)

    def finish(self, key, result):
        return self.parent.finish(self._key(key), result)

    def read(self, key):
        return self.parent.read(self._key(key))


def canonical(value):
    """Canonical JSON: sorted keys, ASCII, one final newline. The same value gives the same bytes."""
    return json.dumps(value, sort_keys=True, ensure_ascii=True, indent=2) + '\n'


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=True,
                                     separators=(',', ':')).encode('ascii')).hexdigest()


def _object(value):
    return value if isinstance(value, dict) else {}


def refusal(code, detail):
    return {'code': code, 'detail': detail}


def _sorted_refusals(items):
    unique = {(item['code'], item['detail']) for item in items}
    return [refusal(code, detail) for code, detail in sorted(unique)]


# ---------------------------------------------------------------------------------------------
# Minimal reader of the workflow files.
# ---------------------------------------------------------------------------------------------

_KEY = re.compile(r'''^(?P<key>[A-Za-z0-9_.-]+|"[^"]*"|'[^']*')\s*:(?:\s+(?P<value>.*))?$''')
_INPUT_ATTRIBUTES = ('default', 'description', 'options', 'required', 'type')
_INPUT_TYPES = ('boolean', 'choice', 'environment', 'number', 'string')
_EMPTY = ('', '{}', 'null', '~')


def _lines(text):
    if '\r' in text:
        raise ShapeError('carriage return in the file')
    out = []
    for number, raw in enumerate(text.split('\n'), 1):
        body = raw.lstrip(' ')
        if not body.strip() or body.startswith('#'):
            continue
        if body.startswith('\t'):
            raise ShapeError(f'tab indentation at line {number}')
        out.append((len(raw) - len(body), body.rstrip(), number))
    return out


def _children(lines, start, stop):
    """The direct children of a block: the entries at the indentation of its first line.

    Deeper lines belong to the child above them and are skipped, which is also what keeps the
    text of a block scalar (a `run: |`) from being read as keys.
    """
    out = []
    if start >= stop:
        return out
    indent = lines[start][0]
    index = start
    while index < stop:
        depth, body, number = lines[index]
        if depth != indent:
            raise ShapeError(f'unexpected indentation at line {number}')
        end = index + 1
        while end < stop and lines[end][0] > indent:
            end += 1
        if body == '-' or body.startswith('- '):
            out.append((None, body[1:].strip(), index + 1, end))
        else:
            match = _KEY.match(body)
            if not match:
                raise ShapeError(f'line {number} is not "key: value"')
            key = match['key']
            if key[0] in '"\'':
                key = key[1:-1]
            out.append((key, (match['value'] or '').strip(), index + 1, end))
        index = end
    return out


def _mapping(lines, start, stop):
    out = {}
    for key, value, begin, end in _children(lines, start, stop):
        if key is None or key in out:
            raise ShapeError('a block is not a mapping of distinct keys')
        out[key] = (value, begin, end)
    return out


def _scalar(value):
    value = value.strip()
    if value[:1] in ('"', "'"):
        close = value.find(value[0], 1)
        if close < 0:
            raise ShapeError('unterminated quoted scalar')
        rest = value[close + 1:].strip()
        if rest and not rest.startswith('#'):
            raise ShapeError('text after a quoted scalar')
        return value[1:close]
    comment = re.search(r'\s#', value)
    return (value[:comment.start()] if comment else value).strip()


def _flat(lines, entry):
    """A scalar, or a mapping of scalars, as the file writes it; None when the key is absent."""
    if entry is None:
        return None
    value, start, stop = entry
    if value:
        return _scalar(value)
    return {key: _scalar(item[0]) for key, item in _mapping(lines, start, stop).items()}


def _concurrency(lines, entry):
    declared = _flat(lines, entry)
    if declared is None:
        return None
    if isinstance(declared, str):
        declared = {'group': declared}
    if set(declared) - {'cancel-in-progress', 'group', 'queue'} or not declared.get('group'):
        raise ShapeError('concurrency is not group, cancel-in-progress and queue')
    return {'group': declared['group'],
            'cancel-in-progress': declared.get('cancel-in-progress', 'false'),
            'queue': declared.get('queue')}


def _triggers(lines, entry):
    value, start, stop = entry
    if value:
        plain = _scalar(value)
        if plain.startswith('{'):
            raise ShapeError('flow mapping under on')
        if plain.startswith('['):
            if not plain.endswith(']'):
                raise ShapeError('unterminated flow sequence under on')
            return {_scalar(item): None for item in plain[1:-1].split(',') if item.strip()}
        return {plain: None}
    children = _children(lines, start, stop)
    if children and all(key is None for key, _, _, _ in children):
        return {_scalar(item): None for _, item, _, _ in children}
    return dict(_mapping(lines, start, stop))


def _dispatch_inputs(lines, entry):
    if entry is None:
        return {}
    value, start, stop = entry
    if value and _scalar(value) not in _EMPTY:
        raise ShapeError('workflow_dispatch is not a mapping')
    inputs = {}
    for key, (item, begin, end) in _mapping(lines, start, stop).items():
        if key != 'inputs':
            raise ShapeError(f'unrecognised key under workflow_dispatch: {key}')
        if item and _scalar(item) not in _EMPTY:
            raise ShapeError('inputs is not a mapping')
        for name, (inline, first, last) in _mapping(lines, begin, end).items():
            if inline:
                raise ShapeError(f'input {name} is not a mapping')
            attributes = _mapping(lines, first, last)
            if set(attributes) - set(_INPUT_ATTRIBUTES):
                raise ShapeError(f'unrecognised attribute of input {name}')
            required = _scalar(attributes['required'][0]) if 'required' in attributes else 'false'
            kind = _scalar(attributes['type'][0]) if 'type' in attributes else 'string'
            if required not in ('true', 'false') or kind not in _INPUT_TYPES:
                raise ShapeError(f'unrecognised required or type of input {name}')
            inputs[name] = {
                'required': required == 'true', 'type': kind,
                'default': _scalar(attributes['default'][0]) if 'default' in attributes else None}
    return inputs


def read_workflow(text, name):
    """What a workflow file declares, as far as the adapter needs it. Raises ShapeError."""
    lines = _lines(text)
    top = _mapping(lines, 0, len(lines))
    on = top.get('on')
    if on is None:
        raise ShapeError('no on key')
    triggers = _triggers(lines, on)
    run_name = top['run-name'][0] if 'run-name' in top else ''
    run_name = None if not run_name or run_name[0] in '|>' else _scalar(run_name)
    jobs = {}
    if 'jobs' in top:
        for job, (_, start, stop) in _mapping(lines, top['jobs'][1], top['jobs'][2]).items():
            attributes = _mapping(lines, start, stop)
            jobs[job] = {
                'name': _scalar(attributes['name'][0]) if attributes.get('name', ('',))[0] else job,
                'uses': _scalar(attributes['uses'][0]) if 'uses' in attributes else None,
                'concurrency': _concurrency(lines, attributes.get('concurrency')),
                'environment': _flat(lines, attributes.get('environment')),
                'permissions': _flat(lines, attributes.get('permissions'))}
    return {
        'file': name,
        'path': f'{WORKFLOWS_DIRECTORY}/{name}',
        'sha256': hashlib.sha256(text.encode('utf-8')).hexdigest(),
        'triggers': sorted(triggers),
        'inputs': _dispatch_inputs(lines, triggers.get('workflow_dispatch')),
        'run_name': run_name,
        'concurrency': _concurrency(lines, top.get('concurrency')),
        'permissions': _flat(lines, top.get('permissions')),
        'jobs': jobs,
    }


def concurrency_groups(facts):
    """Every concurrency block of a workflow: the top-level one and the ones of its jobs."""
    blocks = [facts['concurrency']] + [facts['jobs'][job]['concurrency'] for job in sorted(facts['jobs'])]
    return [block for block in blocks if block is not None]


class Workflows:
    """The workflow files of one directory, read once each."""

    def __init__(self, directory):
        self.directory = Path(directory)
        self._facts = {}

    def facts(self, name):
        if name not in self._facts:
            path = self.directory / name
            if path.is_symlink() or not path.is_file():
                raise FileNotFoundError(name)
            self._facts[name] = read_workflow(path.read_text(encoding='utf-8'), name)
        return self._facts[name]

    def sharing(self, group):
        """The paths of every workflow of the directory with a job in the group. Raises ShapeError."""
        names = sorted(path.name for path in self.directory.iterdir()
                       if path.suffix in ('.yml', '.yaml') and path.is_file())
        return [self.facts(name)['path'] for name in names
                if any(block['group'] == group for block in concurrency_groups(self.facts(name)))]


# ---------------------------------------------------------------------------------------------
# Preparation: from a step to the request of a dispatch.
# ---------------------------------------------------------------------------------------------

def _normalise(name):
    return name.lower().replace('_', '-')


def _forbidden(names):
    return sorted(name for name in names
                  if isinstance(name, str) and _normalise(name) in FORBIDDEN_PROPERTIES)


def _full(pattern, value):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


_INPUT = r'inputs\.([A-Za-z0-9_-]+)'
# An expression the title may hold: one input, or inputs joined by `||`. Nothing else is predicted.
_TITLE_EXPRESSION = r'\$\{\{\s*(' + _INPUT + r'(?:\s*\|\|\s*' + _INPUT + r')*)\s*\}\}'


def render_title(run_name, inputs, declared):
    """The run title GitHub renders from `run-name`, or None when it cannot be predicted.

    `a || b` is the first of its operands that is not empty, and the last one when all are: an
    empty text and the boolean false are the values the expression takes as false.
    """
    if run_name is None:
        return None

    def value(name):
        if name in inputs:
            return inputs[name]
        return (declared.get(name) or {}).get('default') or ''

    def holds(name):
        boolean = (declared.get(name) or {}).get('type') == 'boolean'
        return value(name) not in ('', 'false') if boolean else value(name) != ''

    def substitute(match):
        names = re.findall(_INPUT, match.group(1))
        chosen = [value(name) for name in names if holds(name)]
        return chosen[0] if chosen else value(names[-1])

    title = re.sub(_TITLE_EXPRESSION, substitute, run_name)
    return None if '${{' in title else ' '.join(title.split())


def _inputs_in_title(run_name):
    """The inputs a title names; of the operands of `||`, any of them may be the one rendered."""
    return {name for match in re.finditer(_TITLE_EXPRESSION, run_name or '')
            for name in re.findall(_INPUT, match.group(1))}


def _check_inputs(workflow, facts, inputs):
    """The inputs as they would be sent, or the reasons they are refused."""
    refusals = []
    if not isinstance(inputs, dict):
        return None, [refusal('inputs_not_an_object', 'inputs must be an object')]
    for name in _forbidden(inputs):
        refusals.append(refusal('forbidden_property', f'input {name}'))
    sent = {}
    for name in sorted(inputs, key=str):
        value = inputs[name]
        declared = facts['inputs'].get(name) if isinstance(name, str) else None
        if declared is None:
            refusals.append(refusal('input_not_declared', f'{workflow} declares no input {name}'))
            continue
        if declared['type'] == 'boolean':
            if value is True or value is False:
                value = 'true' if value else 'false'
            if value not in ('true', 'false'):
                refusals.append(refusal('input_not_resolved', f'{name} must be true or false'))
                continue
        elif not isinstance(value, str):
            refusals.append(refusal('input_not_resolved', f'{name} is not a resolved string'))
            continue
        if any(ord(char) < 32 or ord(char) == 127 for char in value):
            refusals.append(refusal('input_not_single_line', f'{name} has a control character'))
            continue
        if value == '' and not declared['required']:
            continue  # an optional input left empty is the same dispatch as one that is omitted
        sent[name] = value
    for name in sorted(facts['inputs']):
        if facts['inputs'][name]['required'] and inputs.get(name, '') == '':
            refusals.append(refusal('required_input_missing', f'{workflow} requires {name}'))
    for name, pattern in sorted(INPUT_SHAPES.get(workflow, {}).items()):
        if sent.get(name) and not _full(pattern, sent[name]):
            refusals.append(refusal('input_shape_refused', f'{name} does not match {pattern}'))
    if len(sent) > MAX_INPUTS or sum(len(k) + len(v) for k, v in sent.items()) > MAX_INPUT_PAYLOAD:
        refusals.append(refusal('inputs_over_the_limit', 'more inputs or text than a dispatch takes'))
    return sent, refusals


def _split(text):
    return sorted(text.split())


def _check_roles(workflow, units, source_sha, sent):
    """The rules across inputs each workflow has, and the roles of the two commits."""
    out = []

    def units_are(names, label):
        if names != units:
            out.append(refusal('units_diverge_from_inputs', f'{label} is not the units of the step'))

    if workflow == BUILD_WORKFLOW:
        if ('unit' in sent) == ('units' in sent):
            out.append(refusal('unit_form_refused', 'exactly one of unit and units is given'))
        elif 'unit' in sent:
            units_are([sent['unit']], 'unit')
        else:
            units_are(_split(sent['units']), 'units')
        if sent.get('sha') != source_sha:
            out.append(refusal('build_sha_is_not_the_source',
                               'the build builds its sha input, which must be the source_sha'))
    elif workflow == 'sign-dev.yml':
        # One unit, or two or more whole units: the two forms exclude each other. Whether the
        # selection is complete and in the order of the catalog is checked by the workflow.
        if ('unit' in sent) == ('units' in sent):
            out.append(refusal('unit_form_refused', 'exactly one of unit and units is given'))
        elif 'unit' in sent:
            units_are([sent['unit']], 'unit')
        else:
            units_are(_split(sent['units']), 'units')
        members = [pair.split('=', 1)[0] for pair in sent.get('digests', '').split()]
        if len(set(members)) != len(members):
            out.append(refusal('unit_form_refused', 'digests names a member twice'))
    elif workflow == 'release-register-dev.yml':
        if 'units' in sent or 'signatures' in sent:
            if 'unit' in sent or 'signature' in sent or 'units' not in sent or 'signatures' not in sent:
                out.append(refusal('unit_form_refused', 'units and signatures exclude unit and signature'))
            else:
                units_are(_split(sent['units']), 'units')
                pairs = [pair.split('=', 1) for pair in sent['signatures'].split()]
                if sorted(name for name, _ in pairs) != units:
                    out.append(refusal('units_diverge_from_inputs', 'signatures is not one pair per unit'))
                if all(reference == 'null' for _, reference in pairs):
                    out.append(refusal('unit_form_refused', 'signatures names no reference'))
        else:
            units_are([sent.get('unit')], 'unit')
            if 'signature' not in sent:
                out.append(refusal('required_input_missing', 'one unit is registered with signature'))
        if sent.get('release') != f"r{sent.get('source_run')}-a{sent.get('source_attempt')}":
            out.append(refusal('release_diverges_from_origin', 'release is r<source_run>-a<source_attempt>'))
    elif workflow == 'consumer-smoke-dev.yml':
        # One run is of one unit: the step is of that unit and of no other.
        units_are([sent.get('unit')], 'unit')
    elif workflow == 'approve-policy-dev.yml':
        units_are(_split(sent.get('units', '')), 'units')
        pairs = [pair.partition('=') for pair in sent.get('smoke_runs', '').split()]
        if sorted(name for name, _, _ in pairs) != units:
            out.append(refusal('units_diverge_from_inputs', 'smoke_runs is not one run for each unit'))
        runs = [run.partition('-a')[0] for _, _, run in pairs]
        if len(set(runs)) != len(runs):
            out.append(refusal('smoke_run_named_twice', 'one consumer smoke run is of one unit'))
        if sent.get('release') and sent['release'].partition('-a')[0] in runs:
            out.append(refusal('smoke_run_is_the_build_run', 'the build run of the release is not a consumer smoke'))
    elif workflow == 'promote-dev.yml':
        if sent.get('resume', 'false') != 'false':
            out.append(refusal('resume_is_manual_only', 'a resume is never prepared by the adapter'))
    elif workflow == 'independent-read-dev.yml':
        units_are(_split(sent.get('units', '')), 'units')
        if sent.get('source_sha') != source_sha:
            out.append(refusal('source_sha_diverges_from_plan', 'the source_sha input is not the plan one'))
        if ('operation' in sent) != ('operation_sha' in sent):
            out.append(refusal('unit_form_refused', 'operation and operation_sha go together'))
        if sent.get('observe_promotion') == 'true' and 'operation' not in sent:
            out.append(refusal('unit_form_refused', 'observe_promotion requires operation'))
    return out


def origin_run(workflow, sent):
    """The build run a consumer step names, as (run id, attempt or None); None for the build."""
    if workflow == 'sign-dev.yml' and _full(NUMBER, sent.get('build_run')):
        return {'run_id': int(sent['build_run']), 'attempt': None}
    if workflow == 'release-register-dev.yml' and _full(NUMBER, sent.get('source_run')) \
            and _full(NUMBER, sent.get('source_attempt')):
        return {'run_id': int(sent['source_run']), 'attempt': int(sent['source_attempt'])}
    if workflow in ('consumer-smoke-dev.yml', 'approve-policy-dev.yml', 'promote-dev.yml',
                    'independent-read-dev.yml'):
        match = re.search(r'(?:^|@)r([1-9][0-9]*)-a([1-9][0-9]*)$', sent.get('release') or '')
        if match:
            return {'run_id': int(match.group(1)), 'attempt': int(match.group(2))}
    return None


def group_of(workflow, destination):
    """The concurrency group a run of a workflow waits in: its own for a reader, else the destination's."""
    own = READER_GROUPS.get(workflow)
    return (own[0] if own else DESTINATION_GROUP).format(destination=destination)


def _check_workflow(workflow, workflows, destination):
    """The facts of the workflow file of a step, or the reasons the step is refused."""
    if not _full(r'[a-z0-9][a-z0-9-]*\.yml', workflow):
        return None, [refusal('workflow_name_refused', 'a workflow is one file name of the directory')]
    refusals = []
    if workflow not in dict(CHAIN):
        refusals.append(refusal('workflow_not_in_chain', f'{workflow} is not a workflow of the chain'))
    try:
        facts = workflows.facts(workflow)
    except FileNotFoundError:
        return None, refusals + [refusal('workflow_not_found', f'{workflow} does not exist')]
    except (ShapeError, UnicodeDecodeError) as error:
        return None, refusals + [refusal('workflow_shape_not_recognised', f'{workflow}: {error}')]
    if 'workflow_dispatch' not in facts['triggers']:
        refusals.append(refusal('workflow_without_dispatch_trigger', f'{workflow} has no workflow_dispatch'))
    if 'schedule' in facts['triggers']:
        refusals.append(refusal('workflow_has_schedule', f'{workflow} has a schedule trigger'))
    blocks = concurrency_groups(facts)
    group = group_of(workflow, destination)
    reader = workflow in READER_GROUPS
    if any('${{' in block['group'] for block in blocks):
        refusals.append(refusal('workflow_concurrency_not_literal', f'{workflow} computes a group'))
    elif reader:
        # A reader has its one group at the top of the file, and no job of it waits anywhere else.
        if facts['concurrency'] is None or [block['group'] for block in blocks] != [group]:
            refusals.append(refusal('reader_group_not_the_declared_one', f'{workflow} is not in {group} alone'))
    elif group not in [block['group'] for block in blocks]:
        refusals.append(refusal('workflow_without_destination_group', f'{workflow} has no job in {group}'))
    if any(block['cancel-in-progress'] != 'false' for block in blocks):
        refusals.append(refusal('workflow_cancels_in_progress', f'{workflow} may cancel a run in progress'))
    if reader:
        if any(block['queue'] != READER_GROUPS[workflow][1] for block in blocks):
            refusals.append(refusal('reader_pending_not_the_declared_one',
                                    f'{workflow} does not use queue: {READER_GROUPS[workflow][1]}'))
    elif any(block['queue'] not in (None, 'single') for block in blocks):
        refusals.append(refusal('workflow_pending_not_single', f'{workflow} does not use queue: single'))
    if any(job['uses'] for job in facts['jobs'].values()):
        refusals.append(refusal('workflow_calls_another', f'{workflow} has a job that calls a workflow'))
    return facts, refusals


def _check_step(step, document, workflows):
    """One step: the candidate dispatch when every rule holds, and the reasons when one does not."""
    if not isinstance(step, dict):
        return None, [refusal('step_not_an_object', 'a step is an object')]
    refusals = [refusal('forbidden_property', f'step {name}') for name in _forbidden(step)]
    known = set(STEP_KEYS)
    refusals += [refusal('step_key_unknown', str(name)) for name in sorted(map(str, set(step) - known))
                 if _normalise(name) not in FORBIDDEN_PROPERTIES]
    refusals += [refusal('step_key_missing', name) for name in sorted(known - set(step))]

    units = step.get('units')
    if not isinstance(units, list) or not units or not all(_full(NAME, unit) for unit in units) \
            or len(set(units)) != len(units):
        refusals.append(refusal('units_refused', 'units is a list of distinct unit ids, at least one'))
        units = None
    else:
        units = sorted(units)

    destination = step.get('destination')
    if destination != ADMITTED_DESTINATION:
        named = isinstance(destination, str) and destination.lower() in REFUSED_DESTINATIONS
        refusals.append(refusal('destination_not_admitted' if named else 'destination_unknown',
                                f'only {ADMITTED_DESTINATION} is prepared'))
    if step.get('ref') != ADMITTED_REF:
        refusals.append(refusal('ref_not_admitted', f'only the branch {ADMITTED_REF} is dispatched'))
    source_sha = step.get('source_sha')
    if source_sha != document['source_sha']:
        refusals.append(refusal('source_sha_diverges_from_plan', 'the step is not of the plan source_sha'))

    workflow = step.get('workflow')
    facts, found = _check_workflow(workflow, workflows, ADMITTED_DESTINATION)
    refusals += found
    sent = None
    if facts is not None:
        sent, found = _check_inputs(workflow, facts, step.get('inputs'))
        refusals += found
        if sent is not None and units is not None and workflow in dict(CHAIN):
            refusals += _check_roles(workflow, units, document['source_sha'], sent)
    if refusals:
        return None, refusals

    covers = [stage for stage in dict(CHAIN)[workflow]
              if stage != 'publish' or sent.get('publish') == 'true']
    identity = {'repository': document['repository'], 'workflow': workflow, 'ref': ADMITTED_REF,
                'source_sha': source_sha, 'units': units, 'destination': destination, 'inputs': sent}
    return {'identity': identity, 'facts': facts, 'covers': covers}, []


def _exclusion(group, workflows, destination):
    """The group a dispatch waits in, who shares it and how its pending runs are kept. Raises ShapeError."""
    writers = group == DESTINATION_GROUP.format(destination=destination)
    return {
        'group': group, 'workflows': workflows.sharing(group),
        'pending': 'queue: single, the documented default: at most one pending run in the group, and a newer '
                   'one cancels it; never a FIFO queue' if writers else
                   'queue: max, as the workflow of this group declares: a pending run is kept, not replaced by a '
                   'newer one; the adapter does not rely on it',
        'rule': 'one dispatch at a time, and only when no run of these workflows is active'}


def _dispatch(candidate, exclusion, transport):
    identity, facts = candidate['identity'], candidate['facts']
    workflow, sent = identity['workflow'], identity['inputs']
    request = {'method': 'POST',
               'path': f"/repos/{identity['repository']}/actions/workflows/{workflow}/dispatches",
               'body': {'ref': identity['ref'], 'inputs': sent}}
    return {
        'key': digest(identity),
        'repository': identity['repository'],
        'units': identity['units'],
        'workflow': workflow,
        'workflow_path': facts['path'],
        'ref': identity['ref'],
        'destination': identity['destination'],
        'source_sha': identity['source_sha'],
        'workflow_sha': sent['sha'],
        'covers': candidate['covers'],
        'request': request,
        'would_send': transport.prepare(request),
        'origin_run': origin_run(workflow, sent),
        'correlation': {
            'first': 'the run id of the dispatch response, read back before it is trusted',
            'otherwise': 'the run title, among runs of the same workflow, branch and event',
            'expected_display_title': render_title(facts['run_name'], sent, facts['inputs']),
            'inputs_not_in_title': sorted(set(sent) - _inputs_in_title(facts['run_name'])),
        },
        'exclusion': exclusion,
        'workflow_declares': {
            'sha256': facts['sha256'],
            'triggers': facts['triggers'],
            'permissions': facts['permissions'],
            'concurrency': facts['concurrency'],
            'jobs': facts['jobs'],
        },
    }


def _conflicts(candidates):
    """Keys of distinct candidates that name the same unit for the same workflow and destination."""
    refused = set()
    seen = {}
    for key in sorted(candidates):
        identity = candidates[key]['identity']
        for unit in identity['units']:
            target = (identity['destination'], identity['workflow'], unit)
            if target in seen:
                refused.update((key, seen[target]))
            seen.setdefault(target, key)
    return refused


def prepare_document(document, workflows_directory, transport=None):
    """The dry-run report of one preparation. `transport.dispatch` is never called here."""
    transport = DryRunTransport() if transport is None else transport
    report = {'adapter': 'cycle_actions_adapter', 'schema': SCHEMA, 'mode': 'dry-run',
              'accepted': False, 'repository': None, 'source_sha': None, 'document_refusals': [],
              'steps': [], 'sequence': [], 'not_verified': list(NOT_VERIFIED)}

    def close(refusals=()):
        report['document_refusals'] = _sorted_refusals(refusals)
        outcomes = [step['outcome'] for step in report['steps']]
        report['accepted'] = not report['document_refusals'] and 'REFUSED' not in outcomes
        report['summary'] = {
            'prepared': outcomes.count('PREPARED'), 'refused': outcomes.count('REFUSED'),
            'withheld': outcomes.count('WITHHELD'),
            'repeated_steps_collapsed': sum(step['occurrences'] - 1 for step in report['steps']),
            'dispatches_sent': 0}
        return report

    if not isinstance(document, dict):
        return close([refusal('document_not_an_object', 'the document is an object')])
    found = [refusal('forbidden_property', f'document {name}') for name in _forbidden(document)]
    found += [refusal('document_key_unknown', str(name))
              for name in sorted(map(str, set(document) - set(DOCUMENT_KEYS)))
              if _normalise(name) not in FORBIDDEN_PROPERTIES]
    found += [refusal('document_key_missing', name) for name in sorted(set(DOCUMENT_KEYS) - set(document))]
    if document.get('schema') != SCHEMA or isinstance(document.get('schema'), bool):
        found.append(refusal('schema_not_recognised', f'schema is {SCHEMA}'))
    if document.get('repository') != REPOSITORY:
        found.append(refusal('repository_not_admitted', 'the repository is not the authorized emitter'))
    if not _full(SHA, document.get('source_sha')):
        found.append(refusal('source_sha_refused', 'source_sha is 40 lowercase hexadecimal digits'))
    if not isinstance(document.get('steps'), list):
        found.append(refusal('steps_not_a_list', 'steps is a list, which may be empty'))
    if found:
        return close(found)
    report['repository'], report['source_sha'] = document['repository'], document['source_sha']

    workflows = Workflows(workflows_directory)
    candidates, occurrences, refused = {}, {}, {}
    for step in document['steps']:
        candidate, refusals = _check_step(step, document, workflows)
        key = digest(candidate['identity']) if candidate else digest(step)
        occurrences[key] = occurrences.get(key, 0) + 1
        if candidate:
            candidates[key] = candidate
        else:
            refused[key] = refusals
    for key in _conflicts(candidates):
        refused[key] = [refusal('mutable_destination_conflict',
                                'another step names the same unit for this workflow and destination')]
        del candidates[key]

    # Each dispatch is excluded inside the group its run waits in: the destination's for a writer,
    # its own for a reader. Who shares a group is read from every workflow file of the directory.
    groups = {key: group_of(candidates[key]['identity']['workflow'], ADMITTED_DESTINATION) for key in candidates}
    exclusions, membership = {}, []
    if candidates and not refused:
        try:
            for group in sorted(set(groups.values())):
                exclusions[group] = _exclusion(group, workflows, ADMITTED_DESTINATION)
        except (ShapeError, UnicodeDecodeError, OSError) as error:
            membership = [refusal('destination_group_membership_unknown', str(error))]

    order = {workflow: position for position, (workflow, _) in enumerate(CHAIN)}
    # step_sha256 is the key of the dispatch for a step that holds, and the digest of the step
    # as it was given for one that is refused. Neither depends on the position in the list.
    for key in sorted(candidates, key=lambda k: (order[candidates[k]['identity']['workflow']],
                                                 candidates[k]['identity']['units'], k)):
        entry = {'step_sha256': key, 'occurrences': occurrences[key], 'refusals': []}
        if refused or membership:
            entry['outcome'] = 'WITHHELD'  # a document with a refused step emits no request
        else:
            entry['outcome'] = 'PREPARED'
            entry['dispatch'] = _dispatch(candidates[key], exclusions[groups[key]], transport)
            report['sequence'].append(key)
        report['steps'].append(entry)
    for key in sorted(refused):
        report['steps'].append({'step_sha256': key, 'occurrences': occurrences[key],
                                'outcome': 'REFUSED', 'refusals': _sorted_refusals(refused[key])})
    return close(membership)


# ---------------------------------------------------------------------------------------------
# Queries: run, attempt, jobs, conclusion and artifacts, with exact identity.
# ---------------------------------------------------------------------------------------------

def _get(reader, path, query=None):
    """One GET. ('OK', body), ('NOT_FOUND', None) or ('UNREADABLE', reason): never a guess."""
    try:
        status, body = reader.get(path, dict(query or {}))
    except Exception as error:  # a transport defect is an unreadable answer, not a verdict
        return 'UNREADABLE', type(error).__name__
    if status == 200 and isinstance(body, dict):
        return 'OK', body
    if status == 404:
        return 'NOT_FOUND', None
    return 'UNREADABLE', f'status {status}'


def _listing(reader, path, query, key):
    """A whole listing, read to its end, or UNREADABLE. A partial listing is never returned.

    A filtered run listing returns at most 1,000 results: one that has more is never read to its
    end, so it is UNREADABLE by the same rule.
    """
    items = {}
    total = None
    for page in range(1, MAX_PAGES + 1):
        state, body = _get(reader, path, dict(query, per_page=PAGE_SIZE, page=page))
        if state != 'OK':
            return 'UNREADABLE', body if state == 'UNREADABLE' else 'not found'
        total, rows = body.get('total_count'), body.get(key)
        if not isinstance(total, int) or isinstance(total, bool) or not isinstance(rows, list) \
                or not all(isinstance(row, dict) and isinstance(row.get('id'), int) for row in rows):
            return 'UNREADABLE', 'malformed listing'
        for row in rows:
            items[row['id']] = row
        if len(items) >= total or not rows:
            break
    if total is None or len(items) != total:
        return 'UNREADABLE', 'the listing was not read to its end'
    return 'OK', [items[identifier] for identifier in sorted(items)]


_RUN_TEXT = ('path', 'event', 'status', 'head_branch', 'head_sha', 'display_title', 'created_at')


def _run_facts(body, repository):
    """The fields of a run the adapter uses, or the reason the body is refused."""
    if not all(isinstance(body.get(name), str) for name in _RUN_TEXT) \
            or not all(isinstance(body.get(name), int) and not isinstance(body.get(name), bool)
                       for name in ('id', 'run_attempt')) \
            or not _full(SHA, body['head_sha']) \
            or not (body.get('conclusion') is None or isinstance(body['conclusion'], str)):
        return None, 'malformed run'
    if _object(body.get('repository')).get('full_name') != repository:
        return None, 'the run is of another repository'
    facts = {name: body[name] for name in _RUN_TEXT + ('id', 'run_attempt', 'conclusion')}
    facts['run_started_at'] = body.get('run_started_at')
    facts['triggering_actor'] = _object(body.get('triggering_actor')).get('login')
    return facts, None


def _artifact_attempt(name, run_id):
    """The attempt an artifact name carries, by the naming of this repository; None when none."""
    match = re.search(r'-r([1-9][0-9]*)-a([1-9][0-9]*)$', name)
    if match:
        return int(match.group(2)) if int(match.group(1)) == run_id else 'OTHER_RUN'
    match = re.search(r'-([1-9][0-9]*)$', name)
    return int(match.group(1)) if match else None


def observe_run(reader, repository, run_id, attempt, expect=None):
    """One attempt of one run, its jobs and the artifacts of the run, compared with `expect`.

    `expect` may name path, head_branch, head_sha, event and display_title. `state` is COMPLETED,
    IN_FLIGHT, NOT_FOUND, REFUSED (a mixture of origins) or UNKNOWN (something was not read).
    """
    base = f'/repos/{repository}/actions/runs/{run_id}'
    out = {'identity': {'repository': repository, 'run_id': run_id, 'attempt': attempt},
           'read': {'attempt': None, 'jobs': None, 'artifacts': None}, 'run': None, 'jobs': [],
           'artifacts': [], 'refusals': [], 'state': 'UNKNOWN', 'conclusion': None}
    state, body = _get(reader, f'{base}/attempts/{attempt}')
    out['read']['attempt'] = state
    if state != 'OK':
        out['state'] = 'NOT_FOUND' if state == 'NOT_FOUND' else 'UNKNOWN'
        return out
    run, reason = _run_facts(body, repository)
    if run is None:
        mixed = reason == 'the run is of another repository'
        out['read']['attempt'] = 'OK' if mixed else 'UNREADABLE'
        if mixed:
            out['refusals'].append(refusal('mixed_origin', reason))
            out['state'] = 'REFUSED'
        return out
    out['run'] = run
    if run['id'] != run_id or run['run_attempt'] != attempt:
        out['refusals'].append(refusal('mixed_origin', 'the answer is of another run or attempt'))
    for name, wanted in sorted((expect or {}).items()):
        if wanted is None:
            continue
        got = ' '.join(run[name].split()) if name == 'display_title' else run[name]
        if got != wanted:
            # Only the title says both sides: it holds unit ids and a window, never a secret, and it is what an
            # operator needs to tell a title that is not rendered yet from a run of another dispatch.
            said = f' (expected {wanted!r}, observed {got!r})' if name == 'display_title' else ''
            out['refusals'].append(refusal('identity_mismatch', f'{name} is not the expected one{said}'))

    state, jobs = _listing(reader, f'{base}/attempts/{attempt}/jobs', {}, 'jobs')
    out['read']['jobs'] = state
    if state == 'OK':
        for job in jobs:
            if job.get('run_attempt') != attempt or job.get('head_sha') != run['head_sha'] \
                    or job.get('run_id', run_id) != run_id:
                out['refusals'].append(refusal('mixed_origin', f"job {job['id']} is of another origin"))
            out['jobs'].append({'id': job['id'], 'name': job.get('name'), 'status': job.get('status'),
                                'conclusion': job.get('conclusion'),
                                'steps': len(job['steps']) if isinstance(job.get('steps'), list) else 0,
                                # whether the job began: True with a start time, False when the answer says it has
                                # none (``started_at`` null), None when the answer does not say (the key is absent)
                                'started': (job['started_at'] is not None) if 'started_at' in job else None})

    state, artifacts = _listing(reader, f'{base}/artifacts', {}, 'artifacts')
    out['read']['artifacts'] = state
    if state == 'OK':
        for artifact in artifacts:
            origin = _object(artifact.get('workflow_run'))
            carried = _artifact_attempt(str(artifact.get('name')), run_id)
            if origin.get('id') != run_id or origin.get('head_sha') != run['head_sha'] \
                    or carried == 'OTHER_RUN':
                out['refusals'].append(
                    refusal('mixed_origin', f"artifact {artifact['id']} is of another origin"))
                continue
            # The API does not say which attempt produced an artifact; only the name may.
            out['artifacts'].append({
                'id': artifact['id'], 'name': artifact.get('name'), 'attempt': carried,
                'of_this_attempt': carried == attempt, 'expired': artifact.get('expired'),
                'digest': artifact.get('digest'), 'size_in_bytes': artifact.get('size_in_bytes')})

    out['refusals'] = _sorted_refusals(out['refusals'])
    if out['refusals']:
        out['state'] = 'REFUSED'
    elif 'UNREADABLE' in out['read'].values() or 'NOT_FOUND' in out['read'].values():
        out['state'] = 'UNKNOWN'
    elif run['status'] == 'completed':
        out['state'], out['conclusion'] = 'COMPLETED', run['conclusion']
    elif run['status'] in ACTIVE_STATUSES:
        out['state'] = 'IN_FLIGHT'
    return out


def classify(observation, writer_jobs):
    """What an observed attempt allows one to say about the destination. It never says "repeat".

    `writer_jobs` are the names of the jobs of the workflow that write to the destination. A red
    run is not proof that nothing was written: a partial promotion ends with a failed job. The effect
    is NONE only on positive proof, from a listing of the jobs that was read to its end (an unread
    one makes the whole observation UNKNOWN) in which every writer job IS listed and did not begin:
    ``skipped``, cancelled before its first step, or with no start time. A writer job that is not in
    the listing proves nothing (a name that changed, a job that was never planned), so its effect is
    UNKNOWN, not NONE.
    """
    if observation['state'] != 'COMPLETED':
        return {'outcome': observation['state'], 'writers': {}, 'destination_effect': 'UNKNOWN'}
    by_name = {job['name']: job for job in observation['jobs']}
    writers = {}
    for name in sorted(writer_jobs):
        job = by_name.get(name)
        if job is None:
            writers[name] = 'NOT_LISTED'
        elif job['conclusion'] == 'skipped' or job.get('started') is False \
                or (job['conclusion'] == 'cancelled' and job['steps'] == 0):
            writers[name] = 'NOT_RUN'
        elif job['status'] == 'completed' and job['conclusion'] == 'success':
            writers[name] = 'RAN_SUCCESS'
        else:
            writers[name] = 'RAN_EFFECT_UNKNOWN'
    if observation['conclusion'] == 'success':
        outcome, effect = 'SUCCESS', 'AS_THE_WRITERS_SAY'
    elif all(state == 'NOT_RUN' for state in writers.values()):
        outcome, effect = 'FAILURE_WITHOUT_WRITER', 'NONE_BY_THIS_ATTEMPT'
    else:
        outcome, effect = 'FAILURE_EFFECT_UNKNOWN', 'UNKNOWN_READ_THE_DESTINATION'
    return {'outcome': outcome, 'writers': writers, 'destination_effect': effect}


def writer_jobs(facts, destination=ADMITTED_DESTINATION):
    """The job names of a workflow that are in the group of the destination."""
    group = DESTINATION_GROUP.format(destination=destination)
    return sorted(job['name'] for job in facts['jobs'].values()
                  if job['concurrency'] and job['concurrency']['group'] == group)


def check_build_origin(observation, source_sha):
    """Whether an observed run is an admissible build origin of the plan; the reasons when not.

    A build is admissible only as a successful build-scan-publish run of `develop` at the source
    commit of the plan. A run of another branch does not become one by inference.
    """
    if observation['state'] == 'REFUSED':
        return [refusal('origin_not_admissible', 'the answer about the origin mixes origins')]
    if observation['state'] != 'COMPLETED':
        return [refusal('origin_not_read', f"the origin run is {observation['state']}")]
    run = observation['run']
    out = []
    if run['path'] != f'{WORKFLOWS_DIRECTORY}/{BUILD_WORKFLOW}':
        out.append(refusal('origin_not_admissible', 'the origin is not a build-scan-publish run'))
    if run['head_branch'] != ADMITTED_REF:
        out.append(refusal('origin_not_admissible', f'the origin is not a run of {ADMITTED_REF}'))
    if run['event'] != 'workflow_dispatch':
        out.append(refusal('origin_not_admissible', 'the origin is not a workflow_dispatch run'))
    if observation['conclusion'] != 'success':
        out.append(refusal('origin_not_admissible', 'the origin did not conclude success'))
    if run['head_sha'] != source_sha:
        out.append(refusal('origin_not_admissible', 'the origin is not of the plan source_sha'))
    return _sorted_refusals(out)


def runs_like(reader, dispatch, *, created_since=None):
    """Every run of the workflow and branch of a dispatch that has its title: ('OK', runs) or UNKNOWN."""
    title = dispatch['correlation']['expected_display_title']
    if title is None:
        return 'UNKNOWN', 'the run title cannot be predicted'
    repository = dispatch['repository']
    query = {'branch': dispatch['ref'], 'event': 'workflow_dispatch'}
    if created_since is not None:
        query['created'] = '>=' + created_since
    state, rows = _listing(reader, f"/repos/{repository}/actions/workflows/{dispatch['workflow']}/runs",
                           query, 'workflow_runs')
    if state != 'OK':
        return 'UNKNOWN', rows
    runs = []
    for row in rows:
        facts, reason = _run_facts(row, repository)
        if facts is None:
            return 'UNKNOWN', reason
        if ' '.join(facts['display_title'].split()) == title:
            runs.append(facts)
    return 'OK', runs


def destination_state(reader, repository, exclusion):
    """FREE, BUSY or UNKNOWN for the group of a destination, with the active runs that were read."""
    active = []
    for status in ACTIVE_STATUSES:
        state, rows = _listing(reader, f'/repos/{repository}/actions/runs', {'status': status},
                               'workflow_runs')
        if state != 'OK':
            return {'state': 'UNKNOWN', 'active': [], 'reason': rows}
        for row in rows:
            # A run that does not say its workflow cannot be shown to be outside the group.
            if not isinstance(row.get('path'), str) or not row['path']:
                return {'state': 'UNKNOWN', 'active': [], 'reason': 'an active run does not say its workflow'}
            if row['path'].split('@', 1)[0] in exclusion['workflows']:
                active.append({'id': row['id'], 'path': row['path'], 'status': row.get('status')})
    active = sorted({row['id']: row for row in active}.values(), key=lambda row: row['id'])
    return {'state': 'BUSY' if active else 'FREE', 'active': active, 'reason': None}


# ---------------------------------------------------------------------------------------------
# Controlled execution: one dispatch of one prepared step, at most once, and what is known after.
# ---------------------------------------------------------------------------------------------

def _authorized(authorize, dispatch):
    """One fresh answer of the caller's authorizer for exactly this dispatch, or None."""
    try:
        answer = authorize(dispatch)
    except Exception:
        return None
    if isinstance(answer, dict) and answer.get('authorized') is True and answer.get('key') == dispatch['key']:
        return answer
    return None


def _intact(dispatch):
    """Whether the request of a dispatch is the one its key names: what is sent is what was prepared."""
    try:
        request = dispatch['request']
        body = request['body']
        identity = {name: dispatch[name] for name in
                    ('repository', 'workflow', 'ref', 'source_sha', 'units', 'destination')}
        identity['inputs'] = body['inputs']
        path = f"/repos/{dispatch['repository']}/actions/workflows/{dispatch['workflow']}/dispatches"
        return dispatch['key'] == digest(identity) and set(body) == {'ref', 'inputs'} \
            and body['ref'] == dispatch['ref'] and set(request) == {'method', 'path', 'body'} \
            and request['method'] == 'POST' and request['path'] == path \
            and body['inputs'].get('sha') == dispatch['workflow_sha']
    except (AttributeError, KeyError, TypeError):
        return False


_FIELD = re.compile(r'- ([a-z][a-z0-9_]*): (\S.*)')


def _decision_fields(text):
    """The field block of the record of an Owner decision, or None when it is not one.

    Read as the handoff parser of this repository reads it: the header on the second line,
    blank lines, then `- name: value` lines up to the first line that is not a field. A field
    given twice is not a record the adapter reads.
    """
    lines = text.split('\n')
    if len(lines) < 2 or lines[1] != DECISION_HEADER:
        return None
    index, fields = 2, {}
    while index < len(lines) and not lines[index].strip():
        index += 1
    while index < len(lines):
        field = _FIELD.fullmatch(lines[index].rstrip())
        if not field:
            break
        if field[1] in fields:
            return None
        value = field[2].strip()
        fields[field[1]] = value[1:-1] if len(value) >= 2 and value[0] == value[-1] == '`' else value
        index += 1
    return fields


class DecisionRecord:
    """A reading of the record of an Owner decision: whether it binds one dispatch. Not an authorizer.

    A record binds a dispatch when the comment is an OWNER_DECISION record of the repository,
    written by a member, never edited, whose decision does not refuse and whose field
    `dispatch_autorizado` is the exact key, which names the workflow, the ref, the inputs, the
    units and the destination. A mention of the key elsewhere in the record, a refusal or a
    pending decision binds nothing. Read twice, it must be the same bytes both times.

    It is deliberately not an authorizer: its answer has no `authorized` field, so `execute`
    reads it as a refusal. The accounts of the project are shared with agents, and a record
    shows that it exists and what it binds, never that a person decided.
    """

    def __init__(self, reader, repository, comment_id):
        self.reader, self.repository, self.comment_id = reader, repository, comment_id
        self.seen = None
        self.reasons = []

    def _refusal(self, body, key):
        text = body.get('body')
        if not isinstance(text, str) or not isinstance(body.get('issue_url'), str) \
                or _epoch(body.get('created_at')) is None:
            return 'the decision record is malformed'
        if not body['issue_url'].startswith(f'https://api.{API_HOST}/repos/{self.repository}/issues/'):
            return 'the decision record is of another repository'
        if not _full(DECISION_MARKER, text.split('\n', 1)[0]):
            return 'the comment is not an OWNER_DECISION record'
        if body.get('author_association') not in DECISION_AUTHORS:
            return 'the decision record was not written by a member of the repository'
        if body['created_at'] != body.get('updated_at'):
            return 'the decision record was edited after it was written'
        fields = _decision_fields(text)
        if fields is None:
            return 'the comment is not an OWNER_DECISION record'
        if fields.get('decisao') not in DECISIONS or fields['decisao'] in DECISIONS_THAT_REFUSE:
            return 'the decision record carries no decision, or one that refuses'
        if not _full(SHA256, key) or fields.get(DECISION_FIELD) != key:
            return 'the decision record does not bind the key of this dispatch'
        seen = hashlib.sha256(text.encode('utf-8')).hexdigest()
        if self.seen not in (None, seen):
            return 'the decision record changed between two reads'
        self.seen = seen
        return None

    def binds(self, dispatch):
        key = _object(dispatch).get('key')
        state, body = _get(self.reader, f'/repos/{self.repository}/issues/comments/{self.comment_id}')
        if state != 'OK':
            reason, decided = 'the decision record was not read', None
        else:
            reason = self._refusal(body, key)
            decided = _epoch(body['created_at']) if reason is None else None
        self.reasons.append(reason)
        return {'binds': reason is None, 'key': key, 'reason': reason, 'decided_at': decided,
                'is_an_authorization': False}


def _epoch(text):
    """Seconds since the epoch of a GitHub timestamp, or None."""
    try:
        return calendar.timegm(time.strptime(text, '%Y-%m-%dT%H:%M:%SZ'))
    except (TypeError, ValueError):
        return None


def _ref_head(reader, repository, ref):
    state, body = _get(reader, f'/repos/{repository}/branches/{ref}')
    head = _object(body.get('commit')).get('sha') if state == 'OK' else None
    return head if _full(SHA, head) else None


def _origin_problem(reader, dispatch):
    """None when the build origin of a dispatch is admissible; else ('UNKNOWN' or 'REFUSED', why)."""
    origin = dispatch['origin_run']
    if origin is None:
        return None
    repository, attempt = dispatch['repository'], origin['attempt']
    if attempt is None:  # the step names only the run: its current attempt is the one read
        state, body = _get(reader, f"/repos/{repository}/actions/runs/{origin['run_id']}")
        attempt = body.get('run_attempt') if state == 'OK' else None
        if not isinstance(attempt, int) or isinstance(attempt, bool):
            return 'UNKNOWN', 'the origin run was not read'
    problems = check_build_origin(
        observe_run(reader, repository, origin['run_id'], attempt), dispatch['source_sha'])
    if problems:
        return ('UNKNOWN' if problems[0]['code'] == 'origin_not_read' else 'REFUSED'), problems[0]['detail']
    return None


def _expect(dispatch):
    return {'path': dispatch['workflow_path'], 'head_branch': dispatch['ref'],
            'head_sha': dispatch['workflow_sha'], 'event': 'workflow_dispatch',
            'display_title': dispatch['correlation']['expected_display_title']}


def _not_this_dispatch(run, dispatch, record):
    """Why a run cannot be the run of the recorded attempt; nothing when every identifier agrees.

    The title is one identifier among the ones the API gives: the workflow path, the branch, the
    commit, the event, the time of creation, the actor and the ids that existed before.
    """
    reasons = []
    expect = _expect(dispatch)
    for name in sorted(expect):
        got = ' '.join(run[name].split()) if name == 'display_title' else run[name]
        if got != expect[name]:
            reasons.append(f'{name} is not the expected one')
    if run['id'] in record['known']:
        reasons.append('the run existed before the dispatch')
    created = _epoch(run['created_at'])
    if created is None or created < record['not_before'] - CLOCK_SKEW \
            or created > record['not_after'] + CLOCK_SKEW:
        reasons.append('the run was not created in the window of the dispatch')
    if record['actor'] is not None and run['triggering_actor'] != record['actor']:
        reasons.append('the run was triggered by another actor')
    return reasons


def result_identity(dispatch, observation):
    """The identity of an observed run in the names the cycle core reads in a result, or None."""
    run = observation.get('run') if isinstance(observation, dict) else None
    if run is None or observation['state'] not in ('COMPLETED', 'IN_FLIGHT'):
        return None
    return {'workflow': dispatch['workflow'], 'run_id': run['id'], 'attempt': run['run_attempt'],
            'workflow_sha': run['head_sha'], 'source_sha': dispatch['source_sha']}


def _title_pending(observed):
    """True when the only thing that is off in a read-back run is its title.

    Right after the dispatch the run of the response can be read before the title of its `run-name` is the
    one rendered (#239, first real proof: the title read then differed, the same run read afterwards had the
    expected one). The title is the weakest identifier of a run, so this never accepts anything: it only
    allows another read, within the polls of the call. Any other mismatch (workflow path, branch, commit,
    event, origin of a job or artifact) is refused at once, and a title that never becomes the expected one
    ends as AMBIGUOUS when the polls are used.
    """
    return observed['state'] == 'REFUSED' and bool(observed['refusals']) and all(
        item['code'] == 'identity_mismatch' and item['detail'].startswith('display_title is not the expected one')
        for item in observed['refusals'])


def _settle(dispatch, reader, record, response, polls, wait, *, created_since=None):
    """What is known after the dispatch call. It reads and never sends: it has no transport.

    `response` is {"status", "run_id", "urls_agree"} as the answer gave them. Returns the
    outcome, the reason, how the run was correlated, the observation and the candidate ids.
    """
    repository, status, run_id = dispatch['repository'], response['status'], response['run_id']
    if status == 200 and run_id is not None:
        how = 'workflow_run_id of the dispatch response, read back'
        if run_id in record['known']:
            return 'AMBIGUOUS', 'the response names a run that existed before the dispatch', how, None, []
        if not response['urls_agree']:
            return 'AMBIGUOUS', 'the response names a run id and the address of another run', how, None, []
        observed = observe_run(reader, repository, run_id, 1, _expect(dispatch))
        for _ in range(polls - 1):
            if observed['state'] not in ('UNKNOWN', 'NOT_FOUND') and not _title_pending(observed):
                break
            wait()
            observed = observe_run(reader, repository, run_id, 1, _expect(dispatch))
        if observed['state'] == 'REFUSED':  # for one, a branch that moved before the dispatch arrived
            why = observed['refusals'][0]['detail']
            return 'AMBIGUOUS', f'the run of the response is not the one that was asked for: {why}', \
                how, observed, []
        if observed['state'] in ('UNKNOWN', 'NOT_FOUND'):
            return 'DISPATCHED_UNREAD', 'the run id is known and its read-back did not complete', \
                how, observed, []
        wrong = _not_this_dispatch(observed['run'], dispatch, record)
        if wrong:
            return 'AMBIGUOUS', f'the run of the response is not of this dispatch: {wrong[0]}', \
                how, observed, []
        return 'DISPATCHED', None, how, observed, []
    if isinstance(status, int) and 400 <= status < 500:
        return 'REJECTED', f'the API answered {status}; the adapter does not repeat the request', \
            None, None, []

    # 204, a 200 that names no run, a 5xx, a timeout or no answer: a run may exist and its id
    # is not known. Reconcile by listing, never by sending again.
    said = 'the dispatch was accepted without run details' if status in (200, 204) \
        else 'the dispatch had no usable answer'
    how = 'by listing: every identifier agrees, which does not show that the run is of this dispatch'
    candidates, state = [], None
    for round_ in range(polls):
        if round_:
            wait()
        state, after = runs_like(reader, dispatch, created_since=created_since)
        if state == 'OK':
            candidates = [run for run in after if not _not_this_dispatch(run, dispatch, record)]
            if candidates:
                break
    ids = [run['id'] for run in candidates]
    if state != 'OK':
        return 'AMBIGUOUS', f'{said}, and the runs were not read afterwards', None, None, []
    if len(candidates) == 1:
        observed = observe_run(reader, repository, ids[0], 1, _expect(dispatch))
        return 'RECONCILED_BY_LISTING', f'{said}; one new run agrees with it', how, observed, ids
    if candidates:
        return 'AMBIGUOUS', f'{said}, and more than one new run agrees with it', None, None, ids
    return 'AMBIGUOUS', f'{said}; no new run was listed, which does not show that none started', \
        None, None, []


def _response(answer, repository):
    """The status and the run id of a transport answer, and whether its addresses name that run."""
    answer = _object(answer)
    status, body = answer.get('status'), _object(answer.get('body'))
    status = status if isinstance(status, int) and not isinstance(status, bool) else None
    run_id = body.get('workflow_run_id')
    run_id = run_id if isinstance(run_id, int) and not isinstance(run_id, bool) and run_id > 0 else None
    addresses = {'run_url': f'https://api.{API_HOST}/repos/{repository}/actions/runs/{run_id}',
                 'html_url': f'https://{API_HOST}/{repository}/actions/runs/{run_id}'}
    agree = all(body[name] == address for name, address in addresses.items() if name in body)
    return {'status': status, 'run_id': run_id, 'urls_agree': agree, 'error': answer.get('error'),
            'api_version': answer.get('api_version')}


def _polls(context):
    polls = context.get('polls', 1)
    return polls if isinstance(polls, int) and not isinstance(polls, bool) and 1 <= polls <= 60 else 1


def _result(dispatch):
    return {'key': _object(dispatch).get('key'), 'outcome': None, 'reason': None,
            'repetition': 'ALLOWED', 'dispatch_calls': 0, 'run': None, 'correlation': None,
            'candidates': [], 'identity': None, 'response': None, 'window': None, 'actor': None,
            'journal': None, 'destination_after': None}


def _as_prepared(dispatch, directory):
    """Whether every field of a dispatch is what the workflow files prepare for its request now.

    The key names the request, not what was derived from it. So the derived fields the guards
    read (the origin run, the exclusion, the expected title, what the workflow declares) are
    prepared again from the request and the workflow files, and each must be equal. Only
    `would_send` is left out: it is the view of the transport that prepared it.
    """
    if not isinstance(directory, (str, Path)) or not str(directory):
        return False
    step = {'units': dispatch['units'], 'workflow': dispatch['workflow'], 'ref': dispatch['ref'],
            'source_sha': dispatch['source_sha'], 'destination': dispatch['destination'],
            'inputs': dispatch['request']['body']['inputs']}
    try:
        report = prepare_document({'schema': SCHEMA, 'repository': dispatch['repository'],
                                   'source_sha': dispatch['source_sha'], 'steps': [step]}, directory)
    except Exception:  # a directory that cannot be read prepares nothing
        return False
    if not report['accepted'] or len(report['steps']) != 1:
        return False
    again = report['steps'][0]['dispatch']
    return set(again) == set(dispatch) and all(
        again[name] == dispatch[name] for name in again if name != 'would_send')


def execute(dispatch, transport, reader, context, authorize, journal=None, clock=None, wait=None):
    """Dispatch one prepared step at most once, and say exactly what is known afterwards.

    `context` is explicit: {"execute": True, "workflows": <directory>, "holding_groups": [...],
    "acknowledged_prior_runs": [...], "polls": n}. `authorize` is the caller's check of the
    operational authorization; it is asked before anything is read and again immediately before
    the dispatch. A file that says "authorized" is not that check, and this function builds none.

    The key of the dispatch is what the authorizer answers for, so the request must be the one
    the key names: a request that was changed after it was prepared is refused. The fields
    derived at preparation (the origin run, the exclusion, the expected title) are not named by
    the key, so they are prepared again from the request and the workflow files of
    `context["workflows"]` and must be equal; a workflow file that changed since is a refusal.

    The attempt is recorded in `journal` before the request leaves, and a key that already has a
    recorded attempt is not sent: an ambiguous result therefore blocks repetition for whoever
    shares the journal. The journal is not what keeps a second operator out: that is read from
    the service before the dispatch and again after it (`destination_after`), and is not a
    lock. `clock` dates the window of the call; `wait` is called between reads.

    The result has `outcome` and `repetition`. `repetition` is ALLOWED only when the adapter can
    show that this call sent nothing and no earlier attempt is recorded; after the dispatch call
    it is always BLOCKED. Exactly-once is not promised: the API is called once, and that is all.
    """
    result = _result(dispatch)
    clock = time.time if clock is None else clock
    wait = (lambda: None) if wait is None else wait

    def stop(outcome, reason):
        result['outcome'], result['reason'] = outcome, reason
        return result

    if not isinstance(context, dict) or context.get('execute') is not True:
        return stop('DRY_RUN', 'execution was not asked explicitly')
    if not _intact(dispatch):
        return stop('REFUSED', 'the request is not the one that was prepared under this key')
    if not _as_prepared(dispatch, context.get('workflows')):
        return stop('REFUSED', 'the dispatch is not what the workflow files prepare for this request')
    if journal is None:
        return stop('REFUSED', 'there is no journal to record the attempt before it is sent')
    if not _authorized(authorize, dispatch):
        return stop('NOT_AUTHORIZED', 'the authorizer did not authorize this dispatch')
    exclusion = dispatch['exclusion']
    groups = {exclusion['group']} | {
        block['group'] for block in concurrency_groups(dispatch['workflow_declares'])}
    if groups & set(context.get('holding_groups') or ()):
        return stop('REFUSED', 'the caller holds a concurrency group the dispatched run waits on')
    key, repository = dispatch['key'], dispatch['repository']

    def earlier_attempt():
        try:
            return journal.read(key) != (None, None)
        except Exception:
            return True  # a journal that cannot be read is never read as an empty one

    if earlier_attempt():
        result['repetition'] = 'BLOCKED'
        return stop('PRIOR_ATTEMPT_EXISTS',
                    'an attempt of this key is recorded: reconcile it, do not resend')

    head = _ref_head(reader, repository, dispatch['ref'])
    if head is None:
        return stop('UNKNOWN', 'the head of the ref was not read')
    if head != dispatch['workflow_sha']:
        return stop('REFUSED', 'the ref does not point at the sha input')
    problem = _origin_problem(reader, dispatch)
    if problem:
        return stop(*problem)

    # Who the credential is, when it can say so: the token of a workflow cannot, and then the
    # actor of a run is not compared.
    state, body = _get(reader, '/user')
    actor = body.get('login') if state == 'OK' and isinstance(body.get('login'), str) else None
    result['actor'] = actor if actor is not None else 'NOT_COMPARED'

    state, before = runs_like(reader, dispatch)
    if state != 'OK':
        return stop('UNKNOWN', f'earlier runs were not read: {before}')
    known = sorted(run['id'] for run in before)
    if known != sorted(context.get('acknowledged_prior_runs') or ()):
        result['candidates'] = known
        return stop('PRIOR_RUN_EXISTS', 'runs with this title exist that the action does not name')

    busy = destination_state(reader, repository, exclusion)
    if busy['state'] != 'FREE':
        result['candidates'] = [row['id'] for row in busy['active']]
        return stop('DESTINATION_' + busy['state'], 'the group of the destination is not free')

    answer = _authorized(authorize, dispatch)
    if not answer:
        return stop('NOT_AUTHORIZED', 'the authorization did not hold immediately before the dispatch')
    # A decision that says when it was made must be newer than every run it would repeat; the
    # two times are of the same clock, the one of the service.
    decided = answer.get('decided_at')
    if decided is not None and not (isinstance(decided, int) and not isinstance(decided, bool) and all(
            _epoch(run['created_at']) is not None and _epoch(run['created_at']) < decided for run in before)):
        return stop('NOT_AUTHORIZED',
                    'the decision is not newer than a run with this title that it would repeat')

    record = {'key': key, 'known': known, 'actor': actor, 'not_before': int(clock()), 'not_after': None}
    try:
        begun = journal.begin(key, record)
    except Exception:
        return stop('REFUSED', 'the attempt could not be recorded, so it was not sent')
    if begun is not True:
        result['repetition'] = 'BLOCKED'
        return stop('PRIOR_ATTEMPT_EXISTS', 'an attempt of this key was recorded meanwhile')

    # A governed authorization carries the absolute validity interval of its verified decision.
    # Disk IO to reserve the attempt may cross either boundary after the authorizer returned.
    if 'valid_until' in answer and not (type(answer.get('valid_from')) is int and type(answer['valid_until']) is int
                                        and answer['valid_from'] <= clock() < answer['valid_until']):
        return stop('NOT_AUTHORIZED', 'the authorization expired before the request could be sent')
    result['dispatch_calls'] = 1
    result['repetition'] = 'BLOCKED'
    try:
        answer = transport.dispatch(dispatch['request'])
    except Exception as error:
        answer = {'status': None, 'body': None, 'error': type(error).__name__}
    record['not_after'] = int(clock())
    response = _response(answer, repository)
    result['response'] = {name: response[name] for name in ('status', 'run_id', 'error', 'api_version')}
    result['window'] = {'not_before': record['not_before'], 'not_after': record['not_after']}
    outcome, reason, result['correlation'], result['run'], result['candidates'] = _settle(
        dispatch, reader, record, response, _polls(context), wait)
    result['identity'] = result_identity(dispatch, result['run']) if outcome in (
        'DISPATCHED', 'RECONCILED_BY_LISTING') else None
    # Another operator is not kept out by a journal: what the group of the destination shows
    # after the dispatch is read and said, so a second run in it is seen, not presumed absent.
    after = destination_state(reader, repository, exclusion)
    own = result['identity']['run_id'] if result['identity'] else None
    result['destination_after'] = {
        'state': after['state'],
        'other_active_runs': [row['id'] for row in after['active'] if row['id'] != own]}
    try:
        journal.finish(key, {'key': key, 'outcome': outcome, 'reason': reason,
                             'response': result['response'], 'window': result['window'],
                             'candidates': result['candidates']})
        result['journal'] = 'RECORDED'
    except Exception:
        result['journal'] = 'RESULT_NOT_RECORDED'
    return stop(outcome, reason)


def reconcile(dispatch, reader, journal, context=None, clock=None, wait=None):
    """Read again what a recorded attempt of a dispatch left. It sends nothing: it takes no transport.

    The run id of the earlier answer, when there was one, is read back; otherwise the runs are
    listed and compared with every identifier of the attempt. `repetition` stays BLOCKED: when
    and whether the step is sent again is a decision outside the adapter. `context` names the
    workflow files the dispatch is checked against, as in `execute`, and may bound the reads.
    """
    result = _result(dispatch)
    result['repetition'] = 'BLOCKED'
    clock = time.time if clock is None else clock
    wait = (lambda: None) if wait is None else wait

    def stop(outcome, reason):
        result['outcome'], result['reason'] = outcome, reason
        return result

    if not _intact(dispatch):
        return stop('REFUSED', 'the request is not the one that was prepared under this key')
    if not _as_prepared(dispatch, _object(context).get('workflows')):
        return stop('REFUSED', 'the dispatch is not what the workflow files prepare for this request')
    try:
        attempt, earlier = journal.read(dispatch['key'])
    except Exception:
        return stop('UNKNOWN', 'the journal was not read')
    if attempt is None:
        if earlier is None:
            result['repetition'] = 'ALLOWED'
            return stop('NO_ATTEMPT', 'no attempt of this key is recorded')
        return stop('UNKNOWN', 'the journal has a result without its attempt')
    earlier = _object(earlier)
    window, response = _object(earlier.get('window')), _object(earlier.get('response'))
    known, start, actor = attempt.get('known'), attempt.get('not_before'), attempt.get('actor')
    end = window.get('not_after', int(clock()))  # an attempt that never closed is open until now
    if attempt.get('key') != dispatch['key'] or not isinstance(known, list) \
            or not all(isinstance(item, int) and not isinstance(item, bool)
                       for item in known + [start, end]) \
            or not (actor is None or isinstance(actor, str)):
        return stop('UNKNOWN', 'the recorded attempt is not readable')
    record = {'key': dispatch['key'], 'known': known, 'actor': actor, 'not_before': start, 'not_after': end}
    answer = {'status': response.get('status'), 'body': {'workflow_run_id': response.get('run_id')}}
    result['window'] = {'not_before': start, 'not_after': end}
    result['actor'] = actor if actor is not None else 'NOT_COMPARED'
    outcome, reason, result['correlation'], result['run'], result['candidates'] = _settle(
        dispatch, reader, record, _response(answer, dispatch['repository']), _polls(_object(context)), wait)
    result['identity'] = result_identity(dispatch, result['run']) if outcome in (
        'DISPATCHED', 'RECONCILED_BY_LISTING') else None
    return stop(outcome, reason)


def follow(reader, repository, run_id, attempt, expect, polls, wait):
    """Observe an attempt up to `polls` times, calling `wait()` between reads; the last observation.

    It holds nothing while it waits: no lock, no concurrency group and no open request.
    """
    observed = observe_run(reader, repository, run_id, attempt, expect)
    for _ in range(max(0, polls - 1)):
        if observed['state'] != 'IN_FLIGHT':
            break
        wait()
        observed = observe_run(reader, repository, run_id, attempt, expect)
    return observed


def read_state(dispatch, reader):
    """What a prepared dispatch would meet now, read with GET only. It decides nothing."""
    head = _ref_head(reader, dispatch['repository'], dispatch['ref'])
    problem = _origin_problem(reader, dispatch)
    state, runs = runs_like(reader, dispatch)
    return {
        'key': dispatch['key'],
        'ref_head': {'sha': head,
                     'is_the_sha_input': None if head is None else head == dispatch['workflow_sha']},
        'origin': {'named': dispatch['origin_run'] is not None,
                   'state': 'ADMISSIBLE' if problem is None else problem[0],
                   'reason': None if problem is None else problem[1]},
        'runs_with_the_title': {'read': state, 'runs': [
            {'id': run['id'], 'status': run['status'], 'conclusion': run['conclusion'],
             'head_sha': run['head_sha'], 'created_at': run['created_at']} for run in runs]
            if state == 'OK' else [], 'reason': None if state == 'OK' else runs},
        'destination': destination_state(reader, dispatch['repository'], dispatch['exclusion']),
    }


def recurrence_facts(reader, repository, workflows):
    """What a schedule would depend on, read and not changed: nothing here enables one.

    A scheduled workflow runs on the latest commit of the default branch, and a dispatch needs
    the workflow file on that branch. No frequency, time zone or activation is proposed.
    """
    state, body = _get(reader, f'/repos/{repository}')
    branch = body.get('default_branch') if state == 'OK' else None
    try:
        names = sorted(path.name for path in workflows.directory.iterdir()
                       if path.suffix in ('.yml', '.yaml') and path.is_file())
        scheduled = [name for name in names if 'schedule' in workflows.facts(name)['triggers']]
    except (ShapeError, UnicodeDecodeError, OSError):
        scheduled = None
    branch = branch if isinstance(branch, str) else None
    return {'default_branch': branch,
            'admitted_ref_is_the_default_branch': None if branch is None else branch == ADMITTED_REF,
            'workflows_with_a_schedule_trigger': scheduled, 'schedule_enabled_by_the_adapter': False}


# ---------------------------------------------------------------------------------------------
# Command line. Dry-run and offline unless an option asks for a read. It never dispatches.
# ---------------------------------------------------------------------------------------------

def _refused_report(code, detail):
    report = prepare_document(None, '.')
    report['document_refusals'] = [refusal(code, detail)]
    return report


def _observe_command(arguments, reader, directory):
    """`--run`: one attempt of one run, read by exact identity. Returns the output and the exit."""
    out = {'adapter': 'cycle_actions_adapter', 'schema': SCHEMA, 'mode': 'observe',
           'repository': REPOSITORY, 'api_version': API_VERSION, 'dispatches_sent': 0}
    attempt = arguments.attempt
    if attempt is None:  # the current attempt of the run, said by the run itself
        state, body = _get(reader, f'/repos/{REPOSITORY}/actions/runs/{arguments.run}')
        attempt = body.get('run_attempt') if state == 'OK' else None
        if not isinstance(attempt, int) or isinstance(attempt, bool):
            out.update(observation=None, reason='the run was not read', reads=len(reader.calls))
            return out, 3 if state == 'NOT_FOUND' else 4
    observed = observe_run(reader, REPOSITORY, arguments.run, attempt)
    out['observation'] = observed
    name = (observed['run'] or {}).get('path', '').rpartition('/')[2]
    try:
        facts = Workflows(directory).facts(name) if _full(r'[a-z0-9][a-z0-9-]*\.yml', name) else None
    except (OSError, ShapeError, UnicodeDecodeError):
        facts = None
    # The writer jobs are the ones of the workflow file of this checkout, not of the run's commit.
    out['classification'] = classify(observed, writer_jobs(facts)) if facts else None
    if arguments.source_sha:
        out['build_origin_refusals'] = check_build_origin(observed, arguments.source_sha)
    out['reads'] = len(reader.calls)
    return out, {'COMPLETED': 0, 'IN_FLIGHT': 0, 'UNKNOWN': 4}.get(observed['state'], 3)


def main(argv=None, opener=None, clock=None, wait=None):
    """The command line. `opener`, `clock` and `wait` exist so a test can replace the connection,
    the clock and the pause; a real invocation passes none of them."""
    parser = argparse.ArgumentParser(
        description='Prepare, in dry-run, the workflow dispatches of resolved steps of the cycle, '
                    'and read runs. This command never dispatches.')
    parser.add_argument('--steps', help='JSON document of resolved steps')
    parser.add_argument('--out', help='file to write the output to; standard output when absent')
    parser.add_argument('--workflows', help='directory of the workflow files; this checkout by default')
    parser.add_argument('--read', action='store_true',
                        help='also read, with GET only, the state each prepared dispatch would meet')
    parser.add_argument('--decision', type=int,
                        help='with --read: id of an OWNER_DECISION comment, to say which keys it binds')
    parser.add_argument('--run', type=int, help='read one run by its id, with GET only')
    parser.add_argument('--attempt', type=int, help='the attempt of --run; its current one when absent')
    parser.add_argument('--source-sha', help='with --run: check the run as the build origin of this commit')
    parser.add_argument('--execute', action='store_true',
                        help='refused: autonomous execution is closed; the operator dispatches')
    parser.add_argument('--reconcile', action='store_true',
                        help='read again a recorded attempt: needs --key and --journal; sends nothing')
    parser.add_argument('--key', help='with --reconcile: the step_sha256 of one prepared step')
    parser.add_argument('--journal', help='with --reconcile: directory where the attempt was recorded')
    parser.add_argument('--polls', type=int, default=5, help='reads to wait for a new run to be listed')
    parser.add_argument('--timeout', type=int, default=CLIENT_TIMEOUT, help='seconds per call of the client')
    arguments = parser.parse_args(argv)
    if (arguments.steps is None) == (arguments.run is None):
        parser.error('exactly one of --steps and --run is needed')
    if arguments.run is not None and (arguments.read or arguments.execute or arguments.reconcile):
        parser.error('--run reads one run and takes no other mode')
    if arguments.read + arguments.execute + arguments.reconcile > 1:
        parser.error('--read, --execute and --reconcile exclude each other')
    if arguments.reconcile and not (arguments.key and arguments.journal):
        parser.error('--reconcile needs --key and --journal')
    if arguments.decision is not None and not arguments.read:
        parser.error('--decision is read with --read and authorizes nothing')
    if not 1 <= arguments.timeout <= 600 or not 1 <= arguments.polls <= 60:
        parser.error('--timeout is 1 to 600 seconds and --polls is 1 to 60')

    directory = arguments.workflows or Path(__file__).resolve().parents[2] / WORKFLOWS_DIRECTORY
    pause = (lambda: time.sleep(3)) if wait is None else wait
    status = None
    if arguments.run is not None:
        output, status = _observe_command(arguments, HttpReader(opener, None, arguments.timeout), directory)
    elif arguments.execute:
        # No transport and no authorizer are built here: nothing this command can read is a
        # verifiable authorization. The operator dispatches the prepared request.
        output = _refused_report('execution_closed', 'autonomous execution is closed: prepare with '
                                 '--steps, and the operator dispatches under the real authorization')
    else:
        try:
            document = json.loads(Path(arguments.steps).read_text(encoding='utf-8'))
        except (OSError, ValueError) as error:
            output = _refused_report('steps_not_readable', type(error).__name__)
        else:
            output = prepare_document(document, directory)
    if status is None and output['accepted'] and (arguments.read or arguments.reconcile):
        reader = HttpReader(opener, None, arguments.timeout)
        prepared = {step['step_sha256']: step['dispatch'] for step in output['steps']}
        if arguments.read:
            output['mode'] = 'dry-run with reads'
            output['live'] = [read_state(prepared[key], reader) for key in output['sequence']]
            output['recurrence'] = recurrence_facts(reader, REPOSITORY, Workflows(directory))
            if arguments.decision is not None:
                record = DecisionRecord(reader, REPOSITORY, arguments.decision)
                output['decision_record'] = {
                    'comment': arguments.decision, 'is_an_authorization': False,
                    'keys': [record.binds(prepared[key]) for key in output['sequence']]}
            output['reads'] = len(reader.calls)
        elif arguments.key not in prepared:
            output = _refused_report('key_not_prepared', 'the key is not a prepared step of the document')
        else:
            dispatch = prepared[arguments.key]
            context = {'workflows': directory, 'polls': arguments.polls}
            result = reconcile(dispatch, reader, FileJournal(arguments.journal), context, clock, pause)
            output = {'adapter': 'cycle_actions_adapter', 'schema': SCHEMA, 'mode': 'reconcile',
                      'repository': REPOSITORY, 'api_version': API_VERSION, 'key': arguments.key,
                      'would_send': dispatch['would_send'], 'result': result,
                      'reads': len(reader.calls), 'dispatches_sent': 0}
            # 0: one run is identified; `correlation` says how. 3: no attempt is recorded.
            # 4: an attempt exists and no single run is identified.
            confirmed = result['outcome'] in ('DISPATCHED', 'RECONCILED_BY_LISTING')
            status = 0 if confirmed else 4 if result['repetition'] == 'BLOCKED' else 3
    if status is None:
        status = 0 if output['accepted'] else 3
    text = canonical(output)
    if arguments.out:
        Path(arguments.out).write_text(text, encoding='utf-8')
    else:
        sys.stdout.write(text)
    return status


if __name__ == '__main__':
    sys.exit(main())
