#!/usr/bin/env python3
"""Cycle runner of DEV (#179 cut 1, #239): the healthy chain, dispatched by one run, no human step.

Usage (inside the run of ``.github/workflows/cycle-dev.yml``; the files and the variables are the ones the
workflow gives it)::

    python pipeline/scripts/cycle_runner.py run --sha <40 hex> --units "<unit> [<unit>...]" \
        --cli <distroless-factory> --workflows .github/workflows --out-dir DIR --journal-dir DIR

The runner dispatches, one after the other and each one at most once, the workflows that already exist:
build-scan-publish, sign (one run per unit), release-register, consumer smoke (one run per unit),
approval by policy, promotion and independent read. It has one credential, the ``GITHUB_TOKEN`` of its own
run with ``actions: write`` and ``contents: read``; it has no AWS access, no OIDC token and no role. Every
dispatch, every read of a run and the exclusion by destination go through ``cycle_actions_adapter.py``
(workflow conformance, the shapes of the inputs, the journal, the correlation of the run); the catalog is read
through ``catalog_unit.py``. The cycle core, the composition and the observer are not used: see "What it does
not do".

What it generates, so that nobody types it (#239):

* window: ``dev-v2-cycle-r<run id>``, one per cycle (the run of the runner; a re-run of the same run is the
  same cycle), inside ``^[a-z0-9][a-z0-9-]{2,62}$``.
* config_sha256: the SHA-256 of the ``dev.toml`` that the shared step of ``promote-dev.yml`` writes for that
  window, rendered from the ``promote-dev.yml`` of the pinned commit (the template between the markers of that
  step) and the three repository variables. Mechanism: the same text the workflow's here-document renders; the
  tests render the real block with bash and compare. What it is not: an authorization. With both sides
  generated in one cycle the equality of the hash is an integrity check of the cycle; each workflow still
  compares the hash with the configuration it renders itself, and the authorization is the policy that the
  approval workflow evaluates.
* op id of the cycle: ``op-cycle-r<run id>-a<attempt>``, new at every attempt. The promotion keeps deriving
  its own ``op-promote-...`` from its run.
* the chained values: ``build_run`` and ``release`` from the build run that was dispatched; ``digests`` from
  the ``publish-evidence`` artifact of that run, checked against the catalog of the pinned commit and against
  its own read-back; ``signature`` and the evidence references from the run that produced each of them;
  ``smoke_runs`` from the consumer smoke run of each unit; ``operation`` and ``operation_sha`` from the
  promotion run.

Rules, each with the mechanism that holds it and what it does not cover:

* The commit of a dispatch is the head of ``develop`` at that moment, and only a proven head. Every workflow of the
  chain runs the file of the ref it was dispatched on and refuses a ``sha`` that is not the head of that ref
  (``sha == GITHUB_SHA``); a dispatch cannot pin an older commit. So when ``develop`` moves in the middle of the
  cycle the next stages run on the new head, and the cycle goes on only when it is proven, by the API, that nothing
  the cycle consumes changed: (1) the sha the cycle started at is the base of the new head (``compare`` says
  ``ahead``, ``behind_by`` 0, same base and merge base, no rewrite; and, after a first advance, the last accepted
  head is an ancestor too); (2) the list of changed files is whole (the API shows at most 300, so 300 or more is
  a HOLD, and the commits listed are exactly ``total_commits``, the last one the new head, at most 50); (3) every
  changed file, and the old name of every renamed one, is in the closed list of inert paths: ``docs/`` except
  ``docs/engineering/contrato-composicao-cli-cl-09.md`` (the promotion hashes it into the attestation), and the
  files ``AGENTS.md``, ``CONTRIBUTING.md`` and ``CONTRIBUTORS.md`` of the root. Everything else is consumed
  (workflows, ``pipeline/``, ``src/`` and ``setup.py``/``pyproject.toml``, ``policies/``, ``tools/``, ``infra/``,
  ``hosted/``, the tests and ``README.md``, which ``pyproject.toml`` reads) and holds the cycle. The comparison is
  always against the sha the cycle started at, so every stage ran on consumed files equal to the ones the runner
  itself read (its installed CLI, catalog, workflow files and the ``promote-dev.yml`` of the hash). Anything not
  proven is a HOLD with its own code (``DEVELOP_MOVED_NOT_READ``, ``_NOT_AHEAD``, ``_TOO_LARGE``,
  ``_INCOMPLETE``, ``_CONSUMED``, ``_LIMIT``) and the data of the comparison. At most six heads are accepted per
  cycle. The adapter reads the head again before the dispatch and refuses one whose ``sha`` is not the head. Not
  covered: a push between that read and the dispatch (the workflows refuse it with ``sha == GITHUB_SHA``) and a
  consumer of an inert path that this reading of the repository did not find.
* The two commits of the chain. ``source_sha`` is the build origin: the ``head_sha`` of the build run, which is
  the head the build was dispatched at. It is what the release records, what ``sign``, ``release-register`` and
  ``approve-policy`` read from the build run, and what the independent read compares (``source_sha`` input equal
  to the ``head_sha`` of the build, not to the ``sha`` of its own stage). Once the build ran it never changes: the
  later stages name it as ``source_sha`` and the adapter checks it against the build run. The ``sha`` input of
  each stage is the proven head at its dispatch.
* No step without the real inputs. A step is prepared by the adapter from the inputs the workflow declares; one
  the adapter refuses is a HOLD, never a dispatch with something left out.
* A failure stops the cycle. Any run that is not completed with ``success``, a dispatch the adapter could not
  settle (rejected, ambiguous, a run with that title that already exists, a destination in use) and a value that
  cannot be read back are HOLD: no later stage is dispatched, nothing is skipped, nothing is retried. The one
  read that is repeated is the read-back of a run whose only difference is its title (not rendered yet): the
  adapter reads it again within the polls of the step and never accepts a title that is not the expected one.
  The budget is checked before every dispatch and while a run is awaited. A download of the evidence that fails
  in transport is HOLD ``ARTIFACT_TRANSPORT``; the listing must give the digest and the signed address must be
  of the artifact storage.
  Not covered: what a failed run left in the destination; the record says the run, and the independent read
  and the policy are what judge the destination.
* TRUST, SCAN, coverage, the consumer smoke result and the approval are judged by the workflows and by the
  policy, inside their own runs. The runner reads only the conclusion of each run and the evidence it must
  hand to the next step. It never approves and never promotes: it dispatches the workflows that do.
* One consumer smoke run per unit, and a build, a registration, an approval, a promotion and an independent
  read for the whole selection; sign runs per unit. The adapter refuses two steps of one unit and workflow.
* Authorization. The adapter asks for an authorizer. The one here answers yes only inside the run of
  ``cycle-dev.yml`` dispatched on ``develop`` of this repository, for a workflow of the chain, for DEV, at the
  sha of the cycle. It is the decision of the owner to run the proven DEV chain without a human step (D51,
  D52), applied by the context of this run; it is not a record of an owner decision and it is not read from
  anything a dispatch can write.
* A re-run of the same run (another attempt) is the same cycle with a new cycle op id. The adapter finds the
  build run of the first attempt by its title and stops with HOLD ``PRIOR_RUN_EXISTS`` before dispatching:
  nothing is written twice. Resuming a cycle from its last proven stage is not done here.
* The record. ``cycle-record.json`` is written after each stage and holds only identifiers: run ids, urls of
  runs, units, the window, the hash of the configuration, the chain of shas (``continuity``: the sha the cycle
  started at, the build sha, and each accepted advance with its base, head, number of commits and files, the
  inert paths and the stage it came before) and, in a HOLD, its code, the data of the comparison and the
  expected and observed run titles (unit ids and the window). The three repository variables are masked by the runner before it prints
  anything and never written to the record; the header of the workflow step lists its environment before the
  runner starts, so the log of the step still shows the repository variables (open, see the workflow).

What it does not do: it does not choose units (the units are the input; the selector is #216), it does not
read the cycle resolver, the cycle core, the composition or the observer, it does not enable a schedule, it does
not follow ``develop`` past an advance it cannot prove, it does not cancel, re-run or resume anything, and it
does not read the destination. The adapter's real reader and transport have been exercised only against simulated answers.

Exit 0: every stage of the chain ended with success. Exit 3: HOLD (the record says where and why). Exit 2: wrong
usage, or the context of the run is not the one the cycle is authorized in.
"""
import sys
sys.dont_write_bytecode = True

import argparse
import hashlib
from http.client import HTTPException
import io
from importlib import util
import json
import os
from pathlib import Path
import re
import time
import zipfile
from urllib.error import HTTPError
from urllib.request import Request, build_opener, HTTPRedirectHandler


def _sibling(name):
    """A component of the cycle, loaded from the folder of this file without touching sys.path."""
    path = Path(__file__).resolve().with_name(f'{name}.py')
    loaded = sys.modules.get(name)
    if loaded is not None and getattr(loaded, '__file__', None) == str(path):
        return loaded
    spec = util.spec_from_file_location(name, path)
    module = util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


adapter = _sibling('cycle_actions_adapter')
catalog_unit = _sibling('catalog_unit')

SCHEMA = 1
RECORD = 'cycle-record'
REPOSITORY = adapter.REPOSITORY
WORKFLOW_FILE = 'cycle-dev.yml'
OWN_GROUP = 'factory-v2-cycle-DEV'
WINDOW = re.compile(r'[a-z0-9][a-z0-9-]{2,62}')
WINDOW_PREFIX = 'dev-v2-cycle-r'
MAX_UNITS = 4              # a budget of one run (the job limit is 360 minutes), not a rule of the chain
# Continuity when develop advances in the middle of a cycle (#239 cut 3a). The list is closed: a path that is not
# in it is consumed by the chain and holds the cycle. The one file of docs/ the promotion reads (it hashes it
# into the attestation) is not inert; README.md is read by pyproject.toml, so it is not either.
INERT_DIRECTORY = 'docs/'
CONSUMED_DOCUMENT = 'docs/engineering/contrato-composicao-cli-cl-09.md'
INERT_FILES = ('AGENTS.md', 'CONTRIBUTING.md', 'CONTRIBUTORS.md')
MAX_ADVANCE_COMMITS = 50   # commits between the start of the cycle and a new head (the API lists up to 250)
COMPARE_FILES_SHOWN = 300  # the API shows up to 300 files for the whole comparison: a list this long may be cut
MAX_ADVANCES = 6           # distinct heads a cycle accepts after the one it started at
COMPARE_PAGE = 100
REGISTRY_PREFIX = 'image-base-'
EVIDENCE_PREFIX = 'publish-evidence-'
MAX_EVIDENCE_BYTES = 1_000_000
# The signed address the API redirects an artifact download to (read from the real service, #239): the blob
# storage of the artifacts. Any other host is a HOLD, not a download.
ARTIFACT_HOST = re.compile(r'https://productionresultssa[0-9]{1,3}\.blob\.core\.windows\.net/[^\s]*')
DIGEST = re.compile(r'sha256:[0-9a-f]{64}')
POLL_SECONDS = 30
SETTLE_POLLS = 6
SETTLE_SECONDS = 10
UNREAD_LIMIT = 10          # consecutive reads of a run that do not answer before the cycle holds
DEADLINE_MINUTES = 340
VARIABLES_JSON = 'CYCLE_REPOSITORY_VARIABLES'
VARIABLES = ('FACTORY_V2_DEV_ACCOUNT', 'FACTORY_V2_DEV_OPERATOR_ROLE_ARN', 'FACTORY_V2_DEV_RECORDS_BUCKET')
EXPAND = {'${account}': 'FACTORY_V2_DEV_ACCOUNT', '${role_arn}': 'FACTORY_V2_DEV_OPERATOR_ROLE_ARN',
          '${bucket}': 'FACTORY_V2_DEV_RECORDS_BUCKET'}
TEMPLATE_OPEN = '          cat > "$base/config/dev.toml" <<EOF'
TEMPLATE_CLOSE = '          EOF'
INDENT = ' ' * 10
PROMOTE = 'promote-dev.yml'

STAGES = ('build', 'sign', 'register', 'consumer_smoke', 'approve', 'promote', 'independent_read')
STAGE_WORKFLOW = {'build': adapter.BUILD_WORKFLOW, 'sign': 'sign-dev.yml', 'register': 'release-register-dev.yml',
                  'consumer_smoke': 'consumer-smoke-dev.yml', 'approve': 'approve-policy-dev.yml',
                  'promote': PROMOTE, 'independent_read': 'independent-read-dev.yml'}

NOT_VERIFIED = (
    'what a failed run left in the destination: the independent read and the policy judge the destination',
    'that a push did not reach develop between the read of its head and the dispatch: the workflows compare sha with their own',
    'that no stage consumes a path the continuity rule lists as inert but this reading of the repository did not find',
    'TRUST, SCAN, coverage and the smoke result: they are judged inside the workflows and by the policy',
    'that the adapter real reader and transport work against the real service: only simulated answers were used',
)


class Refused(Exception):
    """The start of the cycle is refused: a value or the context of the run is not the one the cycle is for."""


class Hold(Exception):
    """The cycle stops here. Nothing later is dispatched and nothing is repeated."""

    def __init__(self, code, detail, stage=None, units=None, expected_title=None, observed_title=None,
                 evidence=None):
        super().__init__(f'{code}: {detail}')
        self.code, self.detail, self.stage, self.units = code, detail, stage, units
        self.expected_title, self.observed_title = expected_title, observed_title
        self.evidence = evidence    # identifiers and counts of the comparison of a head that was not proven


# ---- what the cycle generates -----------------------------------------------------------------

def _positive(value, name):
    if not isinstance(value, str) or re.fullmatch(r'[1-9][0-9]{0,18}', value) is None:
        raise Refused(f'{name} is not a positive number')
    return value


def cycle_window(run_id):
    """One window for one cycle: the run of the runner. A re-run of the run is the same cycle."""
    window = WINDOW_PREFIX + _positive(run_id, 'run id')
    if WINDOW.fullmatch(window) is None:
        raise Refused('the window is outside ^[a-z0-9][a-z0-9-]{2,62}$')
    return window


def cycle_op_id(run_id, attempt):
    """One op id for one attempt of the cycle."""
    return f"op-cycle-r{_positive(run_id, 'run id')}-a{_positive(attempt, 'run attempt')}"


def config_template(text):
    """The template the shared step of promote-dev.yml renders, with its literal indentation removed.

    The step is read between its two markers: the text must have exactly one opening, every line of the
    block must keep the indentation of the literal YAML block, and the here-document must be closed. Only
    the three expansions of the variables and the window may appear: any other expansion would make a textual
    substitution differ from what bash renders, so it is refused.
    """
    lines = text.split('\n')
    starts = [index for index, line in enumerate(lines) if line == TEMPLATE_OPEN]
    if len(starts) != 1:
        raise Refused(f'{len(starts)} openings of the configuration here-document in {PROMOTE}')
    body = []
    for line in lines[starts[0] + 1:]:
        if line == TEMPLATE_CLOSE:
            break
        if line and not line.startswith(INDENT):
            raise Refused('a line of the configuration template is outside the literal block')
        body.append(line[len(INDENT):])
    else:
        raise Refused('the configuration here-document is not closed')
    template = '\n'.join(body) + '\n'
    rest = template
    for token in list(EXPAND) + ['${DISPATCH_WINDOW}']:
        rest = rest.replace(token, '')
    if '$' in rest or '`' in rest or '\\' in rest:
        raise Refused('the configuration template has an expansion this renderer does not reproduce')
    return template


def read_variables(environ):
    """The three repository variables, in the formats promote-dev.yml checks before it writes them."""
    values = {name: environ.get(name, '') for name in VARIABLES}
    if not any(values.values()) and environ.get(VARIABLES_JSON):
        try:  # the repository variables as the workflow hands them over: one JSON object, three names read
            document = json.loads(environ[VARIABLES_JSON])
        except ValueError as error:
            raise Refused('the repository variables are not a JSON object') from error
        if not isinstance(document, dict):
            raise Refused('the repository variables are not a JSON object')
        values = {name: document.get(name, '') for name in VARIABLES}
        if not all(isinstance(value, str) for value in values.values()):
            raise Refused('a repository variable of the DEV configuration is not text')
    if not all(values.values()):
        raise Refused('the repository variables of the DEV configuration are not set')
    if any('\n' in value or '\r' in value for value in values.values()):
        raise Refused('a repository variable of the DEV configuration has a line break')
    account, role = values['FACTORY_V2_DEV_ACCOUNT'], values['FACTORY_V2_DEV_OPERATOR_ROLE_ARN']
    bucket = values['FACTORY_V2_DEV_RECORDS_BUCKET']
    if re.fullmatch(r'[0-9]{12}', account) is None:
        raise Refused('FACTORY_V2_DEV_ACCOUNT is not 12 digits')
    match = re.fullmatch(r'arn:aws:iam::([0-9]{12}):role/([A-Za-z0-9+=,.@_-]{1,64})', role)
    if match is None or match[1] != account:
        raise Refused('FACTORY_V2_DEV_OPERATOR_ROLE_ARN is not a role ARN of the account')
    if re.fullmatch(r'[a-z0-9][a-z0-9-]{1,61}[a-z0-9]', bucket) is None or '--' in bucket:
        raise Refused('FACTORY_V2_DEV_RECORDS_BUCKET is not a bucket name')
    return values, (account, role, match[2], bucket)


def config_sha256(promote_text, window, values):
    """The SHA-256 of the dev.toml the shared step of promote-dev.yml writes for ``window``."""
    if WINDOW.fullmatch(window or '') is None:
        raise Refused('the window is outside ^[a-z0-9][a-z0-9-]{2,62}$')
    rendered = config_template(promote_text).replace('${DISPATCH_WINDOW}', window)
    for token, name in EXPAND.items():
        rendered = rendered.replace(token, values[name])
    return hashlib.sha256(rendered.encode('utf-8')).hexdigest()


def resolve_units(ask, text):
    """The units of the cycle and their members, in catalog order, from the catalog of the installed CLI."""
    names = text.split() if isinstance(text, str) else []
    if not names or len(names) > MAX_UNITS:
        raise Refused(f'a cycle takes one to {MAX_UNITS} units')
    try:
        if len(names) == 1:
            return [(names[0], list(catalog_unit.members_of(ask, names[0])))]
        return [(unit, list(members)) for unit, members in catalog_unit.named_units(ask, ' '.join(names))]
    except catalog_unit.Refused as error:
        raise Refused(f'the units are not whole units of the catalog: {error}') from error


# ---- continuity: a head of develop that is not the one the cycle started at -----------------------

def is_inert(path):
    """Whether a changed path is in the closed list of paths no stage of the chain consumes."""
    if not isinstance(path, str) or not path or path.startswith('/') or '\\' in path \
            or any(part in ('', '.', '..') for part in path.split('/')):
        return False
    if path == CONSUMED_DOCUMENT:
        return False
    return path.startswith(INERT_DIRECTORY) or path in INERT_FILES


def _count(value):
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def judge_compare(body, base, head):
    """The proof that ``head`` simply advances ``base`` and changed only inert paths, or the HOLD that says why.

    ``body`` is the answer of the API for ``base...head``. Nothing is inferred: a field that is missing or of
    another shape, a status that is not ``ahead``, a base or merge base that is not ``base``, more commits than
    the limit, a list of commits that is not exactly ``total_commits`` ending at ``head``, 300 files or more (the
    API cuts the list there), a rename without its old name and any path outside the inert list are each a HOLD
    with its own code. The first path of a rename counts too: moving a consumed file to ``docs/`` removes it.
    """
    def hold(code, detail, **data):
        raise Hold(code, detail, evidence=dict({'base': base, 'head': head}, **data))

    if not isinstance(body, dict):
        hold('DEVELOP_MOVED_NOT_READ', 'the comparison was not read')
    base_commit, merge_base = body.get('base_commit'), body.get('merge_base_commit')
    status, ahead, behind, total = (body.get(name) for name in ('status', 'ahead_by', 'behind_by', 'total_commits'))
    commits, files = body.get('commits'), body.get('files')
    if not (isinstance(status, str) and _count(ahead) and _count(behind) and _count(total)
            and isinstance(base_commit, dict) and isinstance(merge_base, dict)
            and isinstance(commits, list) and isinstance(files, list)):
        hold('DEVELOP_MOVED_NOT_READ', 'the comparison is not of the shape this reading needs')
    seen = {'status': status, 'ahead_by': ahead, 'behind_by': behind, 'total_commits': total}
    if status != 'ahead' or behind != 0 or ahead != total or total < 1 \
            or base_commit.get('sha') != base or merge_base.get('sha') != base:
        hold('DEVELOP_MOVED_NOT_AHEAD', f'develop is not a simple advance of {base[:12]}: status {status}, '
             f'ahead {ahead}, behind {behind}', **seen)
    if total > MAX_ADVANCE_COMMITS:
        hold('DEVELOP_MOVED_TOO_LARGE', f'{total} commits are more than the {MAX_ADVANCE_COMMITS} this cycle follows',
             **seen)
    listed = [item.get('sha') if isinstance(item, dict) else None for item in commits]
    if len(listed) != total or listed[-1] != head or any(re.fullmatch(adapter.SHA, str(sha)) is None for sha in listed):
        hold('DEVELOP_MOVED_INCOMPLETE', 'the commits listed are not exactly the commits of the comparison', **seen)
    if len(files) >= COMPARE_FILES_SHOWN:
        hold('DEVELOP_MOVED_INCOMPLETE', f'{len(files)} files: the API shows at most {COMPARE_FILES_SHOWN} and the '
             'list may be cut', files=len(files), **seen)
    paths = set()
    for item in files:
        name = item.get('filename') if isinstance(item, dict) else None
        previous = item.get('previous_filename') if isinstance(item, dict) else None
        if not isinstance(name, str) or (previous is not None and not isinstance(previous, str)) \
                or (item.get('status') == 'renamed' and previous is None):
            hold('DEVELOP_MOVED_INCOMPLETE', 'a changed file is not described by its name (and its old name)',
                 files=len(files), **seen)
        paths.update(path for path in (name, previous) if path is not None)
    consumed = sorted(path for path in paths if not is_inert(path))
    if consumed:
        hold('DEVELOP_MOVED_CONSUMED', f'{len(consumed)} changed path(s) are consumed by the chain, for example '
             f'{consumed[0]}', files=len(files), consumed_paths=consumed[:10], consumed_count=len(consumed), **seen)
    return {'base': base, 'head': head, 'commits': total, 'files': len(files), 'inert_paths': sorted(paths)}


# ---- the real parts that are not in the adapter -----------------------------------------------

class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *_arguments, **_options):
        return None


class HttpFetcher:
    """Downloads the zip of one artifact: the API answers with a redirect to a signed address.

    The credential goes to the API only; the signed address is fetched without it. The answer is capped.
    """

    def __init__(self, opener=None, plain=None, credential=None, timeout=adapter.CLIENT_TIMEOUT):
        self._opener = build_opener(_NoRedirect()).open if opener is None else opener
        self._plain = build_opener().open if plain is None else plain
        self._credential = adapter._credential if credential is None else credential
        self._timeout = timeout

    def artifact_zip(self, repository, artifact_id):
        path = f'/repos/{repository}/actions/artifacts/{artifact_id}/zip'
        request = Request(adapter.API + path, method='GET', headers={
            'Authorization': 'Bearer ' + self._credential(), 'Accept': adapter.ACCEPT,
            'X-GitHub-Api-Version': adapter.API_VERSION, 'User-Agent': adapter.USER_AGENT})
        try:
            with self._opener(request, timeout=self._timeout) as response:
                raise Hold('ARTIFACT_NOT_READ', f'the API answered {response.status} instead of a redirect')
        except HTTPError as error:
            with error:
                location = error.headers.get('Location')
                status = error.code
        except (OSError, HTTPException) as error:  # no answer at all: a defect of the transport, not of the artifact
            raise Hold('ARTIFACT_TRANSPORT', f'the artifact address was not read: {type(error).__name__}') from error
        if status not in (301, 302, 303, 307, 308) or not isinstance(location, str) \
                or ARTIFACT_HOST.fullmatch(location) is None:
            raise Hold('ARTIFACT_NOT_READ', f'the API answered {status} without an address of the artifact storage')
        try:
            with self._plain(Request(location, method='GET', headers={'User-Agent': adapter.USER_AGENT}),
                             timeout=self._timeout) as response:
                data = response.read(MAX_EVIDENCE_BYTES + 1)
        except (OSError, HTTPException) as error:  # HTTPError (a 403 of the signed address) is an OSError
            raise Hold('ARTIFACT_TRANSPORT', f'the artifact was not downloaded: {type(error).__name__}') from error
        if len(data) > MAX_EVIDENCE_BYTES:
            raise Hold('ARTIFACT_NOT_READ', 'the artifact is larger than the runner reads')
        return data


def read_evidence(data, expected_digest, members):
    """{member: digest} from the zip of ``publish-evidence``: exactly the members, each one read back.

    The zip must hash to the digest the listing gave (the listing must give one), have exactly one ``<member>.json``
    per member of the units and nothing else, and every file must name its own repository and say that the
    digest read back from the registry is the published one.
    """
    if not isinstance(expected_digest, str) or DIGEST.fullmatch(expected_digest) is None:
        raise Hold('EVIDENCE_DIGEST_MISSING', 'the listing of the artifact gave no sha256 digest to compare with')
    if 'sha256:' + hashlib.sha256(data).hexdigest() != expected_digest:
        raise Hold('EVIDENCE_NOT_THE_LISTED_ONE', 'the downloaded artifact does not hash to its listed digest')
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            infos = archive.infolist()
            if sorted(info.filename for info in infos) != sorted(f'{member}.json' for member in members) \
                    or any(info.is_dir() or info.file_size > MAX_EVIDENCE_BYTES for info in infos):
                raise Hold('EVIDENCE_NOT_THE_MEMBERS', 'the publish evidence is not exactly one file per member')
            found = {}
            for member in members:
                document = json.loads(archive.read(f'{member}.json').decode('utf-8'))
                digest = document.get('published_digest') if isinstance(document, dict) else None
                if not isinstance(digest, str) or re.fullmatch(r'sha256:[0-9a-f]{64}', digest) is None \
                        or document.get('repository') != REGISTRY_PREFIX + member \
                        or document.get('expected_index_digest') != digest \
                        or document.get('read_back_digest') != digest \
                        or document.get('read_back_matches') is not True:
                    raise Hold('EVIDENCE_NOT_READ_BACK', f'the evidence of {member} is not a digest read back')
                found[member] = digest
    except (zipfile.BadZipFile, ValueError, UnicodeError, KeyError) as error:
        raise Hold('EVIDENCE_UNREADABLE', f'the publish evidence cannot be read: {type(error).__name__}') from error
    return found


# ---- the cycle ---------------------------------------------------------------------------------

def make_authorizer(context, shas=None):
    """The authorizer of the adapter: yes only in the run of cycle-dev.yml on develop, for a sha the cycle proved.

    ``shas()`` answers ``(sha of the dispatch, source_sha)``: the head the cycle accepted for the stage and the
    commit of the build origin. Without it the only commit is the one this run executes.
    """
    expected_ref = f'{REPOSITORY}/.github/workflows/{WORKFLOW_FILE}@refs/heads/develop'

    def authorize(dispatch):
        inside = (context.get('event') == 'workflow_dispatch' and context.get('repository') == REPOSITORY
                  and context.get('ref') == 'refs/heads/develop' and context.get('workflow_ref') == expected_ref)
        concerns = (isinstance(dispatch, dict) and dispatch.get('repository') == REPOSITORY
                    and dispatch.get('workflow') in dict(adapter.CHAIN) and dispatch.get('destination') == 'DEV'
                    and dispatch.get('source_sha') == (shas()[1] if shas else context.get('sha'))
                    and dispatch.get('workflow_sha') == (shas()[0] if shas else context.get('sha')))
        return {'authorized': True, 'key': dispatch['key']} if inside and concerns else None
    return authorize


def read_context(environ, sha):
    """The context of the run, refused unless it is the run of cycle-dev.yml on develop at ``sha``."""
    context = {'event': environ.get('GITHUB_EVENT_NAME'), 'repository': environ.get('GITHUB_REPOSITORY'),
               'ref': environ.get('GITHUB_REF'), 'workflow_ref': environ.get('GITHUB_WORKFLOW_REF'),
               'sha': environ.get('GITHUB_SHA'), 'run_id': environ.get('GITHUB_RUN_ID'),
               'attempt': environ.get('GITHUB_RUN_ATTEMPT')}
    if re.fullmatch(adapter.SHA, sha or '') is None or context['sha'] != sha:
        raise Refused('the sha of the cycle is not the commit this run executes')
    if context['event'] != 'workflow_dispatch' or context['repository'] != REPOSITORY \
            or context['ref'] != 'refs/heads/develop' \
            or context['workflow_ref'] != f'{REPOSITORY}/.github/workflows/{WORKFLOW_FILE}@refs/heads/develop':
        raise Refused('the cycle runs only as the manual dispatch of cycle-dev.yml on develop of this repository')
    _positive(context['run_id'], 'run id')
    _positive(context['attempt'], 'run attempt')
    return context


def run_url(repository, run_id):
    return f'https://{adapter.API_HOST}/{repository}/actions/runs/{run_id}'


def _observed_title(observation):
    """The title of the run an observation read, or None: an identifier (unit ids and the window), no secret."""
    run = observation.get('run') if isinstance(observation, dict) else None
    title = run.get('display_title') if isinstance(run, dict) else None
    return ' '.join(title.split()) if isinstance(title, str) else None


class Cycle:
    """One cycle: seven stages in order, each dispatched once through the adapter, the first failure a HOLD.

    ``sha`` is the commit the cycle started at (the one this run executes). ``current`` is the head the last
    dispatch used; it moves only by a proven advance (``continuity``). ``build_sha`` is the build origin once the
    build ran.
    """

    def __init__(self, *, sha, window, config, op_id, units, workflows, reader, transport, fetcher, journal,
                 authorize, run_id, attempt, clock=time.time, sleep=time.sleep, monotonic=time.monotonic,
                 poll_seconds=POLL_SECONDS, deadline_minutes=DEADLINE_MINUTES, repository=REPOSITORY, out=None):
        self.sha, self.window, self.config, self.op_id = sha, window, config, op_id
        self.units = [(unit, list(members)) for unit, members in units]
        self.names = [unit for unit, _ in self.units]
        self.members = {unit: members for unit, members in self.units}
        self.workflows, self.reader, self.transport = Path(workflows), reader, transport
        self.fetcher, self.journal, self.authorize = fetcher, journal, authorize
        self.clock, self.sleep, self.monotonic = clock, sleep, monotonic
        self.poll_seconds, self.repository, self.out = poll_seconds, repository, out
        self.deadline = monotonic() + deadline_minutes * 60
        self.current, self.build_sha, self.advances = sha, None, []
        self.record = {
            'record': RECORD, 'schema_version': SCHEMA, 'repository': repository, 'outcome': 'RUNNING',
            'cycle': {'window': window, 'op_id': op_id, 'source_sha': sha, 'units': self.names,
                      'config_sha256': config, 'run_id': run_id, 'attempt': attempt},
            'continuity': {'initial_sha': sha, 'build_sha': None, 'advances': self.advances, 'rule': {
                'inert_directory': INERT_DIRECTORY, 'inert_files': list(INERT_FILES),
                'consumed_document': CONSUMED_DOCUMENT, 'max_commits': MAX_ADVANCE_COMMITS,
                'files_cut_at': COMPARE_FILES_SHOWN, 'max_advances': MAX_ADVANCES}},
            'stages': [], 'hold': None, 'not_verified': list(NOT_VERIFIED)}

    # -- record
    def flush(self):
        if self.out is None:
            return
        path = Path(self.out) / 'cycle-record.json'
        temporary = path.with_name(path.name + '.tmp')
        temporary.write_text(adapter.canonical(self.record) + '\n', encoding='utf-8')
        os.replace(temporary, path)

    def _log(self, text):
        print(text, flush=True)

    # -- reads
    def develop_head(self):
        try:
            status, body = self.reader.get(f'/repos/{self.repository}/branches/{adapter.ADMITTED_REF}', {})
        except Exception as error:  # a transport defect is an unread head, never a head
            raise Hold('DEVELOP_NOT_READ', f'the head of develop was not read: {type(error).__name__}') from error
        commit = body.get('commit') if status == 200 and isinstance(body, dict) else None
        head = commit.get('sha') if isinstance(commit, dict) else None
        if not isinstance(head, str) or re.fullmatch(adapter.SHA, head) is None:
            raise Hold('DEVELOP_NOT_READ', 'the head of develop was not read')
        return head

    def shas(self):
        """(the sha of the next dispatch, the source_sha of the chain): the authorizer asks for the two."""
        return self.current, self.build_sha or self.current

    def _compare(self, base, head):
        try:
            status, body = self.reader.get(f'/repos/{self.repository}/compare/{base}...{head}',
                                           {'per_page': COMPARE_PAGE})
        except Exception as error:  # a transport defect is an unread comparison, never a proof
            raise Hold('DEVELOP_MOVED_NOT_READ', f'the comparison was not read: {type(error).__name__}',
                       evidence={'base': base, 'head': head}) from error
        return judge_compare(body if status == 200 else None, base, head)

    def _proven_head(self, stage, units):
        """The head of develop for the next dispatch: the one the cycle is at, or a proven advance of it, or a HOLD."""
        head = self.develop_head()
        if head == self.current:
            return head
        if head == self.sha or len(self.advances) >= MAX_ADVANCES:
            raise Hold('DEVELOP_MOVED_NOT_AHEAD' if head == self.sha else 'DEVELOP_MOVED_LIMIT',
                       'develop is back at the sha the cycle started at' if head == self.sha
                       else f'the cycle follows at most {MAX_ADVANCES} advances of develop',
                       evidence={'base': self.sha, 'head': head, 'accepted': len(self.advances)})
        # the consumed files are compared with the sha the cycle started at, which is what the runner itself read
        proof = self._compare(self.sha, head)
        if self.current != self.sha:  # the head of the last dispatch is still an ancestor: no rewrite of the chain
            self._compare(self.current, head)
        self.advances.append(dict(proof, previous=self.current, before_stage=stage, reason=(
            f'develop advanced from {self.current[:12]} to {head[:12]} before {stage}: the start sha is its ancestor, '
            f'{proof["commits"]} commit(s), {proof["files"]} file(s), every path inert')))
        self.current = head
        self.flush()
        self._log(f'develop advanced to {head[:12]} before {stage}: {proof["commits"]} commit(s), '
                  f'{proof["files"]} inert file(s)')
        return head

    # -- one dispatch
    def dispatch(self, stage, units, inputs):
        """Dispatch one step through the adapter, wait for its run and return the observed run."""
        try:
            return self._dispatch(stage, units, inputs)
        except Hold as hold:
            hold.stage = hold.stage or stage
            hold.units = hold.units or list(units)
            raise

    def _dispatch(self, stage, units, inputs):
        workflow = STAGE_WORKFLOW[stage]
        if self.monotonic() >= self.deadline:  # the budget is checked before a dispatch too, not only while waiting
            raise Hold('CYCLE_DEADLINE', 'the time budget of the cycle ended before the dispatch', stage, units)
        head = self._proven_head(stage, units)
        source = self.build_sha or head  # the build origin: the head the build was dispatched at, never another
        document = {'schema': adapter.SCHEMA, 'repository': self.repository, 'source_sha': source,
                    'steps': [{'units': list(units), 'workflow': workflow, 'ref': adapter.ADMITTED_REF,
                               'source_sha': source, 'destination': adapter.ADMITTED_DESTINATION,
                               'inputs': dict(inputs, sha=head)}]}
        report = adapter.prepare_document(document, self.workflows, self.transport)
        if not report['accepted'] or len(report['steps']) != 1 or report['steps'][0]['outcome'] != 'PREPARED':
            codes = sorted({item['code'] for item in report['document_refusals']}
                           | {item['code'] for entry in report['steps'] for item in entry['refusals']})
            raise Hold('STEP_REFUSED', f"the adapter refused the step: {', '.join(codes) or 'not prepared'}",
                       stage, units)
        dispatch = report['steps'][0]['dispatch']
        context = {'execute': True, 'workflows': str(self.workflows), 'holding_groups': [OWN_GROUP],
                   'acknowledged_prior_runs': [], 'polls': SETTLE_POLLS}
        result = adapter.execute(dispatch, self.transport, self.reader, context, self.authorize, self.journal,
                                 self.clock, lambda: self.sleep(SETTLE_SECONDS))
        entry = {'stage': stage, 'units': list(units), 'workflow': workflow, 'sha': head, 'step_sha256': dispatch['key'],
                 'dispatch_outcome': result['outcome'], 'run_id': None, 'attempt': None, 'url': None,
                 'conclusion': None}
        self.record['stages'].append(entry)
        self.flush()
        identity = result['identity']
        if result['outcome'] not in ('DISPATCHED', 'RECONCILED_BY_LISTING') or identity is None:
            raise Hold(result['outcome'] or 'NOT_DISPATCHED', result['reason'] or 'the dispatch was not settled',
                       stage, units, dispatch['correlation']['expected_display_title'],
                       _observed_title(result.get('run')))
        entry.update(run_id=identity['run_id'], attempt=identity['attempt'],
                     url=run_url(self.repository, identity['run_id']))
        self.flush()
        if identity['attempt'] != 1:
            raise Hold('RUN_NOT_FIRST_ATTEMPT', 'the run of a dispatch is read at attempt 1', stage, units)
        observation = self._await(dispatch, identity, stage, units)
        entry['conclusion'] = observation['conclusion']
        self.flush()
        if observation['conclusion'] != 'success':
            raise Hold('RUN_NOT_SUCCESS', f"the run ended {observation['conclusion']}", stage, units)
        self._log(f"{stage} {' '.join(units)}: run {identity['run_id']} success")
        return observation

    def _await(self, dispatch, identity, stage, units):
        expect = {'path': dispatch['workflow_path'], 'head_branch': dispatch['ref'],
                  'head_sha': dispatch['workflow_sha'], 'event': 'workflow_dispatch',
                  'display_title': dispatch['correlation']['expected_display_title']}
        unread = 0
        while True:
            observation = adapter.observe_run(self.reader, self.repository, identity['run_id'],
                                              identity['attempt'], expect)
            state = observation['state']
            if state == 'COMPLETED':
                return observation
            if state == 'REFUSED':
                raise Hold('RUN_IDENTITY_REFUSED', observation['refusals'][0]['detail'], stage, units,
                           expect['display_title'], _observed_title(observation))
            unread = unread + 1 if state in ('UNKNOWN', 'NOT_FOUND') else 0
            if unread >= UNREAD_LIMIT:
                raise Hold('RUN_NOT_READ', 'the run could not be read repeatedly', stage, units)
            if self.monotonic() >= self.deadline:
                raise Hold('CYCLE_DEADLINE', 'the time budget of the cycle ended while a run was in flight',
                           stage, units)
            self.sleep(self.poll_seconds)

    # -- the seven stages
    def _members(self, units):
        return [member for unit in units for member in self.members[unit]]

    def _selection(self):
        return {'unit': self.names[0]} if len(self.names) == 1 else {'units': ' '.join(self.names)}

    def run(self):
        """Run the chain. The record is the result; a HOLD is a result, not an exception."""
        try:
            self._chain()
            self.record['outcome'] = 'COMPLETE'
        except Hold as hold:
            self.record['outcome'] = 'HOLD'
            self.record['hold'] = {'code': hold.code, 'detail': hold.detail, 'stage': hold.stage,
                                   'units': list(hold.units) if hold.units else None,
                                   'expected_title': hold.expected_title, 'observed_title': hold.observed_title,
                                   'evidence': hold.evidence}
        self.flush()
        return self.record

    def _chain(self):
        window, config = self.window, self.config
        build = self.dispatch('build', self.names, dict(self._selection(), window=window, publish=True))
        run, attempt = build['run']['id'], build['run']['run_attempt']
        # the build origin: the adapter read this run back at the sha it was dispatched at, and the release records it
        self.build_sha = self.record['continuity']['build_sha'] = build['run']['head_sha']
        release, evidence = f'r{run}-a{attempt}', run_url(self.repository, run)
        digests = self._build_digests(build, run, attempt)

        signed = {}
        for unit in self.names:
            pairs = ' '.join(f'{member}={digests[member]}' for member in self.members[unit])
            sign = self.dispatch('sign', [unit], {'unit': unit, 'digests': pairs, 'build_run': str(run)})
            signed[unit] = run_url(self.repository, sign['run']['id'])

        registration = {'release': release, 'source_run': str(run), 'source_attempt': str(attempt),
                        'build_evidence': evidence, 'scan_evidence': evidence}
        if len(self.names) == 1:
            registration.update(unit=self.names[0], signature=signed[self.names[0]])
        else:
            registration.update(units=' '.join(self.names),
                                signatures=' '.join(f'{unit}={signed[unit]}' for unit in self.names))
        self.dispatch('register', self.names, registration)

        smoke = {}
        for unit in self.names:
            observed = self.dispatch('consumer_smoke', [unit], {
                'window': window, 'config_sha256': config, 'release': release, 'unit': unit})
            smoke[unit] = f"r{observed['run']['id']}-a{observed['run']['run_attempt']}"

        self.dispatch('approve', self.names, {
            'release': release, 'units': ' '.join(self.names),
            'smoke_runs': ' '.join(f'{unit}={smoke[unit]}' for unit in self.names),
            'window': window, 'config_sha256': config})

        promotion = self.dispatch('promote', self.names, {
            'release': release, 'window': window, 'config_sha256': config})
        operation = f"op-promote-r{promotion['run']['id']}-a{promotion['run']['run_attempt']}"

        self.dispatch('independent_read', self.names, {
            'window': window, 'config_sha256': config, 'release': release, 'source_sha': self.build_sha,
            'units': ' '.join(self.names), 'operation': operation, 'operation_sha': promotion['run']['head_sha'],
            'observe_promotion': True})

    def _build_digests(self, build, run, attempt):
        name = f'{EVIDENCE_PREFIX}{attempt}'
        found = [item for item in build['artifacts'] if item['name'] == name and item['of_this_attempt']]
        if len(found) != 1 or found[0]['expired']:
            raise Hold('EVIDENCE_NOT_FOUND', f'the run has not exactly one live artifact {name}', 'build', self.names)
        try:
            data = self.fetcher.artifact_zip(self.repository, found[0]['id'])
            return read_evidence(data, found[0].get('digest'), self._members(self.names))
        except (OSError, HTTPException) as error:  # a fetcher that did not turn its transport failure into a HOLD
            raise Hold('ARTIFACT_TRANSPORT', f'the artifact was not downloaded: {type(error).__name__}',
                       'build', self.names) from error
        except Hold as hold:
            hold.stage, hold.units = 'build', self.names
            raise


# ---- command line ------------------------------------------------------------------------------

def _mask(values):
    for value in values:
        print(f'::add-mask::{value}', flush=True)


def _summary(record, environ):
    path = environ.get('GITHUB_STEP_SUMMARY')
    if not path:
        return
    cycle = record['cycle']
    lines = [f"## Cycle {cycle['window']}: {record['outcome']}", '', f"units: {' '.join(cycle['units'])}", '']
    lines += [f"- {entry['stage']} ({' '.join(entry['units'])}): run {entry['run_id']} {entry['conclusion']}"
              for entry in record['stages']]
    if record['hold']:
        lines += ['', f"HOLD at {record['hold']['stage']}: {record['hold']['code']}"]
    with open(path, 'a', encoding='utf-8') as stream:
        stream.write('\n'.join(lines) + '\n')


def main(argv=None, environ=None, *, reader=None, transport=None, fetcher=None, ask=None, sleep=time.sleep,
         monotonic=time.monotonic, clock=time.time):
    environ = os.environ if environ is None else environ
    parser = argparse.ArgumentParser(prog='cycle_runner.py', description=__doc__.split('\n')[0])
    commands = parser.add_subparsers(dest='command', required=True)
    run = commands.add_parser('run')
    run.add_argument('--sha', required=True)
    run.add_argument('--units', required=True)
    run.add_argument('--cli', required=True)
    run.add_argument('--workflows', required=True)
    run.add_argument('--out-dir', required=True)
    run.add_argument('--journal-dir', required=True)
    run.add_argument('--poll-seconds', type=int, default=POLL_SECONDS)
    run.add_argument('--deadline-minutes', type=int, default=DEADLINE_MINUTES)
    arguments = parser.parse_args(argv)
    try:
        context = read_context(environ, arguments.sha)
        values, masked = read_variables(environ)
        _mask(masked)
        workflows = Path(arguments.workflows)
        promote = (workflows / PROMOTE)
        if promote.is_symlink() or not promote.is_file():
            raise Refused(f'{PROMOTE} is not a file of the checkout')
        window = cycle_window(context['run_id'])
        config = config_sha256(promote.read_text(encoding='utf-8'), window, values)
        units = resolve_units(ask if ask is not None else catalog_unit.ask_cli(arguments.cli), arguments.units)
        out_dir, journal_dir = Path(arguments.out_dir), Path(arguments.journal_dir)
        for folder in (out_dir, journal_dir):
            folder.mkdir(parents=True, exist_ok=True)
    except Refused as error:
        print(f'::error::the cycle is refused: {error}', file=sys.stderr)
        return 2
    authorizer = make_authorizer(context, lambda: cycle.shas())
    cycle = Cycle(
        sha=arguments.sha, window=window, config=config, op_id=cycle_op_id(context['run_id'], context['attempt']),
        units=units, workflows=workflows, reader=reader if reader is not None else adapter.HttpReader(),
        transport=transport if transport is not None else adapter.HttpTransport(),
        fetcher=fetcher if fetcher is not None else HttpFetcher(), journal=adapter.FileJournal(journal_dir),
        authorize=authorizer, run_id=context['run_id'], attempt=context['attempt'], clock=clock,
        sleep=sleep, monotonic=monotonic, poll_seconds=arguments.poll_seconds,
        deadline_minutes=arguments.deadline_minutes, out=out_dir)
    record = cycle.run()
    _summary(record, environ)
    if record['outcome'] == 'HOLD':
        hold = record['hold']
        print(f"::error::cycle HOLD at {hold['stage']}: {hold['code']}", file=sys.stderr)
        return 3
    return 0


if __name__ == '__main__':
    sys.exit(main())
