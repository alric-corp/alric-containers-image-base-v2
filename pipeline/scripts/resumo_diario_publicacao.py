#!/usr/bin/env python3
"""Reading and publishing of the daily summary of the D21 self-healing (#220, D49): the part with effects.

``resumo_diario.py`` is pure and owns the rule; this module reads what the rule needs from GitHub,
calls it, and posts the result as one comment on the parent item #214 (D49, P3 a). It has no AWS, no
role and no secret: its only credential is the ``GITHUB_TOKEN`` of the run, and every request goes to the
repository of ``GITHUB_REPOSITORY`` over HTTPS with the standard library.

``build`` (token with ``actions: read``, ``contents: read``, ``issues: read``) reads, writes nothing to GitHub:

- the state: the comments of #214, newest first; the first comment of the Actions bot whose first line is a
  marker that verifies (``resumo_diario.read_marker``) is the previous state. A comment of the bot that
  carries a marker and does not verify (edited, cut, forged digest) is skipped and reported as a failed
  reading of the state. No valid state is refused, unless ``--first-run`` says this is the first one and no
  marker exists at all: a lost state is never read as "no counts";
- the detection of #215: the newest concluded producer run on ``develop``, or the run named by
  ``--detection-run``. Its exact attempt, ZIP and ``deteccao.json.disponibilidade`` are bound before use. The scheduled
  link of #215 also names the attempt it authenticated (``--detection-attempt``) and, when it saw one, the digest of that
  attempt's artifact (``--detection-digest``): that attempt is consumed whatever the current one is, and an artifact that is
  absent or not the admitted one refuses the build (exit 2, nothing published) instead of reading another source;
  An unavailable report holds all counts. A newer failed attempt is never replaced by an older success;
- the last due slot and the observed decisions of the DEV evaluator. The scheduler's recorded slot
  and delay identify a late or held evaluation. An inconclusive listing cannot prove that a cron was absent;
- the failures of the chain: the runs of ``cycle-dev.yml`` that ended ``failure`` or ``timed_out`` in the last
  24 hours, one failure per unit of the run title. A listing that may not reach the start of the window is
  a failed reading, not an empty one. Not covered: a gate run by hand outside a cycle, and the stage inside
  the cycle record (only "the chain stopped" is read);
- the origin of each unit: ``route_select.classify`` of the unit's two members against the declaration of
  ``--origins`` (none today: every unit is ``wolfi`` unless its recipes say otherwise); a unit it refuses
  shows ``NAO_INFORMADA`` and is listed in the record, not as a notice (the refusal is a known structural
  block, ``pipeline/cycle-schedule-structural.json``).

It writes ``body.md``, ``plan.json`` and ``record.json`` to the output directory. ``publish`` (token with
``issues: write`` and nothing else) re-reads the comments, refuses if a newer comment of the bot with a
marker appeared since ``build`` read them (two runs cannot both extend the same state), posts the body,
reads the comment back by its id and compares the bytes.

Never in a comment: an account, an ARN, a role, a bucket, a login or a path (``resumo_diario.FORBIDDEN``).
Exit codes: 0 done (including "nothing new to publish"), 2 refused input or guard, 3 a reading that must
not be guessed failed (the state), 4 no state, 5 a newer state exists, 6 the read-back differs.
"""
import argparse
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime, timedelta, timezone

HERE = Path(os.path.abspath(__file__)).parent


def _sibling(name):
    spec = importlib.util.spec_from_file_location(name, HERE / f'{name}.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


rd = _sibling('resumo_diario')
route = _sibling('route_select')
schedule = _sibling('cycle_schedule')

ISSUE = 214                                   # the parent item (D49): where the summary is published
DETECTION_WORKFLOW = 'self-healing-detection-dev.yml'
DETECTION_ARTIFACT = 'self-healing-detection-r'
DETECTION_MEMBER = 'deteccao.json'
DETECTION_LIMIT = 4 * 1024 * 1024
DETECTION_STATES = ('DISPONIVEL', 'PARCIAL', 'INDISPONIVEL')
SCHEDULE_WORKFLOW = schedule.WORKFLOW_FILE
SCHEDULE_ARTIFACT = 'cycle-schedule-decision-r'
SCHEDULE_MEMBER = 'cycle-schedule-decision.json'
SCHEDULE_VERDICTS = ('ELIGIBLE', 'DEFERRED', 'STRUCTURAL_ONLY', 'NO_CHANGE', 'HOLD')
CHAIN_WORKFLOW = 'cycle-dev.yml'
CHAIN_FAILURES = ('failure', 'timed_out')
DECISION_ID = r'[1-9][0-9]{0,18}'
DECISION_REF = rf'r{DECISION_ID}-a{DECISION_ID}\.{DECISION_ID}\.[0-9a-f]{{64}}\.[0-9a-f]{{64}}'
CHAIN_TITLE = re.compile(r'cycle DEV ([a-z0-9][a-z0-9 -]{0,200}) at [0-9a-f]{40}'
                         rf'(?: resume [A-Za-z0-9-]{{1,40}}| decision {DECISION_REF})?')
CHAIN_RECORD = re.compile(r'cycle-dev-record-r([1-9][0-9]*)-a([1-9][0-9]{0,2})')
CHAIN_RECORD_MEMBER = 'cycle-record.json'
CONSUMPTION_RUNS = 10            # the newest cycle runs of the window whose record is read: a bound on the requests
ALERT_SCHEMA = 1                 # ``finops.alert`` of the cycle record (#238, finops-autonomia.md 9.3)
LIMIT_CODES = ('HTTP_403', 'HTTP_429')
BOT_LOGIN, BOT_TYPE = 'github-actions[bot]', 'Bot'
WINDOW = timedelta(hours=24)
# A comment of the bot is untouched when its last update is within this of its creation (the API may stamp the
# two a moment apart); a later update is an edit, and an edited comment is not state.
EDIT_TOLERANCE = timedelta(seconds=60)
COMMENT_LIMIT = 60000                         # a comment holds 65536 characters; the post is never sent over this
PAGE = 100
PAGE_LIMIT = 50
REPOSITORY = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,99}/[A-Za-z0-9][A-Za-z0-9._-]{0,99}')
ACCEPTED_EVENTS = ('workflow_dispatch', 'schedule')
API = 'https://api.github.com'
DOWNLOAD_HOSTS = ('.blob.core.windows.net', '.githubusercontent.com')
COMMIT = re.compile(r'[0-9a-f]{40}')
ZIP_DIGEST = re.compile(r'sha256:[0-9a-f]{64}')
TIMEOUT = 30
EXIT_REFUSED, EXIT_READ, EXIT_NO_STATE, EXIT_NEWER, EXIT_READBACK = 2, 3, 4, 5, 6


class Refused(Exception):
    """A step that must not go on; ``code`` is the exit code of the command line."""

    def __init__(self, message, code=EXIT_REFUSED):
        super().__init__(message)
        self.code = code


class ReadFailed(Exception):
    """A reading that did not answer what it needs; ``source`` and ``code`` go to the summary as a notice."""

    def __init__(self, source, code, detail=''):
        super().__init__(f'{source} {code} {detail}'.strip())
        self.source, self.code, self.detail = source, code, detail
        self.reference = None


# --- transport ---------------------------------------------------------------------------------------
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_arguments, **_options):
        return None


class Transport:
    """HTTPS with the standard library; a redirect is never followed by itself (the token must not follow it)."""

    def __init__(self, token, timeout=TIMEOUT):
        self.token, self.timeout = token, timeout
        self.opener = urllib.request.build_opener(_NoRedirect)

    def request(self, method, url, body=None, authorized=True):
        headers = {'Accept': 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28',
                   'User-Agent': 'factory-resumo-diario'}
        if authorized:
            headers['Authorization'] = f'Bearer {self.token}'
        data = None if body is None else json.dumps(body).encode('utf-8')
        if data is not None:
            headers['Content-Type'] = 'application/json'
        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with self.opener.open(request, timeout=self.timeout) as answer:
                return answer.status, dict(answer.headers), answer.read(DETECTION_LIMIT * 2 + 1)
        except urllib.error.HTTPError as error:
            with error:
                return error.code, dict(error.headers), error.read(DETECTION_LIMIT)
        except (urllib.error.URLError, TimeoutError, OSError) as error:
            raise ReadFailed('GITHUB', 'SEM_RESPOSTA', type(error).__name__) from None


class GitHub:
    """The few reads and the one write this module makes, by path under the repository."""

    def __init__(self, transport, repository):
        if not REPOSITORY.fullmatch(repository or ''):
            raise Refused('GITHUB_REPOSITORY is not owner/name')
        self.transport, self.base = transport, f'{API}/repos/{repository}'

    def json(self, method, path, query=None, body=None, absent=None):
        """The decoded answer; ``absent`` is returned for a 404 when the caller can say what absence means."""
        url = self.base + path + ('?' + urllib.parse.urlencode(query) if query else '')
        status, _, data = self.transport.request(method, url, body)
        if status == 404 and absent is not None:
            return absent
        if status not in (200, 201):
            raise ReadFailed('GITHUB', f'HTTP_{status}', path.split('/')[1] if '/' in path else '')
        try:
            return json.loads(data.decode('utf-8'))
        except (UnicodeDecodeError, ValueError):
            raise ReadFailed('GITHUB', 'RESPOSTA_ILEGIVEL', path.split('/')[1]) from None

    def pages(self, path, query, key=None):
        items = []
        for number in range(1, PAGE_LIMIT + 1):
            document = self.json('GET', path, dict(query, per_page=PAGE, page=number))
            page = document if key is None else document.get(key) if isinstance(document, dict) else None
            if not isinstance(page, list):
                raise ReadFailed('GITHUB', 'LISTA_ILEGIVEL', path.split('/')[1])
            items += page
            if len(page) < PAGE:
                return items
        raise ReadFailed('GITHUB', 'LISTA_LONGA', path.split('/')[1])

    def download(self, path):
        """A zip behind a redirect: the redirect is read, checked, and followed without the token."""
        status, headers, data = self.transport.request('GET', self.base + path)
        if status in (301, 302, 303, 307):
            location = {key.lower(): value for key, value in headers.items()}.get('location', '')
            parsed = urllib.parse.urlparse(location)
            if (parsed.scheme != 'https' or not (parsed.hostname or '').endswith(DOWNLOAD_HOSTS)
                    or parsed.netloc != parsed.hostname or parsed.fragment):
                raise ReadFailed('DETECCAO', 'DESTINO_DO_ARTIFACT')
            status, _, data = self.transport.request('GET', location, authorized=False)
        if status != 200 or len(data) > DETECTION_LIMIT * 2:
            raise ReadFailed('DETECCAO', f'DOWNLOAD_HTTP_{status}')
        return data


# --- the state ----------------------------------------------------------------------------------------
def read_state(comments):
    """``(previous state or None, id of the newest marked comment of the bot or None, invalid ids)``.

    Candidates are the comments of the Actions bot whose first line starts a marker; newest first by id.
    One that is edited after it was posted (updated more than ``EDIT_TOLERANCE`` after its creation), or whose marker does not verify, is invalid; the first valid one
    is the state. The id returned is the newest candidate whether valid or not: it is what ``publish``
    compares, so a newer comment of any kind with a marker stops a second run from extending an old state.
    """
    candidates = [item for item in comments if isinstance(item, dict) and isinstance(item.get('id'), int)
                  and isinstance(item.get('user'), dict) and item['user'].get('login') == BOT_LOGIN
                  and item['user'].get('type') == BOT_TYPE and isinstance(item.get('body'), str)
                  and item['body'].startswith('<!-- ' + rd.MARKER_NAME)]
    candidates.sort(key=lambda item: item['id'], reverse=True)
    invalid = []
    for item in candidates:
        try:
            if rd._instant(item.get('updated_at'), 'comment.updated_at') - rd._instant(
                    item.get('created_at'), 'comment.created_at') > EDIT_TOLERANCE:
                raise rd.InvalidInput('comment: edited after it was posted')
            return rd.read_marker(item['body']), (candidates[0]['id'] if candidates else None), invalid
        except rd.InvalidInput:
            invalid.append(item['id'])
    return None, (candidates[0]['id'] if candidates else None), invalid


# --- the detection ------------------------------------------------------------------------------------
def _strict_json(data):
    def unique(pairs):
        found = {}
        for key, value in pairs:
            if key in found:
                raise ValueError('a key twice')
            found[key] = value
        return found

    def constant(value):
        raise ValueError(value)
    return json.loads(data.decode('utf-8'), object_pairs_hook=unique, parse_constant=constant)


def pick_detection_run(runs, override=None):
    """Select the latest concluded attempt, including failures that may carry an unavailability receipt."""
    usable = [item for item in runs if isinstance(item, dict) and type(item.get('id')) is int and item['id'] > 0
              and item.get('status') == 'completed' and item.get('head_branch') == 'develop'
              and item.get('event') in ACCEPTED_EVENTS and isinstance(item.get('created_at'), str)]
    if override is not None:
        named = [item for item in usable if item['id'] == override]
        if len(named) != 1:
            raise ReadFailed('DETECCAO', 'EXECUCAO_NAO_ACEITA')
        return named[0]
    if not usable:
        raise ReadFailed('DETECCAO', 'SEM_EXECUCAO_DO_PRODUTOR')
    return max(usable, key=lambda item: (item['created_at'], item['id']))


def pick_artifact(artifacts, name, source):
    found = [item for item in artifacts if isinstance(item, dict) and item.get('name') == name]
    if not found:
        raise ReadFailed(source, 'SEM_ARTIFACT')
    if len(found) > 1:
        raise ReadFailed(source, 'ARTIFACT_AMBIGUO')
    artifact = found[0]
    if artifact.get('expired') is not False:
        raise ReadFailed(source, 'ARTIFACT_EXPIRADO')
    return artifact


def read_member(data, member, source):
    """One named JSON member of an artifact zip, bounded and strict; nothing is extracted to disk. The zip must
    hold exactly the members it is expected to (the one asked for; the detection also carries its Markdown)."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            entries = [item for item in archive.infolist() if item.filename == member]
            if not entries:             # the size in the header is not trusted: the read below is bounded
                raise ReadFailed(source, 'MEMBRO_AUSENTE')
            if len(entries) != 1:
                raise ReadFailed(source, 'MEMBRO_AMBIGUO')
            with archive.open(entries[0]) as handle:
                raw = handle.read(DETECTION_LIMIT + 1)
    except (zipfile.BadZipFile, OSError, RuntimeError, NotImplementedError):
        raise ReadFailed(source, 'ZIP_ILEGIVEL') from None
    if len(raw) > DETECTION_LIMIT:
        raise ReadFailed(source, 'MEMBRO_GRANDE')
    try:
        return _strict_json(raw)
    except (UnicodeDecodeError, ValueError):
        raise ReadFailed(source, 'JSON_ILEGIVEL') from None


def factory_run(item, workflow, events, source):
    """Check the repository linkage and workflow path returned by Actions."""
    repo = item.get('repository') if isinstance(item, dict) else None
    head = item.get('head_repository') if isinstance(item, dict) else None
    if (not isinstance(repo, dict) or not isinstance(head, dict)
            or repo.get('full_name') != schedule.REPOSITORY or head.get('full_name') != schedule.REPOSITORY
            or type(repo.get('id')) is not int or repo['id'] <= 0 or head.get('id') != repo['id']
            or item.get('path') != f'.github/workflows/{workflow}' or item.get('head_branch') != 'develop'
            or item.get('event') not in events or type(item.get('id')) is not int or item['id'] <= 0
            or type(item.get('run_attempt')) is not int or item['run_attempt'] <= 0
            or not isinstance(item.get('head_sha'), str) or not COMMIT.fullmatch(item['head_sha'])):
        raise ReadFailed(source, 'EXECUCAO_NAO_AUTENTICADA')
    return item


def run_instant(value, source):
    try:
        return rd._instant(value, 'workflow instant')
    except rd.InvalidInput:
        raise ReadFailed(source, 'EXECUCAO_SEM_INSTANTE') from None


def read_attempt(github, row, workflow, events, source, number):
    run = factory_run(github.json('GET', f'/actions/runs/{row["id"]}/attempts/{number}'), workflow, events, source)
    if (run['id'], run['run_attempt'], run['head_sha'], run['event'], run['repository']['id']) != (
            row['id'], number, row['head_sha'], row['event'], row['repository']['id']):
        raise ReadFailed(source, 'TENTATIVA_DIVERGENTE')
    return run


def reference(run):
    return {'run': run['id'], 'tentativa': run['run_attempt'], 'source_sha': run['head_sha']}


def attempt_document(github, run, prefix, member, source):
    """Authenticate one named artifact, its exact ZIP bytes and its named member."""
    listing = github.json('GET', f'/actions/runs/{run["id"]}/artifacts', {'per_page': PAGE})
    artifacts = listing.get('artifacts') if isinstance(listing, dict) else None
    if (not isinstance(artifacts, list) or type(listing.get('total_count')) is not int
            or listing['total_count'] != len(artifacts) or len(artifacts) > PAGE):
        raise ReadFailed(source, 'LISTAGEM_INCOMPLETA')
    artifact = pick_artifact(artifacts, f'{prefix}{run["id"]}-a{run["run_attempt"]}', source)
    origin = artifact.get('workflow_run')
    repo_id = run['repository']['id']
    digest = artifact.get('digest')
    size = artifact.get('size_in_bytes')
    identifier = artifact.get('id')
    if (not isinstance(origin, dict)
            or (origin.get('id'), origin.get('head_sha'), origin.get('head_branch')) != (
                run['id'], run['head_sha'], 'develop')
            or origin.get('repository_id') != repo_id or origin.get('head_repository_id') != repo_id
            or type(identifier) is not int or identifier <= 0 or not isinstance(digest, str)
            or not ZIP_DIGEST.fullmatch(digest) or type(size) is not int or not 0 < size <= 2 * DETECTION_LIMIT):
        raise ReadFailed(source, 'ARTIFACT_NAO_AUTENTICADO')
    started, ended = (run_instant(run.get(key), source) for key in ('run_started_at', 'updated_at'))
    if not started <= run_instant(artifact.get('created_at'), source) <= ended:
        raise ReadFailed(source, 'ARTIFACT_FORA_DA_TENTATIVA')
    content = github.download(f'/actions/artifacts/{identifier}/zip')
    if len(content) != size or 'sha256:' + hashlib.sha256(content).hexdigest() != digest:
        raise ReadFailed(source, 'ZIP_DIVERGENTE')
    return read_member(content, member, source), {**reference(run), 'artifact_id': identifier, 'zip_digest': digest}


def detection_availability(document, run, now):
    source = 'DETECCAO'
    if (not isinstance(document, dict) or type(document.get('esquema')) is not int
            or document['esquema'] != rd.DETECTION_SCHEMA or document.get('ferramenta') != rd.DETECTION_TOOL):
        raise ReadFailed(source, 'DETECCAO_RECUSADA')
    avail = document.get('disponibilidade')
    if (not isinstance(avail, dict) or avail.get('estado') not in DETECTION_STATES
            or (avail.get('run'), avail.get('tentativa'), avail.get('source_sha')) != (
                str(run['id']), str(run['run_attempt']), run['head_sha'])):
        raise ReadFailed(source, 'DISPONIBILIDADE_DIVERGENTE')
    seen = run_instant(document.get('agora'), source)
    started, ended = (run_instant(run.get(key), source) for key in ('run_started_at', 'updated_at'))
    if not (started <= seen <= ended and timedelta(0) <= now - seen <= rd.DETECTION_MAX_AGE):
        raise ReadFailed(source, 'DETECCAO_FORA_DA_JANELA')
    missing = avail.get('unidades')
    if not isinstance(missing, dict) or any(not rd.UNIT.fullmatch(unit) or not isinstance(code, str)
                                            or not rd.CODE.fullmatch(code) for unit, code in missing.items()):
        raise ReadFailed(source, 'DISPONIBILIDADE_DIVERGENTE')
    state = avail['estado']
    code = avail.get('codigo')
    if state == 'INDISPONIVEL':
        if not isinstance(code, str) or not rd.CODE.fullmatch(code) or 'unidades' in document:
            raise ReadFailed(source, 'DISPONIBILIDADE_DIVERGENTE')
    else:
        if run.get('conclusion') != 'success' or (state == 'DISPONIVEL' and missing):
            raise ReadFailed(source, 'DISPONIBILIDADE_DIVERGENTE')
        try:
            _, units = rd._units(document, now)
        except rd.InvalidInput:
            raise ReadFailed(source, 'DETECCAO_RECUSADA') from None
        unknown = {row['unidade'] for row in units if row.get('acao') == 'INDETERMINADO'
                   and not row.get('achados') and not row.get('gatilhos_seletor')}
        if missing.keys() - unknown:
            raise ReadFailed(source, 'UNIDADE_SEM_EVIDENCIA')
    monitor = avail.get('monitor')
    if (monitor is not None and monitor not in ('DISPONIVEL', 'INDISPONIVEL')
            or state == 'DISPONIVEL' and monitor == 'INDISPONIVEL'):
        raise ReadFailed(source, 'DISPONIBILIDADE_DIVERGENTE')
    return {'estado': state, 'codigo': code if state == 'INDISPONIVEL' else None, 'unidades': missing,
            'monitor': monitor}


def read_pinned_detection(github, now, run_id, number, digest):
    """The detection of attempt ``number`` of run ``run_id``, the one the scheduled link authenticated (#215, review
    7423688078): never the current attempt. With ``digest``, its artifact has to be that one, or the build is refused."""
    source = 'DETECCAO'
    row = factory_run(github.json('GET', f'/actions/runs/{run_id}'), DETECTION_WORKFLOW, ACCEPTED_EVENTS, source)
    if row['id'] != run_id or row['run_attempt'] < number:
        raise Refused('the named detection run has no such attempt')
    proof = {**reference(row), 'tentativa': number}
    try:
        run = read_attempt(github, row, DETECTION_WORKFLOW, ACCEPTED_EVENTS, source, number)
        if run.get('status') != 'completed':
            raise ReadFailed(source, 'TENTATIVA_NAO_CONCLUIDA')
        document, proof = attempt_document(github, run, DETECTION_ARTIFACT, DETECTION_MEMBER, source)
    except ReadFailed as error:
        if digest is not None and error.code in ('SEM_ARTIFACT', 'ARTIFACT_AMBIGUO', 'ARTIFACT_EXPIRADO', 'ZIP_DIVERGENTE'):
            raise Refused(f'the artifact of the admitted detection attempt is not readable as admitted: {error.code}') from None
        error.reference = proof
        raise
    if digest is not None and proof['zip_digest'] != digest:
        raise Refused('the artifact of the admitted detection attempt is not the one the link admitted')
    try:
        return document, {**proof, **detection_availability(document, run, now)}
    except ReadFailed as error:
        error.reference = proof
        raise


def read_detection(github, now, override=None, attempt=None, digest=None):
    source = 'DETECCAO'
    if attempt is not None:
        return read_pinned_detection(github, now, override, attempt, digest)
    if override is None:
        listed = github.json('GET', f'/actions/workflows/{DETECTION_WORKFLOW}/runs',
                             {'branch': 'develop', 'status': 'completed', 'per_page': PAGE},
                             absent={'workflow_runs': None})
        runs = listed.get('workflow_runs') if isinstance(listed, dict) else None
        if runs is None:
            raise ReadFailed(source, 'PRODUTOR_AUSENTE')
        if not isinstance(runs, list):
            raise ReadFailed(source, 'LISTA_ILEGIVEL')
        row = pick_detection_run(runs)
    else:
        row = pick_detection_run([github.json('GET', f'/actions/runs/{override}')], override)
    proof = reference(factory_run(row, DETECTION_WORKFLOW, ACCEPTED_EVENTS, source))
    try:
        run = read_attempt(github, row, DETECTION_WORKFLOW, ACCEPTED_EVENTS, source, row['run_attempt'])
        if run.get('status') != 'completed':
            raise ReadFailed(source, 'TENTATIVA_NAO_CONCLUIDA')
        document, proof = attempt_document(github, run, DETECTION_ARTIFACT, DETECTION_MEMBER, source)
        return document, {**proof, **detection_availability(document, run, now)}
    except ReadFailed as error:
        error.reference = proof
        raise


# --- the scheduler's read-only evaluation ------------------------------------------------------------
def schedule_decision(github, run, now):
    source = 'AGENDAMENTO'
    document, proof = attempt_document(github, run, SCHEDULE_ARTIFACT, SCHEDULE_MEMBER, source)
    if (not isinstance(document, dict) or document.get('record') != schedule.RECORD
            or type(document.get('schema_version')) is not int or document['schema_version'] != schedule.SCHEMA
            or document.get('mode') != schedule.MODE or document.get('repository') != schedule.REPOSITORY):
        raise ReadFailed(source, 'DECISAO_RECUSADA')
    evaluation, trigger, verdict = (document.get(key) for key in ('evaluation', 'trigger', 'verdict'))
    if not all(isinstance(part, dict) for part in (evaluation, trigger, verdict)):
        raise ReadFailed(source, 'DECISAO_RECUSADA')
    if (evaluation.get('run_id'), evaluation.get('attempt'), evaluation.get('sha')) != (
            str(run['id']), '1', run['head_sha']):
        raise ReadFailed(source, 'DECISAO_DIVERGENTE')
    seen = run_instant(evaluation.get('evaluated_at'), source)
    started, ended = (run_instant(run.get(key), source) for key in ('run_started_at', 'updated_at'))
    if not started <= seen <= min(ended, now):
        raise ReadFailed(source, 'SLOT_DIVERGENTE')
    try:
        schedule.trigger_interval_minutes(trigger, seen.timestamp(), event=run['event'])
    except ValueError as error:
        raise ReadFailed(source, 'SLOT_DIVERGENTE') from error
    decision, holds = verdict.get('decision'), verdict.get('indeterminate')
    if (decision not in SCHEDULE_VERDICTS or not isinstance(holds, list) or (decision == 'HOLD') != bool(holds)
            or any(not isinstance(row, dict) or 'unit' not in row or (
                row['unit'] is not None and (not isinstance(row['unit'], str) or not rd.UNIT.fullmatch(row['unit'])))
                or not isinstance(row.get('code'), str) or not rd.CODE.fullmatch(row['code']) for row in holds)):
        raise ReadFailed(source, 'DECISAO_RECUSADA')
    return {**proof, 'resultado': decision, 'conclusao': run['conclusion'], 'slot': trigger['scheduled_slot'],
            'avaliado_em': rd._text(seen), 'atraso_segundos': trigger['start_delay_seconds'],
            'atrasado': trigger['late_start'], 'holds': [{'unidade': row['unit'], 'codigo': row['code']} for row in holds]}


def schedule_duplicate(github, run):
    """A run of the other opportunity of a slot already admitted (#179/7429412689): it has no decision, only the receipt of
    the duplicate, authenticated like a decision and bound to this run, its first attempt and its commit."""
    source = 'AGENDAMENTO'
    listing = github.json('GET', f'/actions/runs/{run["id"]}/artifacts', {'per_page': PAGE})
    artifacts = listing.get('artifacts') if isinstance(listing, dict) else None
    if (not isinstance(artifacts, list) or type(listing.get('total_count')) is not int
            or listing['total_count'] != len(artifacts) or len(artifacts) > PAGE):
        raise ReadFailed(source, 'LISTAGEM_INCOMPLETA')
    pattern = re.compile(rf'{re.escape(schedule.DUPLICATE_PREFIX)}([0-9]{{8}}T[0-9]{{4}}Z)-r{run["id"]}-a1')
    keys = {found[1] for found in (pattern.fullmatch(item['name']) for item in artifacts
                                   if isinstance(item, dict) and isinstance(item.get('name'), str)) if found}
    if len(keys) != 1:
        raise ReadFailed(source, 'SEM_ARTIFACT')
    key, = keys
    document, proof = attempt_document(github, run, f'{schedule.DUPLICATE_PREFIX}{key}-r', 'duplicate.json', source)
    admission = document.get('admission') if isinstance(document, dict) else None
    if (not isinstance(admission, dict) or document.get('record') != schedule.DUPLICATE_RECORD
            or document.get('schema_version') != schedule.SCHEMA or document.get('repository') != schedule.REPOSITORY
            or document.get('state') != 'DUPLICATE' or document.get('slot_key') != key
            or (document.get('run_id'), document.get('attempt'), document.get('sha')) != (run['id'], 1, run['head_sha'])
            or document.get('cron') not in schedule.SCHEDULE_CRONS or type(admission.get('run_id')) is not int):
        raise ReadFailed(source, 'DECISAO_RECUSADA')
    return {**proof, 'slot': document.get('slot'), 'admitido_por': admission['run_id']}


def latest_slot(now):
    # The evaluator declares the daily logical slots and how much lateness is admissible. The second opportunity of a slot
    # is not another slot.
    cutoff = now.timestamp() - schedule.LATE_START_SECONDS
    return rd._text(datetime.fromtimestamp(max(schedule.previous_slot(cron, cutoff) for cron in schedule.SLOT_CRONS),
                                           tz=timezone.utc))


def read_schedule(github, now):
    """Keep the due slot separate from decisions actually executed, including delayed and held ones."""
    source = 'AGENDAMENTO'
    since, slot = now - WINDOW, latest_slot(now)
    events = (schedule.SCHEDULE_EVENT,)
    listing = github.json('GET', f'/actions/workflows/{SCHEDULE_WORKFLOW}/runs',
                          {'branch': 'develop', 'event': events[0], 'created': '>=' + rd._text(since), 'per_page': PAGE})
    rows = listing.get('workflow_runs') if isinstance(listing, dict) else None
    if (not isinstance(rows, list) or type(listing.get('total_count')) is not int
            or listing['total_count'] != len(rows) or len(rows) > PAGE):
        raise ReadFailed(source, 'LISTAGEM_INCOMPLETA')
    observations, readings, failures, pending, duplicates = [], [], [], [], []
    ids = set()
    incomplete = False
    for row in rows:
        row = factory_run(row, SCHEDULE_WORKFLOW, events, source)
        created = run_instant(row.get('created_at'), source)
        if row['id'] in ids or not since <= created <= now:
            raise ReadFailed(source, 'LISTAGEM_DIVERGENTE')
        ids.add(row['id'])
        try:
            # Only a1 is the arrival of a cron. A human rerun does not fill a later slot.
            run = read_attempt(github, row, SCHEDULE_WORKFLOW, events, source, 1)
            if run.get('status') != 'completed':
                pending.append(reference(run))
                continue
            if not isinstance(run.get('conclusion'), str) or not run['conclusion']:
                raise ReadFailed(source, 'EXECUCAO_SEM_CONCLUSAO')
            try:
                decision = schedule_decision(github, run, now)
            except ReadFailed as error:
                if error.code != 'SEM_ARTIFACT':
                    raise
                # No decision: only an authenticated duplicate of an admitted slot is not a failed reading.
                duplicates.append(schedule_duplicate(github, run))
                continue
        except ReadFailed as error:
            incomplete = True
            readings.append(_notice(error, source))
            if error.code in LIMIT_CODES:
                break
            continue
        observations.append(decision)
        if decision['resultado'] == 'HOLD':
            for hold in decision['holds']:
                if hold['unidade'] is None:
                    readings.append({'fonte': source, 'codigo': hold['codigo']})
                else:
                    failures.append({'unidade': hold['unidade'], 'tipo': 'GATE_REPROVADO',
                                     'etapa': 'avaliação do cron DEV',
                                     'detalhe': f'r{run["id"]}-a1 HOLD {hold["codigo"]}'})
        elif decision['conclusao'] in CHAIN_FAILURES:
            readings.append({'fonte': source, 'codigo': 'EXECUCAO_AGENDADA_FALHOU'})
    observations.sort(key=lambda item: (item['avaliado_em'], item['run']))
    matching = [item for item in observations if item['slot'] == slot]
    if matching:
        status = 'ATRASADO' if matching[-1]['atrasado'] else 'OBSERVADO'
    elif pending:
        status = 'AGUARDANDO_DECISAO'
    elif incomplete:
        status = 'INDISPONIVEL'
    else:
        status = 'CRON_AUSENTE'
        readings.append({'fonte': source, 'codigo': status})
    return {'estado': status, 'slot_devido': slot, 'avaliacoes': observations, 'pendentes': pending,
            'duplicatas': duplicates}, readings, failures


# --- the chain failures -------------------------------------------------------------------------------
def window_runs(runs, now):
    """``(the runs updated inside the 24-hour window, the readings that failed)``; a run with no usable instant is a
    failed reading, never a run outside the window."""
    start = now - WINDOW
    inside, reads = [], []
    for item in runs:
        try:
            updated = rd._instant(item.get('updated_at'), 'run.updated_at')
        except (rd.InvalidInput, AttributeError):
            reads.append({'fonte': 'CADEIA', 'codigo': 'EXECUCAO_SEM_INSTANTE'})
            continue
        if updated >= start:
            inside.append((item, updated))
    return inside, reads


def chain_failures(runs, now):
    """``(failures, read_failures)`` from the runs of the chain workflow listed newest first.

    A failure is a run that ended ``failure`` or ``timed_out`` and was last updated inside the window; its
    title names the units. A full page whose oldest run is still inside the window may hide older failures of
    the same window, so the listing is incomplete and that is a notice, never "no failure".
    """
    failures = []
    inside, reads = window_runs(runs, now)
    if len(runs) >= PAGE and len(inside) == len(runs):
        reads.append({'fonte': 'CADEIA', 'codigo': 'LISTAGEM_INCOMPLETA'})
    for item, _ in inside:
        if item.get('conclusion') not in CHAIN_FAILURES or not isinstance(item.get('id'), int):
            continue
        titled = CHAIN_TITLE.fullmatch(item.get('display_title') or '')
        units = titled.group(1).split(' ') if titled else []
        if not units or any(rd.UNIT.fullmatch(unit) is None for unit in units):
            reads.append({'fonte': 'CADEIA', 'codigo': 'TITULO_ILEGIVEL'})
            continue
        failures += [{'unidade': unit, 'tipo': 'CADEIA_PARADA', 'etapa': 'ciclo DEV',
                      'detalhe': f'run r{item["id"]} terminou em {item["conclusion"]}'} for unit in units]
    return failures, reads


def read_chain_runs(github):
    runs = github.json('GET', f'/actions/workflows/{CHAIN_WORKFLOW}/runs', {'status': 'completed', 'per_page': PAGE})
    listed = runs.get('workflow_runs') if isinstance(runs, dict) else None
    if not isinstance(listed, list):
        raise ReadFailed('CADEIA', 'LISTA_ILEGIVEL')
    return listed


def read_chain(github, now):
    return chain_failures(read_chain_runs(github), now)


# --- the consumption of the cycles (D60 section 8, #238) ------------------------------------------------
def _no_data(units, run, code):
    return [{'unidade': unit, 'run': run, 'estado': 'SEM_DADO', 'nivel': None, 'observado_em': None,
             'base': None, 'codigo': code} for unit in units]


def alert_row(document, units, run):
    """The consumption rows of one cycle run from its record, one per unit of the run title, tolerantly: anything
    the record does not say exactly is ``SEM_DADO`` with a code, never a level and never zero. Only the shape of
    ``finops.alert`` of the record is read (schema 1: ``level``, ``observed_at``, ``basis_origin``); no amount."""
    def none(code):
        return _no_data(units, run, code)
    cycle = document.get('cycle') if isinstance(document, dict) else None
    recorded = cycle.get('units') if isinstance(cycle, dict) else None
    if not isinstance(recorded, list) or sorted(map(str, recorded)) != sorted(units):
        return none('UNIDADES_DIVERGEM')
    part = document.get('finops')
    alert = part.get('alert') if isinstance(part, dict) else None
    if not isinstance(alert, dict):
        return none('CAMPO_AUSENTE')
    if alert.get('schema') != ALERT_SCHEMA or type(alert.get('schema')) is not int:
        return none('ESQUEMA_DESCONHECIDO')
    level = alert.get('level')
    if level is not None and not (type(level) is int and 1 <= level <= 100):
        return none('NIVEL_INVALIDO')
    try:
        observed = rd._text(rd._instant(alert.get('observed_at'), 'alert.observed_at'))
    except rd.InvalidInput:
        return none('INSTANTE_INVALIDO')
    if alert.get('basis_origin') not in rd.CONSUMPTION_BASES:
        return none('BASE_DESCONHECIDA')
    return [{'unidade': unit, 'run': run, 'estado': 'LIDO', 'nivel': level, 'observado_em': observed,
             'base': alert['basis_origin'], 'codigo': None} for unit in units]


def read_consumption(github, runs, now):
    """``(rows, note)``: the consumption rows of the newest cycle runs of the window (``CONSUMPTION_RUNS`` at most,
    each read once, no retry). A run whose record cannot be read still has its rows, ``SEM_DADO`` with the reason,
    from the units of its title; a run whose title cannot be read has none and is counted in the note. After an
    answer that says the quota is used up, the remaining runs are ``SEM_DADO`` ``LIMITE_DE_USO`` without a request."""
    inside, _ = window_runs(runs, now)
    rows, skipped, stopped = [], 0, False
    for item, _ in inside[:CONSUMPTION_RUNS]:
        run = item.get('id')
        titled = CHAIN_TITLE.fullmatch(item.get('display_title') or '')
        units = titled.group(1).split(' ') if titled else []
        if type(run) is not int or run <= 0 or not units or any(rd.UNIT.fullmatch(unit) is None for unit in units):
            skipped += 1
            continue
        try:
            if stopped:
                raise ReadFailed('CADEIA', 'LIMITE_DE_USO')
            listed = github.json('GET', f'/actions/runs/{run}/artifacts', {'per_page': PAGE})
            artifacts = listed.get('artifacts') if isinstance(listed, dict) else None
            if not isinstance(artifacts, list):
                raise ReadFailed('CADEIA', 'LISTA_ILEGIVEL')
            named = [(int(found.group(2)), entry) for entry in artifacts if isinstance(entry, dict)
                     and isinstance(entry.get('name'), str) and isinstance(entry.get('id'), int)
                     and (found := CHAIN_RECORD.fullmatch(entry['name'])) and int(found.group(1)) == run]
            if not named:
                raise ReadFailed('CADEIA', 'SEM_ARTIFACT')
            entry = max(named, key=lambda pair: pair[0])[1]
            if entry.get('expired') is not False:
                raise ReadFailed('CADEIA', 'ARTIFACT_EXPIRADO')
            document = read_member(github.download(f'/actions/artifacts/{entry["id"]}/zip'), CHAIN_RECORD_MEMBER, 'CADEIA')
            rows += alert_row(document, units, run)
        except ReadFailed as error:
            code = error.code if rd.CODE.fullmatch(error.code or '') else 'LEITURA_FALHOU'
            stopped = stopped or code in LIMIT_CODES
            rows += _no_data(units, run, code)
    return rows, {'execucoes_sem_titulo': skipped, 'execucoes_lidas': min(len(inside), CONSUMPTION_RUNS)}


# --- the origins --------------------------------------------------------------------------------------
def origins_of(unit_names, declaration):
    """``({unit: 'WOLFI' | 'ROTA_ALTERNATIVA'}, {unit: refusal})`` by ``route_select.classify`` unit by unit."""
    found, refused = {}, {}
    for name in unit_names:
        try:
            plan = route.classify([name, name + route.DEV_SUFFIX], declaration)
        except (route.Refused, OSError) as error:
            refused[name] = str(error)[:200]
            continue
        found[name] = 'ROTA_ALTERNATIVA' if plan[0]['origin'] == route.ROTA else 'WOLFI'
    return found, refused


# --- the run ------------------------------------------------------------------------------------------
def _digest(text):
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def _notice(error, default):
    """A failed reading as the summary's notice: a transport failure is the failure of the source asked."""
    return {'fonte': error.source if error.source in rd.READ_SOURCES else default, 'codigo': error.code}


def build(github, now, *, first_run=False, detection_run=None, detection_attempt=None, detection_digest=None,
          declaration=None, out_dir, plan_routes=False, repo_root=None):
    """Read, summarize, and write ``body.md``, ``plan.json`` and ``record.json``; returns the plan."""
    comments = github.pages(f'/issues/{ISSUE}/comments', {})
    previous, newest, invalid = read_state(comments)
    if previous is None and not first_run:
        raise Refused('no valid state in the comments and this is not the first run', EXIT_NO_STATE)
    if first_run and newest is not None:
        raise Refused('the first run is only for a thread with no marker at all', EXIT_REFUSED)
    reads = [{'fonte': 'ESTADO', 'codigo': 'MARCADOR_INVALIDO'}] if invalid else []
    detection, record = None, {'estado_invalido': invalid}
    try:
        detection, capture = read_detection(github, now, detection_run, detection_attempt, detection_digest)
        if capture['estado'] == 'INDISPONIVEL':
            detection = None
            reads.append({'fonte': 'DETECCAO', 'codigo': capture['codigo']})
        elif capture['estado'] == 'PARCIAL':
            reads.append({'fonte': 'DETECCAO', 'codigo': 'DETECCAO_PARCIAL'})
    except ReadFailed as error:
        capture = {**(error.reference or {}), 'estado': 'INDISPONIVEL', 'codigo': error.code}
        reads.append(_notice(error, 'DETECCAO'))
    failures, chain_reads, use = [], [], []
    try:
        listed = read_chain_runs(github)
        failures, chain_reads = chain_failures(listed, now)
        use, record['consumo_leitura'] = read_consumption(github, listed, now)
        rd._consumption(use)
    except rd.InvalidInput as error:
        use = []
        record['consumo_recusado'] = str(error)[:200]
    except ReadFailed as error:
        chain_reads = [_notice(error, 'CADEIA')]
    reads += chain_reads
    try:
        cadence, schedule_reads, schedule_failures = read_schedule(github, now)
        reads += schedule_reads
        failures += schedule_failures
    except ReadFailed as error:
        cadence = {'estado': 'INDISPONIVEL', 'slot_devido': latest_slot(now), 'codigo': error.code}
        reads.append(_notice(error, 'AGENDAMENTO'))
    now_text = now.strftime('%Y-%m-%dT%H:%M:%SZ')
    plan = {'publicar': True, 'comentario_anterior': newest, 'primeira_execucao': previous is None}
    summary = None
    if detection is not None:
        names = sorted(unit['unidade'] for unit in detection['unidades'])
        origins, refused = origins_of(names, declaration or {})
        record['origens_recusadas'] = refused
        if previous is not None and detection['agora'] == previous.get('deteccao_agora'):
            plan.update(publicar=False, motivo='DETECCAO_JA_PUBLICADA')
        else:
            try:
                summary = rd.summarize(detection, now=now_text, previous=previous, failures=failures,
                                       origins=origins, read_failures=reads, consumption=use)
            except rd.InvalidInput as error:
                record['deteccao_recusada'] = str(error)[:200]
                capture.update(estado='INDISPONIVEL', codigo='DETECCAO_RECUSADA')
                reads.append({'fonte': 'DETECCAO', 'codigo': 'DETECCAO_RECUSADA'})
    if plan['publicar'] and summary is None:
        try:
            summary = rd.unavailable(now=now_text, previous=previous, read_failures=reads, failures=failures,
                                     consumption=use)
        except rd.InvalidInput as error:
            raise Refused(f'the state cannot be carried: {error}') from None
    record.update(detection_run=capture.get('run'), deteccao=capture, agendamento=cadence)
    if plan_routes:
        if not plan['publicar']:
            record['plano_rota'] = {'estado': 'HOLD', 'codigo': 'DETECCAO_JA_PUBLICADA', 'planos': []}
        elif detection_digest is None:
            record['plano_rota'] = {'estado': 'HOLD', 'codigo': 'PIN_DETECCAO_AUSENTE', 'planos': []}
        else:
            try:
                planner = _sibling('self_healing_route_inputs')
                record['plano_rota'] = planner.plan_daily(github, capture, root=repo_root or HERE.parents[1],
                                                        revisao=capture.get('source_sha'),
                                                        now=now, history=(previous, newest, invalid))
            except Exception as error:
                record['plano_rota'] = {'estado': 'HOLD', 'codigo': 'PLANEJADOR_FALHOU', 'planos': [],
                                       'razoes': [type(error).__name__]}
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=False)
    if plan['publicar']:
        summary.update(deteccao=capture, agendamento=cadence)
        try:
            body = rd.compose(summary)
        except rd.InvalidInput as error:
            raise Refused(f'the body is not publishable: {error}') from None
        if len(body.encode('utf-8')) > COMMENT_LIMIT:
            raise Refused(f'the body is {len(body.encode("utf-8"))} bytes, over what one comment holds ({COMMENT_LIMIT})')
        plan.update(body_sha256=_digest(body), bytes=len(body.encode('utf-8')), dia=summary['dia'],
                    avisar=summary['avisar'], avisos=len(summary['avisos']))
        (out / 'body.md').write_text(body, encoding='utf-8')
        record['resumo'] = summary
    (out / 'plan.json').write_text(json.dumps(plan, sort_keys=True, indent=1) + '\n', encoding='utf-8')
    (out / 'record.json').write_text(json.dumps(record, sort_keys=True, indent=1) + '\n', encoding='utf-8')
    return plan


def publish(github, plan_dir):
    """Post ``body.md`` of a ``build``, if no newer state appeared, and read it back; returns the comment id."""
    root = Path(plan_dir)
    plan = json.loads((root / 'plan.json').read_text(encoding='utf-8'))
    if plan.get('publicar') is not True:
        return None
    body = (root / 'body.md').read_text(encoding='utf-8')
    if _digest(body) != plan.get('body_sha256'):
        raise Refused('the body is not the one that was built')
    _, newest, _ = read_state(github.pages(f'/issues/{ISSUE}/comments', {}))
    if newest != plan.get('comentario_anterior'):
        raise Refused('a newer state was published since the build read the comments', EXIT_NEWER)
    created = github.json('POST', f'/issues/{ISSUE}/comments', body={'body': body})
    comment = created.get('id') if isinstance(created, dict) else None
    if not isinstance(comment, int):
        raise Refused('the post did not answer a comment id', EXIT_READBACK)
    back = github.json('GET', f'/issues/comments/{comment}')
    if not isinstance(back, dict) or back.get('body') != body:
        raise Refused(f'the comment {comment} read back differs from the body posted', EXIT_READBACK)
    return comment


def _github():
    token = os.environ.get('GITHUB_TOKEN')
    if not token:
        raise Refused('no GITHUB_TOKEN in the environment')
    return GitHub(Transport(token), os.environ.get('GITHUB_REPOSITORY', ''))


def _output(**values):
    path = os.environ.get('GITHUB_OUTPUT')
    if path:
        with open(path, 'a', encoding='utf-8') as handle:
            for key, value in values.items():
                handle.write(f'{key}={str(value).lower() if isinstance(value, bool) else value}\n')


def main(argv=None, github=None, clock=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    sub = parser.add_subparsers(dest='command', required=True)
    one = sub.add_parser('build')
    one.add_argument('--out', required=True)
    one.add_argument('--first-run', choices=('true', 'false'), default='false')
    one.add_argument('--detection-run', default='')
    one.add_argument('--detection-attempt', default='')
    one.add_argument('--detection-digest', default='')
    one.add_argument('--origins', default='')
    two = sub.add_parser('publish')
    two.add_argument('--plan', required=True)
    arguments = parser.parse_args(argv)
    try:
        github = github or _github()
        if arguments.command == 'build':
            override = None
            if arguments.detection_run:
                if not re.fullmatch(r'[1-9][0-9]{0,18}', arguments.detection_run):
                    raise Refused('--detection-run is not a run id')
                override = int(arguments.detection_run)
            attempt = digest = None
            if arguments.detection_attempt or arguments.detection_digest:
                if override is None or not re.fullmatch(r'[1-9][0-9]{0,2}', arguments.detection_attempt or '') \
                        or not re.fullmatch(r'(sha256:[0-9a-f]{64})?', arguments.detection_digest):
                    raise Refused('--detection-attempt (and --detection-digest) name an attempt of --detection-run')
                attempt, digest = int(arguments.detection_attempt), arguments.detection_digest or None
            declaration = route.load_declaration(Path(arguments.origins)) if arguments.origins else {}
            now = (clock or (lambda: datetime.now(timezone.utc)))().replace(microsecond=0)
            plan = build(github, now, first_run=arguments.first_run == 'true', detection_run=override,
                         detection_attempt=attempt, detection_digest=digest, declaration=declaration, out_dir=arguments.out,
                         plan_routes=True)
            _output(publicar=plan['publicar'], comentario_anterior=plan['comentario_anterior'] or '',
                    body_sha256=plan.get('body_sha256', ''))
            print(json.dumps({key: value for key, value in plan.items()}, sort_keys=True))
        else:
            comment = publish(github, arguments.plan)
            print(json.dumps({'comentario': comment}))
        return 0
    except Refused as error:
        print(f'refused: {error}', file=sys.stderr)
        return error.code
    except (ReadFailed, route.Refused, OSError, ValueError) as error:
        print(f'read failed: {type(error).__name__}: {error}', file=sys.stderr)
        return EXIT_READ


if __name__ == '__main__':
    sys.exit(main())
