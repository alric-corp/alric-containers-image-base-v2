#!/usr/bin/env python3
"""The scheduled link of the daily self-healing (#215, reservation 7415305859; INICIO 7421206364, approval 7421230200).

It runs in the job ``self-healing`` of ``.github/workflows/cycle-schedule.yml`` and takes, in each slot of the 2-hour
cadence, at most **one** step of the daily chain, with its intent recorded before the request. A slot has two opportunities
of the ``schedule`` (``17 */2`` and ``32 */2``, #179/7429412689); only the run that holds the admission of the slot takes a step
(``NOTHING_DUE`` ``SLOT_NAO_ADMITIDO`` otherwise), so the other opportunity of a consumed slot never advances the chain again:

* ``DETECCAO``: once per UTC day, from the slot of 08:17Z (``START``; a manual proof has no start):
  ``self-healing-detection-dev.yml`` with ``stable_reads=auto`` (the newest authenticated independent read of each unit)
  and the intent token in the title;
* ``RESUMO``: in a later slot, once the detection of the day has concluded: ``resumo-diario.yml`` with ``detection_run``
  of that very detection (the child its intent named and its title confirmed), ``first_run`` false, and the intent token
  in the title. The summary is the end of the chain: its comment on #214.

A step is taken once a day: an intent of the same day and step whose request reached the service (``ENVIADO``), or may have
(``INCERTO``, or no receipt: the child is looked up by its title), takes the step; only a receipt ``NAO_ENVIADO`` frees it.
An intent that may have reached the service and whose child is not found exactly once is a HOLD: never a second request.

Mutual exclusion, by the Actions API only (approval 7421230200: no issue comment is read, no ``issues`` permission). Before
the intent and again immediately before the request, the step is ``DEFERRED`` (green, the next slot decides) when:

* any run of the repository is ``in_progress``, ``queued``, ``waiting``, ``requested`` or ``pending``, outside the workflows
  that never operate (``QUIET``: the CI, the identity gate and this scheduler, whose runs are serialized by its own
  concurrency group); a cycle this run dispatched is such a run;
* ``develop`` moved off the commit of this run (the children run at the head of ``develop`` and are given this sha);
* any of these reads fails.

Its credential is the ``GITHUB_TOKEN`` of the run (``contents: read`` and ``actions: write`` for the one POST). It writes
nothing else. Exit: 0 for every action (including ``DEFERRED`` and ``NOTHING_DUE``) and every receipt it could write before
the request; 3 for a HOLD (the reason is in the step summary).

Usage (inside the job; the environment is the workflow's)::

    python3 -I -B pipeline/scripts/self_healing_schedule.py prepare --intent-out FILE
    python3 -I -B pipeline/scripts/self_healing_schedule.py send --intent-name NAME --intent-artifact-id N \\
        --intent-artifact-sha256 HEX --receipt-out FILE
"""
import argparse
from datetime import datetime, timezone
import importlib.util
import json
from pathlib import Path
import re
import sys
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def _sibling(name):
    spec = importlib.util.spec_from_file_location(name, HERE / f'{name}.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


if __name__ == '__main__':
    sys.path.insert(0, str(ROOT / 'src'))
runner = _sibling('cycle_runner')
adapter = runner.adapter

REPOSITORY = adapter.REPOSITORY
SCHEDULE_FILE = 'cycle-schedule.yml'
SCHEDULE_PATH = f'.github/workflows/{SCHEDULE_FILE}'
# The two opportunities of each logical slot (Owner decision #179/7429412689): the expressions of cycle_schedule.SCHEDULE_CRONS,
# each with its offset after the slot (cycle_schedule.SECOND_OPPORTUNITY). A test keeps the two modules equal. Only the run that
# holds the admission of the slot (the artifact ``cycle-schedule-admission-<slot>``, uploaded by its evaluate job) takes a step.
SCHEDULE_CRONS = ('17 */2 * * *', '32 */2 * * *')
SLOT_OFFSETS = {'17 */2 * * *': 0, '32 */2 * * *': 15 * 60}
ADMISSION_PREFIX, ADMISSION_MEMBER = 'cycle-schedule-admission-', 'admission.json'
DETECTION = 'self-healing-detection-dev.yml'
SUMMARY = 'resumo-diario.yml'
QUIET = frozenset({'.github/workflows/ci.yml', '.github/workflows/identity-gate.yml', SCHEDULE_PATH})
START = 8 * 3600 + 17 * 60          # 08:17Z, the first slot of the day that may take the detection (approval, item a)
STEPS = {'deteccao': DETECTION, 'resumo': SUMMARY}
ACTIONS = {'deteccao': 'DETECCAO', 'resumo': 'RESUMO'}
DAY = re.compile(r'[0-9]{8}')
ID = r'[1-9][0-9]{0,18}'
ARTIFACT = re.compile(rf'self-healing-(intent|dispatch)-([0-9]{{8}})-(deteccao|resumo)-r({ID})-a({ID})')
INTENT_MEMBER, RECEIPT_MEMBER = 'intent.json', 'receipt.json'
SENT, NOT_SENT, UNCERTAIN = 'ENVIADO', 'NAO_ENVIADO', 'INCERTO'
LOOKBACK_SECONDS = 86400            # a run created the day before may carry an intent of this day
SEND_WINDOW_SECONDS = 15 * 60       # the job's timeout: a child is created after its intent was uploaded and before the job ended
ACTOR = 'github-actions[bot]'       # the triggering actor of a dispatch made with the token of a run


class Hold(Exception):
    """A HOLD of the step; ``outputs`` are the step outputs to write even so (a receipt written before the HOLD)."""

    def __init__(self, code, detail, outputs=None):
        super().__init__(f'{code}: {detail}')
        self.code, self.detail, self.outputs = code, detail, outputs


class Deferred(Exception):
    def __init__(self, code, detail=None):
        super().__init__(code)
        self.code, self.detail = code, detail or []


def _day(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).strftime('%Y%m%d')


def _day_start(day):
    return int(datetime.strptime(day, '%Y%m%d').replace(tzinfo=timezone.utc).timestamp())


def _stamp(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def slot_of(cron, at):
    """The logical slot (epoch) of a run of ``cron`` seen at ``at``: the latest even-hour instant of its minute not after
    ``at``, less the offset of the second opportunity (``cycle_schedule.slot_of`` for these two expressions)."""
    minute, offset = int(cron.split(' ', 1)[0]), SLOT_OFFSETS[cron]
    day = int(at // 86400) * 86400
    instants = [day + hour * 3600 + minute * 60 for hour in range(-2, 24, 2)]
    return max(instant for instant in instants if instant <= at) - offset


def admission_name(slot):
    return ADMISSION_PREFIX + datetime.fromtimestamp(slot, timezone.utc).strftime('%Y%m%dT%H%MZ')


def token(run, attempt, day, step):
    return f'r{run}-a{attempt}.{day}.{step}'


def title(step, sha, intent_token):
    prefix = f'detecta DEV at {sha}' if step == 'deteccao' else f'resumo diario workflow_dispatch at {sha}'
    return f'{prefix} intent {intent_token}'


def intent_name(day, step, run, attempt):
    return f'self-healing-intent-{day}-{step}-r{run}-a{attempt}'


def receipt_name(day, step, run, attempt):
    return f'self-healing-dispatch-{day}-{step}-r{run}-a{attempt}'


class Link:
    """One attempt of the job: its identity, its reads and, in ``send``, its one request."""

    def __init__(self, env, reader, fetcher, clock):
        self.env, self.reader, self.fetcher, self.clock = env, reader, fetcher, clock
        if env.get('GITHUB_REPOSITORY') != REPOSITORY or env.get('GITHUB_REF') != 'refs/heads/develop' \
                or env.get('GITHUB_WORKFLOW_REF') != f'{REPOSITORY}/{SCHEDULE_PATH}@refs/heads/develop':
            raise Hold('SELF_HEALING_NOT_AUTHORIZED', 'not the scheduler of develop of this repository')
        self.event = env.get('GITHUB_EVENT_NAME')
        if not ((self.event == 'schedule' and env.get('SELF_HEALING_SCHEDULE_ENABLED') == 'true'
                 and env.get('SCHEDULE_CRON') in SCHEDULE_CRONS)
                or (self.event == 'workflow_dispatch' and env.get('SELF_HEALING_STEP') == 'true')):
            raise Hold('SELF_HEALING_NOT_AUTHORIZED', 'this attempt was not enabled for the self-healing step')
        self.sha = env.get('GITHUB_SHA', '')
        run, attempt = env.get('GITHUB_RUN_ID', ''), env.get('GITHUB_RUN_ATTEMPT', '')
        if not adapter._full(adapter.SHA, self.sha) or not re.fullmatch(ID, run) or not re.fullmatch(ID, attempt):
            raise Hold('SELF_HEALING_NOT_AUTHORIZED', 'the run identity is not readable')
        self.run, self.attempt = int(run), int(attempt)
        self._artifacts = {}

    # ---- reads -----------------------------------------------------------------------------------------------------
    def listing(self, path, query, field):
        state, rows = adapter._listing(self.reader, f'/repos/{REPOSITORY}/actions/{path}', query, field)
        if state != 'OK':
            raise Hold('SELF_HEALING_HISTORY_NOT_READ', f'the {field} listing was not read to its end')
        return rows

    def artifacts(self, run):
        if run not in self._artifacts:
            self._artifacts[run] = self.listing(f'runs/{run}/artifacts', {}, 'artifacts')
        return self._artifacts[run]

    def document(self, row, member):
        try:
            return runner._artifact_json(self.fetcher, row, member)
        except runner.Hold as error:
            raise Hold('SELF_HEALING_ARTIFACT_NOT_READ', str(error)[:200]) from error

    def history(self, day):
        """``{(step, run, attempt): {'intent': row, 'receipt': row or None}}`` of the scheduler runs that may hold the day."""
        since = _stamp(_day_start(day) - LOOKBACK_SECONDS)
        found = {}
        for row in self.listing(f'workflows/{SCHEDULE_FILE}/runs', {'branch': 'develop', 'created': '>=' + since},
                                'workflow_runs'):
            if row.get('path') != SCHEDULE_PATH or row.get('head_branch') != 'develop' \
                    or adapter._object(row.get('repository')).get('full_name') != REPOSITORY:
                raise Hold('SELF_HEALING_HISTORY_NOT_READ', 'a scheduler run of the history has another identity')
            for item in self.artifacts(row['id']):
                match = ARTIFACT.fullmatch(str(item.get('name')))
                if not match or match[2] != day:
                    continue
                kind, step, run, attempt = match[1], match[3], int(match[4]), int(match[5])
                if run != row['id'] or adapter._object(item.get('workflow_run')).get('id') != run or item.get('expired') is not False:
                    raise Hold('SELF_HEALING_HISTORY_NOT_READ', f'the artifact {item.get("name")} has another origin or expired')
                entry = found.setdefault((step, run, attempt), {'intent': None, 'receipt': None})
                slot = 'intent' if kind == 'intent' else 'receipt'
                if entry[slot] is not None:
                    raise Hold('SELF_HEALING_HISTORY_NOT_READ', f'one attempt published two {slot}s of a step')
                entry[slot] = item
        for (step, run, attempt), entry in found.items():
            if entry['intent'] is None:
                raise Hold('SELF_HEALING_HISTORY_NOT_READ', f'a receipt of {step} r{run}-a{attempt} has no intent')
        return found

    def children(self, step, intent):
        """Every run of the child workflow on develop whose title is the intent's (``runs_like``), authenticated or not."""
        dispatch = {'repository': REPOSITORY, 'workflow': STEPS[step], 'ref': 'develop',
                    'correlation': {'expected_display_title': intent['titulo']}}
        state, rows = adapter.runs_like(self.reader, dispatch, created_since=_stamp(_day_start(intent['dia']) - LOOKBACK_SECONDS))
        if state != 'OK':
            raise Hold('SELF_HEALING_HISTORY_NOT_READ', 'the runs of the child workflow were not read')
        return rows

    def authenticate_child(self, child_id, intent, intent_row):
        """The facts of the first attempt of ``child_id`` when it is the request of ``intent`` (review 7422804990, P2).

        The title is the weakest identifier (the ``intent`` input is open to a manual dispatch too), so the first attempt must be
        the intent's workflow on develop, a ``workflow_dispatch`` of the intent's commit with its title, triggered by the token of a
        run (``github-actions[bot]``), and created after the intent was uploaded and before the job that uploaded it ended. Any
        difference, or a read that does not prove it, is a HOLD: never a new request."""
        state, body = adapter._get(self.reader, f'/repos/{REPOSITORY}/actions/runs/{child_id}/attempts/1')
        facts, reason = adapter._run_facts(body, REPOSITORY) if state == 'OK' else (None, f'{state.lower()} read')
        if facts is None:
            raise Hold('SELF_HEALING_CHILD_NOT_AUTHENTICATED', f'the first attempt of run {child_id} was not read ({reason})')
        expected = {'id': child_id, 'run_attempt': 1, 'path': f'.github/workflows/{intent["workflow"]}', 'head_branch': 'develop',
                    'event': 'workflow_dispatch', 'head_sha': intent['sha'], 'triggering_actor': ACTOR}
        wrong = [name for name, value in expected.items() if facts.get(name) != value]
        if ' '.join(facts['display_title'].split()) != intent['titulo']:
            wrong.append('display_title')
        uploaded, created = adapter._epoch(intent_row.get('created_at')), adapter._epoch(facts['created_at'])
        if uploaded is None or created is None \
                or not uploaded - adapter.CLOCK_SKEW <= created <= uploaded + SEND_WINDOW_SECONDS + adapter.CLOCK_SKEW:
            wrong.append('created_at')
        if wrong:
            raise Hold('SELF_HEALING_CHILD_NOT_AUTHENTICATED',
                       f'run {child_id} is not the request of the intent {intent["token"]}: {", ".join(wrong)}')
        return facts

    def taken(self, history, day, step, *, except_self=False):
        """``(child run id, intent, intent artifact)`` of the request that took ``step`` on ``day``, or None; a HOLD when a
        prior request is unknown, or its child does not authenticate (``authenticate_child``)."""
        children = {}
        for (kind, run, attempt), entry in sorted(history.items()):
            if kind != step or (except_self and (run, attempt) == (self.run, self.attempt)):
                continue
            intent = self.document(entry['intent'], INTENT_MEMBER)
            if (intent.get('run'), intent.get('attempt'), intent.get('dia'), intent.get('passo'), intent.get('workflow')) \
                    != (run, attempt, day, step, STEPS[step]):
                raise Hold('SELF_HEALING_HISTORY_NOT_READ', f'the intent of r{run}-a{attempt} names another attempt or step')
            receipt = self.document(entry['receipt'], RECEIPT_MEMBER) if entry['receipt'] else None
            if receipt is not None and receipt.get('intencao') != intent:
                raise Hold('SELF_HEALING_HISTORY_NOT_READ', f'the receipt of r{run}-a{attempt} is of another intent')
            state = receipt.get('estado') if receipt else None
            if state == NOT_SENT:
                continue
            if state == SENT:
                child = adapter._object(receipt.get('filho'))
                if not isinstance(child.get('id'), int) or (child.get('workflow'), child.get('sha'), child.get('attempt')) \
                        != (STEPS[step], intent['sha'], 1):
                    raise Hold('SELF_HEALING_HISTORY_NOT_READ', f'the receipt of r{run}-a{attempt} names another child')
                self.authenticate_child(child['id'], intent, entry['intent'])
                children[child['id']] = (child['id'], intent, entry['intent'])
                continue
            # no receipt, or INCERTO: the request may have reached the service; every run with its title must be it, and one
            found = self.children(step, intent)
            for row in found:
                self.authenticate_child(row['id'], intent, entry['intent'])
            if len(found) != 1:
                raise Hold('SELF_HEALING_PRIOR_UNKNOWN',
                           f'the {step} of r{run}-a{attempt} may have reached the service and {len(found)} child runs carry its title')
            children[found[0]['id']] = (found[0]['id'], intent, entry['intent'])
        if len(children) > 1:
            raise Hold('SELF_HEALING_HISTORY_AMBIGUOUS', f'{len(children)} requests took the {step} of {day}')
        return next(iter(children.values())) if children else None

    def child_run(self, taken):
        """``(first attempt, artifact digest)`` of the detection that took the day (reviews 7422804990 and 7423688078).

        The step is decided on the **authenticated attempt** (the first one, the request of the intent) and its terminal
        state, never on the current attempt a later manual re-run may have made; the summary is then given that attempt and
        the digest of its artifact (``self-healing-detection-r<run>-a1``, empty when the attempt left none), so it consumes
        exactly the source this read admitted."""
        run_id, intent, intent_row = taken
        first = self.authenticate_child(run_id, intent, intent_row)
        state, body = adapter._get(self.reader, f'/repos/{REPOSITORY}/actions/runs/{run_id}')
        facts, _ = adapter._run_facts(body, REPOSITORY) if state == 'OK' else (None, None)
        if facts is None:
            raise Deferred('DETECCAO_ILEGIVEL')
        if (facts['id'], facts['path'], facts['head_branch'], facts['event'], facts['head_sha'], ' '.join(facts['display_title'].split())) \
                != (run_id, f'.github/workflows/{DETECTION}', 'develop', 'workflow_dispatch', intent['sha'], intent['titulo']):
            raise Hold('SELF_HEALING_CHILD_NOT_AUTHENTICATED', f'run {run_id} is no longer the detection of {intent["token"]}')
        if first['status'] != 'completed':
            return first, None
        state, rows = adapter._listing(self.reader, f'/repos/{REPOSITORY}/actions/runs/{run_id}/artifacts', {}, 'artifacts')
        if state != 'OK':
            raise Deferred('DETECCAO_ILEGIVEL')
        found = [row for row in rows if row.get('name') == f'self-healing-detection-r{run_id}-a1']
        for row in found:
            origin = adapter._object(row.get('workflow_run'))
            if len(found) != 1 or row.get('expired') is not False or (origin.get('id'), origin.get('head_sha')) != (run_id, intent['sha']) \
                    or not isinstance(row.get('digest'), str) or not re.fullmatch(r'sha256:[0-9a-f]{64}', row['digest']):
                raise Hold('SELF_HEALING_DETECTION_ARTIFACT', f'the artifact of the first attempt of run {run_id} is not readable as one')
        return first, found[0]['digest'] if found else ''

    def exclusion(self):
        """Raises ``Deferred`` when a run operates or a read fails (Actions API only, approval 7421230200)."""
        active = []
        for status in adapter.ACTIVE_STATUSES:
            state, rows = adapter._listing(self.reader, f'/repos/{REPOSITORY}/actions/runs', {'status': status}, 'workflow_runs')
            if state != 'OK':
                raise Deferred('LEITURA_DE_RUNS_FALHOU', [status])
            for row in rows:
                if row.get('id') != self.run and row.get('path') not in QUIET:
                    active.append({'id': row.get('id'), 'path': row.get('path'), 'status': row.get('status')})
        if active:
            raise Deferred('OPERACAO_ATIVA', sorted(active, key=lambda item: str(item['id'])))
        state, body = adapter._get(self.reader, f'/repos/{REPOSITORY}/branches/develop')
        head = adapter._object(adapter._object(body).get('commit')).get('sha') if state == 'OK' else None
        if not isinstance(head, str) or not adapter._full(adapter.SHA, head):
            raise Deferred('LEITURA_DO_DEVELOP_FALHOU')
        if head != self.sha:
            raise Deferred('DEVELOP_MOVEU', [head])

    def admitted(self, now):
        """Whether this scheduled attempt holds the admission of its logical slot (#179/7429412689). The proof is the artifact of
        the slot listed by this run (a listing bound to the run; the listing of the repository by name can answer 0/0 for a while,
        #179/7432045159), on this commit, whose document names this attempt. The listing by name then must show no other run with
        the slot. A duplicate, a re-run, an admission that was a HOLD, or a clock past the slot is never a step; a listing not
        read defers, and two runs with the admission of one slot hold."""
        name = admission_name(slot_of(self.env['SCHEDULE_CRON'], now))
        state, rows = adapter._listing(self.reader, f'/repos/{REPOSITORY}/actions/runs/{self.run}/artifacts', {}, 'artifacts')
        if state != 'OK':
            raise Deferred('LEITURA_DA_ADMISSAO_FALHOU', [name])
        mine = [row for row in rows if row.get('name') == name]
        if len(mine) > 1:
            raise Hold('SELF_HEALING_SLOT_AMBIGUOUS', f'this run lists {len(mine)} admissions of {name}')
        if not mine or mine[0].get('expired') is not False \
                or (adapter._object(mine[0].get('workflow_run')).get('id'), adapter._object(mine[0].get('workflow_run')).get('head_sha')) \
                != (self.run, self.sha):
            return False
        state, listed = adapter._listing(self.reader, f'/repos/{REPOSITORY}/actions/artifacts', {'name': name}, 'artifacts')
        if state != 'OK':
            raise Deferred('LEITURA_DA_ADMISSAO_FALHOU', [name])
        others = sorted({adapter._object(row.get('workflow_run')).get('id') for row in listed} - {self.run}, key=str)
        if others or len(listed) > 1:
            raise Hold('SELF_HEALING_SLOT_AMBIGUOUS', f'the slot {name} has an admission of another run: {others}')
        document = self.document(mine[0], ADMISSION_MEMBER)
        return (document.get('record'), document.get('state'), document.get('name'), document.get('run_id'), document.get('attempt'),
                document.get('sha')) == ('cycle-schedule-admission', 'ADMITTED', name, self.run, self.attempt, self.sha)

    # ---- the step --------------------------------------------------------------------------------------------------
    def due(self, now, *, completing=False):
        """``(step, inputs)`` of the step this slot takes; raises ``Deferred`` or returns ``(None, reason)``."""
        day = _day(now)
        history = self.history(day)
        if self.taken(history, day, 'resumo', except_self=completing) is not None:
            return day, None, 'DIA_CONCLUIDO'
        detection = self.taken(history, day, 'deteccao', except_self=completing)
        if detection is None:
            if completing is False and self.event == 'schedule' and now - _day_start(day) < START:
                return day, None, 'ANTES_DO_INICIO'
            return day, 'deteccao', {'stable_reads': 'auto'}
        first, digest = self.child_run(detection)
        if first['status'] != 'completed':
            raise Deferred('DETECCAO_EM_CURSO', [first['id']])
        return day, 'resumo', {'first_run': 'false', 'detection_run': str(first['id']), 'detection_attempt': '1',
                               'detection_digest': digest}

    def intent(self, day, step, extra):
        intent_token = token(self.run, self.attempt, day, step)
        inputs = {'sha': self.sha, **extra, 'intent': intent_token}
        return {'schema_version': 1, 'record': 'self-healing-step-intent', 'repository': REPOSITORY,
                'workflow': STEPS[step], 'sha': self.sha, 'run': self.run, 'attempt': self.attempt, 'dia': day,
                'passo': step, 'token': intent_token, 'titulo': title(step, self.sha, intent_token), 'inputs': inputs}

    def prepare(self, intent_out):
        now = int(self.clock())
        if self.event == 'schedule' and not self.admitted(now):
            return {'action': 'NOTHING_DUE', 'motivo': 'SLOT_NAO_ADMITIDO', 'intent_key': ''}
        day, step, extra = self.due(now)
        if step is None:
            return {'action': 'NOTHING_DUE', 'motivo': extra, 'intent_key': ''}
        self.exclusion()
        document = self.intent(day, step, extra)
        runner._handoff_file(intent_out, document)
        # the workflow names the artifacts with this key, after their literal prefixes (intent_name, receipt_name)
        return {'action': ACTIONS[step], 'motivo': '', 'intent_key': f'{day}-{step}'}

    def saved_intent(self, name, artifact_id, digest):
        match = ARTIFACT.fullmatch(name or '')
        if not match or match[1] != 'intent' or (int(match[4]), int(match[5])) != (self.run, self.attempt):
            raise Hold('SELF_HEALING_INTENT_MISMATCH', 'the intent name is not of this attempt')
        rows = [row for row in self.artifacts(self.run) if row.get('name') == name]
        if len(rows) != 1:
            raise Hold('SELF_HEALING_INTENT_MISMATCH', 'the intent artifact is absent or not unique')
        row = rows[0]
        origin = adapter._object(row.get('workflow_run'))
        if row.get('id') != artifact_id or row.get('digest') != 'sha256:' + digest or origin.get('id') != self.run \
                or origin.get('head_sha') != self.sha or row.get('expired') is not False:
            raise Hold('SELF_HEALING_INTENT_MISMATCH', 'the intent artifact has another id, digest or origin')
        return match[2], match[3], self.document(row, INTENT_MEMBER)

    def send(self, name, artifact_id, digest, receipt_out, transport, sleep):
        day, step, saved = self.saved_intent(name, artifact_id, digest)

        def receipt(state, reason=None, child=None):
            document = {'schema_version': 1, 'record': 'self-healing-step-receipt', 'intencao': saved, 'estado': state,
                        'motivo': reason, 'filho': child}
            runner._handoff_file(receipt_out, document)
            return {'estado': state, 'motivo': reason or '', 'receipt_written': 'true'}

        try:
            history = self.history(day)
            later = ('deteccao', 'resumo') if step == 'deteccao' else ('resumo',)
            if any(self.taken(history, day, kind, except_self=True) is not None for kind in later):
                return receipt(NOT_SENT, 'INTENCAO_SUPERADA')
            again_day, again_step, extra = self.due(int(self.clock()), completing=True)
            if (again_day, again_step) != (day, step):
                return receipt(NOT_SENT, 'INTENCAO_SUPERADA')
            if saved != self.intent(day, step, extra):
                # the same step with other inputs: the source admitted in the intent changed (an attempt or an artifact)
                raise Hold('SELF_HEALING_INTENT_DIVERGED', 'the step admitted in the intent no longer reads the same source')
            self.exclusion()
        except Deferred as deferred:
            return receipt(NOT_SENT, deferred.code)
        except Hold as hold:                 # before the request: certainly not sent, and visible
            raise Hold(hold.code, hold.detail, receipt(NOT_SENT, hold.code)) from hold
        folder = Path(self.env['RUNNER_TEMP']) / 'self-healing-submission'
        folder.mkdir(exist_ok=True)
        journal = adapter.FileJournal(folder)
        if not journal.begin(saved['token'], saved):
            raise Hold('SELF_HEALING_PRIOR_UNKNOWN', 'this attempt already tried to submit the step')
        dispatch = {'repository': REPOSITORY, 'workflow': STEPS[step], 'workflow_path': f'.github/workflows/{STEPS[step]}',
                    'ref': 'develop', 'source_sha': self.sha, 'workflow_sha': self.sha,
                    'correlation': {'expected_display_title': saved['titulo']},
                    'request': {'method': 'POST', 'path': f'/repos/{REPOSITORY}/actions/workflows/{STEPS[step]}/dispatches',
                                'body': {'ref': 'develop', 'inputs': saved['inputs']}}}
        began = int(self.clock())
        try:
            response = adapter._response(transport.dispatch(dispatch['request']), REPOSITORY)
        except (OSError, adapter.ClientError):
            response = adapter._response({}, REPOSITORY)
        record = {'known': [], 'not_before': began, 'not_after': int(self.clock()),
                  'actor': None if response['status'] == 200 and response['run_id'] else 'github-actions[bot]'}
        result, reason, _, observation, _ = adapter._settle(
            dispatch, self.reader, record, response, runner.SETTLE_POLLS, lambda: sleep(runner.SETTLE_SECONDS),
            created_since=_stamp(began - 60))
        if result not in ('DISPATCHED', 'RECONCILED_BY_LISTING') or not observation \
                or observation['state'] not in ('IN_FLIGHT', 'COMPLETED'):
            outputs = receipt(UNCERTAIN, result)
            journal.finish(saved['token'], {'estado': UNCERTAIN})
            raise Hold('SELF_HEALING_POST_UNCONFIRMED', f'{result}: {reason}; reconcile by the title, never resend', outputs)
        child = {'workflow': STEPS[step], 'id': observation['run']['id'], 'attempt': 1, 'sha': self.sha}
        journal.finish(saved['token'], child)
        return receipt(SENT, None, child)


def _summary(env, text):
    if env.get('GITHUB_STEP_SUMMARY'):
        with open(env['GITHUB_STEP_SUMMARY'], 'a', encoding='utf-8') as summary:
            summary.write(text + '\n')


def main(argv=None, environ=None, *, reader=None, fetcher=None, transport=None, clock=time.time, sleep=time.sleep):
    import os
    env = dict(os.environ if environ is None else environ)
    parser = argparse.ArgumentParser(prog='self_healing_schedule.py', description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest='command', required=True)
    prepare = commands.add_parser('prepare')
    prepare.add_argument('--intent-out', required=True)
    send = commands.add_parser('send')
    send.add_argument('--intent-name', required=True)
    send.add_argument('--intent-artifact-id', type=int, required=True)
    send.add_argument('--intent-artifact-sha256', required=True)
    send.add_argument('--receipt-out', required=True)
    args = parser.parse_args(argv)
    try:
        link = Link(env, reader or runner.RateReader(), fetcher or runner.HttpFetcher(), clock)
        if args.command == 'prepare':
            try:
                outputs = link.prepare(args.intent_out)
            except Deferred as deferred:
                outputs = {'action': 'DEFERRED', 'motivo': deferred.code, 'intent_key': ''}
                _summary(env, f'Self-healing step DEFERRED: {deferred.code} {json.dumps(deferred.detail)[:400]}')
            else:
                _summary(env, f"Self-healing step {outputs['action']} {outputs['motivo']} {outputs['intent_key']}".rstrip())
        else:
            if not adapter._full(adapter.SHA256, args.intent_artifact_sha256):
                raise Hold('SELF_HEALING_INTENT_MISMATCH', 'the intent digest is not a SHA-256')
            outputs = link.send(args.intent_name, args.intent_artifact_id, args.intent_artifact_sha256, args.receipt_out,
                                transport or adapter.HttpTransport(), sleep)
            _summary(env, f"Self-healing request {outputs['estado']} {outputs['motivo']}".rstrip())
        runner._outputs(env, **outputs)
        return 0
    except Hold as error:
        if error.outputs:
            runner._outputs(env, **error.outputs)
        print(f'::error::self-healing step HOLD: {error.code}: {error.detail}', file=sys.stderr, flush=True)
        _summary(env, f'Self-healing step HOLD: {error.code}: {error.detail}')
        return 3
    except (ValueError, OSError, KeyError, adapter.ClientError) as error:
        print(f'::error::self-healing step HOLD: SELF_HEALING_INPUT_OR_EVIDENCE: {type(error).__name__}', file=sys.stderr, flush=True)
        _summary(env, f'Self-healing step HOLD: SELF_HEALING_INPUT_OR_EVIDENCE: {type(error).__name__}')
        return 3


if __name__ == '__main__':
    sys.exit(main())
