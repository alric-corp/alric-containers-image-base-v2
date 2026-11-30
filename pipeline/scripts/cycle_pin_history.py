"""Renew the protected cron's cumulative evidence of mechanical PIN submissions, using only GET.

A sealed prefix contains only terminal a1 producer evidence and immutable consumer identities.
The tail includes every allocated run number, including producers newer than the current cron.
Active producers are observed for this invocation and revisited before sealing. A missing row,
step or budget leaves a resumable prefix and makes fresh submission inadmissible.
"""
import re


ARTIFACT = 'cycle-schedule-pin-history-v1'
MEMBER = 'pin-history.json'
UPLOAD = 'Upload the PIN history checkpoint'
JOB = 'Dispatch the eligible DEV cycle'
SCHEDULE = 'cycle-schedule.yml'
CONSUMER = 'mechanical-update-open.yml'
# At develop@1b096c2b the first 18 cycle-schedule runs predated the PIN sender (#324).
BASE = {SCHEDULE: 18, CONSUMER: 0}
PAGE = 100
RESERVE = 16  # leave room for checkpoint authentication, the live tail and a consumer acknowledgment
MAX_DOCUMENT = 256 * 1024 - 512  # pin_document caps both the ZIP and its sole JSON member at 256 KiB


class HistoryError(ValueError):
    """The evidence is insufficient to establish absence."""


def _require(condition, detail):
    if not condition:
        raise HistoryError(detail)


def _number(value, minimum=1):
    return type(value) is int and value >= minimum


def _key(value):
    return isinstance(value, str) and re.fullmatch('[0-9a-f]{64}', value) is not None


def _get(service, endpoint, **query):
    state, body = service.schedule.adapter._get(service.reader, f'/repos/{service.repository}/actions/{endpoint}', query)
    _require(state == 'OK', f'cannot read {endpoint}')
    return body


def _run(service, row, workflow):
    _require(isinstance(row, dict), 'missing workflow run')
    facts, _ = service.schedule.adapter._run_facts(row, service.repository)
    _require(facts and facts['path'] == f'.github/workflows/{workflow}' and _number(facts['id'])
             and _number(facts['run_attempt']) and _number(row.get('run_number')), 'invalid workflow run identity')
    facts['run_number'] = row['run_number']
    return facts


def _new(service):
    return {'record': ARTIFACT, 'repository': service.repository, 'repository_id': service.repository_id,
            'source': None, 'streams': {w: {'cursor': n, 'tip': n} for w, n in BASE.items()},
            'senders': {}, 'children': {}, 'covered_uploads': {}, 'reads': 0}


def _verify(document, service, run):
    if isinstance(document, dict):
        document.setdefault('covered_uploads', {})  # older authenticated records only identify their source and sealed prefix
    _require(isinstance(document, dict) and document.keys() == _new(service).keys()
             and document['record'] == ARTIFACT and document['repository'] == service.repository
             and document['repository_id'] == service.repository_id and _number(document['reads'])
             and document['reads'] <= service.reader.limit, 'invalid checkpoint header')
    source = document['source']
    _require(isinstance(source, dict) and type(source.get('attempt')) is int and _number(source.get('run'))
             and _number(source.get('number')) and source == {'sha': run['head_sha'], 'run': run['id'],
             'attempt': 1, 'number': run['run_number']}, 'checkpoint identifies another producer')
    streams = document['streams']
    _require(isinstance(streams, dict) and streams.keys() == BASE.keys(), 'invalid workflow cursors')
    for workflow, start in BASE.items():
        span = streams[workflow]
        _require(isinstance(span, dict) and span.keys() == {'cursor', 'tip'} and _number(span['cursor'], start)
                 and _number(span['tip'], span['cursor']), 'invalid workflow prefix')
    # A checkpoint uploaded before PIN dispatch can never seal a negative observation of its own run.
    _require(streams[SCHEDULE]['cursor'] < run['run_number'], 'checkpoint sealed its active sender')
    covered = document['covered_uploads']
    _require(isinstance(covered, dict) and all(isinstance(n, str) and re.fullmatch('[1-9][0-9]{0,18}', n)
             and int(n) > streams[SCHEDULE]['cursor'] and _number(i) for n, i in covered.items())
             and len(set(covered.values())) == len(covered), 'invalid covered checkpoint producers')
    for field in ('senders', 'children'):
        _require(isinstance(document[field], dict), 'invalid checkpoint index')
    for origin, keys in document['senders'].items():
        _require(isinstance(origin, str) and re.fullmatch('[1-9][0-9]*', origin) and isinstance(keys, list)
                 and keys and all(_key(k) for k in keys) and keys == sorted(set(keys)), 'invalid sender ledger')
    for key, children in document['children'].items():
        _require(_key(key) and isinstance(children, list) and children and all(_number(i) for i in children)
                 and children == sorted(set(children)), 'invalid consumer ledger')


def _snapshot(service, row, current=None, attempt=None, jobs=None):
    _require(isinstance(row, dict) and row.get('name') == ARTIFACT and type(row.get('expired')) is bool
             and _number(row.get('id')) and isinstance(row.get('digest'), str) and row['digest'].startswith('sha256:')
             and _key(row['digest'][7:]), 'invalid checkpoint artifact metadata')
    origin = row.get('workflow_run')
    _require(isinstance(origin, dict) and _number(origin.get('id')) and origin.get('head_branch') == 'develop'
             and all(_number(origin.get(field)) and str(origin[field]) == service.repository_id
                     for field in ('repository_id', 'head_repository_id')), 'invalid checkpoint repository or branch')
    if current is not None:
        identifier, digest, charged = current
        _require(_number(identifier) and _number(charged) and _key(digest) and (row['id'], row['digest'][7:], origin['id'], origin.get('head_sha')) ==
                 (identifier, digest, service.run, service.sha), 'different checkpoint from the uploaded one')
    if attempt is None:
        attempt = _get(service, f"runs/{origin['id']}/attempts/1")
    run = _run(service, attempt, SCHEDULE)
    _require((run['id'], run['head_sha'], run['head_branch'], run['event'], run['run_attempt']) ==
             (origin['id'], origin.get('head_sha'), 'develop', 'schedule', 1), 'checkpoint is not from the protected cron a1')
    if jobs is None:
        jobs = service.pages(f"runs/{run['id']}/attempts/1/jobs", {}, 'jobs')
    dispatch = [j for j in jobs if j.get('name') == JOB]
    _require(len(dispatch) == 1, 'checkpoint has no unique dispatch job')
    job = dispatch[0]
    _require(_number(job.get('run_attempt')) and job['run_attempt'] == 1 and job.get('run_id', run['id']) == run['id']
             and job.get('head_sha') == run['head_sha'] and isinstance(job.get('steps'), list), 'checkpoint job identity differs')
    steps = [s for s in job['steps'] if isinstance(s, dict) and s.get('name') == UPLOAD]
    _require(len(steps) == 1 and (job.get('status'), job.get('conclusion')) != ('completed', 'skipped'),
             'no unique checkpoint upload in an executed first-attempt job')
    outcome = steps[0].get('status'), steps[0].get('conclusion')
    if current is None and _number(job.get('run_id')) and job['run_id'] == run['id'] and outcome == ('completed', 'cancelled'):
        return None  # a positively cancelled upload could never have supplied an authenticated generation
    _require(outcome == ('completed', 'success') and not row['expired'], 'checkpoint upload is unconfirmed or expired')
    document = service.pin_document(run['id'], run['head_sha'], ARTIFACT, MEMBER, row['id'], row['digest'][7:])
    _verify(document, service, run)
    if current is not None:
        _require(document['reads'] == charged and service.reader.made >= charged, 'checkpoint read debit differs')
    return document


def _historical_candidate(service, row):
    _require(isinstance(row, dict) and row.get('name') == ARTIFACT and type(row.get('expired')) is bool,
             'unexpected checkpoint discovery result')
    origin = row.get('workflow_run')
    _require(isinstance(origin, dict) and _number(origin.get('id')), 'unknown checkpoint origin')
    _require(isinstance(origin.get('head_branch'), str) and _number(origin.get('head_repository_id')),
             'checkpoint discovery cannot classify the branch or repository')
    if origin['head_branch'] != 'develop' or str(origin['head_repository_id']) != service.repository_id:
        return None
    attempt = _get(service, f"runs/{origin['id']}/attempts/1")
    facts, _ = service.schedule.adapter._run_facts(attempt, service.repository)
    _require(facts and (facts['id'], facts['run_attempt'], facts['head_sha']) == (origin['id'], 1, origin.get('head_sha')),
             'checkpoint discovery cannot identify its first attempt')
    if facts['path'] != f'.github/workflows/{SCHEDULE}' or facts['event'] != 'schedule':
        return None
    return _snapshot(service, row, attempt=attempt)


def _load(service, current):
    if current is not None:
        return _snapshot(service, _get(service, f'artifacts/{current[0]}'), current)
    page, total, previous_id = 1, None, None
    while service.reader.limit - service.reader.made >= RESERVE:
        body = _get(service, 'artifacts', name=ARTIFACT, page=page, per_page=PAGE)
        count, rows = body.get('total_count'), body.get('artifacts')
        _require(_number(count, 0) and (total is None or count == total) and isinstance(rows, list)
                 and len(rows) == min(PAGE, max(0, count - PAGE * (page - 1))), 'invalid checkpoint discovery page')
        total = count
        # An older valid artifact cannot stand in for a newer one whose tip is unknown.
        # Check the order of the whole returned page before considering its first candidate.
        for row in rows:
            identifier = row.get('id') if isinstance(row, dict) else None
            _require(_number(identifier) and (previous_id is None or identifier < previous_id),
                     'checkpoint discovery order is contradictory')
            previous_id = identifier
        for row in rows:
            _require(service.reader.limit - service.reader.made >= RESERVE, 'checkpoint discovery reached the read allowance')
            try:
                document = _historical_candidate(service, row)
            except HistoryError:
                raise
            except Exception as error:
                # A transient failure reading jobs or bytes may hide a previously confirmed tip.
                # Its high-water mark cannot be replaced with an older checkpoint or genesis.
                raise HistoryError('could not authenticate the discovered checkpoint') from error
            if document is not None:
                return document
        if page * PAGE >= total:
            # With no authenticated generation the only available starting point is the original
            # floor. Both streams still have to prove every new row; a backlog yields a partial.
            return _new(service)
        page += 1
    raise HistoryError('checkpoint discovery reached the read allowance')


class View:
    def __init__(self, document):
        self.document = document
        self.reason = ''
        self._live = set()
        self._sealed = {key for keys in document['senders'].values() for key in keys}

        # A producer can execute out of number order, and a partial snapshot can be emitted
        # hundreds of runs ahead of its sealed prefix. Retain exact incorporated uploads above
        # that prefix. The snapshot being read also proves its own source.
        self.floor = document['streams'][SCHEDULE]['cursor']
        self.covered = {}
        self.pending = {}
        self.remember_sources(document)

    def remember_sources(self, document):
        sources = {int(n): i for n, i in document['covered_uploads'].items()}
        if document['source']:
            source = document['source']
            _require(sources.get(source['number'], source['run']) == source['run'], 'conflicting checkpoint source')
            sources[source['number']] = source['run']
        for number, identifier in sources.items():
            _require(self.covered.get(number, identifier) == identifier, 'two checkpoint producers share a number')
            self.covered[number] = identifier
        _require(len(set(self.covered.values())) == len(self.covered), 'one checkpoint producer has two numbers')

    def corroborate(self, service, run, jobs):
        number = run['run_number']
        if run['id'] == service.run or number <= self.floor:
            return
        if number in self.covered:
            _require(self.covered[number] == run['id'], 'checkpoint producer differs from the covered run')
            return
        if jobs is None:
            _require(service.pre_pin_workflows.get(run['head_sha']) is True, 'no proof of a pre-checkpoint workflow')
            return
        dispatch = [j for j in jobs if j.get('name') == JOB]
        if not dispatch and service.schedule_predates_pin_sender(run['head_sha']):
            return
        _require(len(dispatch) == 1, 'checkpoint upload job is absent or ambiguous')
        job = dispatch[0]
        _require(job.get('run_id', run['id']) == run['id'] and job.get('head_sha') == run['head_sha']
                 and _number(job.get('run_attempt')) and job['run_attempt'] == 1, 'checkpoint upload job origin differs')
        steps = job.get('steps')
        if steps is None and (job.get('status'), job.get('conclusion')) == ('completed', 'skipped'):
            return
        _require(isinstance(steps, list), 'checkpoint upload steps could not be read')
        uploads = [s for s in steps if isinstance(s, dict) and s.get('name') == UPLOAD]
        if not uploads and ((job.get('status'), job.get('conclusion')) == ('completed', 'skipped')
                            or service.schedule_predates_pin_sender(run['head_sha'])):
            return
        _require(len(uploads) == 1, 'missing explicit checkpoint upload or skip')
        step = uploads[0]
        if (job.get('status'), job.get('conclusion')) == ('completed', 'skipped'):
            _require((step.get('status'), step.get('conclusion')) == ('completed', 'skipped'),
                     'skipped job has a contradictory checkpoint upload')
            return
        if step.get('status') == 'completed':
            if step.get('conclusion') == 'success':
                self.pending[number] = (run, jobs)
            else:
                _require(step.get('conclusion') in ('skipped', 'cancelled', 'failure'), 'uncertain checkpoint outcome')
        else:
            _require(run['status'] != 'completed' and run['run_attempt'] == 1, 'terminal parent with an unfinished upload')

    def include(self, other):
        self.remember_sources(other)
        self.floor = max(self.floor, other['streams'][SCHEDULE]['cursor'])
        for workflow, span in other['streams'].items():
            current = self.document['streams'][workflow]
            for field in ('cursor', 'tip'):
                current[field] = max(current[field], span[field])
        for field in ('children', 'senders'):
            ledger = self.document[field]
            for key, values in other[field].items():
                ledger[key] = sorted(set(ledger.get(key, ())).union(values))
                if field == 'senders':
                    self._sealed.update(values)

    def recover_uploads(self, service):
        # If the repository listing omitted a successful upload, its producer-scoped artifact
        # still carries its ID, digest and exact a1 source. Try the remaining candidates even
        # if an older ZIP expired: a verified later record can cover that producer explicitly.
        unresolved = {}
        for n, (run, jobs) in reversed(self.pending.items()):
            if n <= self.floor or self.covered.get(n) == run['id']:
                continue
            try:
                artifacts = service.pages(f"runs/{run['id']}/artifacts", {}, 'artifacts')
                found = [a for a in artifacts if a.get('name') == ARTIFACT]
                _require(len(found) == 1 and found[0].get('workflow_run', {}).get('id') == run['id'],
                         'the successful checkpoint upload is unavailable at its producer')
                other = _snapshot(service, found[0], jobs=jobs)
                _require(other is not None and other['source']['number'] == n and other['source']['sha'] == run['head_sha'],
                         'checkpoint belongs to another producer')
            except Exception as error:
                unresolved[n] = error
                continue
            self.include(other)
        for n, error in unresolved.items():
            if n > self.floor and self.covered.get(n) != self.pending[n][0]['id']:
                raise HistoryError(f"cannot recover confirmed checkpoint from run {self.pending[n][0]['id']}") from error

    @property
    def complete(self):
        return not self.reason

    def prior(self, key):
        return key in self._live or key in self._sealed

    def children(self, unit, key):
        # A suffix with the same key and a different or illegible unit is still a possible child.
        # The caller compares the exact title and immutable identity on the individual run endpoint.
        return list(self.document['children'].get(key, ()))


class Tail:
    """Rows in ascending run_number, sought by the descending unfiltered REST page offset.

    The page offset is just a hint. Only an exact next run_number may extend the prefix, even if
    deletion/insertion changes the REST pages mid-read. A shrinking tip never proves absence.
    """
    def __init__(self, service, workflow, span):
        self.service, self.workflow = service, workflow
        self.endpoint = f'workflows/{workflow}/runs'
        self.count = None
        self.identifiers = set()
        self.bounds = {}
        self.first = self.page(1)
        if self.first:
            self.high = self.first[0]['run_number']
        else:
            self.high = 0
        _require(self.high >= span['tip'], f'{workflow} lost a previously observed run number')
        _require(self.high >= self.count, f'{workflow} page head precedes the number of listed runs')
        span['tip'] = self.high

    def page(self, index):
        body = _get(self.service, self.endpoint, page=index, per_page=PAGE)
        count, rows = body.get('total_count'), body.get('workflow_runs')
        _require(_number(count, 0) and isinstance(rows, list) and len(rows) == min(PAGE, max(0, count - PAGE * (index - 1))),
                 f'{self.workflow} page is incomplete')
        _require(self.count is None or self.count == count, f'{self.workflow} changed during pagination')
        self.count = count
        runs = [_run(self.service, row, self.workflow) for row in rows]
        # Inspect even the rows below the sealed cursor. An unordered head can hide a *newer*
        # sender behind the first row, and a repeated run ID cannot represent two numbers.
        previous = None
        for run in runs:
            number, identifier = run['run_number'], run['id']
            _require(previous is None or previous > number, f'{self.workflow} page order is contradictory')
            _require(identifier not in self.identifiers, f'{self.workflow} repeated a run identity')
            self.identifiers.add(identifier)
            previous = number
        if runs:
            newest, oldest = runs[0]['run_number'], runs[-1]['run_number']
            for other, (first, last) in self.bounds.items():
                _require(last > newest if other < index else oldest > first, f'{self.workflow} pages overlap')
            self.bounds[index] = newest, oldest
        return runs

    def after(self, cursor):
        index, rows = 0, []
        for number in range(cursor + 1, self.high + 1):
            offset = self.high - number
            page, slot = divmod(offset, PAGE)
            if index != page + 1:
                index = page + 1
                rows = self.first if index == 1 else self.page(index)
            _require(slot < len(rows), f'{self.workflow} lacks run number {number}')
            run = rows[slot]
            _require(run['run_number'] == number, f'{self.workflow} has a gap at run number {number}')
            yield run


def _sender_keys(service, view, run, keys):
    try:
        result = service.pin_sender_keys(run, keys, observe_jobs=lambda observed, jobs: view.corroborate(service, observed, jobs))
    except Exception as error:
        # This boundary calls the runner's a1 job reader, which raises its own Hold type.
        raise HistoryError(f"cannot classify sender {run['id']}: {error}") from error
    _require(isinstance(result, set) and all(_key(key) for key in result), f"unknown keys for sender {run['id']}")
    return result


def _unrelated_title(title, failed):
    prefix = 'mechanical update open '
    if not title.startswith(prefix) or not title.isprintable() or title.endswith(('...', '…')):
        return False
    fields = title[len(prefix):].split(' ')
    # The shortest canonical arguments are one unit character, a space, and the 64-hex key.
    # A short, rendered nonhex final field rules out any canonical key or its visible prefix.
    # Multiple words need a terminal failure because their field boundary is ambiguous in flight.
    return (len(title[len(prefix):].encode('utf-8')) < 66 and len(fields) >= 2 and all(fields)
            and (len(fields) == 2 or failed) and not re.fullmatch('[0-9a-f]+', fields[-1]))


def _refused_before_open(service, run):
    # A later failure cannot exonerate a previous attempt. This exceptional read applies only
    # when the producer rejected the inputs in the sole attempt and the opener explicitly skipped.
    if run['run_attempt'] != 1 or (run['status'], run['conclusion']) != ('completed', 'failure'):
        return False
    try:
        jobs = service.pages(f"runs/{run['id']}/attempts/1/jobs", {}, 'jobs')
    except Exception as error:
        raise HistoryError(f"cannot read the refusal of consumer {run['id']}") from error
    names = [job.get('name') for job in jobs]
    if names.count('Produce') != 1 or names.count('Open') != 1 or names.count('Record') > 1 or any(
            name not in ('Produce', 'Open', 'Record') for name in names):
        return False
    for job in jobs:
        if not _number(job.get('run_id')) or not _number(job.get('run_attempt')) or (
                job['run_id'], job['run_attempt'], job.get('head_sha'), job.get('status')) != (
                run['id'], 1, run['head_sha'], 'completed'):
            return False
        # In the split layout Record depends on Open producing a receipt. An observed
        # step in either downstream job contradicts a pre-open refusal.
        if job['name'] != 'Produce':
            if job.get('conclusion') != 'skipped':
                return False
            skipped = job.get('steps')
            if skipped is not None and (not isinstance(skipped, list) or any(not isinstance(s, dict) or
                    (s.get('status'), s.get('conclusion')) != ('completed', 'skipped') for s in skipped)):
                return False
    produce = next(job for job in jobs if job['name'] == 'Produce')
    if produce.get('conclusion') != 'failure':
        return False
    steps = produce.get('steps')
    if not isinstance(steps, list):
        return False
    gate = [s for s in steps if isinstance(s, dict) and s.get('name') == 'Check dispatch origin and the identities']
    return len(gate) == 1 and (gate[0].get('status'), gate[0].get('conclusion')) == ('completed', 'failure')


def _scan(service, view, workflow, keys):
    span = view.document['streams'][workflow]
    tail = Tail(service, workflow, span)
    own_seen = False
    for run in tail.after(span['cursor']):
        _require(service.reader.limit - service.reader.made >= RESERVE, 'checkpoint reached its bounded read allowance')
        number, identifier = run['run_number'], run['id']
        eligible = run['head_branch'] == 'develop'
        stable = True
        if workflow == CONSUMER and eligible and run['event'] == 'workflow_dispatch':
            match = re.search(r'(?:^| )([0-9a-f]{64})\Z', run['display_title'])
            stable = run['status'] == 'completed'
            if match:
                children = view.document['children'].setdefault(match[1], [])
                if identifier not in children:
                    children.append(identifier)
                    children.sort()
            else:
                title = run['display_title']
                failed = stable and run['conclusion'] == 'failure'
                if not _unrelated_title(title, failed):
                    _require(not re.search(r'[0-9a-fA-F]{64}', title) and _refused_before_open(service, run),
                             f'consumer {identifier} has no identifiable key or proven pre-open refusal')
                    # The jobs prove this attempt only. Keep a non-final title in the live tail:
                    # a later rerun can reach a different result and must be observed again.
                    stable = False
        if workflow == SCHEDULE and eligible and run['event'] == 'schedule':
            own = identifier == service.run
            stable = not own and (run['status'] == 'completed' or run['run_attempt'] > 1)
            if own:
                _require((run['head_sha'], run['run_attempt']) == (service.sha, 1), 'current cron is not the requested first attempt')
                own_seen = True
                if keys is not None:
                    submitted = _sender_keys(service, view, run, keys)
                    _require(submitted == set(keys), 'the active sender does not identify its keys')
            else:
                sent = _sender_keys(service, view, run, None)
                if stable and sent:
                    view.document['senders'][str(identifier)] = sorted(sent)
                    view._sealed.update(sent)
                else:
                    view._live.update(sent)
        if stable and number == span['cursor'] + 1:
            span['cursor'] = number
    if workflow == SCHEDULE:
        _require(own_seen, 'the schedule tail does not contain the active first attempt')


def advance(service, *, keys=None, current_artifact=None):
    """Build a checkpoint (keys=None), or prove eligibility from this run's authenticated upload.

    Before any sender GET, the caller charges current_artifact[2] to its CountingReader. That
    charge must equal the read count in the authenticated upload (ID, ZIP SHA-256, read count).
    A partial prefix is publishable. Its view never authorizes submission until both tails close.
    """
    _require(service.attempt == 1 and isinstance(service.repository_id, str) and re.fullmatch('[1-9][0-9]*', service.repository_id),
             'a checkpoint requires a repository ID and cron attempt one')
    _require((keys is None) == (current_artifact is None), 'sending requires the checkpoint of the current run')
    own = _run(service, _get(service, f'runs/{service.run}/attempts/1'), SCHEDULE)
    _require((own['id'], own['run_attempt'], own['head_branch'], own['event'], own['head_sha']) ==
             (service.run, 1, 'develop', 'schedule', service.sha) and own['run_number'] > BASE[SCHEDULE], 'wrong checkpoint producer')
    document = _load(service, current_artifact)
    _require(document['streams'][SCHEDULE]['cursor'] < own['run_number'], 'checkpoint prefix overlaps the active cron')
    doc_source = {'run': service.run, 'attempt': 1, 'sha': service.sha, 'number': own['run_number']}
    view = View(document)
    for workflow in (SCHEDULE, CONSUMER):
        try:
            _scan(service, view, workflow, keys)
        except HistoryError as error:
            # Keep both verified prefixes if a page, job or budget interrupts one stream.
            view.reason = (view.reason + '; ' if view.reason else '') + f'{workflow}: {error}'
        if workflow == SCHEDULE:
            observed_tip = document['streams'][SCHEDULE]['tip']
            view.recover_uploads(service)  # fatal if an incorporated floor cannot be recovered; never publish that state
            schedule_prefix = document['streams'][SCHEDULE]
            _require(schedule_prefix['cursor'] < own['run_number'], 'recovered prefix overlaps the active cron')
            if schedule_prefix['tip'] > observed_tip:
                view.reason = 'the schedule lost a run number present in a recovered checkpoint'
    cursor = document['streams'][SCHEDULE]['cursor']
    document['covered_uploads'] = {str(n): i for n, i in view.covered.items() if n > cursor and i != service.run}
    document.update(source=doc_source, reads=service.reader.made)
    _require(len(service.schedule.adapter.canonical(document).encode('ascii')) <= MAX_DOCUMENT,
             'the cumulative PIN history exceeds the checkpoint artifact limit')
    return view
