"""Offline tests of pipeline/scripts/cycle_runner.py (#179 cut 1, #239), outside the CI discovery.

What is proven here, and how:

* generation: the window, the op id and the config_sha256 the runner makes. The hash is compared with the one
  that bash renders from the real here-document of promote-dev.yml, so the two renderers cannot drift apart;
* the chain: a simulated GitHub (reads, dispatches, runs, artifacts) in which every simulated workflow
  checks the inputs it received against what the earlier runs produced, as the real ones do, runs the
  whole chain for one unit and for a batch of two, and every stage that can fail makes the cycle HOLD with no
  later dispatch;
* the guards: develop that moves, a destination in use, a rejected dispatch, a re-run of the same run, a
  tampered evidence, a tampered input, a time budget that ends;
* the continuity (cut 3a): a head of develop that advanced in the middle of the cycle is followed only when the
  comparison proves a simple advance that changed inert paths only; every other case is a HOLD with its own code.
  The fixtures of ``REAL_COMPARES`` are answers of the real API (compact: only the fields the runner reads) for
  commits of this repository; the 824-commit answer is kept by its numbers, with the 300 files of the API cut.

What is not proven: that the real HTTP reader and transport work against the real service, and what the
real workflows do with these inputs. No network, no AWS, no real dispatch.

Run from the repository root:
    <python> -m unittest discover -s build_tests -t build_tests -p 'test_cycle_runner.py' -v
"""
import base64
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import types
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'pipeline/scripts/cycle_runner.py'
WORKFLOWS = ROOT / '.github/workflows'
spec = importlib.util.spec_from_file_location('cycle_runner', SCRIPT)
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)
adapter = runner.adapter

R = runner.REPOSITORY
SHA = '3418a56a3673b1968289add96c621f95daf19cc6'
OTHER_SHA = '9' * 40
RUN_ID, ATTEMPT = '45200000001', '1'
ACCOUNT = '123456789012'
ROLE_NAME = 'cycle-test-role'
ROLE = f'arn:aws:iam::{ACCOUNT}:role/{ROLE_NAME}'
BUCKET = 'cycle-test-records-bucket'
VARIABLES = {'FACTORY_V2_DEV_ACCOUNT': ACCOUNT, 'FACTORY_V2_DEV_OPERATOR_ROLE_ARN': ROLE,
             'FACTORY_V2_DEV_RECORDS_BUCKET': BUCKET}
PROMOTE_TEXT = (WORKFLOWS / 'promote-dev.yml').read_text(encoding='utf-8')
CATALOG = (('alpha', ('alpha', 'alpha-dev')), ('beta', ('beta', 'beta-dev')), ('gamma', ('gamma', 'gamma-dev')),
           ('python3-13', ('python3-13', 'python3-13-dev')))
WORKFLOW_PATH = '.github/workflows/{}'
CHAIN_ORDER = ('build-scan-publish-dev.yml', 'sign-dev.yml', 'release-register-dev.yml', 'consumer-smoke-dev.yml',
               'approve-policy-dev.yml', 'promote-dev.yml', 'independent-read-dev.yml')
STAGE_OF = dict(zip(CHAIN_ORDER, runner.STAGES))
# The case of the first real proof (run 45206840659, python3-13): what the workflow renders and what the API gave
# for the run it dispatched. The title read first is not known: the record kept no title (what is simulated is
# a title that is not the rendered one yet, here the name of the workflow file).
REAL_RUN_NAME = ('build-scan-publish DEV ${{ inputs.unit }}${{ inputs.units }} window ${{ inputs.window }}')
REAL_TITLE = 'build-scan-publish DEV python3-13 window dev-v2-cycle-r45206840659'
REAL_TITLE_BEFORE = 'Build, scan and publish DEV (manual dispatch)'
# Real answers of GET /compare/<base>...<head> (compact). code: the two commits of the cut-2 PR (7 files, 6 of them
# consumed); docs: one commit of docs/technical only; behind: the same pair as code, read the other way round;
# diverged: a PR branch against develop; big: the first commit against develop (the API cut the files at 300 and
# the commits of the first page at 100: only the numbers are kept).
REAL_COMPARES = json.loads(r'''{"behind": {"ahead_by": 0, "base": "5a5a75e67564acc274eb12622452f82e916aad3d", "behind_by": 2, "commits": [], "files": [], "merge_base": "f2b1fba91526f17b2aede6863bb7a6c29f1d7d03", "status": "behind", "total_commits": 0}, "big": {"ahead_by": 824, "base": "7d1a37979a6ec4fd1321f019d926b3c42caa79cb", "behind_by": 0, "commits": 100, "files": 300, "merge_base": "7d1a37979a6ec4fd1321f019d926b3c42caa79cb", "status": "ahead", "total_commits": 824}, "code": {"ahead_by": 2, "base": "f2b1fba91526f17b2aede6863bb7a6c29f1d7d03", "behind_by": 0, "commits": ["ceb764716c608a0b5f3f131ab8b97018ea7c990f", "5a5a75e67564acc274eb12622452f82e916aad3d"], "files": [{"filename": ".github/workflows/cycle-dev.yml", "status": "modified"}, {"filename": "build_tests/test_cycle_actions_adapter.py", "status": "modified"}, {"filename": "build_tests/test_cycle_runner.py", "status": "modified"}, {"filename": "docs/technical/03-workflows.md", "status": "modified"}, {"filename": "pipeline/scripts/cycle_actions_adapter.py", "status": "modified"}, {"filename": "pipeline/scripts/cycle_runner.py", "status": "modified"}, {"filename": "tests/contracts/test_cycle_dev_workflow.py", "status": "modified"}], "merge_base": "f2b1fba91526f17b2aede6863bb7a6c29f1d7d03", "status": "ahead", "total_commits": 2}, "div": {"ahead_by": 7, "base": "5a5a75e67564acc274eb12622452f82e916aad3d", "behind_by": 4, "commits": ["401a124586c5ebdc1fb5b50bd5e1a80d5b7fd10b", "e2e028ced52a81c03e97164333d67a8d0f7f64db", "5038b882d308102c6ed1b8ef64bcd48e2aa9080a", "dece17f26187b9e2787b22b95be99cf94a83ed16", "1863455ebe99cdf01be03eb144936269e4c9bc8c", "09dd269746241017f9ce6d9d078c2a0410b58ce6", "cf86becdb035caeeaf79c5ab409064e46a468920"], "files": [{"filename": "build_tests/test_route_select.py", "status": "added"}, {"filename": "pipeline/scripts/route_select.py", "status": "added"}], "merge_base": "3418a56a3673b1968289add96c621f95daf19cc6", "status": "diverged", "total_commits": 7}, "docs": {"ahead_by": 1, "base": "04414747c50a90a9bfe626b92418e341e219509b", "behind_by": 0, "commits": ["347e9f9f04e572027719a1efaecc24e2d624bf7c"], "files": [{"filename": "docs/technical/02-estrutura-do-repositorio.md", "status": "modified"}, {"filename": "docs/technical/03-workflows.md", "status": "modified"}, {"filename": "docs/technical/04-pipeline-e-scripts.md", "status": "modified"}, {"filename": "docs/technical/08-cadeia-dev.md", "status": "modified"}, {"filename": "docs/technical/README.md", "status": "modified"}], "merge_base": "04414747c50a90a9bfe626b92418e341e219509b", "status": "ahead", "total_commits": 1}}''')
HEADS = [str(number) * 40 for number in range(1, 8)]
HEAD_OF_BEHIND = 'f2b1fba91526f17b2aede6863bb7a6c29f1d7d03'  # the head asked for in the 'behind' answer


def ask(arguments):
    """The catalog CLI as catalog_unit.ask_cli would answer it, for the three units above."""
    if arguments[0] == 'list':
        return 0, {'schema_version': 1, 'units': [
            {'unit_id': unit, 'runtime': unit, 'dev': unit + '-dev', 'members': list(members)}
            for unit, members in CATALOG]}
    names = set(arguments[1:])
    chosen = [(unit, members) for unit, members in CATALOG if set(members) <= names]
    flat = [member for _, members in chosen for member in members]
    valid = sorted(flat) == sorted(names)
    return (0 if valid else 1), {'schema_version': 1, 'valid': valid, 'artifacts': flat,
                                 'units': [{'unit_id': unit, 'runtime': unit, 'dev': unit + '-dev',
                                            'members': list(members)} for unit, members in chosen]}


def bash_config_sha256(window, values=VARIABLES):
    """The hash of the dev.toml that bash renders from the real here-document of promote-dev.yml."""
    template = runner.config_template(PROMOTE_TEXT)
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / 'dev.toml'
        script = f'cat > "{out}" <<EOF\n{template}EOF\n'
        env = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'DISPATCH_WINDOW': window,
               'account': values['FACTORY_V2_DEV_ACCOUNT'], 'role_arn': values['FACTORY_V2_DEV_OPERATOR_ROLE_ARN'],
               'bucket': values['FACTORY_V2_DEV_RECORDS_BUCKET']}
        subprocess.run(['bash', '-c', script], env=env, check=True)
        return hashlib.sha256(out.read_bytes()).hexdigest()


def now_text():
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())


def compare_body(base, head, commits, files, status='ahead', ahead=None, behind=0, total=None, merge_base=None):
    """The answer of the compare endpoint in the shape of the real one (only what the runner reads)."""
    ahead = len(commits) if ahead is None else ahead
    return {'status': status, 'ahead_by': ahead, 'behind_by': behind,
            'total_commits': ahead if total is None else total,
            'base_commit': {'sha': base}, 'merge_base_commit': {'sha': merge_base or base},
            'commits': [{'sha': sha} for sha in commits],
            'files': [item if isinstance(item, dict) else {'filename': item, 'status': 'modified'} for item in files]}


def real_body(name):
    """One of REAL_COMPARES as the API answer the runner reads, with its base and head."""
    item = REAL_COMPARES[name]
    head = item['commits'][-1] if item['commits'] else HEAD_OF_BEHIND  # a read "the other way round" lists no commit
    return item['base'], head, compare_body(
        item['base'], head, item['commits'], item['files'], item['status'], item['ahead_by'],
        item['behind_by'], item['total_commits'], item['merge_base'])


class FakeGitHub:
    """Reads, dispatches and workflows of a simulated GitHub. It is both Reader and Transport.

    Every simulated workflow concludes by the checks of what it received: a run that gets an input the earlier
    runs did not produce concludes `failure`, as the real gates would refuse it. `fail` makes one workflow (and
    optionally one unit) conclude another way; `polls` is how many reads a run stays in flight.
    """

    def __init__(self, head=SHA, polls=2, expected_config=None, window=None):
        self.head, self.polls = head, polls
        self.runs, self.artifacts, self.zips = {}, {}, {}
        self.dispatches, self.reads = [], []
        self.fail = {}
        self.answer = None
        self.expected = (window, expected_config)
        self.registered, self.approved, self.promoted = {}, set(), {}
        self.next_id = 45200000100
        self.on_dispatch = None
        self.evidence_edit = None
        self.max_in_flight = 0
        self.title_lag, self.title_shown, self.lagged = 0, REAL_TITLE_BEFORE, {}
        self.fail_reads = {}
        self.history, self.compares, self.sources = None, {}, {}
        self.shape_jobs = None    # (run, jobs) -> jobs: gives a run the jobs and steps a test needs (#235)
        texts = {name: (WORKFLOWS / name).read_text(encoding='utf-8') for name in CHAIN_ORDER}
        self.facts = {name: adapter.read_workflow(text, name) for name, text in texts.items()}

    # ---- Reader
    def get(self, path, query):
        self.reads.append((path, dict(query)))
        base = f'/repos/{R}'
        if path == f'{base}/branches/develop':
            return 200, {'commit': {'sha': self.head}}
        match = re.fullmatch(re.escape(base) + r'/compare/([0-9a-f]{40})\.\.\.([0-9a-f]{40})', path)
        if match:
            return self.compare(match[1], match[2])
        if path == '/user':
            return 403, {'message': 'Resource not accessible by integration'}
        match = re.fullmatch(re.escape(base) + r'/actions/workflows/([a-z0-9-]+\.yml)/runs', path)
        if match:
            rows = [self.body(run) for run in self.runs.values()
                    if run['path'] == WORKFLOW_PATH.format(match[1]) and run['head_branch'] == query.get('branch', run['head_branch'])
                    and run['event'] == query.get('event', run['event'])]
            return self.page('workflow_runs', rows, query)
        if path == f'{base}/actions/runs':
            self.settle_all()
            rows = [self.body(run) for run in self.runs.values() if run['status'] == query['status']]
            return self.page('workflow_runs', rows, query)
        match = re.fullmatch(re.escape(base) + r'/actions/runs/(\d+)(?:/attempts/1(/jobs)?|/artifacts|/jobs)?', path)
        if match and int(match[1]) in self.runs:
            run = self.runs[int(match[1])]
            if path.endswith('/attempts/1') and self.fail_reads.get(run['id']):
                self.fail_reads[run['id']] -= 1
                return 500, {}
            self.tick(run)
            if path.endswith('/attempts/1') and self.title_lag:
                seen = self.lagged.get(run['id'], 0)
                self.lagged[run['id']] = seen + 1
                if seen < self.title_lag:  # the run is there, its title is not the rendered one yet
                    return 200, dict(self.body(run), display_title=self.title_shown)
            if path.endswith('/jobs'):
                return self.page('jobs', self.jobs(run), query)
            if path.endswith('/artifacts'):
                return self.page('artifacts', [a for a in self.artifacts.values() if a['workflow_run']['id'] == run['id']],
                                 query)
            return 200, self.body(run)
        return 404, {'message': 'Not Found'}

    def compare(self, old, new):
        """The answer of the compare endpoint: an override, or the history ``[(sha, [paths of that commit])]``."""
        if (old, new) in self.compares:
            return self.compares[(old, new)]
        shas = [sha for sha, _ in self.history or []]
        if old not in shas or new not in shas:
            return 404, {'message': 'Not Found'}
        first, last = shas.index(old), shas.index(new)
        if first >= last:
            return 200, compare_body(old, new, [], [], 'identical' if first == last else 'behind', 0, first - last)
        steps = self.history[first + 1:last + 1]
        files = list(dict.fromkeys(path for _, paths in steps for path in paths))
        return 200, compare_body(old, new, [sha for sha, _ in steps], files)

    def page(self, key, rows, query):
        size, start = query['per_page'], (query['page'] - 1) * query['per_page']
        return 200, {'total_count': len(rows), key: rows[start:start + size]}

    def body(self, run):
        return {key: run[key] for key in ('id', 'run_attempt', 'path', 'event', 'status', 'conclusion', 'head_branch',
                                          'head_sha', 'display_title', 'created_at', 'run_started_at')} | {
            'repository': {'full_name': R}, 'triggering_actor': {'login': 'github-actions[bot]'}} | (
            {'updated_at': run['updated_at']} if 'updated_at' in run else {})

    def job(self, run):
        started = run.get('started') or run['created_at']
        return {'id': run['id'] * 10, 'name': 'job', 'status': run['status'], 'conclusion': run['conclusion'],
                'run_attempt': 1, 'head_sha': run['head_sha'], 'steps': [{}, {}], 'labels': ['ubuntu-24.04'],
                'started_at': started, 'completed_at': run.get('completed') or started}

    def jobs(self, run):
        """The job of a run, and one job for each job of its workflow that writes to the destination."""
        writers = adapter.writer_jobs(self.facts[run['workflow']]) if run.get('workflow') in self.facts else []
        jobs = [self.job(run)] + [dict(self.job(run), id=run['id'] * 10 + number + 1, name=name)
                                  for number, name in enumerate(writers)]
        return self.shape_jobs(run, jobs) if self.shape_jobs else jobs

    # ---- Transport
    def prepare(self, request):
        return adapter.wire(request)

    def dispatch(self, request):
        self.dispatches.append(copy.deepcopy(request))
        if self.on_dispatch:
            self.on_dispatch(self)
        if self.answer is not None:
            return self.answer
        workflow = request['path'].split('/')[-2]
        inputs = {k: ('true' if v is True else 'false' if v is False else v)
                  for k, v in request['body']['inputs'].items()}
        facts = self.facts[workflow]
        self.next_id += 1
        run = {'id': self.next_id, 'run_attempt': 1, 'path': WORKFLOW_PATH.format(workflow),
               'event': 'workflow_dispatch', 'status': 'queued', 'conclusion': None, 'head_branch': 'develop',
               'head_sha': self.head, 'created_at': now_text(), 'run_started_at': now_text(),
               'display_title': adapter.render_title(facts['run_name'], inputs, facts['inputs']),
               'workflow': workflow, 'inputs': inputs, 'left': self.polls}
        self.runs[run['id']] = run
        self.max_in_flight = max(self.max_in_flight, sum(r['status'] != 'completed' for r in self.runs.values()))
        return {'status': 200, 'error': None, 'api_version': adapter.API_VERSION, 'body': {
            'workflow_run_id': run['id'], 'run_url': f"https://api.github.com/repos/{R}/actions/runs/{run['id']}",
            'html_url': f"https://github.com/{R}/actions/runs/{run['id']}"}}

    # ---- the simulated workflows
    def tick(self, run):
        if run['status'] == 'completed':
            return
        run['left'] -= 1
        run['status'] = 'in_progress' if run['left'] > 0 else run['status']
        if run['left'] <= 0:
            self.finish(run)

    def settle_all(self):
        for run in self.runs.values():
            self.tick(run)

    def units_of(self, run):
        inputs = run['inputs']
        return (inputs.get('unit') or inputs.get('units', '')).split()

    def members(self, units):
        return [m for unit, members in CATALOG if unit in units for m in members]

    def finish(self, run):
        run['status'] = 'completed'
        inputs, workflow = run['inputs'], run['workflow']
        units = self.units_of(run)
        forced = self.fail.get((workflow, units[0] if len(units) == 1 else None)) or self.fail.get((workflow, None))
        ok = inputs.get('sha') == run['head_sha'] and self.check(run, inputs, workflow, units)
        run['conclusion'] = forced or ('success' if ok else 'failure')
        if run['conclusion'] == 'success':
            self.after(run, inputs, workflow, units)

    def build_of(self, release):
        match = re.fullmatch(r'r(\d+)-a1', release or '')
        run = self.runs.get(int(match[1])) if match else None
        return run if run and run['workflow'] == CHAIN_ORDER[0] and run['conclusion'] == 'success' else None

    def check(self, run, inputs, workflow, units):
        window, config = self.expected
        sign_ref = lambda ref: ref.rsplit('/', 1)[-1].isdigit() and self.runs.get(int(ref.rsplit('/', 1)[-1])) \
            and self.runs[int(ref.rsplit('/', 1)[-1])]['workflow'] == 'sign-dev.yml' \
            and self.runs[int(ref.rsplit('/', 1)[-1])]['conclusion'] == 'success'
        if workflow == CHAIN_ORDER[0]:
            return bool(units) and inputs.get('publish') == 'true' and inputs.get('window') == window
        if workflow == 'sign-dev.yml':
            build = self.runs.get(int(inputs['build_run'])) if inputs.get('build_run', '').isdigit() else None
            if not build or build['workflow'] != CHAIN_ORDER[0] or build['conclusion'] != 'success':
                return False
            evidence = self.evidence(build)
            pairs = dict(pair.split('=') for pair in inputs['digests'].split())
            return pairs == {m: evidence[m] for m in self.members(units)} and units[0] in self.units_of(build)
        if workflow == 'release-register-dev.yml':
            build = self.build_of(inputs['release'])
            if build is None or inputs['source_run'] != str(build['id']) or inputs['source_attempt'] != '1':
                return False
            if sorted(units) != sorted(self.units_of(build)) \
                    or not inputs['build_evidence'].endswith(f"/actions/runs/{build['id']}") \
                    or inputs['scan_evidence'] != inputs['build_evidence']:
                return False
            references = [inputs['signature']] if 'signature' in inputs else \
                [pair.split('=', 1)[1] for pair in inputs['signatures'].split()]
            return len(references) == len(units) and all(sign_ref(ref) for ref in references)
        if workflow == 'consumer-smoke-dev.yml':
            return (inputs['release'] in self.registered and units[0] in self.registered[inputs['release']]
                    and inputs['window'] == window and inputs['config_sha256'] == config)
        if workflow == 'approve-policy-dev.yml':
            if inputs['release'] not in self.registered or inputs['window'] != window \
                    or inputs['config_sha256'] != config \
                    or sorted(inputs['units'].split()) != sorted(self.registered[inputs['release']]):
                return False
            pairs = dict(pair.split('=') for pair in inputs['smoke_runs'].split())
            for unit, short in pairs.items():
                smoke = self.runs.get(int(short[1:].split('-a')[0]))
                if not smoke or smoke['workflow'] != 'consumer-smoke-dev.yml' or smoke['conclusion'] != 'success' \
                        or smoke['inputs']['unit'] != unit or smoke['inputs']['release'] != inputs['release']:
                    return False
            return sorted(pairs) == sorted(inputs['units'].split())
        if workflow == 'promote-dev.yml':
            return inputs['release'] in self.approved and inputs['window'] == window and inputs['config_sha256'] == config
        if workflow == 'independent-read-dev.yml':
            match = re.fullmatch(r'op-promote-r(\d+)-a1', inputs.get('operation', ''))
            promotion = self.runs.get(int(match[1])) if match else None
            return bool(promotion and promotion['workflow'] == 'promote-dev.yml'
                        and promotion['conclusion'] == 'success' and inputs['operation_sha'] == promotion['head_sha']
                        and promotion['inputs']['release'] == inputs['release']
                        and inputs['source_sha'] == self.sources.get(inputs['release']) == self.build_of(inputs['release'])['head_sha']
                        and sorted(inputs['units'].split()) == sorted(self.registered[inputs['release']])
                        and inputs['observe_promotion'] == 'true' and inputs['window'] == window
                        and inputs['config_sha256'] == config)
        return False

    def after(self, run, inputs, workflow, units):
        if workflow == CHAIN_ORDER[0]:
            members = self.members(units)
            files = {}
            for index, member in enumerate(members):
                digest = 'sha256:' + hashlib.sha256(f"{run['id']}{member}".encode()).hexdigest()
                files[member + '.json'] = {'repository': 'image-base-' + member, 'expected_index_digest': digest,
                                           'published_digest': digest, 'read_back_digest': digest,
                                           'read_back_matches': True, 'image_tag_sent': False}
            if self.evidence_edit:
                self.evidence_edit(files)
            buffer = io.BytesIO()
            with zipfile.ZipFile(buffer, 'w') as archive:
                for name, document in files.items():
                    archive.writestr(name, json.dumps(document))
            data = buffer.getvalue()
            identifier = run['id'] + 7
            self.zips[identifier] = data
            self.artifacts[identifier] = {
                'id': identifier, 'name': 'publish-evidence-1', 'expired': False, 'size_in_bytes': len(data),
                'digest': 'sha256:' + hashlib.sha256(data).hexdigest(), 'workflow_run': {'id': run['id'], 'head_sha': run['head_sha']}}
        elif workflow == 'release-register-dev.yml':
            self.registered[inputs['release']] = units
            self.sources[inputs['release']] = self.build_of(inputs['release'])['head_sha']  # the release records it
        elif workflow == 'approve-policy-dev.yml':
            self.approved.add(inputs['release'])
        elif workflow == 'promote-dev.yml':
            self.promoted[run['id']] = inputs['release']

    def evidence(self, build):
        artifact = next(a for a in self.artifacts.values() if a['workflow_run']['id'] == build['id'])
        with zipfile.ZipFile(io.BytesIO(self.zips[artifact['id']])) as archive:
            return {name[:-5]: json.loads(archive.read(name))['published_digest'] for name in archive.namelist()}

    # ---- Fetcher
    def artifact_zip(self, repository, artifact_id):
        return self.zips[artifact_id]


class Clock:
    """A clock and a sleep that never wait: sleeping moves the monotonic time."""

    def __init__(self):
        self.moment = 1000.0
        self.slept = 0

    def monotonic(self):
        return self.moment

    def sleep(self, seconds):
        self.moment += seconds
        self.slept += 1


def context(attempt=ATTEMPT, run_id=RUN_ID, sha=SHA):
    return {'event': 'workflow_dispatch', 'repository': R, 'ref': 'refs/heads/develop', 'sha': sha,
            'workflow_ref': f'{R}/.github/workflows/cycle-dev.yml@refs/heads/develop', 'run_id': run_id,
            'attempt': attempt}


def environment(attempt=ATTEMPT, run_id=RUN_ID, sha=SHA, **extra):
    ctx = context(attempt, run_id, sha)
    return dict({'GITHUB_EVENT_NAME': ctx['event'], 'GITHUB_REPOSITORY': R, 'GITHUB_REF': ctx['ref'],
                 'GITHUB_WORKFLOW_REF': ctx['workflow_ref'], 'GITHUB_SHA': sha, 'GITHUB_RUN_ID': run_id,
                 'GITHUB_RUN_ATTEMPT': attempt, **VARIABLES}, **extra)


def make_cycle(github, names, tmp, clock=None, attempt=ATTEMPT, run_id=RUN_ID, journal=None, **over):
    clock = clock or Clock()
    window = runner.cycle_window(run_id)
    units = runner.resolve_units(ask, ' '.join(names))
    values, _ = runner.read_variables(VARIABLES)
    config = runner.config_sha256(PROMOTE_TEXT, window, values)
    holder = []
    settings = dict(
        sha=SHA, window=window, config=config, op_id=runner.cycle_op_id(run_id, attempt), units=units,
        workflows=WORKFLOWS, reader=github, transport=github, fetcher=github,
        journal=journal or adapter.FileJournal(Path(tmp) / 'journal'), run_id=run_id, attempt=attempt,
        sleep=clock.sleep, monotonic=clock.monotonic, poll_seconds=30, out=Path(tmp) / 'record')
    settings.update(over)
    if 'authorize' not in settings:  # the one main() wires: it asks the cycle for the shas it proved
        settings['authorize'] = runner.make_authorizer(context(attempt, run_id, settings['sha']),
                                                       lambda: holder[0].shas())
    (Path(tmp) / 'journal').mkdir(exist_ok=True)
    (Path(tmp) / 'record').mkdir(exist_ok=True)
    github.expected = (window, config)
    cycle = runner.Cycle(**settings)
    holder.append(cycle)
    return cycle


def workflows_dispatched(github):
    return [item['path'].split('/')[-2] for item in github.dispatches]


class GenerationTests(unittest.TestCase):
    """#239: the window, the op id and the hash are generated, and refused when they are not the right ones."""

    def test_the_window_is_one_per_cycle_and_inside_the_pattern(self):
        window = runner.cycle_window(RUN_ID)
        self.assertEqual(window, 'dev-v2-cycle-r45200000001')
        self.assertRegex(window, r'^[a-z0-9][a-z0-9-]{2,62}$')
        self.assertEqual(runner.cycle_window('9' * 19), 'dev-v2-cycle-r' + '9' * 19)
        self.assertNotEqual(runner.cycle_window('45200000002'), window)
        for bad in ('0', '01', '', 'x', '4 5', None, '9' * 20):
            with self.assertRaises(runner.Refused):
                runner.cycle_window(bad)

    def test_a_rerun_is_the_same_cycle_with_a_new_op_id(self):
        self.assertEqual(runner.cycle_window(RUN_ID), runner.cycle_window(RUN_ID))
        first, second = runner.cycle_op_id(RUN_ID, '1'), runner.cycle_op_id(RUN_ID, '2')
        self.assertNotEqual(first, second)
        self.assertEqual(first, 'op-cycle-r45200000001-a1')

    def test_the_hash_is_what_bash_renders_from_the_real_here_document(self):
        for window in (runner.cycle_window(RUN_ID), 'dev-v2-j1-20261107', 'abc'):
            with self.subTest(window=window):
                self.assertEqual(runner.config_sha256(PROMOTE_TEXT, window, VARIABLES), bash_config_sha256(window))

    def test_the_hash_depends_on_the_window_and_on_each_variable(self):
        base = runner.config_sha256(PROMOTE_TEXT, 'dev-v2-cycle-r1', VARIABLES)
        self.assertNotEqual(base, runner.config_sha256(PROMOTE_TEXT, 'dev-v2-cycle-r2', VARIABLES))
        for name, other in (('FACTORY_V2_DEV_ACCOUNT', '210987654321'), ('FACTORY_V2_DEV_RECORDS_BUCKET', 'other-bucket')):
            self.assertNotEqual(base, runner.config_sha256(PROMOTE_TEXT, 'dev-v2-cycle-r1', dict(VARIABLES, **{name: other})))

    def test_the_template_is_refused_unless_it_is_the_one_block_bash_renders_literally(self):
        marker = runner.TEMPLATE_OPEN
        cases = {
            'no opening': PROMOTE_TEXT.replace(marker, '          cat > "$other" <<EOF'),
            'two openings': PROMOTE_TEXT + '\n' + marker + '\n          x\n' + runner.TEMPLATE_CLOSE + '\n',
            'an expansion': PROMOTE_TEXT.replace('region = "us-east-1"', 'region = "$(echo x)"'),
            'a backtick': PROMOTE_TEXT.replace('region = "us-east-1"', 'region = "`x`"'),
            'unclosed': PROMOTE_TEXT.replace(runner.TEMPLATE_CLOSE + '\n          # END', '          # END'),
            'a line outside the block': PROMOTE_TEXT.replace('schema_version = 1\n', 'schema_version = 1\nbad\n', 1),
        }
        for case, text in cases.items():
            with self.subTest(case=case), self.assertRaises(runner.Refused):
                runner.config_template(text)

    def test_the_variables_are_refused_unless_they_have_their_formats(self):
        runner.read_variables(VARIABLES)
        bad = {
            'missing': {}, 'account': dict(VARIABLES, FACTORY_V2_DEV_ACCOUNT='12345'),
            'role of another account': dict(VARIABLES, FACTORY_V2_DEV_OPERATOR_ROLE_ARN=ROLE.replace(ACCOUNT, '210987654321')),
            'role with a path': dict(VARIABLES, FACTORY_V2_DEV_OPERATOR_ROLE_ARN=ROLE.replace('role/', 'role/p/')),
            'bucket': dict(VARIABLES, FACTORY_V2_DEV_RECORDS_BUCKET='a--b'),
            'newline': dict(VARIABLES, FACTORY_V2_DEV_RECORDS_BUCKET=BUCKET + '\nx'),
        }
        for case, values in bad.items():
            with self.subTest(case=case), self.assertRaises(runner.Refused):
                runner.read_variables(values)

    def test_the_variables_come_as_one_json_from_the_workflow(self):
        values, masked = runner.read_variables({'CYCLE_REPOSITORY_VARIABLES': json.dumps(dict(VARIABLES, OTHER='x'))})
        self.assertEqual(values, VARIABLES)
        self.assertEqual(masked, (ACCOUNT, ROLE, ROLE_NAME, BUCKET))
        for text in ('[]', 'not json', json.dumps({'FACTORY_V2_DEV_ACCOUNT': 1})):
            with self.assertRaises(runner.Refused):
                runner.read_variables({'CYCLE_REPOSITORY_VARIABLES': text})

    def test_the_units_are_whole_units_of_the_catalog_in_catalog_order(self):
        self.assertEqual(runner.resolve_units(ask, 'alpha'), [('alpha', ['alpha', 'alpha-dev'])])
        self.assertEqual([unit for unit, _ in runner.resolve_units(ask, 'beta alpha')], ['alpha', 'beta'])
        for bad in ('', 'alpha-dev', 'delta', 'alpha alpha', 'alpha beta gamma alpha beta', 'Alpha', 'alpha  ;x'):
            with self.subTest(units=bad), self.assertRaises(runner.Refused):
                runner.resolve_units(ask, bad)


class EvidenceTests(unittest.TestCase):
    """The digests of the chain are read from the publish evidence of the build run, and only from it."""

    MEMBERS = ['alpha', 'alpha-dev']

    def archive(self, edit=None, extra=None, drop=None):
        files = {}
        for member in self.MEMBERS:
            digest = 'sha256:' + hashlib.sha256(member.encode()).hexdigest()
            files[member + '.json'] = {'repository': 'image-base-' + member, 'expected_index_digest': digest,
                                       'published_digest': digest, 'read_back_digest': digest, 'read_back_matches': True}
        for name in drop or ():
            del files[name]
        files.update(extra or {})
        if edit:
            edit(files)
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, 'w') as archive:
            for name, document in files.items():
                archive.writestr(name, document if isinstance(document, str) else json.dumps(document))
        return buffer.getvalue()

    def refused(self, data, digest=None, code=None):
        digest = digest or 'sha256:' + hashlib.sha256(data).hexdigest()  # the listing always gives its digest
        with self.assertRaises(runner.Hold) as raised:
            runner.read_evidence(data, digest, self.MEMBERS)
        if code:
            self.assertEqual(raised.exception.code, code)

    def test_a_complete_evidence_gives_one_digest_per_member(self):
        data = self.archive()
        found = runner.read_evidence(data, 'sha256:' + hashlib.sha256(data).hexdigest(), self.MEMBERS)
        self.assertEqual(sorted(found), self.MEMBERS)
        self.assertTrue(all(re.fullmatch(r'sha256:[0-9a-f]{64}', value) for value in found.values()))

    def test_every_form_of_a_wrong_evidence_is_a_hold(self):
        self.refused(self.archive(), 'sha256:' + '0' * 64, 'EVIDENCE_NOT_THE_LISTED_ONE')
        self.refused(self.archive(drop=['alpha-dev.json']), None, 'EVIDENCE_NOT_THE_MEMBERS')
        self.refused(self.archive(extra={'beta.json': {}}), None, 'EVIDENCE_NOT_THE_MEMBERS')
        self.refused(self.archive(extra={'sub/alpha.json': {}}, drop=['alpha.json']), None, 'EVIDENCE_NOT_THE_MEMBERS')
        self.refused(b'not a zip', None, 'EVIDENCE_UNREADABLE')
        self.refused(self.archive(extra={'alpha.json': '{not json'}), None, 'EVIDENCE_UNREADABLE')
        edits = {
            'read back differs': lambda f: f['alpha.json'].update(read_back_digest='sha256:' + '1' * 64),
            'expected differs': lambda f: f['alpha.json'].update(expected_index_digest='sha256:' + '1' * 64),
            'not matching': lambda f: f['alpha.json'].update(read_back_matches=False),
            'matching is text': lambda f: f['alpha.json'].update(read_back_matches='true'),
            'other repository': lambda f: f['alpha.json'].update(repository='image-base-beta'),
            'digest shape': lambda f: f['alpha.json'].update(published_digest='sha256:abc', expected_index_digest='sha256:abc',
                                                              read_back_digest='sha256:abc'),
            'no digest': lambda f: f['alpha.json'].pop('published_digest'),
            'not an object': lambda f: f.update({'alpha.json': '[]'}),
        }
        for case, edit in edits.items():
            with self.subTest(case=case):
                self.refused(self.archive(edit=edit), None, 'EVIDENCE_NOT_READ_BACK')

    def test_the_fetcher_follows_one_redirect_without_the_credential(self):
        seen = []

        class Redirect(Exception):
            pass

        def api(request, timeout):
            seen.append(('api', request.full_url, request.get_header('Authorization')))
            from urllib.error import HTTPError
            raise HTTPError(request.full_url, 302, 'Found', {'Location': 'https://productionresultssa12.blob.core.windows.net/zip?sig=x'}, None)

        def plain(request, timeout):
            seen.append(('plain', request.full_url, request.get_header('Authorization')))
            return contextlib.closing(io.BytesIO(b'zipbytes'))

        fetcher = runner.HttpFetcher(opener=api, plain=plain, credential=lambda: 'token')
        self.assertEqual(fetcher.artifact_zip(R, 77), b'zipbytes')
        self.assertEqual(seen[0], ('api', f'https://api.github.com/repos/{R}/actions/artifacts/77/zip', 'Bearer token'))
        self.assertEqual(seen[1], ('plain', 'https://productionresultssa12.blob.core.windows.net/zip?sig=x', None))

    def test_the_fetcher_refuses_an_answer_that_is_not_an_https_redirect(self):
        from urllib.error import HTTPError

        def api(location, status=302):
            def call(request, timeout):
                raise HTTPError(request.full_url, status, 'x', {'Location': location} if location else {}, None)
            return call
        for opener in (api('http://x.invalid/z'), api(None), api('https://x.invalid/z', 200)):
            with self.assertRaises(runner.Hold):
                runner.HttpFetcher(opener=opener, plain=None, credential=lambda: 't').artifact_zip(R, 1)


class AuthorizerTests(unittest.TestCase):
    """The authorizer answers yes only inside the run of cycle-dev.yml on develop, for the cycle's own sha."""

    def dispatch(self, **over):
        value = {'key': 'k' * 64, 'repository': R, 'workflow': 'sign-dev.yml', 'destination': 'DEV',
                 'source_sha': SHA, 'workflow_sha': SHA}
        return dict(value, **over)

    def test_yes_for_a_dispatch_of_the_chain_at_the_cycle_sha(self):
        self.assertEqual(runner.make_authorizer(context())(self.dispatch()), {'authorized': True, 'key': 'k' * 64})

    def test_no_in_any_other_context_and_for_any_other_dispatch(self):
        for field, value in (('event', 'push'), ('ref', 'refs/heads/other'), ('repository', 'other/repo'),
                             ('workflow_ref', R + '/.github/workflows/promote-dev.yml@refs/heads/develop')):
            with self.subTest(context=field):
                self.assertIsNone(runner.make_authorizer(dict(context(), **{field: value}))(self.dispatch()))
        for field, value in (('workflow', 'ci.yml'), ('workflow', 'approve-dev.yml'), ('destination', 'HOM'),
                             ('source_sha', OTHER_SHA), ('workflow_sha', OTHER_SHA), ('repository', 'other/repo')):
            with self.subTest(dispatch=field, value=value):
                self.assertIsNone(runner.make_authorizer(context())(self.dispatch(**{field: value})))

    def test_the_context_of_the_run_is_refused_unless_it_is_the_cycle_workflow_on_develop(self):
        self.assertEqual(runner.read_context(environment(), SHA)['run_id'], RUN_ID)
        for case, env in {
            'other event': environment(GITHUB_EVENT_NAME='push'), 'other ref': environment(GITHUB_REF='refs/heads/x'),
            'other workflow': environment(GITHUB_WORKFLOW_REF=R + '/.github/workflows/sign-dev.yml@refs/heads/develop'),
            'other sha': environment(GITHUB_SHA=OTHER_SHA), 'bad run': environment(GITHUB_RUN_ID='x'),
        }.items():
            with self.subTest(case=case), self.assertRaises(runner.Refused):
                runner.read_context(env, SHA)
        with self.assertRaises(runner.Refused):
            runner.read_context(environment(), 'abc')


class ChainTests(unittest.TestCase):
    """The whole chain against the simulated GitHub: one unit, a batch of two, and every way it stops."""

    def run_cycle(self, names=('alpha',), github=None, **over):
        github = github or FakeGitHub()
        with tempfile.TemporaryDirectory() as tmp:
            cycle = make_cycle(github, names, tmp, **over)
            with contextlib.redirect_stdout(io.StringIO()):
                record = cycle.run()
            written = json.loads((Path(tmp) / 'record/cycle-record.json').read_text(encoding='utf-8'))
        return github, cycle, record, written

    def test_one_unit_runs_the_seven_stages_in_order_with_the_chained_values(self):
        github, cycle, record, written = self.run_cycle(('alpha',))
        self.assertEqual(record['outcome'], 'COMPLETE', record['hold'])
        self.assertEqual(written, record)
        self.assertEqual(workflows_dispatched(github), list(CHAIN_ORDER))
        self.assertEqual([entry['stage'] for entry in record['stages']], list(runner.STAGES))
        self.assertEqual({entry['conclusion'] for entry in record['stages']}, {'success'})
        inputs = {path: item['body']['inputs'] for path, item in zip(CHAIN_ORDER, github.dispatches)}
        build = github.runs[int(record['stages'][0]['run_id'])]
        release = f"r{build['id']}-a1"
        window, config = cycle.window, cycle.config
        self.assertEqual(config, bash_config_sha256(window))
        self.assertEqual(inputs[CHAIN_ORDER[0]], {'sha': SHA, 'unit': 'alpha', 'window': window, 'publish': 'true'})
        evidence = github.evidence(build)
        self.assertEqual(inputs['sign-dev.yml']['digests'], f"alpha={evidence['alpha']} alpha-dev={evidence['alpha-dev']}")
        self.assertEqual(inputs['sign-dev.yml']['build_run'], str(build['id']))
        sign_url = record['stages'][1]['url']
        self.assertEqual(inputs['release-register-dev.yml'], {
            'sha': SHA, 'unit': 'alpha', 'release': release, 'source_run': str(build['id']), 'source_attempt': '1',
            'build_evidence': record['stages'][0]['url'], 'scan_evidence': record['stages'][0]['url'], 'signature': sign_url})
        smoke_run = record['stages'][3]['run_id']
        self.assertEqual(inputs['consumer-smoke-dev.yml'], {
            'sha': SHA, 'window': window, 'config_sha256': config, 'release': release, 'unit': 'alpha'})
        self.assertEqual(inputs['approve-policy-dev.yml'], {
            'sha': SHA, 'release': release, 'units': 'alpha', 'smoke_runs': f'alpha=r{smoke_run}-a1',
            'window': window, 'config_sha256': config})
        promote = record['stages'][5]['run_id']
        self.assertEqual(inputs['promote-dev.yml'], {'sha': SHA, 'release': release, 'window': window, 'config_sha256': config})
        self.assertEqual(inputs['independent-read-dev.yml'], {
            'sha': SHA, 'window': window, 'config_sha256': config, 'release': release, 'source_sha': SHA, 'units': 'alpha',
            'operation': f'op-promote-r{promote}-a1', 'operation_sha': SHA, 'observe_promotion': 'true'})
        self.assertEqual(github.max_in_flight, 1)
        self.assertEqual(record['cycle']['op_id'], 'op-cycle-r45200000001-a1')

    def test_a_batch_of_two_runs_one_smoke_and_one_sign_per_unit_and_one_run_of_everything_else(self):
        github, cycle, record, _ = self.run_cycle(('alpha', 'beta'))
        self.assertEqual(record['outcome'], 'COMPLETE', record['hold'])
        order = workflows_dispatched(github)
        self.assertEqual(order, [CHAIN_ORDER[0], 'sign-dev.yml', 'sign-dev.yml', 'release-register-dev.yml',
                                 'consumer-smoke-dev.yml', 'consumer-smoke-dev.yml', 'approve-policy-dev.yml',
                                 'promote-dev.yml', 'independent-read-dev.yml'])
        bodies = [item['body']['inputs'] for item in github.dispatches]
        self.assertEqual(bodies[0]['units'], 'alpha beta')
        self.assertNotIn('unit', bodies[0])
        self.assertEqual([b['unit'] for b in bodies[1:3]], ['alpha', 'beta'])
        self.assertEqual(sorted(b['digests'].split()[0].split('=')[0] for b in bodies[1:3]), ['alpha', 'beta'])
        sign_runs = [e['url'] for e in record['stages'] if e['stage'] == 'sign']
        self.assertEqual(bodies[3]['units'], 'alpha beta')
        self.assertEqual(bodies[3]['signatures'], f'alpha={sign_runs[0]} beta={sign_runs[1]}')
        self.assertNotIn('signature', bodies[3])
        smokes = [e for e in record['stages'] if e['stage'] == 'consumer_smoke']
        self.assertEqual([e['units'] for e in smokes], [['alpha'], ['beta']])
        self.assertEqual(bodies[6]['smoke_runs'], f"alpha=r{smokes[0]['run_id']}-a1 beta=r{smokes[1]['run_id']}-a1")
        self.assertEqual(bodies[6]['units'], bodies[8]['units'])
        self.assertEqual(github.max_in_flight, 1)

    def test_every_stage_that_fails_stops_the_cycle_and_nothing_later_is_dispatched(self):
        for index, workflow in enumerate(CHAIN_ORDER):
            for conclusion in ('failure',) if index else ('failure', 'cancelled'):
                with self.subTest(stage=workflow, conclusion=conclusion):
                    github = FakeGitHub()
                    github.fail[(workflow, None)] = conclusion
                    github, _, record, written = self.run_cycle(('alpha',), github)
                    self.assertEqual(record['outcome'], 'HOLD')
                    self.assertEqual(record['hold']['stage'], STAGE_OF[workflow])
                    self.assertEqual(record['hold']['code'], 'RUN_NOT_SUCCESS')
                    self.assertEqual(workflows_dispatched(github), list(CHAIN_ORDER[:index + 1]))
                    self.assertEqual(written['hold'], record['hold'])
                    self.assertEqual(record['stages'][-1]['conclusion'], conclusion)

    def test_the_failure_of_one_unit_of_a_batch_holds_the_whole_cycle_before_the_approval(self):
        github = FakeGitHub()
        github.fail[('consumer-smoke-dev.yml', 'beta')] = 'failure'
        github, _, record, _ = self.run_cycle(('alpha', 'beta'), github)
        self.assertEqual((record['outcome'], record['hold']['stage'], record['hold']['units']),
                         ('HOLD', 'consumer_smoke', ['beta']))
        self.assertEqual(workflows_dispatched(github).count('consumer-smoke-dev.yml'), 2)
        self.assertNotIn('approve-policy-dev.yml', workflows_dispatched(github))
        github = FakeGitHub()
        github.fail[('sign-dev.yml', 'alpha')] = 'failure'
        github, _, record, _ = self.run_cycle(('alpha', 'beta'), github)
        self.assertEqual(workflows_dispatched(github), [CHAIN_ORDER[0], 'sign-dev.yml'])

    def test_develop_that_moves_between_two_stages_stops_the_cycle_before_the_next_dispatch(self):
        github = FakeGitHub()
        real = github.after

        def move_after_the_registration(run, inputs, workflow, units):
            real(run, inputs, workflow, units)
            if workflow == 'release-register-dev.yml':
                github.head = OTHER_SHA
        github.after = move_after_the_registration
        github, _, record, _ = self.run_cycle(('alpha',), github)
        # no comparison can be read in this simulation: an advance that is not proven is a HOLD (cut 3a)
        self.assertEqual((record['outcome'], record['hold']['code'], record['hold']['stage']),
                         ('HOLD', 'DEVELOP_MOVED_NOT_READ', 'consumer_smoke'))
        self.assertEqual(workflows_dispatched(github), list(CHAIN_ORDER[:3]))

    def test_develop_that_moves_while_a_dispatch_leaves_is_a_hold_and_nothing_later_is_sent(self):
        github = FakeGitHub()
        github.on_dispatch = lambda fake: setattr(fake, 'head', OTHER_SHA) if len(fake.dispatches) == 3 else None
        github, _, record, _ = self.run_cycle(('alpha',), github)
        self.assertEqual(record['outcome'], 'HOLD')
        self.assertEqual(workflows_dispatched(github), list(CHAIN_ORDER[:3]))

    def test_develop_that_moved_before_the_first_dispatch_dispatches_nothing(self):
        github, _, record, _ = self.run_cycle(('alpha',), FakeGitHub(head=OTHER_SHA))
        self.assertEqual((record['outcome'], record['hold']['code'], github.dispatches),
                         ('HOLD', 'DEVELOP_MOVED_NOT_READ', []))

    def test_an_unreadable_develop_head_is_a_hold(self):
        github = FakeGitHub()
        original = github.get
        github.get = lambda path, query: (500, {}) if path.endswith('/branches/develop') else original(path, query)
        github, _, record, _ = self.run_cycle(('alpha',), github)
        self.assertEqual((record['hold']['code'], github.dispatches), ('DEVELOP_NOT_READ', []))

    def test_a_destination_in_use_holds_the_cycle_without_a_dispatch(self):
        github = FakeGitHub()
        github.runs[1] = {'id': 1, 'run_attempt': 1, 'path': '.github/workflows/promote-dev.yml', 'event': 'workflow_dispatch',
                          'status': 'in_progress', 'conclusion': None, 'head_branch': 'develop', 'head_sha': SHA,
                          'created_at': now_text(), 'run_started_at': now_text(), 'display_title': 'promote DEV other',
                          'workflow': 'promote-dev.yml', 'inputs': {}, 'left': 10 ** 6}
        github.tick = lambda run: None
        github, _, record, _ = self.run_cycle(('alpha',), github)
        self.assertEqual((record['outcome'], record['hold']['code'], github.dispatches), ('HOLD', 'DESTINATION_BUSY', []))

    def test_a_dispatch_the_api_rejects_holds_and_is_not_repeated(self):
        github = FakeGitHub()
        github.answer = {'status': 422, 'body': {'message': 'Unexpected inputs'}, 'error': None, 'api_version': adapter.API_VERSION}
        github, _, record, _ = self.run_cycle(('alpha',), github)
        self.assertEqual((record['hold']['code'], len(github.dispatches)), ('REJECTED', 1))

    def test_a_dispatch_without_an_answer_is_reconciled_by_listing_never_sent_twice(self):
        github = FakeGitHub()
        real = github.dispatch

        def lose_the_answer(request):
            answer = real(request)
            return {'status': 204, 'body': None, 'error': None, 'api_version': adapter.API_VERSION} \
                if len(github.dispatches) == 1 else answer
        github.dispatch = lose_the_answer
        github, _, record, _ = self.run_cycle(('alpha',), github)
        self.assertEqual(record['outcome'], 'COMPLETE', record['hold'])
        self.assertEqual(record['stages'][0]['dispatch_outcome'], 'RECONCILED_BY_LISTING')
        self.assertEqual(workflows_dispatched(github), list(CHAIN_ORDER))

    def test_a_rerun_of_the_same_run_is_the_same_cycle_with_a_new_op_id_and_writes_nothing_twice(self):
        github = FakeGitHub()
        github, first, record, _ = self.run_cycle(('alpha',), github)
        self.assertEqual(record['outcome'], 'COMPLETE')
        count = len(github.dispatches)
        again = self.run_cycle(('alpha',), github, attempt='2')
        _, second, record_two, _ = again
        self.assertEqual(second.window, first.window)
        self.assertEqual(second.config, first.config)
        self.assertNotEqual(record_two['cycle']['op_id'], record['cycle']['op_id'])
        self.assertEqual((record_two['outcome'], record_two['hold']['code'], record_two['hold']['stage']),
                         ('HOLD', 'PRIOR_RUN_EXISTS', 'build'))
        self.assertEqual(len(github.dispatches), count)

    def test_the_same_journal_never_sends_a_key_twice(self):
        github = FakeGitHub()
        with tempfile.TemporaryDirectory() as tmp:
            journal = adapter.FileJournal(Path(tmp) / 'shared')
            (Path(tmp) / 'shared').mkdir()
            for _ in range(2):
                with tempfile.TemporaryDirectory() as other:
                    cycle = make_cycle(github, ('alpha',), other, journal=journal)
                    with contextlib.redirect_stdout(io.StringIO()):
                        record = cycle.run()
            self.assertEqual(record['hold']['code'], 'PRIOR_ATTEMPT_EXISTS')
            self.assertEqual(len(github.dispatches), 7)

    def test_a_tampered_evidence_stops_the_cycle_before_the_signature(self):
        edits = {
            'digest differs from the read-back': lambda files: files['alpha.json'].update(read_back_digest='sha256:' + '1' * 64),
            'a member is missing': lambda files: files.pop('alpha-dev.json'),
            'read-back not matching': lambda files: files['alpha.json'].update(read_back_matches=False),
        }
        for case, edit in edits.items():
            with self.subTest(case=case):
                github = FakeGitHub()
                github.evidence_edit = edit
                github, _, record, _ = self.run_cycle(('alpha',), github)
                self.assertEqual((record['outcome'], record['hold']['stage']), ('HOLD', 'build'))
                self.assertTrue(record['hold']['code'].startswith('EVIDENCE_'), record['hold'])
                self.assertEqual(workflows_dispatched(github), [CHAIN_ORDER[0]])

    def test_an_artifact_that_does_not_hash_to_its_listing_stops_the_cycle(self):
        github = FakeGitHub()
        real = github.artifact_zip
        github.artifact_zip = lambda repository, identifier: real(repository, identifier) + b'x'
        github, _, record, _ = self.run_cycle(('alpha',), github)
        self.assertEqual((record['hold']['code'], workflows_dispatched(github)), ('EVIDENCE_NOT_THE_LISTED_ONE', [CHAIN_ORDER[0]]))

    def test_no_evidence_artifact_or_an_expired_one_is_a_hold(self):
        github = FakeGitHub()
        github.evidence_edit = lambda files: None
        real = github.after

        def without_artifact(run, inputs, workflow, units):
            real(run, inputs, workflow, units)
            github.artifacts.clear()
        github.after = without_artifact
        github, _, record, _ = self.run_cycle(('alpha',), github)
        self.assertEqual(record['hold']['code'], 'EVIDENCE_NOT_FOUND')
        github = FakeGitHub()
        real = github.after

        def expired(run, inputs, workflow, units):
            real(run, inputs, workflow, units)
            for artifact in github.artifacts.values():
                artifact['expired'] = True
        github.after = expired
        github, _, record, _ = self.run_cycle(('alpha',), github)
        self.assertEqual(record['hold']['code'], 'EVIDENCE_NOT_FOUND')

    def test_values_that_were_changed_on_the_way_are_refused_before_a_dispatch(self):
        github = FakeGitHub()
        with tempfile.TemporaryDirectory() as tmp:
            cycle = make_cycle(github, ('alpha',), tmp)
            base = {'sha': SHA, 'window': cycle.window, 'config_sha256': cycle.config, 'release': 'r45200000200-a1', 'unit': 'alpha'}
            tampered = {
                'hash too short': dict(base, config_sha256=cycle.config[:-1]),
                'hash in capitals': dict(base, config_sha256=cycle.config.upper()),
                'window outside the pattern': dict(base, window='Dev V2'),
                'release not a release': dict(base, release='45200000200'),
                'a field the workflow does not declare': dict(base, extra='x'),
                'a field left out': {k: v for k, v in base.items() if k != 'release'},
                'a line break': dict(base, unit='alpha\nbeta'),
                'another unit': dict(base, unit='beta'),
            }
            for case, inputs in tampered.items():
                with self.subTest(case=case), self.assertRaises(runner.Hold) as raised:
                    cycle.dispatch('consumer_smoke', ['alpha'], inputs)
                self.assertEqual(raised.exception.code, 'STEP_REFUSED')
            self.assertEqual(github.dispatches, [])

    def test_a_hash_that_the_workflow_gate_refuses_holds_the_cycle(self):
        github = FakeGitHub()
        with tempfile.TemporaryDirectory() as tmp:
            cycle = make_cycle(github, ('alpha',), tmp, config='0' * 64)
            github.expected = (cycle.window, runner.config_sha256(PROMOTE_TEXT, cycle.window, VARIABLES))
            with contextlib.redirect_stdout(io.StringIO()):
                record = cycle.run()
        self.assertEqual((record['outcome'], record['hold']['stage']), ('HOLD', 'consumer_smoke'))
        self.assertEqual(workflows_dispatched(github)[-1], 'consumer-smoke-dev.yml')

    def test_a_run_that_does_not_answer_and_a_run_of_another_origin_are_holds(self):
        github = FakeGitHub()
        original = github.get

        def silent(path, query):
            return (500, {}) if path.endswith('/attempts/1') and len(github.dispatches) >= 2 else original(path, query)
        github.get = silent
        github, _, record, _ = self.run_cycle(('alpha',), github)
        self.assertIn(record['hold']['code'], ('DISPATCHED_UNREAD', 'RUN_NOT_READ'))
        self.assertEqual(len(github.dispatches), 2)

    def test_the_time_budget_ends_the_cycle_with_a_hold_while_a_run_is_in_flight(self):
        github = FakeGitHub(polls=1000)
        github, _, record, _ = self.run_cycle(('alpha',), github, deadline_minutes=10)
        self.assertEqual((record['hold']['code'], record['hold']['stage']), ('CYCLE_DEADLINE', 'build'))
        self.assertEqual(len(github.dispatches), 1)

    def test_a_run_that_is_not_attempt_one_is_a_hold(self):
        github = FakeGitHub()
        with tempfile.TemporaryDirectory() as tmp:
            cycle = make_cycle(github, ('alpha',), tmp)
            original = adapter.execute

            def execute(*args, **kwargs):
                result = original(*args, **kwargs)
                if result['identity']:
                    result['identity'] = dict(result['identity'], attempt=2)
                return result
            runner.adapter.execute = execute
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    record = cycle.run()
            finally:
                runner.adapter.execute = original
        self.assertEqual(record['hold']['code'], 'RUN_NOT_FIRST_ATTEMPT')

    def test_the_record_carries_identifiers_only(self):
        github, cycle, record, _ = self.run_cycle(('alpha', 'beta'))
        text = json.dumps(record)
        for secret in (ACCOUNT, ROLE, ROLE_NAME, BUCKET):
            self.assertNotIn(secret, text)
        self.assertEqual(set(record['cycle']), {'window', 'op_id', 'source_sha', 'units', 'config_sha256', 'run_id', 'attempt'})
        self.assertTrue(record['not_verified'])


class CommandTests(unittest.TestCase):
    """The command line: it masks the variables, refuses a wrong context, and ends with the right exit status."""

    def invoke(self, github, names='alpha', env=None, extra=()):
        out, err = io.StringIO(), io.StringIO()
        clock = Clock()
        with tempfile.TemporaryDirectory() as tmp:
            argv = ['run', '--sha', SHA, '--units', names, '--cli', 'unused', '--workflows', str(WORKFLOWS),
                    '--out-dir', str(Path(tmp) / 'record'), '--journal-dir', str(Path(tmp) / 'journal'), *extra]
            summary = Path(tmp) / 'summary.md'
            environ = dict(env if env is not None else environment(), GITHUB_STEP_SUMMARY=str(summary))
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                status = runner.main(argv, environ, reader=github, transport=github, fetcher=github, ask=ask,
                                     sleep=clock.sleep, monotonic=clock.monotonic)
            record = Path(tmp) / 'record/cycle-record.json'
            return (status, out.getvalue(), err.getvalue(),
                    json.loads(record.read_text(encoding='utf-8')) if record.exists() else None,
                    summary.read_text(encoding='utf-8') if summary.exists() else '')

    def test_a_complete_cycle_exits_0_and_masks_the_variables_before_anything_else(self):
        github = FakeGitHub(expected_config=None)
        github.expected = (runner.cycle_window(RUN_ID), bash_config_sha256(runner.cycle_window(RUN_ID)))
        status, out, err, record, summary = self.invoke(github)
        self.assertEqual((status, record['outcome']), (0, 'COMPLETE'), err)
        lines = out.splitlines()
        self.assertEqual(lines[:4], [f'::add-mask::{value}' for value in (ACCOUNT, ROLE, ROLE_NAME, BUCKET)])
        for secret in (ACCOUNT, ROLE, ROLE_NAME, BUCKET):
            self.assertEqual([line for line in lines if secret in line and not line.startswith('::add-mask::')], [])
            self.assertNotIn(secret, err + summary)
        self.assertIn('COMPLETE', summary)
        self.assertEqual(record['cycle']['config_sha256'], github.expected[1])

    def test_a_hold_exits_3_and_says_where(self):
        github = FakeGitHub()
        github.expected = (runner.cycle_window(RUN_ID), bash_config_sha256(runner.cycle_window(RUN_ID)))
        github.fail[('promote-dev.yml', None)] = 'failure'
        status, out, err, record, summary = self.invoke(github)
        self.assertEqual((status, record['hold']['stage']), (3, 'promote'))
        self.assertIn('HOLD', err)
        self.assertIn('HOLD at promote', summary)

    def test_a_wrong_context_or_input_exits_2_and_dispatches_nothing(self):
        github = FakeGitHub()
        cases = {
            'event': (environment(GITHUB_EVENT_NAME='push'), 'alpha'),
            'sha': (environment(GITHUB_SHA=OTHER_SHA), 'alpha'),
            'variables': ({k: v for k, v in environment().items() if k != 'FACTORY_V2_DEV_ACCOUNT'}, 'alpha'),
            'units': (environment(), 'alpha-dev'),
            'too many units': (environment(), 'alpha beta gamma alpha beta'),
        }
        for case, (env, names) in cases.items():
            with self.subTest(case=case):
                status, out, err, record, _ = self.invoke(github, names, env)
                self.assertEqual((status, record), (2, None))
        self.assertEqual(github.dispatches, [])
        self.assertNotIn(ACCOUNT, err)


class RealWorkflowFilesTests(unittest.TestCase):
    """The runner reads the real workflow files: the new one must be readable and outside the group of the destination."""

    def test_the_adapter_reads_the_cycle_workflow_and_it_is_not_in_the_group_of_the_destination(self):
        workflows = adapter.Workflows(WORKFLOWS)
        facts = workflows.facts('cycle-dev.yml')
        self.assertEqual(facts['triggers'], ['workflow_dispatch'])
        self.assertEqual(facts['concurrency'], {'group': runner.OWN_GROUP, 'cancel-in-progress': 'false', 'queue': None})
        sharing = workflows.sharing(adapter.DESTINATION_GROUP.format(destination='DEV'))
        self.assertNotIn('.github/workflows/cycle-dev.yml', sharing)
        self.assertEqual(facts['permissions'], {'contents': 'read'})
        self.assertEqual(facts['jobs']['cycle']['permissions'], {'actions': 'write', 'contents': 'read'})

    def test_the_stages_are_the_workflows_of_the_chain_in_the_order_of_the_chain(self):
        self.assertEqual(tuple(runner.STAGE_WORKFLOW[stage] for stage in runner.STAGES), CHAIN_ORDER)
        self.assertEqual([name for name, _ in adapter.CHAIN], list(CHAIN_ORDER))
        self.assertNotIn('cycle-dev.yml', dict(adapter.CHAIN))


class CutTwoTests(unittest.TestCase):
    """#239 cut 2: the title of a run read too early, a download that fails, the budget before a dispatch, and
    the limits the cut 1 review found untested."""

    def run_cycle(self, names=('alpha',), github=None, **over):
        return ChainTests.run_cycle(self, names, github, **over)

    # -- the first real proof
    def test_the_title_of_the_real_case_is_what_the_adapter_expects(self):
        """The data of run 45206840659: the expected title is the one the API gave for the run (read afterwards)."""
        declared = adapter.read_workflow((WORKFLOWS / 'build-scan-publish-dev.yml').read_text(encoding='utf-8'),
                                         'build-scan-publish-dev.yml')
        self.assertEqual(declared['run_name'], REAL_RUN_NAME)
        inputs = {'sha': '5' * 40, 'unit': 'python3-13', 'window': 'dev-v2-cycle-r45206840659', 'publish': 'true'}
        self.assertEqual(adapter.render_title(REAL_RUN_NAME, inputs, declared['inputs']), REAL_TITLE)

    def test_a_title_that_is_not_rendered_yet_is_read_again_and_the_cycle_goes_on(self):
        github = FakeGitHub(window=None)
        github.title_lag = 3
        github, _, record, _ = self.run_cycle(('alpha',), github)
        self.assertEqual((record['outcome'], record['hold']), ('COMPLETE', None), record['hold'])
        self.assertEqual(len(github.dispatches), 7)

    def test_a_title_that_never_comes_is_a_hold_that_says_both_titles_and_nothing_goes_on(self):
        github = FakeGitHub()
        github.title_lag = 10 ** 6
        github, _, record, written = self.run_cycle(('alpha',), github)
        hold = record['hold']
        self.assertEqual((hold['code'], hold['stage']), ('AMBIGUOUS', 'build'))
        self.assertEqual(hold['observed_title'], REAL_TITLE_BEFORE)
        self.assertEqual(hold['expected_title'], github.runs[min(github.runs)]['display_title'])
        self.assertIn('expected', hold['detail'])
        self.assertEqual(written['hold'], hold)
        self.assertEqual(workflows_dispatched(github), [CHAIN_ORDER[0]])
        self.assertNotIn(ACCOUNT, json.dumps(record))

    def test_the_wait_for_a_title_is_bounded_by_the_polls_of_the_settle(self):
        github, clock = FakeGitHub(), Clock()
        github.title_lag = 10 ** 6
        github, _, _, _ = self.run_cycle(('alpha',), github, **{'sleep': clock.sleep, 'monotonic': clock.monotonic})
        self.assertEqual(clock.slept, runner.SETTLE_POLLS - 1)
        self.assertEqual(sum(1 for path, _ in github.reads if path.endswith('/attempts/1')), runner.SETTLE_POLLS)

    def test_another_mismatch_is_refused_at_once_even_when_the_title_also_differs(self):
        github, clock = FakeGitHub(), Clock()
        github.title_lag = 10 ** 6
        github.on_dispatch = lambda world: None
        real = github.dispatch

        def moved(request):
            answer = real(request)
            run = github.runs[answer['body']['workflow_run_id']]
            run['head_sha'] = OTHER_SHA  # a run of another commit: nothing to wait for
            return answer
        github.dispatch = moved
        github, _, record, _ = self.run_cycle(('alpha',), github, **{'sleep': clock.sleep, 'monotonic': clock.monotonic})
        self.assertEqual((record['hold']['code'], clock.slept), ('AMBIGUOUS', 0))

    def test_a_run_of_another_unit_is_never_taken_for_the_dispatch(self):
        github = FakeGitHub()
        real = github.dispatch

        def other_unit(request):
            answer = real(request)
            run = github.runs[answer['body']['workflow_run_id']]
            run['display_title'] = run['display_title'].replace('alpha', 'beta')  # rendered, and not this dispatch's
            return answer
        github.dispatch = other_unit
        github, _, record, _ = self.run_cycle(('alpha',), github)
        self.assertEqual((record['hold']['code'], workflows_dispatched(github)), ('AMBIGUOUS', [CHAIN_ORDER[0]]))
        self.assertIn('beta', record['hold']['observed_title'])
        self.assertIn('alpha', record['hold']['expected_title'])

    # -- the download of the evidence
    def test_a_failure_of_the_transport_of_the_download_is_a_hold_with_its_own_code(self):
        from urllib.error import HTTPError, URLError
        for case, error in {'no route': URLError('unreachable'), 'timeout': TimeoutError(),
                            'reset': ConnectionResetError()}.items():
            with self.subTest(case=case):
                github = FakeGitHub()

                def fail(repository, identifier, error=error):
                    raise error
                github.artifact_zip = fail
                github, _, record, written = self.run_cycle(('alpha',), github)
                self.assertEqual((record['outcome'], record['hold']['code'], record['hold']['stage']),
                                 ('HOLD', 'ARTIFACT_TRANSPORT', 'build'))
                self.assertEqual(written['outcome'], 'HOLD')
                self.assertEqual(workflows_dispatched(github), [CHAIN_ORDER[0]])
        def api(request, timeout):
            raise HTTPError(request.full_url, 302, 'Found',
                            {'Location': 'https://productionresultssa4.blob.core.windows.net/zip?sig=x'}, io.BytesIO(b''))

        def forbidden(request, timeout):
            raise HTTPError(request.full_url, 403, 'Forbidden', {}, io.BytesIO(b''))

        def timed_out(request, timeout):
            raise TimeoutError()
        for case, plain in {'403 of the signed address': forbidden, 'timeout of the download': timed_out}.items():
            with self.subTest(case=case):
                with self.assertRaises(runner.Hold) as raised:
                    runner.HttpFetcher(opener=api, plain=plain, credential=lambda: 't').artifact_zip(R, 1)
                self.assertEqual(raised.exception.code, 'ARTIFACT_TRANSPORT')
        with self.assertRaises(runner.Hold) as raised:
            runner.HttpFetcher(opener=timed_out, plain=None, credential=lambda: 't').artifact_zip(R, 1)
        self.assertEqual(raised.exception.code, 'ARTIFACT_TRANSPORT')

    def test_the_listing_must_give_a_digest_and_the_redirect_must_go_to_the_artifact_storage(self):
        data = EvidenceTests().archive()
        for digest in (None, '', 'sha256:abc', 'md5:' + '0' * 32, 'sha256:' + 'G' * 64, 7):
            with self.subTest(digest=digest):
                with self.assertRaises(runner.Hold) as raised:
                    runner.read_evidence(data, digest, EvidenceTests.MEMBERS)
                self.assertEqual(raised.exception.code, 'EVIDENCE_DIGEST_MISSING')
        github = FakeGitHub()
        real = github.after

        def without_digest(run, inputs, workflow, units):
            real(run, inputs, workflow, units)
            for artifact in github.artifacts.values():
                artifact['digest'] = None
        github.after = without_digest
        github, _, record, _ = self.run_cycle(('alpha',), github)
        self.assertEqual((record['hold']['code'], workflows_dispatched(github)), ('EVIDENCE_DIGEST_MISSING', [CHAIN_ORDER[0]]))
        from urllib.error import HTTPError

        def api(location):
            def call(request, timeout):
                raise HTTPError(request.full_url, 302, 'Found', {'Location': location}, None)
            return call
        for location in ('https://evil.example.invalid/zip?sig=x', 'https://productionresultssa4.blob.core.windows.net.evil.invalid/z',
                         'https://user@productionresultssa4.blob.core.windows.net/z', 'https://blob.core.windows.net/z',
                         'https://productionresultssa4.blob.core.windows.net:8443/z', 'http://productionresultssa4.blob.core.windows.net/z',
                         'https://productionresultssa.blob.core.windows.net/z',
                         'https://productionresultssa4.blob.core.windows.net/z https://evil.example.invalid/'):
            with self.subTest(location=location):
                with self.assertRaises(runner.Hold) as raised:
                    runner.HttpFetcher(opener=api(location), plain=lambda *a, **k: self.fail('fetched'),
                                       credential=lambda: 't').artifact_zip(R, 1)
                self.assertEqual(raised.exception.code, 'ARTIFACT_NOT_READ')

    # -- the budget
    def test_the_budget_is_checked_before_each_dispatch_not_only_while_waiting(self):
        github, clock = FakeGitHub(), Clock()
        real = github.after

        def late(run, inputs, workflow, units):
            real(run, inputs, workflow, units)
            if workflow == CHAIN_ORDER[0]:
                clock.moment += 24 * 3600  # the build ended and the budget with it
        github.after = late
        github, _, record, _ = self.run_cycle(('alpha',), github, **{'sleep': clock.sleep, 'monotonic': clock.monotonic})
        self.assertEqual((record['hold']['code'], record['hold']['stage']), ('CYCLE_DEADLINE', 'sign'))
        self.assertIn('before the dispatch', record['hold']['detail'])
        self.assertEqual(workflows_dispatched(github), [CHAIN_ORDER[0]])

    # -- what a run that does not answer allows
    def test_a_run_that_does_not_answer_holds_at_the_limit_and_not_before(self):
        for failures, code in ((runner.UNREAD_LIMIT - 1, None), (runner.UNREAD_LIMIT, 'RUN_NOT_READ')):
            with self.subTest(failures=failures):
                github = FakeGitHub(polls=3)
                real = github.dispatch

                def count(request, github=github, real=real, failures=failures):
                    answer = real(request)
                    if len(github.dispatches) == 1:  # the settle reads the build once; then it does not answer
                        github.fail_after = (answer['body']['workflow_run_id'], failures)
                    return answer
                github.dispatch = count
                original = github.get

                def get(path, query, github=github, original=original):
                    target = getattr(github, 'fail_after', None)
                    if target and path.endswith(f'/runs/{target[0]}/attempts/1'):
                        if github.lagged.setdefault('first', False) is False:
                            github.lagged['first'] = True  # the first read is the settle's
                        elif target[1] > 0:
                            github.fail_after = (target[0], target[1] - 1)
                            return 500, {}
                    return original(path, query)
                github.get = get
                github, _, record, _ = self.run_cycle(('alpha',), github)
                if code:
                    self.assertEqual((record['hold']['code'], record['hold']['stage']), (code, 'build'))
                    self.assertEqual(len(github.dispatches), 1)
                else:
                    self.assertEqual(record['outcome'], 'COMPLETE', record['hold'])

    # -- the limit of the units
    def test_a_cycle_takes_one_to_four_units(self):
        def many(arguments):
            units = [(f'u{index}', (f'u{index}', f'u{index}-dev')) for index in range(6)]
            if arguments[0] == 'list':
                return 0, {'schema_version': 1, 'units': [
                    {'unit_id': unit, 'runtime': unit, 'dev': unit + '-dev', 'members': list(members)} for unit, members in units]}
            names = set(arguments[1:])
            chosen = [(unit, members) for unit, members in units if set(members) <= names]
            flat = [member for _, members in chosen for member in members]
            return (0 if sorted(flat) == sorted(names) else 1), {
                'schema_version': 1, 'valid': sorted(flat) == sorted(names), 'artifacts': flat,
                'units': [{'unit_id': unit, 'runtime': unit, 'dev': unit + '-dev', 'members': list(members)}
                          for unit, members in chosen]}
        self.assertEqual(runner.MAX_UNITS, 4)
        self.assertEqual([unit for unit, _ in runner.resolve_units(many, 'u0 u1 u2 u3')], ['u0', 'u1', 'u2', 'u3'])
        for text in ('u0 u1 u2 u3 u4', '', '   '):
            with self.subTest(text=text):
                with self.assertRaises(runner.Refused):
                    runner.resolve_units(many, text)


def run_cycle(github, names=('alpha',), **over):
    """One cycle against the simulated GitHub: (github, cycle, record, record as written)."""
    with tempfile.TemporaryDirectory() as tmp:
        cycle = make_cycle(github, names, tmp, **over)
        with contextlib.redirect_stdout(io.StringIO()):
            record = cycle.run()
        written = json.loads((Path(tmp) / 'record/cycle-record.json').read_text(encoding='utf-8'))
    return github, cycle, record, written


def advance_after(github, workflow, head, nth=1):
    """develop moves to ``head`` when the nth run of ``workflow`` finishes (before the next dispatch)."""
    real, seen = github.after, {'runs': 0}

    def after(run, inputs, name, units):
        real(run, inputs, name, units)
        if name == workflow:
            seen['runs'] += 1
            if seen['runs'] == nth:
                github.head = head
    github.after = after


def advance_after_every_run(github, heads):
    """develop moves to the next of ``heads`` each time a run finishes."""
    real, left = github.after, list(heads)

    def after(run, inputs, name, units):
        real(run, inputs, name, units)
        if left:
            github.head = left.pop(0)
    github.after = after


def compares_read(github):
    return [path for path, _ in github.reads if '/compare/' in path]


class ContinuityTests(unittest.TestCase):
    """#239 cut 3a: develop that advances in the middle of a cycle is followed only on proof, never on a guess."""

    BASE, HEAD = SHA, HEADS[0]

    def good(self, **over):
        return compare_body(self.BASE, self.HEAD, [self.HEAD], ['docs/a.md'], **over)

    def judge(self, body):
        return runner.judge_compare(body, self.BASE, self.HEAD)

    def code_of(self, body):
        with self.assertRaises(runner.Hold) as held:
            self.judge(body)
        return held.exception.code

    # -- the closed list
    def test_the_inert_paths_are_a_closed_list_and_everything_else_is_consumed(self):
        for path in ('docs/technical/03-workflows.md', 'docs/engineering/x.md', 'docs/a/b/c.png', 'AGENTS.md',
                     'CONTRIBUTING.md', 'CONTRIBUTORS.md'):
            with self.subTest(inert=path):
                self.assertTrue(runner.is_inert(path))
        for path in ('README.md', '.github/workflows/sign-dev.yml', '.github/workflows/cycle-dev.yml',
                     'pipeline/scripts/cycle_runner.py', 'pipeline/distroless/python.yaml', 'policies/promotion/DEV.json',
                     'src/distroless_factory/cli.py', 'tools/smoke/python3-13/Dockerfile', 'tools/smoke/java/README.md',
                     'tests/contracts/test_x.py', 'build_tests/test_x.py', 'hosted/x.py', 'infra/x.tf', 'handoff/README.md',
                     'pyproject.toml', 'setup.py', runner.CONSUMED_DOCUMENT, 'docs', 'docs/', 'docsx/a.md', 'Docs/a.md',
                     'docs/../pipeline/x.py', '/docs/a.md', 'docs//a.md', 'docs\\a.md', 'sub/AGENTS.md', 'AGENTS.md.py',
                     '', None, 7):
            with self.subTest(consumed=path):
                self.assertFalse(runner.is_inert(path))

    def test_what_the_chain_reads_is_not_in_the_inert_list(self):
        """The contract file that promote-dev.yml hashes, and the readme that pyproject.toml reads, are named by the
        real files: if either stops being read, this test says the list can be reviewed."""
        promote = PROMOTE_TEXT
        self.assertIn(runner.CONSUMED_DOCUMENT, promote)
        self.assertIn('readme = "README.md"', (ROOT / 'pyproject.toml').read_text(encoding='utf-8'))
        self.assertFalse(runner.is_inert('README.md'))
        for workflow in CHAIN_ORDER + ('cycle-dev.yml',):
            self.assertFalse(runner.is_inert(f'.github/workflows/{workflow}'))

    # -- the comparison, on real answers of the API
    def test_a_real_docs_only_advance_is_proven(self):
        base, head, body = real_body('docs')
        proof = runner.judge_compare(body, base, head)
        self.assertEqual((proof['commits'], proof['files'], proof['base'], proof['head']), (1, 5, base, head))
        self.assertEqual(proof['inert_paths'], sorted(item['filename'] for item in REAL_COMPARES['docs']['files']))
        self.assertTrue(all(runner.is_inert(path) for path in proof['inert_paths']))

    def test_a_real_advance_that_touches_code_is_a_hold_that_names_the_consumed_paths(self):
        base, head, body = real_body('code')
        with self.assertRaises(runner.Hold) as held:
            runner.judge_compare(body, base, head)
        hold = held.exception
        self.assertEqual(hold.code, 'DEVELOP_MOVED_CONSUMED')
        self.assertEqual((hold.evidence['consumed_count'], hold.evidence['files']), (6, 7))
        self.assertIn('.github/workflows/cycle-dev.yml', hold.evidence['consumed_paths'])
        self.assertIn('pipeline/scripts/cycle_runner.py', hold.evidence['consumed_paths'])
        self.assertNotIn('docs/technical/03-workflows.md', hold.evidence['consumed_paths'])

    def test_a_real_rewrite_or_a_real_move_back_is_not_a_simple_advance(self):
        for name, status, behind in (('div', 'diverged', 4), ('behind', 'behind', 2)):
            with self.subTest(case=name):
                base, head, body = real_body(name)
                with self.assertRaises(runner.Hold) as held:
                    runner.judge_compare(body, base, head)
                self.assertEqual(held.exception.code, 'DEVELOP_MOVED_NOT_AHEAD')
                self.assertEqual((held.exception.evidence['status'], held.exception.evidence['behind_by']),
                                 (status, behind))

    def test_the_real_answer_the_api_cut_is_a_hold_by_size_and_a_cut_list_is_a_hold_even_when_all_inert(self):
        big = REAL_COMPARES['big']
        self.assertEqual((big['total_commits'], big['commits'], big['files']), (824, 100, 300))
        shas = [f'{number:040x}' for number in range(1, big['commits'] + 1)]
        body = compare_body(big['base'], shas[-1], shas, [f'docs/{n}.md' for n in range(big['files'])],
                            ahead=big['ahead_by'], total=big['total_commits'])
        with self.assertRaises(runner.Hold) as held:
            runner.judge_compare(body, big['base'], shas[-1])
        self.assertEqual(held.exception.code, 'DEVELOP_MOVED_TOO_LARGE')
        for count, code in ((299, None), (300, 'DEVELOP_MOVED_INCOMPLETE'), (301, 'DEVELOP_MOVED_INCOMPLETE')):
            with self.subTest(files=count):
                body = compare_body(self.BASE, self.HEAD, [self.HEAD], [f'docs/{n}.md' for n in range(count)])
                if code is None:
                    self.assertEqual(self.judge(body)['files'], 299)
                else:
                    self.assertEqual(self.code_of(body), code)

    # -- every shape that is not a proof
    def test_an_answer_that_is_not_of_the_shape_is_not_read(self):
        good = self.good()
        for name, body in {'none': None, 'list': [], 'empty': {}, 'text status': dict(good, status=1),
                           'no files': {k: v for k, v in good.items() if k != 'files'},
                           'files not a list': dict(good, files='docs/a.md'), 'no commits': dict(good, commits=None),
                           'bool count': dict(good, ahead_by=True), 'text count': dict(good, total_commits='1'),
                           'negative count': dict(good, behind_by=-1), 'no base': dict(good, base_commit=None),
                           'no merge base': dict(good, merge_base_commit=[])}.items():
            with self.subTest(case=name):
                self.assertEqual(self.code_of(body), 'DEVELOP_MOVED_NOT_READ')
        self.assertEqual(self.judge(good)['inert_paths'], ['docs/a.md'])

    def test_anything_but_a_simple_advance_of_the_start_sha_is_not_ahead(self):
        for name, body in {
            'identical': self.good(status='identical'), 'behind': self.good(status='behind'),
            'diverged': self.good(status='diverged'), 'behind by one': self.good(behind=1),
            'ahead differs from the total': self.good(ahead=2, total=1),
            'no commit ahead': compare_body(self.BASE, self.HEAD, [], [], ahead=0),
            'other merge base': self.good(merge_base=OTHER_SHA),
            'other base': dict(self.good(), base_commit={'sha': OTHER_SHA})}.items():
            with self.subTest(case=name):
                self.assertEqual(self.code_of(body), 'DEVELOP_MOVED_NOT_AHEAD')

    def test_more_than_the_limit_of_commits_is_too_large_and_the_limit_itself_is_not(self):
        def many(count):
            shas = [f'{number:040x}' for number in range(1, count)] + [self.HEAD]
            return compare_body(self.BASE, self.HEAD, shas, ['docs/a.md'])
        self.assertEqual(runner.MAX_ADVANCE_COMMITS, 50)
        self.assertEqual(self.judge(many(50))['commits'], 50)
        self.assertEqual(self.code_of(many(51)), 'DEVELOP_MOVED_TOO_LARGE')

    def test_a_list_that_is_not_whole_is_incomplete(self):
        good = self.good()
        for name, body in {
            'fewer commits listed than the total': compare_body(self.BASE, self.HEAD, [self.HEAD], ['docs/a.md'],
                                                                ahead=2, total=2),
            'the last commit is not the head': compare_body(self.BASE, self.HEAD, [OTHER_SHA], ['docs/a.md']),
            'a sha that is not a sha': compare_body(self.BASE, self.HEAD, ['not-a-sha', self.HEAD], ['docs/a.md']),
            'a commit that is not an object': dict(good, commits=['x']),
            'a file without a name': dict(good, files=[{'status': 'modified'}]),
            'a file that is not an object': dict(good, files=['docs/a.md']),
            'a rename without its old name': dict(good, files=[{'filename': 'docs/a.md', 'status': 'renamed'}]),
            'an old name that is not text': dict(good, files=[{'filename': 'docs/a.md', 'previous_filename': 7}])}.items():
            with self.subTest(case=name):
                self.assertEqual(self.code_of(body), 'DEVELOP_MOVED_INCOMPLETE')

    def test_a_rename_counts_by_both_names(self):
        move_in = compare_body(self.BASE, self.HEAD, [self.HEAD], [
            {'filename': 'docs/moved.md', 'previous_filename': 'pipeline/scripts/cycle_runner.py', 'status': 'renamed'}])
        with self.assertRaises(runner.Hold) as held:
            self.judge(move_in)
        self.assertEqual((held.exception.code, held.exception.evidence['consumed_paths']),
                         ('DEVELOP_MOVED_CONSUMED', ['pipeline/scripts/cycle_runner.py']))
        move_out = compare_body(self.BASE, self.HEAD, [self.HEAD], [
            {'filename': 'src/new.py', 'previous_filename': 'docs/old.md', 'status': 'renamed'}])
        self.assertEqual(self.code_of(move_out), 'DEVELOP_MOVED_CONSUMED')
        inside = compare_body(self.BASE, self.HEAD, [self.HEAD], [
            {'filename': 'docs/b.md', 'previous_filename': 'docs/a.md', 'status': 'renamed'}])
        self.assertEqual(self.judge(inside)['inert_paths'], ['docs/a.md', 'docs/b.md'])

    # -- the cycle that follows develop
    def test_a_docs_only_advance_in_the_middle_is_followed_and_the_chain_of_shas_is_recorded(self):
        head = HEADS[0]
        github = FakeGitHub()
        github.history = [(SHA, []), (head, ['docs/technical/03-workflows.md', 'AGENTS.md'])]
        advance_after(github, 'release-register-dev.yml', head)
        github, cycle, record, written = run_cycle(github)
        self.assertEqual(record['outcome'], 'COMPLETE', record['hold'])
        self.assertEqual(written, record)
        self.assertEqual([entry['sha'] for entry in record['stages']], [SHA] * 3 + [head] * 4)
        self.assertEqual([run['head_sha'] for run in github.runs.values()], [SHA] * 3 + [head] * 4)
        proof = record['continuity']
        self.assertEqual((proof['initial_sha'], proof['build_sha'], record['cycle']['source_sha']), (SHA, SHA, SHA))
        self.assertEqual(len(proof['advances']), 1)
        advance = proof['advances'][0]
        self.assertEqual({key: advance[key] for key in ('base', 'head', 'commits', 'files', 'previous', 'before_stage')},
                         {'base': SHA, 'head': head, 'commits': 1, 'files': 2, 'previous': SHA,
                          'before_stage': 'consumer_smoke'})
        self.assertEqual(advance['inert_paths'], ['AGENTS.md', 'docs/technical/03-workflows.md'])
        self.assertIn('every path inert', advance['reason'])
        self.assertEqual(compares_read(github), [f'/repos/{R}/compare/{SHA}...{head}'])
        # one page of 100 commits (the default of 30 would cut a list of up to 50): the limit is read whole
        self.assertEqual([query for path, query in github.reads if '/compare/' in path], [{'per_page': 100}])
        inputs = {path: item['body']['inputs'] for path, item in zip(CHAIN_ORDER, github.dispatches)}
        self.assertEqual(inputs['independent-read-dev.yml']['source_sha'], SHA)
        self.assertEqual(inputs['independent-read-dev.yml']['sha'], head)
        self.assertEqual(inputs['independent-read-dev.yml']['operation_sha'], head)

    def test_the_source_sha_of_a_registered_release_never_changes(self):
        head = HEADS[0]
        github = FakeGitHub()
        github.history = [(SHA, []), (head, ['docs/a.md'])]
        advance_after(github, CHAIN_ORDER[0], head)
        github, cycle, record, _ = run_cycle(github)
        self.assertEqual(record['outcome'], 'COMPLETE', record['hold'])
        build = github.runs[int(record['stages'][0]['run_id'])]
        release = f"r{build['id']}-a1"
        self.assertEqual((build['head_sha'], github.sources[release], cycle.build_sha), (SHA, SHA, SHA))
        self.assertEqual(len(github.dispatches), 7)
        self.assertEqual([entry['sha'] for entry in record['stages']], [SHA] + [head] * 6)
        # the release was registered once, at the sha of the build, and every later stage names that sha as source
        self.assertEqual(list(github.sources), [release])

    def test_an_advance_before_the_build_is_followed_and_the_build_is_of_the_new_head(self):
        head = HEADS[0]
        github = FakeGitHub(head=head)
        github.history = [(SHA, []), (head, ['docs/a.md'])]
        github, cycle, record, _ = run_cycle(github)
        self.assertEqual(record['outcome'], 'COMPLETE', record['hold'])
        self.assertEqual(record['continuity']['advances'][0]['before_stage'], 'build')
        self.assertEqual((record['continuity']['initial_sha'], record['continuity']['build_sha']), (SHA, head))
        self.assertEqual(github.dispatches[0]['body']['inputs']['sha'], head)
        build = github.runs[int(record['stages'][0]['run_id'])]
        self.assertEqual((build['head_sha'], github.sources[f"r{build['id']}-a1"]), (head, head))
        self.assertEqual({entry['sha'] for entry in record['stages']}, {head})
        self.assertEqual(github.dispatches[-1]['body']['inputs']['source_sha'], head)

    def test_several_advances_in_one_cycle_are_each_proven_against_the_start_and_the_last_head(self):
        github = FakeGitHub()
        github.history = [(SHA, []), (HEADS[0], ['docs/a.md']), (HEADS[1], ['AGENTS.md']), (HEADS[2], ['docs/b/c.md'])]
        for workflow, head in (('build-scan-publish-dev.yml', HEADS[0]), ('sign-dev.yml', HEADS[1]),
                               ('release-register-dev.yml', HEADS[2])):
            advance_after(github, workflow, head)
        github, cycle, record, _ = run_cycle(github)
        self.assertEqual(record['outcome'], 'COMPLETE', record['hold'])
        advances = record['continuity']['advances']
        self.assertEqual([(a['previous'], a['head'], a['base'], a['commits']) for a in advances],
                         [(SHA, HEADS[0], SHA, 1), (HEADS[0], HEADS[1], SHA, 2), (HEADS[1], HEADS[2], SHA, 3)])
        self.assertEqual([a['before_stage'] for a in advances], ['sign', 'register', 'consumer_smoke'])
        self.assertEqual([entry['sha'] for entry in record['stages']], [SHA, HEADS[0], HEADS[1], HEADS[2], HEADS[2],
                                                                       HEADS[2], HEADS[2]])
        self.assertEqual(compares_read(github), [
            f'/repos/{R}/compare/{SHA}...{HEADS[0]}',
            f'/repos/{R}/compare/{SHA}...{HEADS[1]}', f'/repos/{R}/compare/{HEADS[0]}...{HEADS[1]}',
            f'/repos/{R}/compare/{SHA}...{HEADS[2]}', f'/repos/{R}/compare/{HEADS[1]}...{HEADS[2]}'])

    def test_a_cycle_whose_develop_does_not_move_reads_no_comparison(self):
        github, _, record, _ = run_cycle(FakeGitHub())
        self.assertEqual(record['outcome'], 'COMPLETE', record['hold'])
        self.assertEqual((compares_read(github), record['continuity']['advances']), ([], []))
        self.assertEqual({entry['sha'] for entry in record['stages']}, {SHA})

    def test_an_advance_that_touches_what_the_chain_consumes_holds_the_cycle_before_the_next_dispatch(self):
        head = HEADS[0]
        for path in ('.github/workflows/sign-dev.yml', '.github/workflows/cycle-dev.yml', 'pipeline/scripts/x.py',
                     'pipeline/distroless/python.yaml', 'policies/promotion/DEV.json', 'src/distroless_factory/cli.py',
                     'tools/smoke/python3-13/Dockerfile', 'tests/contracts/test_x.py', 'build_tests/test_x.py',
                     'hosted/x.py', 'infra/x.tf', 'README.md', 'pyproject.toml', 'setup.py', 'handoff/README.md',
                     runner.CONSUMED_DOCUMENT):
            with self.subTest(path=path):
                github = FakeGitHub()
                github.history = [(SHA, []), (head, ['docs/a.md', path])]
                advance_after(github, 'release-register-dev.yml', head)
                github, cycle, record, written = run_cycle(github)
                self.assertEqual((record['outcome'], record['hold']['code'], record['hold']['stage']),
                                 ('HOLD', 'DEVELOP_MOVED_CONSUMED', 'consumer_smoke'))
                self.assertEqual(workflows_dispatched(github), list(CHAIN_ORDER[:3]))
                evidence = record['hold']['evidence']
                self.assertEqual((evidence['base'], evidence['head'], evidence['consumed_paths']), (SHA, head, [path]))
                self.assertEqual(record['continuity']['advances'], [])
                self.assertEqual(written['hold'], record['hold'])
                self.assertEqual(github.sources, {f"r{record['stages'][0]['run_id']}-a1": SHA})

    def test_a_consumed_change_in_a_later_advance_holds_even_when_the_first_was_inert(self):
        github = FakeGitHub()
        github.history = [(SHA, []), (HEADS[0], ['docs/a.md']), (HEADS[1], ['policies/promotion/DEV.json'])]
        advance_after(github, 'build-scan-publish-dev.yml', HEADS[0])
        advance_after(github, 'sign-dev.yml', HEADS[1])
        github, _, record, _ = run_cycle(github)
        self.assertEqual((record['hold']['code'], record['hold']['stage']), ('DEVELOP_MOVED_CONSUMED', 'register'))
        self.assertEqual(len(record['continuity']['advances']), 1)
        self.assertEqual(workflows_dispatched(github), list(CHAIN_ORDER[:2]))

    def test_the_real_pairs_of_commits_through_the_cycle(self):
        cases = {'docs': ('COMPLETE', None), 'code': ('HOLD', 'DEVELOP_MOVED_CONSUMED'),
                 'behind': ('HOLD', 'DEVELOP_MOVED_NOT_AHEAD'), 'div': ('HOLD', 'DEVELOP_MOVED_NOT_AHEAD')}
        for name, (outcome, code) in cases.items():
            with self.subTest(pair=name):
                base, head, body = real_body(name)
                github = FakeGitHub(head=head)
                github.compares[(base, head)] = (200, body)
                github, cycle, record, _ = run_cycle(github, sha=base)
                self.assertEqual(record['outcome'], outcome, record['hold'])
                if code:
                    self.assertEqual((record['hold']['code'], record['hold']['stage'], github.dispatches),
                                     (code, 'build', []))
                else:
                    self.assertEqual((record['continuity']['initial_sha'], record['continuity']['build_sha']), (base, head))
                    self.assertEqual(record['cycle']['source_sha'], base)

    def test_a_head_that_cannot_be_compared_is_a_hold_not_a_guess(self):
        head = HEADS[0]
        for name, answer in {'not found': (404, {'message': 'Not Found'}), 'server error': (500, {}),
                             'no body': (200, None), 'not an object': (200, []), 'empty object': (200, {}),
                             'forbidden': (403, {'message': 'Resource not accessible by integration'})}.items():
            with self.subTest(answer=name):
                github = FakeGitHub(head=head)
                github.compares[(SHA, head)] = answer
                github, _, record, _ = run_cycle(github)
                self.assertEqual((record['hold']['code'], github.dispatches), ('DEVELOP_MOVED_NOT_READ', []))
        github = FakeGitHub(head=head)
        original = github.get

        def broken(path, query):
            if '/compare/' in path:
                raise OSError('no route')
            return original(path, query)
        github.get = broken
        github, _, record, _ = run_cycle(github)
        self.assertEqual((record['hold']['code'], github.dispatches), ('DEVELOP_MOVED_NOT_READ', []))
        self.assertIn('OSError', record['hold']['detail'])

    def test_a_rewrite_of_the_head_the_cycle_was_at_is_not_followed_even_when_the_start_is_still_its_ancestor(self):
        github = FakeGitHub()
        github.history = [(SHA, []), (HEADS[0], ['docs/a.md']), (HEADS[1], ['docs/b.md'])]
        github.compares[(HEADS[0], HEADS[1])] = (200, compare_body(
            HEADS[0], HEADS[1], [HEADS[1]], ['docs/b.md'], 'diverged', ahead=1, behind=1, merge_base=SHA))
        advance_after(github, 'build-scan-publish-dev.yml', HEADS[0])
        advance_after(github, 'sign-dev.yml', HEADS[1])
        github, _, record, _ = run_cycle(github)
        self.assertEqual((record['hold']['code'], record['hold']['stage']), ('DEVELOP_MOVED_NOT_AHEAD', 'register'))
        self.assertEqual(record['hold']['evidence']['base'], HEADS[0])
        self.assertEqual(len(record['continuity']['advances']), 1)

    def test_a_head_back_at_the_start_sha_after_an_advance_is_not_followed(self):
        github = FakeGitHub()
        github.history = [(SHA, []), (HEADS[0], ['docs/a.md'])]
        advance_after(github, 'build-scan-publish-dev.yml', HEADS[0])
        advance_after(github, 'sign-dev.yml', SHA)
        github, _, record, _ = run_cycle(github)
        self.assertEqual((record['hold']['code'], record['hold']['stage']), ('DEVELOP_MOVED_NOT_AHEAD', 'register'))
        self.assertEqual(workflows_dispatched(github), list(CHAIN_ORDER[:2]))

    def test_the_cycle_follows_at_most_six_advances(self):
        self.assertEqual(runner.MAX_ADVANCES, 6)
        github = FakeGitHub()
        github.history = [(SHA, [])] + [(head, [f'docs/{index}.md']) for index, head in enumerate(HEADS)]
        advance_after_every_run(github, HEADS[:6])
        github, _, record, _ = run_cycle(github)
        self.assertEqual(record['outcome'], 'COMPLETE', record['hold'])
        self.assertEqual(len(record['continuity']['advances']), 6)
        github = FakeGitHub()
        github.history = [(SHA, [])] + [(head, [f'docs/{index}.md']) for index, head in enumerate(HEADS)]
        advance_after_every_run(github, HEADS)
        github, _, record, _ = run_cycle(github, ('alpha', 'beta'))
        self.assertEqual((record['hold']['code'], record['hold']['stage']), ('DEVELOP_MOVED_LIMIT', 'promote'))
        self.assertEqual(len(record['continuity']['advances']), 6)
        self.assertEqual(len(github.dispatches), 7)

    def test_evidence_of_another_sha_is_refused_after_an_advance(self):
        head = HEADS[0]
        github = FakeGitHub(head=head)
        github.history = [(SHA, []), (head, ['docs/a.md'])]
        real = github.after

        def stale(run, inputs, workflow, units):
            real(run, inputs, workflow, units)
            if workflow == CHAIN_ORDER[0]:
                for artifact in github.artifacts.values():
                    artifact['workflow_run']['head_sha'] = SHA  # the evidence of a build of the start sha
        github.after = stale
        github, _, record, _ = run_cycle(github)
        self.assertEqual((record['hold']['code'], record['hold']['stage']), ('AMBIGUOUS', 'build'))
        self.assertIn('of another origin', record['hold']['detail'])
        self.assertEqual(workflows_dispatched(github), [CHAIN_ORDER[0]])

    def test_a_release_or_a_digest_of_another_cycle_is_still_refused_after_an_advance(self):
        head = HEADS[0]
        github = FakeGitHub()
        github.history = [(SHA, []), (head, ['docs/a.md'])]
        advance_after(github, CHAIN_ORDER[0], head)
        github.evidence_edit = lambda files: files['alpha.json'].update(read_back_digest='sha256:' + '0' * 64,
                                                                         read_back_matches=False)
        github, _, record, _ = run_cycle(github)
        self.assertEqual((record['hold']['code'], record['hold']['stage']), ('EVIDENCE_NOT_READ_BACK', 'build'))
        self.assertEqual(workflows_dispatched(github), [CHAIN_ORDER[0]])

    def test_the_authorizer_answers_yes_only_for_the_proven_head_and_the_build_origin(self):
        state = {'shas': (HEADS[0], SHA)}
        authorize = runner.make_authorizer(context(), lambda: state['shas'])

        def dispatch(**over):
            return dict({'key': 'k' * 64, 'repository': R, 'workflow': 'sign-dev.yml', 'destination': 'DEV',
                         'source_sha': SHA, 'workflow_sha': HEADS[0]}, **over)
        self.assertEqual(authorize(dispatch()), {'authorized': True, 'key': 'k' * 64})
        for field, value in (('workflow_sha', SHA), ('workflow_sha', OTHER_SHA), ('source_sha', HEADS[0]),
                             ('source_sha', OTHER_SHA)):
            with self.subTest(field=field, value=value[:4]):
                self.assertIsNone(authorize(dispatch(**{field: value})))
        state['shas'] = (HEADS[1], SHA)  # the cycle accepted the next head: the old one is no longer authorized
        self.assertIsNone(authorize(dispatch()))
        self.assertEqual(authorize(dispatch(workflow_sha=HEADS[1]))['authorized'], True)
        self.assertEqual(runner.Cycle.shas(types.SimpleNamespace(current=HEADS[1], build_sha=None)), (HEADS[1], HEADS[1]))
        self.assertEqual(runner.Cycle.shas(types.SimpleNamespace(current=HEADS[1], build_sha=SHA)), (HEADS[1], SHA))

    def test_the_command_follows_a_proven_advance_and_stops_on_a_consumed_one(self):
        head = HEADS[0]
        for paths, status, outcome in ((['docs/a.md'], 0, 'COMPLETE'), (['pipeline/scripts/cycle_runner.py'], 3, 'HOLD')):
            with self.subTest(paths=paths):
                github = FakeGitHub(head=head)
                github.history = [(SHA, []), (head, paths)]
                window = runner.cycle_window(RUN_ID)
                github.expected = (window, bash_config_sha256(window))
                code, out, err, record, summary = CommandTests.invoke(None, github)
                self.assertEqual((code, record['outcome']), (status, outcome), err)
                if status:
                    self.assertIn('DEVELOP_MOVED_CONSUMED', err + json.dumps(record))
                    self.assertEqual(github.dispatches, [])
                else:
                    self.assertEqual(record['continuity']['advances'][0]['head'], head)
                    self.assertIn('develop advanced', out)


# ---- resume (cut 3b) ---------------------------------------------------------------------------------
# The records of the two real cycles of the first proofs (compact: only the fields of the record the resume reads;
# ``not_verified`` is left out). Both are of cut 1 and 2: no ``continuity``, no ``sha`` in the stages.
REAL_HOLD = json.loads(r'''{"cycle":{"attempt":"1","config_sha256":"1e647118d9e7779ce123390324ff37812f0c657b491280922430f35ab851e2b6","op_id":"op-cycle-r45206840659-a1","run_id":"45206840659","source_sha":"f2b1fba91526f17b2aede6863bb7a6c29f1d7d03","units":["python3-13"],"window":"dev-v2-cycle-r45206840659"},"hold":{"code":"AMBIGUOUS","detail":"the run of the response is not the one that was asked for: display_title is not the expected one","stage":"build","units":["python3-13"]},"outcome":"HOLD","record":"cycle-record","repository":"alric-corp/alric-containers-image-base-v2","schema_version":1,"stages":[{"attempt":null,"conclusion":null,"dispatch_outcome":"AMBIGUOUS","run_id":null,"stage":"build","step_sha256":"82287c04e31010c2b30662b949ac0b59dad0e0681c7e406c29e0c4d11af5a43d","units":["python3-13"],"url":null,"workflow":"build-scan-publish-dev.yml"}]}''')
REAL_DONE = json.loads(r'''{"cycle":{"attempt":"1","config_sha256":"21b78b23183cbf9dc4a934fd7865080bd2c9ec8650d6b18293c0b3c82e98983f","op_id":"op-cycle-r45218662124-a1","run_id":"45218662124","source_sha":"5a5a75e67564acc274eb12622452f82e916aad3d","units":["python3-13"],"window":"dev-v2-cycle-r45218662124"},"hold":null,"outcome":"COMPLETE","record":"cycle-record","repository":"alric-corp/alric-containers-image-base-v2","schema_version":1,"stages":[{"attempt":1,"conclusion":"success","dispatch_outcome":"DISPATCHED","run_id":45218732526,"stage":"build","step_sha256":"4f439abbd0a1e6ad155b442ee765d2194ce7ef8b15a9435e909eb1f07672f438","units":["python3-13"],"url":"https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/45218732526","workflow":"build-scan-publish-dev.yml"},{"attempt":1,"conclusion":"success","dispatch_outcome":"DISPATCHED","run_id":45219187420,"stage":"sign","step_sha256":"653c49644baf8109f197c637de313257d61fb3ee1dc6b25449c03e96e9c0b6cd","units":["python3-13"],"url":"https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/45219187420","workflow":"sign-dev.yml"},{"attempt":1,"conclusion":"success","dispatch_outcome":"DISPATCHED","run_id":45219536906,"stage":"register","step_sha256":"51a1eb2d723c3286c89291fd5e61c60f12a1e16d21d15c560625c7740dc31813","units":["python3-13"],"url":"https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/45219536906","workflow":"release-register-dev.yml"},{"attempt":1,"conclusion":"success","dispatch_outcome":"DISPATCHED","run_id":45219696716,"stage":"consumer_smoke","step_sha256":"ac990e0101d2548d3e87a85cc544a8df2e4f83e8aa352583879a3fdda830c5ff","units":["python3-13"],"url":"https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/45219696716","workflow":"consumer-smoke-dev.yml"},{"attempt":1,"conclusion":"success","dispatch_outcome":"DISPATCHED","run_id":45219950520,"stage":"approve","step_sha256":"5533de6e5ba4aa45c8620bbba5c2effbcffd30cd22800ca70e49d149c6a752e9","units":["python3-13"],"url":"https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/45219950520","workflow":"approve-policy-dev.yml"},{"attempt":1,"conclusion":"success","dispatch_outcome":"DISPATCHED","run_id":45220417813,"stage":"promote","step_sha256":"b50d8c01471f8471a6bf0bad1c42f0c13cd22b92f7ffdc08cc22e1431b53065f","units":["python3-13"],"url":"https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/45220417813","workflow":"promote-dev.yml"},{"attempt":1,"conclusion":"success","dispatch_outcome":"DISPATCHED","run_id":45220862278,"stage":"independent_read","step_sha256":"4a3c06edd6aba7815eb4c2c0f5b9e2c0f26b861ad84689b67356e8aa5eea950a","units":["python3-13"],"url":"https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/45220862278","workflow":"independent-read-dev.yml"}]}''')
# The runs the real service lists for them: (id, workflow, title, created_at). The cycle runs are (id, created, updated).
REAL_HOLD_RUN = (45206840659, '2026-11-23T15:35:01Z', '2026-11-23T15:35:28Z')
REAL_DONE_RUN = (45218662124, '2026-11-23T16:37:49Z', '2026-11-23T16:50:31Z')
REAL_BUILD_OF_THE_HOLD = (45206906317, 'build-scan-publish-dev.yml',
                          'build-scan-publish DEV python3-13 window dev-v2-cycle-r45206840659', '2026-11-23T15:35:21Z')
REAL_DONE_RUNS = (
    (45218732526, 'build-scan-publish-dev.yml', 'build-scan-publish DEV python3-13 window dev-v2-cycle-r45218662124', '2026-11-23T16:38:11Z'),
    (45219187420, 'sign-dev.yml', 'sign DEV python3-13 build 45218732526', '2026-11-23T16:40:39Z'),
    (45219536906, 'release-register-dev.yml', 'register DEV Release r45218732526-a1', '2026-11-23T16:42:34Z'),
    (45219696716, 'consumer-smoke-dev.yml', 'consumer smoke DEV python3-13 r45218732526-a1', '2026-11-23T16:43:26Z'),
    (45219950520, 'approve-policy-dev.yml', 'approve DEV Release r45218732526-a1 by policy', '2026-11-23T16:44:49Z'),
    (45220417813, 'promote-dev.yml', 'promote DEV r45218732526-a1 window dev-v2-cycle-r45218662124', '2026-11-23T16:47:15Z'),
    (45220862278, 'independent-read-dev.yml', 'independent DEV release r45218732526-a1', '2026-11-23T16:49:40Z'))
# The digests of the publish evidence of the two builds (read from the real artifacts).
REAL_DIGESTS = {
    45218732526: {'python3-13': 'sha256:5ecd45f7cf3722c36914e4cd82885aebbfa1cc94c475414b1e79770ee0760537',
                 'python3-13-dev': 'sha256:f22cf17efea57f287281631164da82810581a0bf6b75bbc54d0d6711ece18853'},
    45206906317: {'python3-13': 'sha256:c52585677ee82f3e33cd4aa47d13cdccc5bab7d9c044158d343c625cc26e39e9',
                 'python3-13-dev': 'sha256:d56714e223bdd0f4722ed919bbb0394d084f759dd1aac20f3328544692f1d605'}}


REAL_UNIT = 'python3-13'
EVIDENCE_PREFIX = 'publish-evidence-1'


# The first real cycle (run 45293993948, python3-13, develop d307ee53): the promotion (45295348186) concluded at 00:15:53Z, the
# runner logged its success at 00:15:58Z and held at the next stage at 00:16:00Z. No run was alive in the group of the
# destination (the only active run of the repository was the cycle itself, outside the group). What the record kept is this.
REAL_DESTINATION_UNKNOWN = {
    'hold': {'code': 'DESTINATION_UNKNOWN', 'detail': 'the group of the destination is not free', 'evidence': None,
             'expected_title': 'independent DEV release r45294038230-a1', 'observed_title': None,
             'stage': 'independent_read', 'units': ['python3-13']},
    'last_stage': {'attempt': None, 'conclusion': None, 'dispatch_outcome': 'DESTINATION_UNKNOWN', 'run_id': None,
                   'stage': 'independent_read', 'url': None, 'workflow': 'independent-read-dev.yml'},
    'proven_before': ('build', 'sign', 'register', 'consumer_smoke', 'approve', 'promote'),
    'seconds_between_the_promotion_and_the_hold': 7}


class MisreadListings:
    """The listings of active runs answer ``answer`` (a function of the query) ``times`` times, and only from the moment the
    cycle has proven the promotion (the runner has seen it conclude): the real case. ``arm(cycle)`` gives it the cycle."""

    def __init__(self, github, answer, times):
        self.github, self.answer, self.times, self.cycle = github, answer, times, None
        self._real = github.get
        github.get = self.get

    def arm(self, cycle):
        self.cycle = cycle

    @property
    def active(self):
        return self.cycle is not None and ('promote', ('alpha',)) in self.cycle.proven

    def get(self, path, query):
        if path == f'/repos/{R}/actions/runs' and 'status' in query and self.active and self.times > 0:
            self.times -= 1
            result = self.answer(query)
            if isinstance(result, Exception):
                raise result
            return result
        return self._real(path, query)


def untimed(listings):
    """The notes of the listings without the hour of each reading (the runner of these tests has the real clock)."""
    return [{key: value for key, value in note.items() if key != 'at'} for note in listings]


def inconsistent(query):
    """What the listing of active runs may answer in the middle of a change: a total with no row (read: not to its end)."""
    return 200, {'total_count': 1, 'workflow_runs': []}


class DestinationSettlesTests(unittest.TestCase):
    """The group of the destination that is not free right after a stage (#239 cut 3c-1b, item 4)."""

    def cycle(self, github, arm=None, **over):
        clock = Clock()
        with tempfile.TemporaryDirectory() as tmp:
            cycle = make_cycle(github, ('alpha',), tmp, clock=clock, **over)
            if arm is not None:
                arm(cycle)
            with contextlib.redirect_stdout(io.StringIO()) as out:
                record = cycle.run()
            written = json.loads((Path(tmp) / 'record/cycle-record.json').read_text(encoding='utf-8'))
        return github, cycle, record, written, clock, out.getvalue()

    def test_the_real_record_is_what_the_hold_still_is_with_its_evidence_and_the_old_one_is_a_valid_record(self):
        real = REAL_DESTINATION_UNKNOWN
        github = FakeGitHub()
        misses = MisreadListings(github, inconsistent, 10 ** 6)
        _, cycle, record, written, clock, _ = self.cycle(github, arm=misses.arm)
        hold = record['hold']
        self.assertEqual({key: hold[key] for key in ('code', 'detail', 'stage', 'observed_title')},
                         {key: real['hold'][key] for key in ('code', 'detail', 'stage', 'observed_title')})
        self.assertEqual(hold['units'], ['alpha'])
        self.assertTrue(hold['expected_title'].startswith('independent DEV release r'))
        self.assertEqual([entry['stage'] for entry in record['stages'] if entry['conclusion'] == 'success'],
                         list(real['proven_before']))
        last = record['stages'][-1]
        self.assertEqual({key: last[key] for key in real['last_stage']}, real['last_stage'])
        self.assertEqual(real['seconds_between_the_promotion_and_the_hold'], 7)
        self.assertEqual(written, record)
        self.assertEqual(runner.check_record(written)['hold']['code'], 'DESTINATION_UNKNOWN')   # a resume reads it as before
        old = copy.deepcopy(written)
        old['hold'] = real['hold']
        self.assertEqual(runner.check_record(old)['hold']['evidence'], None)                    # and the old record, without evidence

    def test_a_listing_that_was_not_read_to_its_end_right_after_the_promotion_is_read_again_and_the_cycle_goes_on(self):
        github = FakeGitHub()
        misses = MisreadListings(github, inconsistent, 1)           # the first listing only
        _, cycle, record, written, clock, out = self.cycle(github, arm=misses.arm)
        self.assertEqual(misses.times, 0)
        self.assertEqual(record['outcome'], 'COMPLETE', record['hold'])
        self.assertEqual(workflows_dispatched(github), list(CHAIN_ORDER))      # the independent read was dispatched, once
        self.assertEqual(len(github.dispatches), 7)
        waited = record['destination_waits']
        self.assertEqual(len(waited), 1)
        self.assertEqual((waited[0]['stage'], waited[0]['waits'], waited[0]['wait_seconds']), ('independent_read', 1, 10))
        self.assertEqual(untimed(waited[0]['readings'][0]['listings']), [
            {'status': 'in_progress', 'page': 1, 'http': 200, 'total_count': 1, 'rows': 0, 'without_path': 0}])
        self.assertEqual({key: value for key, value in waited[0]['readings'][0].items() if key != 'listings'},
                         {'outcome': 'DESTINATION_UNKNOWN', 'active_runs': []})
        self.assertIn('reading it again in 10 s (1 of 3)', out)
        self.assertEqual(written, record)

    def test_a_listing_that_cannot_be_read_is_read_again_whatever_the_reason_and_the_reason_is_kept(self):
        cases = (('a failed answer', lambda query: (502, {'message': 'Bad Gateway'}), {'status': 'in_progress', 'page': 1, 'http': 502,
                                                                                          'total_count': None, 'rows': None,
                                                                                          'without_path': None}),
                 ('a timeout', lambda query: TimeoutError('slow'), {'status': 'in_progress', 'page': 1, 'error': 'TimeoutError'}),
                 ('a run that does not say its workflow', lambda query: (200, {'total_count': 1, 'workflow_runs': [{'id': 7}]}),
                  {'status': 'in_progress', 'page': 1, 'http': 200, 'total_count': 1, 'rows': 1, 'without_path': 1}))
        for label, answer, listing in cases:
            with self.subTest(label=label):
                github = FakeGitHub()
                misses = MisreadListings(github, answer, 1)
                _, _, record, _, _, _ = self.cycle(github, arm=misses.arm)
                self.assertEqual(record['outcome'], 'COMPLETE', record['hold'])
                self.assertEqual(untimed(record['destination_waits'][0]['readings'][0]['listings']), [listing])
                self.assertEqual(len(github.dispatches), 7)

    def test_a_group_that_stays_unreadable_holds_after_three_waits_without_a_dispatch_and_says_what_each_listing_answered(self):
        github = FakeGitHub()
        misses = MisreadListings(github, inconsistent, 10 ** 6)
        _, _, record, written, clock, _ = self.cycle(github, arm=misses.arm)
        self.assertEqual((record['outcome'], record['hold']['code'], record['hold']['stage']),
                         ('HOLD', 'DESTINATION_UNKNOWN', 'independent_read'))
        self.assertEqual(len(github.dispatches), 6)                              # the independent read was never sent
        destination = record['hold']['evidence']['destination']
        self.assertEqual((destination['waits'], destination['wait_seconds'], len(destination['readings'])), (3, 10, 4))
        for reading in destination['readings']:
            self.assertEqual(reading['outcome'], 'DESTINATION_UNKNOWN')
            self.assertEqual(untimed(reading['listings']), [{'status': 'in_progress', 'page': 1, 'http': 200, 'total_count': 1,
                                                             'rows': 0, 'without_path': 0}])
        self.assertEqual(record['stages'][-1]['dispatch_outcome'], 'DESTINATION_UNKNOWN')
        self.assertNotIn('destination_waits', record)
        self.assertEqual(written, record)

    def test_the_waits_are_few_short_and_inside_the_budget_of_the_cycle(self):
        self.assertEqual((runner.DESTINATION_WAITS, runner.DESTINATION_WAIT_SECONDS), (3, 10))
        self.assertEqual(runner.DESTINATION_NOT_FREE, ('DESTINATION_UNKNOWN', 'DESTINATION_BUSY'))
        self.assertLessEqual(runner.DESTINATION_WAITS * runner.DESTINATION_WAIT_SECONDS, 60)
        github = FakeGitHub()
        misses = MisreadListings(github, inconsistent, 10 ** 6)
        clock = Clock()
        slept = []
        with tempfile.TemporaryDirectory() as tmp:
            cycle = make_cycle(github, ('alpha',), tmp, clock=clock)
            misses.arm(cycle)
            real = cycle.sleep
            cycle.sleep = lambda seconds: (slept.append(seconds), real(seconds))[1]
            with contextlib.redirect_stdout(io.StringIO()):
                cycle.run()
        self.assertEqual([seconds for seconds in slept if seconds == runner.DESTINATION_WAIT_SECONDS][-3:], [10, 10, 10])

    def test_no_wait_when_the_budget_of_the_cycle_cannot_hold_it(self):
        github = FakeGitHub()
        misses = MisreadListings(github, inconsistent, 10 ** 6)
        clock = Clock()
        with tempfile.TemporaryDirectory() as tmp:
            cycle = make_cycle(github, ('alpha',), tmp, clock=clock)
            misses.arm(cycle)
            real = github.get

            def get(path, query):
                if path == f'/repos/{R}/actions/runs' and misses.active and not getattr(cycle, 'squeezed', False):
                    cycle.squeezed = True
                    cycle.deadline = clock.moment + runner.DESTINATION_WAIT_SECONDS - 1   # one wait does not fit
                return real(path, query)
            github.get = get
            with contextlib.redirect_stdout(io.StringIO()):
                record = cycle.run()
        evidence = record['hold']['evidence']['destination']
        self.assertEqual((record['hold']['code'], evidence['waits'], len(evidence['readings'])), ('DESTINATION_UNKNOWN', 0, 1))
        self.assertEqual(len(github.dispatches), 6)

    def test_a_run_that_is_alive_in_the_group_is_never_dispatched_over_it_holds_busy_after_the_waits(self):
        github = FakeGitHub()
        github.runs[1] = {'id': 1, 'run_attempt': 1, 'path': '.github/workflows/promote-dev.yml', 'event': 'workflow_dispatch',
                          'status': 'in_progress', 'conclusion': None, 'head_branch': 'develop', 'head_sha': SHA,
                          'created_at': now_text(), 'run_started_at': now_text(), 'display_title': 'promote DEV other',
                          'workflow': 'promote-dev.yml', 'inputs': {}, 'left': 10 ** 6}
        github.tick = lambda run: None
        _, _, record, _, clock, _ = self.cycle(github)
        self.assertEqual((record['outcome'], record['hold']['code'], github.dispatches), ('HOLD', 'DESTINATION_BUSY', []))
        destination = record['hold']['evidence']['destination']
        self.assertEqual((destination['waits'], len(destination['readings'])), (3, 4))
        self.assertEqual({tuple(reading['active_runs']) for reading in destination['readings']}, {(1,)})
        self.assertNotIn('destination_waits', record)

    def test_a_run_that_ends_during_the_wait_frees_the_group_and_only_then_is_the_dispatch_sent(self):
        github = FakeGitHub()
        github.runs[1] = {'id': 1, 'run_attempt': 1, 'path': '.github/workflows/promote-dev.yml', 'event': 'workflow_dispatch',
                          'status': 'in_progress', 'conclusion': None, 'head_branch': 'develop', 'head_sha': SHA,
                          'created_at': now_text(), 'run_started_at': now_text(), 'display_title': 'promote DEV other',
                          'workflow': 'promote-dev.yml', 'inputs': {}, 'left': 10 ** 6}
        tick = github.tick
        github.tick = lambda run: None if run['id'] == 1 else tick(run)
        seen, real = [], github.on_dispatch
        github.on_dispatch = lambda fake: seen.append(sorted(run['id'] for run in fake.runs.values()
                                                             if run['status'] != 'completed' and run['id'] == 1))
        listings = {'count': 0}
        original = github.get

        def get(path, query):
            if path == f'/repos/{R}/actions/runs' and query.get('status') == 'in_progress':
                listings['count'] += 1
                if listings['count'] == 3:           # the other run ends after the second reading of the group
                    github.runs[1].update(status='completed', conclusion='success')
            return original(path, query)
        github.get = get
        _, _, record, _, _, _ = self.cycle(github)
        self.assertEqual(record['outcome'], 'COMPLETE', record['hold'])
        self.assertEqual(seen[0], [])                # at the first dispatch the other run was no longer alive
        waited = record['destination_waits']
        self.assertEqual((waited[0]['stage'], waited[0]['waits']), ('build', 2))
        self.assertEqual({tuple(reading['active_runs']) for reading in waited[0]['readings']}, {(1,)})

    def test_a_busy_group_that_turns_unreadable_is_still_a_hold_never_a_dispatch(self):
        github = FakeGitHub()
        github.runs[1] = {'id': 1, 'run_attempt': 1, 'path': '.github/workflows/promote-dev.yml', 'event': 'workflow_dispatch',
                          'status': 'in_progress', 'conclusion': None, 'head_branch': 'develop', 'head_sha': SHA,
                          'created_at': now_text(), 'run_started_at': now_text(), 'display_title': 'promote DEV other',
                          'workflow': 'promote-dev.yml', 'inputs': {}, 'left': 10 ** 6}
        github.tick = lambda run: None
        original, calls = github.get, {'n': 0}

        def get(path, query):
            if path == f'/repos/{R}/actions/runs' and query.get('status') == 'in_progress':
                calls['n'] += 1
                if calls['n'] % 2 == 0:
                    return inconsistent(query)
            return original(path, query)
        github.get = get
        _, _, record, _, _, _ = self.cycle(github)
        self.assertEqual((record['outcome'], github.dispatches), ('HOLD', []))
        self.assertIn(record['hold']['code'], runner.DESTINATION_NOT_FREE)

    def test_only_a_destination_that_is_not_free_is_waited_for_any_other_outcome_holds_at_once(self):
        github = FakeGitHub()
        github.answer = {'status': 422, 'body': {'message': 'Unexpected inputs'}, 'error': None, 'api_version': adapter.API_VERSION}
        _, _, record, _, clock, _ = self.cycle(github)
        self.assertEqual((record['hold']['code'], len(github.dispatches), record['hold']['evidence']), ('REJECTED', 1, None))
        self.assertNotIn('destination_waits', record)
        self.assertTrue(set(runner.DESTINATION_NOT_FREE) <= set(runner.NOT_SENT))   # the waited outcomes are ones that sent nothing

    def test_what_was_read_while_the_group_was_not_free_stays_in_the_record_of_a_later_hold(self):
        github = FakeGitHub()
        github.answer = {'status': 422, 'body': {'message': 'Unexpected inputs'}, 'error': None, 'api_version': adapter.API_VERSION}
        _, _, record, _, _, _ = self.cycle(github)
        self.assertEqual(record['hold']['evidence'], None)          # nothing was waited for before the first stage
        github = FakeGitHub()
        misses = MisreadListings(github, inconsistent, 1)
        real = github.dispatch

        def reject_the_independent_read(request):
            if request['path'].split('/')[-2] == 'independent-read-dev.yml':
                github.dispatches.append(request)
                return {'status': 422, 'body': {'message': 'Unexpected inputs'}, 'error': None, 'api_version': adapter.API_VERSION}
            return real(request)
        github.dispatch = reject_the_independent_read
        _, _, record, _, _, _ = self.cycle(github, arm=misses.arm)
        self.assertEqual(record['hold']['code'], 'REJECTED')
        destination = record['hold']['evidence']['destination']
        self.assertEqual((destination['waits'], destination['readings'][0]['outcome']), (1, 'DESTINATION_UNKNOWN'))

    # -- cut 3c-1c, item 4c: when each listing was read, and the rate limit of its answer
    def test_every_listing_of_the_evidence_says_when_it_was_read_in_utc(self):
        github = FakeGitHub()
        misses = MisreadListings(github, inconsistent, 10 ** 6)
        _, _, record, _, _, _ = self.cycle(github, arm=misses.arm)
        listings = [note for reading in record['hold']['evidence']['destination']['readings'] for note in reading['listings']]
        self.assertEqual(len(listings), 4)
        for note in listings:
            self.assertRegex(note['at'], r'^20[0-9]{2}-[01][0-9]-[0-3][0-9]T[0-2][0-9]:[0-5][0-9]:[0-5][0-9]Z$')
        self.assertEqual([note['at'] for note in listings], sorted(note['at'] for note in listings))     # in the order they were read

    def test_the_notes_carry_the_hour_from_the_clock_given_and_the_rate_numbers_only_when_the_reader_has_them(self):
        github = FakeGitHub()
        notes = runner.ListingNotes(github, R, clock=lambda: 1_700_000_000)
        notes.get(f'/repos/{R}/actions/runs', {'status': 'queued', 'per_page': 100, 'page': 1})
        self.assertEqual(notes.take(), [{'status': 'queued', 'page': 1, 'http': 200, 'total_count': 0, 'rows': 0, 'without_path': 0,
                                         'at': '2023-11-14T22:13:20Z'}])
        github.last_rate = {'remaining': 4999, 'reset': 1_700_003_600}
        notes.get(f'/repos/{R}/actions/runs', {'status': 'queued', 'per_page': 100, 'page': 1})
        self.assertEqual(notes.take()[0]['rate'], {'remaining': 4999, 'reset': 1_700_003_600})
        github.get = lambda path, query: (_ for _ in ()).throw(TimeoutError('slow'))
        github.last_rate = None
        with self.assertRaises(TimeoutError):
            notes.get(f'/repos/{R}/actions/runs', {'status': 'queued', 'page': 2})
        self.assertEqual(notes.take(), [{'status': 'queued', 'page': 2, 'error': 'TimeoutError', 'at': '2023-11-14T22:13:20Z'}])

    def test_the_real_reader_keeps_the_two_rate_limit_numbers_of_each_answer_and_nothing_else_of_the_headers(self):
        class Response:
            def __init__(self, headers):
                self.status, self.headers = 200, headers

            def read(self, limit=None):
                return b'{"total_count": 0, "workflow_runs": []}'

            def __enter__(self):
                return self

            def __exit__(self, *arguments):
                return False
        answers = [Response({'X-GitHub-Api-Version-Selected': adapter.API_VERSION, 'X-RateLimit-Remaining': '4321',
                             'X-RateLimit-Reset': '1700003600', 'X-RateLimit-Limit': '5000', 'Set-Cookie': 'secret=1'}),
                   Response({'X-GitHub-Api-Version-Selected': adapter.API_VERSION}),
                   Response({'X-GitHub-Api-Version-Selected': adapter.API_VERSION, 'X-RateLimit-Remaining': 'many',
                             'X-RateLimit-Reset': '-1'})]
        sent = []

        def opener(request, timeout=None):
            sent.append((request.get_method(), request.full_url, timeout))
            return answers[len(sent) - 1]
        reader = runner.RateReader(opener=opener, credential=lambda: 'token')
        self.assertIsNone(reader.last_rate)
        self.assertEqual(reader.get(f'/repos/{R}/actions/runs', {'status': 'queued'}), (200, {'total_count': 0, 'workflow_runs': []}))
        self.assertEqual(reader.last_rate, {'remaining': 4321, 'reset': 1700003600})        # numbers only: no cookie, no limit text
        reader.get(f'/repos/{R}/actions/runs', {})
        self.assertIsNone(reader.last_rate)                                                  # an answer without the headers
        reader.get(f'/repos/{R}/actions/runs', {})
        self.assertIsNone(reader.last_rate)                                                  # headers that are not numbers
        answers.append(Response({'X-GitHub-Api-Version-Selected': adapter.API_VERSION, 'X-RateLimit-Remaining': '7',
                                 'X-RateLimit-Reset': '1700003601'}))
        reader.get(f'/repos/{R}/actions/runs', {})
        self.assertEqual(reader.last_rate, {'remaining': 7, 'reset': 1700003601})
        failing = runner.RateReader(opener=lambda request, timeout=None: (_ for _ in ()).throw(TimeoutError('slow')),
                                    credential=lambda: 'token')
        failing._rate_opener.last = {'remaining': 1, 'reset': 2}                              # what the earlier answer left
        with self.assertRaises(TimeoutError):
            failing.get(f'/repos/{R}/actions/runs', {})
        self.assertIsNone(failing.last_rate)                                                 # no answer: no numbers of an older one
        self.assertEqual({method for method, _, _ in sent}, {'GET'})                         # it reads, and only reads
        self.assertEqual({timeout for _, _, timeout in sent}, {adapter.CLIENT_TIMEOUT})

    def test_the_real_reader_keeps_the_rate_numbers_of_an_http_error_too_and_raises_as_before(self):
        from email.message import Message
        from unittest.mock import patch
        from urllib.error import HTTPError
        headers = Message()
        headers['X-RateLimit-Remaining'] = '0'
        headers['X-RateLimit-Reset'] = '1700003600'

        def opener(request, timeout=None):
            raise HTTPError(request.full_url, 403, 'rate limited', headers, io.BytesIO(b'{"message": "rate limit"}'))
        reader = runner.RateReader(opener=opener, credential=lambda: 'token')
        destination = runner.read_active_destination(reader, R, [runner.CYCLE_WORKFLOW_PATH])
        self.assertEqual(destination['state'], 'UNKNOWN')
        self.assertEqual(destination['readings'][0]['listings'], [{'status': 'in_progress', 'page': 1, 'http': 403,
            'error': 'ClientError', 'rate': {'remaining': 0, 'reset': 1700003600}}])
        self.assertEqual(len(reader.calls), 1)  # an HTTP error without a selected API version still refuses the scan
        with patch.object(reader, '_credential', side_effect=adapter.ClientError('private credential error')):
            destination = runner.read_active_destination(reader, R, [runner.CYCLE_WORKFLOW_PATH])
        self.assertEqual(destination['readings'][0]['listings'], [{'status': 'in_progress', 'page': 1, 'error': 'ClientError'}])
        self.assertEqual(len(reader.calls), 1)  # this failure preceded the request and has no HTTP status or old rate

    def test_the_real_reader_is_the_adapter_reader_and_the_cycle_uses_it_by_default(self):
        self.assertTrue(issubclass(runner.RateReader, adapter.HttpReader))
        self.assertEqual({name for name in vars(runner.RateReader) if not name.startswith('_')}, {'get', 'last_rate'})
        source = (ROOT / 'pipeline/scripts/cycle_runner.py').read_text(encoding='utf-8')
        self.assertIn('reader=reader if reader is not None else RateReader()', source)
        self.assertNotIn('adapter.HttpReader()', source)

    def test_the_notes_of_the_listings_read_only_and_change_no_answer(self):
        github = FakeGitHub()
        notes = runner.ListingNotes(github, R)
        self.assertEqual([name for name in dir(notes) if not name.startswith('_') and callable(getattr(notes, name))], ['get', 'take'])
        branch = notes.get(f'/repos/{R}/branches/develop', {})
        self.assertEqual(branch, github.get(f'/repos/{R}/branches/develop', {}))
        self.assertEqual(notes.take(), [])                                        # only the listings of active runs are noted
        listing = notes.get(f'/repos/{R}/actions/runs', {'status': 'queued', 'per_page': 100, 'page': 1})
        self.assertEqual(listing[0], 200)
        self.assertEqual(notes.take(), [{'status': 'queued', 'page': 1, 'http': 200, 'total_count': 0, 'rows': 0, 'without_path': 0}])
        self.assertEqual(notes.take(), [])
        for _ in range(40):
            notes.get(f'/repos/{R}/actions/runs', {'status': 'queued', 'per_page': 100, 'page': 1})
        self.assertEqual(len(notes.take()), runner.ListingNotes.LIMIT)
        github.get = lambda path, query: (_ for _ in ()).throw(OSError('down'))
        with self.assertRaises(OSError):
            notes.get(f'/repos/{R}/actions/runs', {'status': 'queued', 'page': 2})
        self.assertEqual(notes.take(), [{'status': 'queued', 'page': 2, 'error': 'OSError'}])


def time_text(offset=0):
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(time.time() + offset))


def record_zip(record, member='cycle-record.json'):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w') as archive:
        archive.writestr(member, adapter.canonical(record) + '\n')
    return buffer.getvalue()


def add_artifact(github, run_id, sha, name, data, expired=False, digest=None):
    identifier = max(github.zips, default=14_800_000_000) + 1
    github.zips[identifier] = data
    github.artifacts[identifier] = {
        'id': identifier, 'name': name, 'expired': expired, 'size_in_bytes': len(data),
        'digest': digest or 'sha256:' + hashlib.sha256(data).hexdigest(), 'workflow_run': {'id': run_id, 'head_sha': sha}}
    return identifier


def add_run(github, run_id, workflow, title, sha, created, conclusion='success', status='completed', updated=None,
            inputs=None, attempt=1, branch='develop', event='workflow_dispatch'):
    github.runs[run_id] = {
        'id': run_id, 'run_attempt': attempt, 'path': WORKFLOW_PATH.format(workflow), 'event': event, 'status': status,
        'conclusion': conclusion if status == 'completed' else None, 'head_branch': branch, 'head_sha': sha,
        'created_at': created, 'run_started_at': created, 'display_title': title, 'workflow': workflow,
        'inputs': inputs or {}, 'left': 0 if status == 'completed' else 10 ** 6}
    if updated:
        github.runs[run_id]['updated_at'] = updated
    return github.runs[run_id]


def add_cycle_run(github, record, run_id=RUN_ID, attempt='1', conclusion=None, created=None, updated=None,
                  resume=None, data=None, with_record=True, **over):
    """The run of the earlier cycle and its record artifact, as the service lists them."""
    sha = record['cycle'].get('runner_sha') or record['cycle']['source_sha']
    title = f"cycle DEV {' '.join(record['cycle']['units'])} at {sha}" + (f' resume {resume}' if resume else '')
    conclusion = conclusion or ('success' if record['outcome'] == 'COMPLETE' else 'failure')
    add_run(github, int(run_id), 'cycle-dev.yml', title, sha, created or time_text(-600), conclusion,
            updated=updated or time_text(), **over)
    if with_record:
        add_artifact(github, int(run_id), sha, f'cycle-dev-record-r{run_id}-a{attempt}',
                     data if data is not None else record_zip(record))


def evidence_zip(digests):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w') as archive:
        for member, digest in digests.items():
            archive.writestr(member + '.json', json.dumps({
                'repository': 'image-base-' + member, 'expected_index_digest': digest, 'published_digest': digest,
                'read_back_digest': digest, 'read_back_matches': True}))
    return buffer.getvalue()


def reject_at(github, nth, status=422, body=None):
    """The nth dispatch of the simulated service answers ``status`` and starts nothing; returns the undo."""
    real = github.dispatch

    def dispatch(request):
        if len(github.dispatches) + 1 != nth:
            return real(request)
        github.dispatches.append(copy.deepcopy(request))
        return {'status': status, 'body': body, 'error': None, 'api_version': adapter.API_VERSION}
    github.dispatch = dispatch
    return lambda: setattr(github, 'dispatch', real)


def make_resume(github, names, tmp, target, run_id, sha=SHA, attempt='1', ticker=None, cls=None, **over):
    """The cycle of a resume: window and configuration come from the record, never from the run."""
    clock = ticker or Clock()
    values, _ = runner.read_variables(VARIABLES)
    holder = []
    settings = dict(
        sha=sha, window=None, config=None, op_id=runner.cycle_op_id(run_id, attempt), units=runner.resolve_units(ask, ' '.join(names)),
        workflows=WORKFLOWS, reader=github, transport=github, fetcher=github,
        journal=adapter.FileJournal(Path(tmp) / 'journal'), run_id=run_id, attempt=attempt,
        sleep=clock.sleep, monotonic=clock.monotonic, poll_seconds=30, out=Path(tmp) / 'record', resume=target,
        config_of=lambda window: runner.config_sha256(PROMOTE_TEXT, window, values))
    settings.update(over)
    if 'authorize' not in settings:
        settings['authorize'] = runner.make_authorizer(context(attempt, run_id, sha), lambda: holder[0].shas())
    (Path(tmp) / 'journal').mkdir(exist_ok=True)
    (Path(tmp) / 'record').mkdir(exist_ok=True)
    cycle = (cls or runner.Cycle)(**settings)
    holder.append(cycle)
    return cycle


class ResumeCase(unittest.TestCase):
    """Helpers: a first cycle that stops, the run and the record it left, and the resume."""
    RESUME_RUN = '45200009999'

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self._count = 0

    def dir(self):
        self._count += 1
        path = Path(self._tmp.name) / str(self._count)
        path.mkdir()
        return path

    def first(self, names=('alpha',), github=None, prepare=None, register=True, **over):
        """A cycle that stops where ``prepare`` makes it stop; its run is listed unless ``register`` is False."""
        github = github or FakeGitHub()
        undo = prepare(github) if prepare else None
        with contextlib.redirect_stdout(io.StringIO()):
            record = make_cycle(github, names, self.dir(), **over).run()
        if undo:
            undo()
        if register:
            add_cycle_run(github, record)
        return github, record

    def resume(self, github, names=('alpha',), target=RUN_ID, run_id=None, sha=SHA, prepare=None, **over):
        """(record, workflows dispatched by the resume, cycle)."""
        before = len(github.dispatches)
        undo = prepare(github) if prepare else None
        cycle = make_resume(github, names, self.dir(), target, run_id or self.RESUME_RUN, sha, **over)
        with contextlib.redirect_stdout(io.StringIO()):
            record = cycle.run()
        if undo:
            undo()
        return record, workflows_dispatched(github)[before:], cycle

    def stages(self, record):
        return [(entry['stage'], entry.get('origin')) for entry in record['stages']]

    def code(self, record):
        return record['hold']['code'] if record['hold'] else None

    def truncate(self, github, record, keep, last_conclusion='success'):
        """The record of a cycle that stopped after ``keep`` stages; the runs of the other stages stay where they are."""
        shortened = copy.deepcopy(record)
        shortened['stages'] = shortened['stages'][:keep]
        shortened['outcome'], shortened['hold'] = 'HOLD', {'code': 'CYCLE_DEADLINE', 'stage': None}
        if keep and last_conclusion is None:
            shortened['stages'][-1]['conclusion'] = None
        return shortened

    def relist(self, github, record, **over):
        for item in list(github.artifacts.values()):
            if item['name'].startswith('cycle-dev-record-r' + RUN_ID):
                del github.artifacts[item['id']]
        add_cycle_run(github, record, **over)


class ResumeRecordTests(unittest.TestCase):
    """The record of an earlier cycle is read as it is written: whole, of a known shape, or a HOLD."""

    def test_the_two_real_records_are_read(self):
        for real, entries in ((REAL_HOLD, 1), (REAL_DONE, 7)):
            facts = runner.check_record(copy.deepcopy(real))
            self.assertEqual((len(facts['entries']), facts['advances'], facts['build_sha'], facts['links']), (entries, [], None, []))
            self.assertEqual(facts['cycle']['units'], [REAL_UNIT])

    def test_the_record_must_have_every_field_of_its_shape(self):
        def broken(change):
            record = copy.deepcopy(REAL_DONE)
            change(record)
            with self.assertRaises(runner.Hold) as raised:
                runner.check_record(record)
            return raised.exception.code
        cases = {
            'record': lambda r: r.update(record='other'), 'schema': lambda r: r.update(schema_version=2),
            'repository': lambda r: r.update(repository='someone/else'), 'outcome': lambda r: r.update(outcome='DONE'),
            'cycle missing': lambda r: r.pop('cycle'), 'window': lambda r: r['cycle'].update(window='X'),
            'source sha': lambda r: r['cycle'].update(source_sha='abc'), 'config': lambda r: r['cycle'].update(config_sha256='1' * 63),
            'run id': lambda r: r['cycle'].update(run_id=45218662124), 'op id': lambda r: r['cycle'].update(op_id='op'),
            'units': lambda r: r['cycle'].update(units=[]), 'unit shape': lambda r: r['cycle'].update(units=['A b']),
            'stages': lambda r: r.update(stages={}), 'stage name': lambda r: r['stages'][0].update(stage='other'),
            'stage workflow': lambda r: r['stages'][1].update(workflow='build-scan-publish-dev.yml'),
            'stage key': lambda r: r['stages'][1].update(step_sha256='1'),
            'run id as bool': lambda r: r['stages'][1].update(run_id=True),
            'run id as text': lambda r: r['stages'][1].update(run_id='45219187420'),
            'attempt as bool': lambda r: r['stages'][1].update(attempt=True),
            'chain attempt as bool': lambda r: r.update(resumed_from={'input': '1', 'chain': [{'run_id': 1, 'attempt': True}]}),
            'url of another run': lambda r: r['stages'][1].update(url=r['stages'][2]['url']),
            'attempt without a run': lambda r: r['stages'][0].update(run_id=None),
            'conclusion type': lambda r: r['stages'][1].update(conclusion=1),
            'sha': lambda r: r['stages'][1].update(sha='abc'), 'origin': lambda r: r['stages'][1].update(origin='MINE'),
            'continuity initial': lambda r: r.update(continuity={'initial_sha': OTHER_SHA, 'build_sha': None, 'advances': []}),
            'continuity advances': lambda r: r.update(continuity={'initial_sha': r['cycle']['source_sha'], 'build_sha': None, 'advances': {}}),
            'advance chain': lambda r: r.update(continuity={'initial_sha': r['cycle']['source_sha'], 'build_sha': None,
                                                           'advances': [{'previous': OTHER_SHA, 'head': HEADS[0]}]}),
            'hold shape': lambda r: r.update(hold='x'),
            'resumed_from shape': lambda r: r.update(resumed_from={'input': 'x', 'chain': []}),
            'resumed_from chain': lambda r: r.update(resumed_from={'input': '1', 'chain': [{'run_id': 0, 'attempt': 1}]}),
        }
        for case, change in cases.items():
            with self.subTest(case=case):
                self.assertEqual(broken(change), 'RESUME_RECORD_INVALID')

    def test_the_chain_of_cycle_runs_keeps_only_the_fields_of_a_link(self):
        record = copy.deepcopy(REAL_DONE)
        record['resumed_from'] = {'input': '1', 'chain': [
            {'run_id': 1, 'attempt': 1, 'op_id': 'op', 'token': 'x', 'hold': {'a': 1}, 'conclusion': True, 'outcome': 'HOLD'}]}
        self.assertEqual(runner.check_record(record)['links'], [{'run_id': 1, 'attempt': 1, 'op_id': 'op', 'outcome': 'HOLD'}])

    def test_the_artifact_is_hashed_to_its_listing_and_is_exactly_one_json_file(self):
        data = record_zip(REAL_DONE)
        listed = 'sha256:' + hashlib.sha256(data).hexdigest()
        self.assertEqual(runner.read_record(data, listed), REAL_DONE)

        def refused(blob, digest):
            with self.assertRaises(runner.Hold) as raised:
                runner.read_record(blob, digest)
            return raised.exception.code
        self.assertEqual(refused(data, None), 'RESUME_RECORD_UNREADABLE')
        self.assertEqual(refused(data, 'sha256:' + '1' * 64), 'RESUME_RECORD_UNREADABLE')
        self.assertEqual(refused(data, 'sha1:abc'), 'RESUME_RECORD_UNREADABLE')
        for blob in (b'not a zip', record_zip(REAL_DONE, 'other.json'), record_zip([1]), b''):
            self.assertEqual(refused(blob, 'sha256:' + hashlib.sha256(blob).hexdigest()), 'RESUME_RECORD_UNREADABLE')
        two = io.BytesIO()
        with zipfile.ZipFile(two, 'w') as archive:
            archive.writestr('cycle-record.json', '{}')
            archive.writestr('extra.json', '{}')
        self.assertEqual(refused(two.getvalue(), 'sha256:' + hashlib.sha256(two.getvalue()).hexdigest()), 'RESUME_RECORD_UNREADABLE')
        text = io.BytesIO()
        with zipfile.ZipFile(text, 'w') as archive:
            archive.writestr('cycle-record.json', b'\xff\xfe')
        self.assertEqual(refused(text.getvalue(), 'sha256:' + hashlib.sha256(text.getvalue()).hexdigest()), 'RESUME_RECORD_UNREADABLE')

    def test_the_planned_order_is_the_order_the_chain_dispatches_in(self):
        github = FakeGitHub()
        for names in (('alpha',), ('alpha', 'beta'), ('alpha', 'beta', 'gamma')):
            with tempfile.TemporaryDirectory() as tmp:
                cycle = make_cycle(FakeGitHub(), names, tmp)
                with contextlib.redirect_stdout(io.StringIO()):
                    record = cycle.run()
            self.assertEqual([(entry['stage'], entry['units']) for entry in record['stages']], runner.planned(names), names)
        self.assertEqual(runner.planned(['a', 'b']), [
            ('build', ['a', 'b']), ('sign', ['a']), ('sign', ['b']), ('register', ['a', 'b']), ('consumer_smoke', ['a']),
            ('consumer_smoke', ['b']), ('approve', ['a', 'b']), ('promote', ['a', 'b']), ('independent_read', ['a', 'b'])])


class ResumeFromTheLastProvenStageTests(ResumeCase):
    """A cycle that stopped goes on from the last stage the API proves, and dispatches nothing twice."""

    def test_a_hold_before_any_run_is_resumed_from_the_start_in_the_same_cycle(self):
        github, one = self.first(prepare=lambda g: reject_at(g, 1))
        self.assertEqual((self.code(one), one['stages'][0]['dispatch_outcome'], len(github.dispatches)), ('REJECTED', 'REJECTED', 1))
        record, sent, cycle = self.resume(github)
        self.assertEqual(record['outcome'], 'COMPLETE', record['hold'])
        self.assertEqual(sent, list(CHAIN_ORDER))
        self.assertEqual(record['cycle']['window'], one['cycle']['window'])
        self.assertEqual(record['cycle']['config_sha256'], one['cycle']['config_sha256'])
        self.assertEqual(record['cycle']['source_sha'], SHA)
        self.assertNotEqual(record['cycle']['op_id'], one['cycle']['op_id'])
        self.assertEqual(record['cycle']['op_id'], runner.cycle_op_id(self.RESUME_RUN, '1'))
        self.assertEqual(record['cycle']['run_id'], self.RESUME_RUN)
        origin = record['resumed_from']
        self.assertEqual((origin['run_id'], origin['attempt'], origin['input'], origin['outcome'], origin['hold']),
                         (int(RUN_ID), 1, RUN_ID, 'HOLD', 'REJECTED'))
        self.assertEqual(origin['summary'], {'inherited': 0, 'dispatched': 7})
        self.assertEqual([link['run_id'] for link in origin['chain']], [int(RUN_ID)])

    def test_after_the_build_and_the_signature_only_the_stages_with_no_run_are_dispatched(self):
        github, one = self.first(prepare=lambda g: reject_at(g, 3))
        self.assertEqual((self.code(one), [e['stage'] for e in one['stages']]), ('REJECTED', ['build', 'sign', 'register']))
        record, sent, cycle = self.resume(github)
        self.assertEqual(record['outcome'], 'COMPLETE', record['hold'])
        self.assertEqual(sent, list(CHAIN_ORDER[2:]))
        self.assertEqual(self.stages(record), [('build', 'INHERITED'), ('sign', 'INHERITED')] + [
            (stage, 'DISPATCHED') for stage in runner.STAGES[2:]])
        build, sign = record['stages'][:2]
        self.assertEqual((build['run_id'], sign['run_id']), (one['stages'][0]['run_id'], one['stages'][1]['run_id']))
        self.assertEqual(build['proof']['by'], 'RECORD')
        self.assertEqual((build['proof']['recorded_in'], build['proof']['step']), (int(RUN_ID), 'EQUAL'))
        self.assertEqual((build['step_sha256'], sign['step_sha256']), (one['stages'][0]['step_sha256'], one['stages'][1]['step_sha256']))
        self.assertEqual(record['resumed_from']['summary'], {'inherited': 2, 'dispatched': 5})
        # nothing was written twice: one run of each workflow of the chain (the third request of the first cycle was refused)
        runs = [run['workflow'] for run in github.runs.values() if run['workflow'] in CHAIN_ORDER]
        self.assertEqual(sorted(runs), sorted(CHAIN_ORDER))
        self.assertEqual(record['continuity']['build_sha'], SHA)

    def test_a_failed_stage_is_not_re_run_when_the_policy_names_no_cause_and_the_record_keeps_it(self):
        def prepare(github):
            github.fail[('release-register-dev.yml', None)] = 'failure'
        github, one = self.first(prepare=prepare)
        self.assertEqual((self.code(one), one['hold']['stage']), ('RUN_NOT_SUCCESS', 'register'))
        record, sent, _ = self.resume(github)
        self.assertEqual((record['outcome'], self.code(record), record['hold']['stage'], sent), ('HOLD', 'RETRY_NOT_AUTHORIZED', 'register', []))
        evidence = record['hold']['evidence']
        self.assertEqual((evidence['policy'], evidence['reason'], evidence['failure_class'], evidence['conclusion']),
                         ('HOLD', 'UNKNOWN_CAUSE', 'UNKNOWN', 'failure'))
        self.assertEqual(self.stages(record), [('build', 'INHERITED'), ('sign', 'INHERITED'), ('register', 'CARRIED')])
        self.assertEqual((record['stages'][-1]['run_id'], record['stages'][-1]['conclusion']),
                         (one['stages'][-1]['run_id'], 'failure'))

    def test_the_effect_of_a_failed_run_comes_from_its_jobs_and_a_cause_the_policy_knows_is_still_not_a_re_run(self):
        class Named(runner.Cycle):
            cause = None

            def failure_code(self, stage, observation):
                return self.cause
        cases = (
            # (workflow, conclusion, cause, effect, what the policy says)
            ('consumer-smoke-dev.yml', 'timed_out', None, 'NONE', 'HOLD', 'RETRY_NOT_AUTHORIZED'),
            ('promote-dev.yml', 'failure', None, 'UNKNOWN', 'HOLD', 'RETRY_NOT_AUTHORIZED'),
            # #235: a promotion is never dispatched again, whatever the policy says (the stages that are, below)
            ('promote-dev.yml', 'failure', 'TIMEOUT', 'UNKNOWN', 'REMEDIATE', 'PROMOTE_NOT_REDISPATCHED'),
            ('promote-dev.yml', 'failure', 'ACCESS_DENIED', 'UNKNOWN', 'HOLD', 'RETRY_NOT_AUTHORIZED'),
            ('promote-dev.yml', 'failure', 'NOT_A_CODE', 'UNKNOWN', 'HOLD', 'RETRY_NOT_AUTHORIZED'),
            ('release-register-dev.yml', 'cancelled', None, 'UNKNOWN', 'HOLD', 'RETRY_NOT_AUTHORIZED'),
        )
        for workflow, conclusion, cause, effect, says, code in cases:
            with self.subTest(workflow=workflow, cause=cause):
                github, one = self.first(prepare=lambda g: g.fail.update({(workflow, None): conclusion}))
                Named.cause = cause
                record, sent, _ = self.resume(github, cls=Named)
                self.assertEqual((self.code(record), sent), (code, []))
                evidence = record['hold']['evidence']
                self.assertEqual((evidence['effect'], evidence['policy'], evidence['conclusion']), (effect, says, conclusion))

    def test_a_promotion_that_was_done_leaves_only_the_independent_read(self):
        github, one = self.first(prepare=lambda g: reject_at(g, 7))
        self.assertEqual((self.code(one), one['stages'][-1]['stage']), ('REJECTED', 'independent_read'))
        promotions = [run['id'] for run in github.runs.values() if run['workflow'] == 'promote-dev.yml']
        record, sent, _ = self.resume(github)
        self.assertEqual(record['outcome'], 'COMPLETE', record['hold'])
        self.assertEqual(sent, ['independent-read-dev.yml'])
        self.assertEqual(self.stages(record)[:6], [(stage, 'INHERITED') for stage in runner.STAGES[:6]])
        self.assertEqual(self.stages(record)[6], ('independent_read', 'DISPATCHED'))
        self.assertEqual([run['id'] for run in github.runs.values() if run['workflow'] == 'promote-dev.yml'], promotions)
        # the operation the read names is the one of the promotion run that was proven again
        read = github.dispatches[-1]['body']['inputs']
        self.assertEqual(read['operation'], f'op-promote-r{promotions[0]}-a1')

    def test_a_batch_of_two_units_goes_on_with_the_unit_that_has_no_run(self):
        github, one = self.first(('alpha', 'beta'), prepare=lambda g: reject_at(g, 3))
        self.assertEqual([(e['stage'], e['units'], e['dispatch_outcome']) for e in one['stages']], [
            ('build', ['alpha', 'beta'], 'DISPATCHED'), ('sign', ['alpha'], 'DISPATCHED'), ('sign', ['beta'], 'REJECTED')])
        record, sent, _ = self.resume(github, ('alpha', 'beta'))
        self.assertEqual(record['outcome'], 'COMPLETE', record['hold'])
        self.assertEqual(sent, ['sign-dev.yml', 'release-register-dev.yml', 'consumer-smoke-dev.yml', 'consumer-smoke-dev.yml',
                                'approve-policy-dev.yml', 'promote-dev.yml', 'independent-read-dev.yml'])
        self.assertEqual(self.stages(record)[:2], [('build', 'INHERITED'), ('sign', 'INHERITED')])
        self.assertEqual(self.stages(record)[2], ('sign', 'DISPATCHED'))
        self.assertEqual(sum(run['workflow'] == 'sign-dev.yml' for run in github.runs.values()), 2)
        self.assertEqual(record['resumed_from']['summary'], {'inherited': 2, 'dispatched': 7})

    def test_a_complete_cycle_is_resumed_with_nothing_to_do_and_is_itself_resumable(self):
        github, one = self.first(('alpha', 'beta'))
        self.assertEqual(one['outcome'], 'COMPLETE')
        count = len(github.dispatches)
        record, sent, _ = self.resume(github, ('alpha', 'beta'))
        self.assertEqual((record['outcome'], sent, len(github.dispatches)), ('COMPLETE', [], count))
        self.assertEqual({origin for _, origin in self.stages(record)}, {'INHERITED'})
        self.assertEqual(record['resumed_from']['summary'], {'inherited': 9, 'dispatched': 0})
        # the resume is a cycle run with a record: a third run resumes that one, and the chain grows
        add_cycle_run(github, record, self.RESUME_RUN, resume=RUN_ID)
        third, sent, _ = self.resume(github, ('alpha', 'beta'), target=self.RESUME_RUN, run_id='45200019999')
        self.assertEqual((third['outcome'], sent), ('COMPLETE', []), third['hold'])
        self.assertEqual([link['run_id'] for link in third['resumed_from']['chain']], [int(RUN_ID), int(self.RESUME_RUN)])
        self.assertEqual(third['cycle']['source_sha'], SHA)

    def test_a_cycle_that_was_resumed_twice_in_a_row_each_time_from_the_last_run(self):
        github, one = self.first(prepare=lambda g: reject_at(g, 1))
        record, sent, _ = self.resume(github, prepare=lambda g: reject_at(g, len(g.dispatches) + 3))
        self.assertEqual((self.code(record), record['hold']['stage'], sent), ('REJECTED', 'register', list(CHAIN_ORDER[:3])))
        add_cycle_run(github, record, self.RESUME_RUN, resume=RUN_ID)
        again, sent, _ = self.resume(github, target=self.RESUME_RUN, run_id='45200019999')
        self.assertEqual(again['outcome'], 'COMPLETE', again['hold'])
        self.assertEqual(sent, list(CHAIN_ORDER[2:]))
        self.assertEqual([link['run_id'] for link in again['resumed_from']['chain']], [int(RUN_ID), int(self.RESUME_RUN)])
        self.assertEqual(again['resumed_from']['input'], self.RESUME_RUN)
        self.assertEqual(again['cycle']['window'], one['cycle']['window'])

    def test_a_second_resume_of_the_same_cycle_finds_the_first_and_dispatches_nothing(self):
        github, one = self.first(prepare=lambda g: reject_at(g, 3))
        first, sent, _ = self.resume(github)
        self.assertEqual(first['outcome'], 'COMPLETE')
        count = len(github.dispatches)
        for how in ('completed with a record', 'in flight'):
            with self.subTest(how=how):
                if how == 'in flight':
                    del github.runs[int(self.RESUME_RUN)]
                    for identifier in [i for i, a in github.artifacts.items() if a['workflow_run']['id'] == int(self.RESUME_RUN)]:
                        del github.artifacts[identifier]
                    add_cycle_run(github, first, self.RESUME_RUN, resume=RUN_ID, with_record=False, status='in_progress')
                else:
                    add_cycle_run(github, first, self.RESUME_RUN, resume=RUN_ID)
                second, sent, _ = self.resume(github, run_id='45200019999')
                self.assertEqual((second['outcome'], self.code(second), second['hold']['stage'], sent),
                                 ('HOLD', 'RESUME_EXISTS', 'resume', []))
                self.assertEqual(second['hold']['evidence'], {'resume_run': int(self.RESUME_RUN), 'resumes': int(RUN_ID)})
        self.assertEqual(len(github.dispatches), count)

    def test_an_earlier_resume_whose_record_expired_is_not_in_the_way(self):
        github, one = self.first(prepare=lambda g: reject_at(g, 3))
        add_cycle_run(github, one, '45200009990', resume=RUN_ID)
        for item in github.artifacts.values():
            if item['name'].startswith('cycle-dev-record-r45200009990'):
                item['expired'] = True
        record, sent, _ = self.resume(github)
        self.assertEqual((record['outcome'], sent), ('COMPLETE', list(CHAIN_ORDER[2:])), record['hold'])

    def test_an_earlier_resume_that_never_started_is_not_in_the_way_and_a_later_one_is_not_either(self):
        github, one = self.first(prepare=lambda g: reject_at(g, 3))
        dead = copy.deepcopy(one)
        add_cycle_run(github, dead, '45200009990', resume=RUN_ID, with_record=False, conclusion='cancelled')
        add_cycle_run(github, dead, '45200029999', resume=RUN_ID, with_record=False, status='in_progress')
        record, sent, _ = self.resume(github)
        self.assertEqual(record['outcome'], 'COMPLETE', record['hold'])
        self.assertEqual(sent, list(CHAIN_ORDER[2:]))

    def test_a_chain_of_resumes_is_limited_by_the_max_attempts_of_the_policy(self):
        self.assertEqual(runner.retry.DEFAULT_LIMITS.max_attempts, 3)
        github, one = self.first(prepare=lambda g: reject_at(g, 1))
        previous, target = one, RUN_ID
        for number in (1, 2):
            run_id = f'4520000{number}999'
            record, _, _ = self.resume(github, target=target, run_id=run_id,
                                       prepare=lambda g: reject_at(g, len(g.dispatches) + 1))
            self.assertEqual(self.code(record), 'REJECTED', number)
            add_cycle_run(github, record, run_id, resume=target)
            previous, target = record, run_id
        self.assertEqual(len(previous['resumed_from']['chain']), 2)
        count = len(github.dispatches)
        third, sent, _ = self.resume(github, target=target, run_id='45200039999')
        self.assertEqual((self.code(third), sent, len(github.dispatches)), ('RESUME_LIMIT', [], count))
        self.assertEqual(third['hold']['evidence'], {'attempts': 4, 'max_attempts': 3})

    def test_the_record_of_a_resume_carries_identifiers_only(self):
        github, one = self.first(prepare=lambda g: reject_at(g, 3))
        record, _, _ = self.resume(github)
        text = json.dumps(record)
        for secret in (ACCOUNT, ROLE, ROLE_NAME, BUCKET):
            self.assertNotIn(secret, text)
        self.assertEqual(set(record['cycle']), {'window', 'op_id', 'source_sha', 'units', 'config_sha256', 'run_id', 'attempt',
                                                 'runner_sha'})

    def test_promotion_waits_for_everything_it_depends_on(self):
        with tempfile.TemporaryDirectory() as tmp:
            cycle = make_cycle(FakeGitHub(), ('alpha', 'beta'), tmp)
        with self.assertRaises(runner.Hold) as raised:
            cycle._before_promote()
        self.assertEqual((raised.exception.code, raised.exception.stage), ('PROMOTE_DEPENDENCY_MISSING', 'promote'))
        cycle.proven.update((stage, tuple(units)) for stage, units in cycle.plan if stage not in ('promote', 'independent_read'))
        cycle._before_promote()
        for missing in list(cycle.proven):
            smaller = set(cycle.proven) - {missing}
            cycle.proven.clear()
            cycle.proven.update(smaller)
            with self.assertRaises(runner.Hold, msg=str(missing)):
                cycle._before_promote()
            cycle.proven.add(missing)


class ResumeProvesEachStageAgainTests(ResumeCase):
    """The record is never the proof: a stage recorded as success that reads otherwise is a HOLD, and nothing is dispatched."""

    def complete(self, names=('alpha',)):
        github, one = self.first(names)
        self.assertEqual(one['outcome'], 'COMPLETE')
        return github, one

    def runs_of(self, github, workflow):
        return [run for run in github.runs.values() if run['workflow'] == workflow]

    def held(self, github, names=('alpha',), **over):
        count = len(github.dispatches)
        record, sent, _ = self.resume(github, names, **over)
        self.assertEqual((record['outcome'], sent, len(github.dispatches)), ('HOLD', [], count), record['hold'])
        return record

    def test_a_run_that_reads_back_with_another_identity_is_a_hold_for_each_identifier(self):
        cases = {
            'title': ('sign-dev.yml', lambda run: run.update(display_title='sign DEV alpha build 1'), 'RESUME_STAGE_DIVERGED', 'sign'),
            'workflow path': ('sign-dev.yml', lambda run: run.update(path=WORKFLOW_PATH.format('promote-dev.yml')),
                              'RESUME_STAGE_DIVERGED', 'sign'),
            'branch': ('release-register-dev.yml', lambda run: run.update(head_branch='other'), 'RESUME_STAGE_DIVERGED', 'register'),
            'event': ('consumer-smoke-dev.yml', lambda run: run.update(event='push'), 'RESUME_STAGE_DIVERGED', 'consumer_smoke'),
            'head sha': ('approve-policy-dev.yml', lambda run: run.update(head_sha=OTHER_SHA), 'RESUME_STAGE_DIVERGED', 'approve'),
            'conclusion': ('promote-dev.yml', lambda run: run.update(conclusion='failure'), 'RESUME_STAGE_DIVERGED', 'promote'),
            'created long after the cycle': ('sign-dev.yml', lambda run: run.update(created_at=time_text(86400)),
                                              'RESUME_STAGE_DIVERGED', 'sign'),
            'created before the earlier stage': ('release-register-dev.yml', lambda run: run.update(created_at=time_text(-4000)),
                                                  'RESUME_STAGE_DIVERGED', 'register'),
            'attempt 2': ('independent-read-dev.yml', lambda run: run.update(run_attempt=2), 'RUN_NOT_FIRST_ATTEMPT', 'independent_read'),
        }
        for case, (workflow, change, code, stage) in cases.items():
            with self.subTest(case=case):
                github, one = self.complete()
                change(self.runs_of(github, workflow)[0])
                record = self.held(github)
                self.assertEqual((self.code(record), record['hold']['stage']), (code, stage), case)

    def test_a_run_id_out_of_the_order_of_the_chain_is_a_hold(self):
        github, one = self.complete()
        sign = self.runs_of(github, 'sign-dev.yml')[0]
        build = self.runs_of(github, CHAIN_ORDER[0])[0]
        sign['id'], build['id'] = build['id'], sign['id']
        github.runs = {run['id']: run for run in github.runs.values()}
        record = self.held(github)
        self.assertEqual((self.code(record), record['hold']['stage']), ('RESUME_STAGE_DIVERGED', 'build'))

    def test_the_step_recorded_must_be_the_dispatch_of_the_values_read_again(self):
        github, one = self.complete()
        record = copy.deepcopy(one)
        record['stages'][3]['step_sha256'] = '1' * 64
        self.relist(github, record)
        held = self.held(github)
        self.assertEqual((self.code(held), held['hold']['stage']), ('RESUME_KEY_MISMATCH', 'consumer_smoke'))
        self.assertEqual([origin for _, origin in self.stages(held)], ['INHERITED'] * 3 + ['CARRIED'])

    def test_digests_that_are_not_the_ones_the_stages_were_dispatched_with_are_a_hold_at_the_signature(self):
        github, one = self.complete()
        build = self.runs_of(github, CHAIN_ORDER[0])[0]
        identifier = next(i for i, a in github.artifacts.items() if a['workflow_run']['id'] == build['id'])
        other = {'alpha': 'sha256:' + '1' * 64, 'alpha-dev': 'sha256:' + '2' * 64}
        github.zips[identifier] = evidence_zip(other)
        github.artifacts[identifier]['digest'] = 'sha256:' + hashlib.sha256(github.zips[identifier]).hexdigest()
        held = self.held(github)
        self.assertEqual((self.code(held), held['hold']['stage']), ('RESUME_KEY_MISMATCH', 'sign'))
        # the evidence is read again whole, not trusted from the record: a bad one stops at the build
        github, one = self.complete()
        build = self.runs_of(github, CHAIN_ORDER[0])[0]
        identifier = next(i for i, a in github.artifacts.items() if a['workflow_run']['id'] == build['id'])
        github.artifacts[identifier]['digest'] = 'sha256:' + '3' * 64
        held = self.held(github)
        self.assertEqual((self.code(held), held['hold']['stage']), ('EVIDENCE_NOT_THE_LISTED_ONE', 'build'))

    def test_the_stages_of_the_record_are_the_stages_of_the_chain_at_their_places_and_no_more(self):
        github, one = self.first(('alpha', 'beta'), prepare=lambda g: reject_at(g, 3))
        swapped = copy.deepcopy(one)
        swapped['stages'][1]['units'], swapped['stages'][2]['units'] = ['beta'], ['alpha']
        self.relist(github, one, data=record_zip(swapped))
        held = self.held(github, ('alpha', 'beta'))
        self.assertEqual((self.code(held), held['hold']['stage']), ('RESUME_RECORD_INVALID', 'resume'))
        github, one = self.complete()
        longer = copy.deepcopy(one)
        last = longer['stages'][-1]
        longer['stages'].append(dict(last, run_id=last['run_id'] + 1, url=runner.run_url(R, last['run_id'] + 1)))
        self.relist(github, one, data=record_zip(longer))
        held = self.held(github)
        self.assertEqual((self.code(held), held['hold']['stage']), ('RESUME_RECORD_INVALID', 'resume'))

    def test_the_build_sha_of_the_record_is_the_one_of_the_build_run(self):
        github, one = self.complete()
        record = copy.deepcopy(one)
        record['continuity']['build_sha'] = OTHER_SHA
        self.relist(github, record)
        held = self.held(github)
        self.assertEqual((self.code(held), held['hold']['stage']), ('RESUME_STAGE_DIVERGED', 'build'))

    def test_a_run_that_is_alive_or_unknown_is_never_dispatched_over(self):
        # the record says success, the run is alive again or cannot be read
        github, one = self.complete()
        self.runs_of(github, 'sign-dev.yml')[0].update(status='in_progress', conclusion=None, left=10 ** 6)
        held = self.held(github)
        self.assertEqual((self.code(held), held['hold']['stage']), ('STAGE_IN_FLIGHT', 'sign'))
        # a run of the chain with no record, alive
        github, one = self.complete()
        shortened = self.truncate(github, one, 2)
        self.relist(github, shortened)
        register = self.runs_of(github, 'release-register-dev.yml')[0]
        register.update(status='in_progress', conclusion=None, left=10 ** 6)
        held = self.held(github)
        self.assertEqual((self.code(held), held['hold']['stage']), ('STAGE_IN_FLIGHT', 'register'))
        self.assertEqual(self.stages(held)[-1], ('register', 'OBSERVED'))
        # a run that cannot be read
        github, one = self.complete()
        original = github.get
        target = self.runs_of(github, 'consumer-smoke-dev.yml')[0]['id']
        github.get = lambda path, query: (500, {}) if path.endswith(f'/runs/{target}/attempts/1') else original(path, query)
        held = self.held(github)
        self.assertEqual((self.code(held), held['hold']['stage']), ('STAGE_NOT_READ', 'consumer_smoke'))
        # the listing of the runs of a stage that cannot be read
        github, one = self.complete()
        original = github.get
        github.get = lambda path, query: (500, {}) if path.endswith('/workflows/approve-policy-dev.yml/runs') else original(path, query)
        held = self.held(github)
        self.assertEqual((self.code(held), held['hold']['stage']), ('STAGE_RUNS_NOT_READ', 'approve'))

    def test_a_run_whose_jobs_say_another_commit_is_refused_by_the_read_back(self):
        github, one = self.complete()
        original = github.jobs
        target = self.runs_of(github, 'sign-dev.yml')[0]['id']
        github.jobs = lambda run: [dict(job, head_sha=OTHER_SHA) for job in original(run)] if run['id'] == target else original(run)
        held = self.held(github)
        self.assertEqual((self.code(held), held['hold']['stage']), ('RUN_IDENTITY_REFUSED', 'sign'))
        self.assertIn('another origin', held['hold']['detail'])
        self.assertEqual(self.stages(held)[-1], ('sign', 'CARRIED'))

    def test_a_stage_that_is_not_the_one_the_chain_expects_at_its_place_is_refused(self):
        github, one = self.first(prepare=lambda g: reject_at(g, 3))
        cycle = make_resume(github, ('alpha',), self.dir(), RUN_ID, self.RESUME_RUN)
        with contextlib.redirect_stdout(io.StringIO()):
            cycle._prepare_resume()
        for position, stage, units in ((0, 'sign', ['alpha']), (1, 'build', ['alpha']), (0, 'build', ['beta']), (7, 'build', ['alpha'])):
            with self.assertRaises(runner.Hold) as raised:
                cycle._resumed(position, stage, units, {})
            self.assertEqual(raised.exception.code, 'RESUME_PLAN_MISMATCH', (position, stage, units))

    def test_two_runs_with_the_title_of_a_stage_are_a_hold_even_when_the_record_names_one(self):
        github, one = self.complete()
        sign = self.runs_of(github, 'sign-dev.yml')[0]
        add_run(github, sign['id'] + 1, 'sign-dev.yml', sign['display_title'], sign['head_sha'], sign['created_at'])
        held = self.held(github)
        self.assertEqual((self.code(held), held['hold']['stage']), ('STAGE_RUN_AMBIGUOUS', 'sign'))

    def test_a_promotion_by_another_title_is_a_hold_whatever_the_record_says(self):
        github, one = self.complete()
        release = self.runs_of(github, 'promote-dev.yml')[0]['display_title'].split()[2]
        add_run(github, 45200000090, 'promote-dev.yml', f'promote DEV {release} window dev-v2-cycle-r1', SHA, time_text(-300))
        held = self.held(github)
        self.assertEqual((self.code(held), held['hold']['stage']), ('PROMOTE_BY_OTHER_PATH', 'promote'))
        self.assertEqual(held['hold']['evidence'], {'runs': [45200000090]})
        # and a promotion of the release that is of another branch or event is seen too
        github, one = self.complete()
        add_run(github, 45200000091, 'promote-dev.yml', f'promote DEV {release} window x', SHA, time_text(-300), event='push')
        self.assertEqual(self.code(self.held(github)), 'PROMOTE_BY_OTHER_PATH')
        # another release is not in the way
        github, one = self.complete()
        add_run(github, 45200000092, 'promote-dev.yml', 'promote DEV r1-a1 window dev-v2-cycle-r1', SHA, time_text(-300))
        record, sent, _ = self.resume(github)
        self.assertEqual((record['outcome'], sent), ('COMPLETE', []))

    def unknown_promotion(self, change):
        """A cycle that died while its promotion ran: the record has no conclusion for it and no independent read."""
        github, one = self.complete()
        record = self.truncate(github, one, 6, last_conclusion=None)
        self.relist(github, record)
        promotion = self.runs_of(github, 'promote-dev.yml')[0]
        read = self.runs_of(github, 'independent-read-dev.yml')[0]
        del github.runs[read['id']]
        change(github, promotion)
        return github, record

    def test_a_promotion_with_an_unknown_result_is_decided_only_by_what_the_service_reads(self):
        # (a) it is still running: HOLD, nothing is dispatched
        github, _ = self.unknown_promotion(lambda g, run: run.update(status='in_progress', conclusion=None, left=10 ** 6))
        held = self.held(github)
        self.assertEqual((self.code(held), held['hold']['stage']), ('STAGE_IN_FLIGHT', 'promote'))
        self.assertEqual(self.stages(held)[-1], ('promote', 'CARRIED'))
        # (b) it finished with success while the cycle was away: read, then only the independent read is dispatched
        github, _ = self.unknown_promotion(lambda g, run: None)
        record, sent, _ = self.resume(github)
        self.assertEqual((record['outcome'], sent), ('COMPLETE', ['independent-read-dev.yml']), record['hold'])
        self.assertEqual(self.stages(record)[5], ('promote', 'INHERITED'))
        # (c) it finished with a failure: not re-run (its effect is unknown, and the policy does not authorize it)
        github, _ = self.unknown_promotion(lambda g, run: run.update(conclusion='failure'))
        held = self.held(github)
        self.assertEqual((self.code(held), held['hold']['evidence']['effect']), ('RETRY_NOT_AUTHORIZED', 'UNKNOWN'))
        self.assertEqual(held['stages'][-1]['conclusion'], 'failure')
        # (d) the dispatch was never settled and no run is listed: HOLD however long ago, never a second promotion
        github, record = self.unknown_promotion(lambda g, run: g.runs.pop(run['id']))
        record = copy.deepcopy(record)
        record['stages'][5].update(dispatch_outcome='AMBIGUOUS', run_id=None, attempt=None, url=None, conclusion=None)
        self.relist(github, record)
        held = self.held(github, clock=lambda: time.time() + 10 ** 6)  # however long after the earlier run ended
        self.assertEqual((self.code(held), held['hold']['stage']), ('PROMOTE_UNSETTLED', 'promote'))
        # (e) the same, but one run with the title is listed: adopted, because everything agrees, and read back
        github, record = self.unknown_promotion(lambda g, run: None)
        record = copy.deepcopy(record)
        record['stages'][5].update(dispatch_outcome='AMBIGUOUS', run_id=None, attempt=None, url=None, conclusion=None)
        self.relist(github, record)
        result, sent, _ = self.resume(github)
        self.assertEqual((result['outcome'], sent), ('COMPLETE', ['independent-read-dev.yml']), result['hold'])
        promote = result['stages'][5]
        self.assertEqual((promote['origin'], promote['proof']['by'], promote['proof']['step'], promote['dispatch_outcome']),
                         ('INHERITED', 'LISTING', 'EQUAL', 'AMBIGUOUS'))


class ResumeSameCycleTests(ResumeCase):
    """The record must be of the same cycle: repository, workflow, window, units, configuration and sha."""

    def setUp(self):
        super().setUp()
        self.github, self.one = self.first(prepare=lambda g: reject_at(g, 3))
        self.count = len(self.github.dispatches)

    def altered(self, change, **over):
        """A record that was changed after the run wrote it: the run, its title and its conclusion stay the original's."""
        record = copy.deepcopy(self.one)
        change(record)
        self.relist(self.github, self.one, data=record_zip(record), **over)
        return self.resume(self.github)

    def assert_held(self, result, code):
        record, sent, _ = result
        self.assertEqual((record['outcome'], self.code(record), sent, len(self.github.dispatches)),
                         ('HOLD', code, [], self.count), record['hold'])
        return record

    def test_a_record_of_another_window_sha_run_configuration_or_units_is_not_resumed(self):
        cases = {
            'window': lambda r: r['cycle'].update(window='dev-v2-cycle-r45200000002'),
            'window of no cycle': lambda r: r['cycle'].update(window='some-window'),
            'start sha': lambda r: (r['cycle'].update(source_sha=OTHER_SHA), r['continuity'].update(initial_sha=OTHER_SHA)),
            'run id': lambda r: r['cycle'].update(run_id='45200000777'),
            'run id with its own op id': lambda r: r['cycle'].update(run_id='45200000777', op_id='op-cycle-r45200000777-a1'),
            'attempt': lambda r: r['cycle'].update(attempt='2'),
            'attempt with its own op id': lambda r: r['cycle'].update(attempt='2', op_id=f'op-cycle-r{RUN_ID}-a2'),
            'op id': lambda r: r['cycle'].update(op_id='op-cycle-r45200000002-a1'),
            'configuration': lambda r: r['cycle'].update(config_sha256='1' * 64),
            'units': lambda r: r['cycle'].update(units=['beta']),
            'outcome claims a complete cycle': lambda r: r.update(outcome='COMPLETE'),
            'resumed_from in a record that was not resumed': lambda r: r.update(resumed_from={'input': '1', 'chain': []}),
        }
        for case, change in cases.items():
            with self.subTest(case=case):
                # the window of another cycle names a run that began it, and that run is not here to be read
                self.assert_held(self.altered(change), 'RESUME_PRIOR_NOT_READ' if case == 'window' else 'RESUME_NOT_THE_SAME_CYCLE')
        # a start sha that the continuity of the record does not repeat is a record that contradicts itself
        self.assert_held(self.altered(lambda r: r['cycle'].update(source_sha=OTHER_SHA)), 'RESUME_RECORD_INVALID')

    def test_the_configuration_of_the_variables_must_be_the_one_of_the_record(self):
        other = dict(VARIABLES, FACTORY_V2_DEV_RECORDS_BUCKET='another-records-bucket')
        values, _ = runner.read_variables(other)
        record, sent, _ = self.resume(self.github, config_of=lambda window: runner.config_sha256(PROMOTE_TEXT, window, values))
        self.assertEqual((self.code(record), sent), ('RESUME_NOT_THE_SAME_CYCLE', []))

    def test_a_record_of_another_repository_or_shape_is_invalid(self):
        self.assert_held(self.altered(lambda r: r.update(repository='someone/else')), 'RESUME_RECORD_INVALID')
        self.assert_held(self.altered(lambda r: r['stages'].append(copy.deepcopy(r['stages'][0]))), 'RESUME_RECORD_INVALID')
        self.assert_held(self.altered(lambda r: r['stages'].reverse()), 'RESUME_RECORD_INVALID')
        self.assert_held(self.altered(lambda r: r['stages'][1].update(conclusion='failure')), 'RESUME_RECORD_INVALID')
        self.assert_held(self.altered(lambda r: r['stages'].__setitem__(1, dict(r['stages'][1], run_id=r['stages'][0]['run_id'] - 1,
                                                                             url=runner.run_url(R, r['stages'][0]['run_id'] - 1)))),
                         'RESUME_RECORD_INVALID')
        self.assert_held(self.altered(lambda r: r['stages'].extend(r['stages'][:1] * 9)), 'RESUME_RECORD_INVALID')

    def test_the_units_of_the_command_must_be_the_units_of_the_run_that_is_resumed(self):
        record, sent, _ = self.resume(self.github, ('beta',))
        self.assertEqual((self.code(record), sent), ('RESUME_PRIOR_IDENTITY', []))
        record, sent, _ = self.resume(self.github, ('alpha', 'beta'))
        self.assertEqual((self.code(record), sent), ('RESUME_PRIOR_IDENTITY', []))

    def test_the_run_that_is_resumed_is_a_finished_cycle_run_of_this_workflow_on_develop(self):
        run = self.github.runs[int(RUN_ID)]
        cases = {
            'branch': (lambda: run.update(head_branch='other'), 'RESUME_PRIOR_IDENTITY'),
            'event': (lambda: run.update(event='push'), 'RESUME_PRIOR_IDENTITY'),
            'workflow': (lambda: run.update(path=WORKFLOW_PATH.format('promote-dev.yml')), 'RESUME_PRIOR_IDENTITY'),
            'sha in the title': (lambda: run.update(display_title=run['display_title'].replace(SHA, OTHER_SHA)), 'RESUME_PRIOR_IDENTITY'),
            'title of another kind': (lambda: run.update(display_title='something else'), 'RESUME_PRIOR_IDENTITY'),
            'a resume mark the record does not have': (lambda: run.update(display_title=run['display_title'] + ' resume 1'),
                                                        'RESUME_NOT_THE_SAME_CYCLE'),
            'alive': (lambda: run.update(status='in_progress', conclusion=None, left=10 ** 6), 'RESUME_PRIOR_IN_FLIGHT'),
            'skipped': (lambda: run.update(conclusion='skipped'), 'RESUME_PRIOR_NOT_RESUMABLE'),
            'success without a complete record': (lambda: run.update(conclusion='success'), 'RESUME_NOT_THE_SAME_CYCLE'),
        }
        for case, (change, code) in cases.items():
            with self.subTest(case=case):
                saved = dict(run)
                try:
                    change()
                    self.assert_held(self.resume(self.github), code)
                finally:
                    run.clear()
                    run.update(saved)
        self.assert_held(self.resume(self.github, target='45200000555'), 'RESUME_PRIOR_NOT_READ')
        original = self.github.get
        self.github.get = lambda path, query: (500, {}) if path.endswith(f'/runs/{RUN_ID}/attempts/1') else original(path, query)
        self.assert_held(self.resume(self.github), 'RESUME_PRIOR_NOT_READ')
        self.github.get = original
        run.pop('updated_at')
        self.assert_held(self.resume(self.github), 'RESUME_PRIOR_NOT_READ')

    def test_the_record_artifact_must_exist_be_live_and_be_the_one_the_listing_hashes(self):
        artifacts = self.github.artifacts
        identifier = next(i for i, a in artifacts.items() if a['name'].startswith('cycle-dev-record'))
        saved = dict(artifacts[identifier])
        cases = {
            'expired': (lambda: artifacts[identifier].update(expired=True), 'RESUME_RECORD_MISSING'),
            'another name': (lambda: artifacts[identifier].update(name='cycle-dev-record-r1-a1'), 'RESUME_PRIOR_IDENTITY'),
            'another attempt': (lambda: artifacts[identifier].update(name=f'cycle-dev-record-r{RUN_ID}-a2'), 'RESUME_RECORD_MISSING'),
            'no digest': (lambda: artifacts[identifier].update(digest=None), 'RESUME_RECORD_UNREADABLE'),
            'another digest': (lambda: artifacts[identifier].update(digest='sha256:' + '1' * 64), 'RESUME_RECORD_UNREADABLE'),
            'of another run': (lambda: artifacts[identifier].update(workflow_run={'id': 1, 'head_sha': SHA}), 'RESUME_RECORD_MISSING'),
        }
        for case, (change, code) in cases.items():
            with self.subTest(case=case):
                try:
                    change()
                    self.assert_held(self.resume(self.github), code)
                finally:
                    artifacts[identifier].clear()
                    artifacts[identifier].update(saved)
        del artifacts[identifier]
        self.assert_held(self.resume(self.github), 'RESUME_RECORD_MISSING')
        for data in (b'garbage', record_zip(self.one, 'elsewhere.json'), record_zip([1, 2])):
            self.github.artifacts.clear()
            add_artifact(self.github, int(RUN_ID), SHA, f'cycle-dev-record-r{RUN_ID}-a1', data)
            self.assert_held(self.resume(self.github), 'RESUME_RECORD_UNREADABLE')
        self.github.artifacts.clear()
        add_artifact(self.github, int(RUN_ID), SHA, f'cycle-dev-record-r{RUN_ID}-a1', record_zip(self.one))
        original = self.github.artifact_zip
        self.github.artifact_zip = lambda repository, identifier: (_ for _ in ()).throw(OSError('network'))
        self.assert_held(self.resume(self.github), 'ARTIFACT_TRANSPORT')
        self.github.artifact_zip = original

    def test_the_run_is_named_by_id_with_an_optional_attempt_and_is_resumed_from_the_first_attempt_only(self):
        for text in ('abc', '', '0', '12-a', '12-b3', '-a1', '1 2', '1' * 20):
            record, sent, _ = self.resume(self.github, target=text)
            self.assertEqual((self.code(record), sent), ('RESUME_INPUT', []), text)
        record, sent, _ = self.resume(self.github, target=RUN_ID + '-a1')
        self.assertEqual(record['outcome'], 'COMPLETE', record['hold'])
        self.assertEqual(record['resumed_from']['input'], RUN_ID + '-a1')
        again, sent, cycle = self.resume(self.github, attempt='2', run_id='45200019999')
        self.assertEqual((self.code(again), again['hold']['stage'], sent), ('RESUME_RERUN', 'resume', []))
        self.assertEqual(again['cycle']['op_id'], runner.cycle_op_id('45200019999', '2'))


class ResumeFindsTheRunOfAStageTests(ResumeCase):
    """A run the record does not name is taken for the stage only when everything agrees; otherwise HOLD."""

    def lost(self, keep=2, nth=None):
        """A cycle whose record stops after ``keep`` stages though the runs of the next ones exist."""
        github, one = self.first(register=False)
        record = self.truncate(github, one, keep)
        add_cycle_run(github, record)
        return github, record

    def test_a_run_dispatched_just_before_the_cycle_ended_is_adopted_by_the_listing_and_proven_again(self):
        github, record = self.lost(2)
        before = len(github.dispatches)
        result, sent, _ = self.resume(github)
        self.assertEqual(result['outcome'], 'COMPLETE', result['hold'])
        self.assertEqual(sent, [])  # the runs of every later stage exist: all adopted, nothing is sent again
        kinds = [(entry['proof']['by'], entry['proof']['step']) for entry in result['stages'][2:]]
        self.assertEqual(kinds, [('LISTING', 'NOT_RECORDED')] * 5)
        self.assertEqual([entry['dispatch_outcome'] for entry in result['stages'][2:]], ['FOUND_BY_LISTING'] * 5)
        self.assertEqual(len(github.dispatches), before)

    def test_a_run_of_the_title_that_cannot_be_the_one_of_this_cycle_is_a_hold_with_what_was_found(self):
        cases = {
            'created after the earlier run ended': (lambda run: run.update(created_at=time_text(86400)), 'STAGE_RUN_NOT_ADOPTABLE'),
            'created before the earlier run began': (lambda run: run.update(created_at=time_text(-86400)), 'STAGE_RUN_NOT_ADOPTABLE'),
            'of a commit the cycle did not accept': (lambda run: run.update(head_sha=OTHER_SHA), 'STAGE_RUN_NOT_ADOPTABLE'),
            'attempt 2': (lambda run: run.update(run_attempt=2), 'STAGE_RUN_NOT_ADOPTABLE'),
            'older than the earlier run': (lambda run: run.update(id=45200000000), 'STAGE_RUN_NOT_ADOPTABLE'),
        }
        for case, (change, code) in cases.items():
            with self.subTest(case=case):
                github, record = self.lost(2)
                register = next(run for run in github.runs.values() if run['workflow'] == 'release-register-dev.yml')
                change(register)
                github.runs = {run['id']: run for run in github.runs.values()}
                count = len(github.dispatches)
                result, sent, _ = self.resume(github)
                self.assertEqual((self.code(result), result['hold']['stage'], sent, len(github.dispatches)),
                                 (code, 'register', [], count), case)
                self.assertEqual(self.stages(result)[-1], ('register', 'OBSERVED'))

    def test_an_adopted_run_must_come_after_the_stage_before_it_in_the_order_of_the_ids_and_of_the_creation(self):
        github, record = self.lost(2)
        sign = next(run for run in github.runs.values() if run['workflow'] == 'sign-dev.yml')
        register = next(run for run in github.runs.values() if run['workflow'] == 'release-register-dev.yml')
        register['id'] = 45200000050  # after the earlier cycle run (45200000001), but before the signature
        github.runs = {run['id']: run for run in github.runs.values()}
        result, sent, _ = self.resume(github)
        self.assertEqual((self.code(result), result['hold']['stage'], sent), ('RESUME_STAGE_DIVERGED', 'register', []))
        github, record = self.lost(2)
        register = next(run for run in github.runs.values() if run['workflow'] == 'release-register-dev.yml')
        register['created_at'] = time_text(-300)  # inside the window of the earlier run, but before the signature
        result, sent, _ = self.resume(github)
        self.assertEqual((self.code(result), result['hold']['stage'], sent), ('RESUME_STAGE_DIVERGED', 'register', []))

    def test_a_run_that_stopped_the_resume_is_kept_with_the_key_of_its_own_commit_and_a_later_resume_proves_it(self):
        first, second = HEADS[0], HEADS[1]
        github = FakeGitHub()
        github.history = [(SHA, []), (first, ['docs/a.md']), (second, ['docs/b.md'])]
        advance_after(github, 'sign-dev.yml', first)
        github, one = self.first(github=github, register=False)
        self.assertEqual(one['outcome'], 'COMPLETE', one['hold'])
        record = self.truncate(github, one, 2)
        add_cycle_run(github, record)
        register = next(run for run in github.runs.values() if run['workflow'] == 'release-register-dev.yml')
        self.assertEqual(register['head_sha'], first)
        register.update(status='in_progress', conclusion=None, left=10 ** 6)
        github.head = second
        github.history = [(SHA, []), (first, ['docs/a.md']), (second, ['docs/b.md'])]
        held, sent, _ = self.resume(github, sha=second)
        self.assertEqual((self.code(held), held['hold']['stage'], sent), ('STAGE_IN_FLIGHT', 'register', []))
        kept = held['stages'][-1]
        self.assertEqual((kept['origin'], kept['sha'], kept['run_id']), ('OBSERVED', first, register['id']))
        # the run ends with success; a resume of the resume reads it again with the key it was kept with
        register.update(status='completed', conclusion='success', left=0)
        add_cycle_run(github, held, self.RESUME_RUN, resume=RUN_ID)
        done, sent, _ = self.resume(github, sha=second, target=self.RESUME_RUN, run_id='45200019999')
        self.assertEqual(done['outcome'], 'COMPLETE', done['hold'])
        self.assertEqual(sent, [])  # the runs of the stages after it exist and are adopted, by the window of the whole chain
        self.assertEqual(self.stages(done)[2], ('register', 'INHERITED'))
        self.assertEqual(done['stages'][2]['step_sha256'], kept['step_sha256'])

    def test_a_run_of_an_older_head_than_the_stage_before_it_is_not_the_next_stage(self):
        first = HEADS[0]
        github = FakeGitHub()
        github.history = [(SHA, []), (first, ['docs/a.md'])]
        advance_after(github, 'sign-dev.yml', first)
        github, one = self.first(github=github, register=False)
        self.assertEqual(one['outcome'], 'COMPLETE', one['hold'])
        record = self.truncate(github, one, 3)  # the record stops after the registration, made at the new head
        add_cycle_run(github, record)
        smoke = next(run for run in github.runs.values() if run['workflow'] == 'consumer-smoke-dev.yml')
        smoke['head_sha'] = SHA  # a run of the start sha after one of the new head: out of the order of the chain
        github.head = first
        result, sent, _ = self.resume(github, sha=first)
        self.assertEqual((self.code(result), result['hold']['stage'], sent), ('RESUME_STAGE_DIVERGED', 'consumer_smoke', []))

    def test_two_candidates_or_a_run_the_record_says_was_never_sent_are_a_hold(self):
        github, record = self.lost(2)
        register = next(run for run in github.runs.values() if run['workflow'] == 'release-register-dev.yml')
        add_run(github, register['id'] + 1, 'release-register-dev.yml', register['display_title'], SHA, register['created_at'])
        result, sent, _ = self.resume(github)
        self.assertEqual((self.code(result), sent), ('STAGE_RUN_AMBIGUOUS', []))
        github, one = self.first(register=False)
        record = self.truncate(github, one, 2)
        record['stages'].append(dict(one['stages'][2], dispatch_outcome='REJECTED', run_id=None, attempt=None, url=None, conclusion=None))
        add_cycle_run(github, record)
        result, sent, _ = self.resume(github)
        self.assertEqual((self.code(result), result['hold']['stage'], sent), ('STAGE_RUN_NOT_OF_THE_CYCLE', 'register', []))
        self.assertEqual(self.stages(result)[-1], ('register', 'CARRIED'))

    def test_a_dispatch_that_was_not_settled_and_left_no_run_waits_until_the_earlier_run_ended_long_ago(self):
        def build(github):
            github.answer = {'status': 204, 'body': None, 'error': None, 'api_version': adapter.API_VERSION}
            return lambda: setattr(github, 'answer', None)
        github, one = self.first(prepare=build, register=False)
        self.assertEqual((self.code(one), one['stages'][0]['dispatch_outcome'], len(github.dispatches)), ('AMBIGUOUS', 'AMBIGUOUS', 1))
        add_cycle_run(github, one, updated=time_text(-30))
        count = len(github.dispatches)
        result, sent, _ = self.resume(github)
        self.assertEqual((self.code(result), result['hold']['stage'], sent, len(github.dispatches)),
                         ('RESUME_DISPATCH_UNSETTLED', 'build', [], count))
        del github.runs[int(RUN_ID)]
        github.artifacts.clear()
        add_cycle_run(github, one, updated=time_text(-1200))
        result, sent, _ = self.resume(github)
        self.assertEqual(result['outcome'], 'COMPLETE', result['hold'])
        self.assertEqual(sent, list(CHAIN_ORDER))
        self.assertEqual(self.stages(result)[0], ('build', 'DISPATCHED'))

    def test_a_dispatch_that_the_service_refused_is_dispatched_again_at_once(self):
        github, one = self.first(prepare=lambda g: reject_at(g, 2, 403), register=False)
        self.assertEqual(self.code(one), 'REJECTED')
        add_cycle_run(github, one, updated=time_text(-1))
        result, sent, _ = self.resume(github)
        self.assertEqual((result['outcome'], sent), ('COMPLETE', list(CHAIN_ORDER[1:])), result['hold'])


class ResumeOnRealRecordsTests(ResumeCase):
    """The records of the two real cycles of the first proofs, against the runs the real service lists for them."""

    def setUp(self):
        super().setUp()
        self.values, _ = runner.read_variables(VARIABLES)

    def service(self, record, cycle_run, runs, head, digests_by_build=None):
        github = FakeGitHub(head=head)
        github.next_id = 45300000000
        github.expected = (record['cycle']['window'], record['cycle']['config_sha256'])
        add_cycle_run(github, record, cycle_run[0], created=cycle_run[1], updated=cycle_run[2])
        for run_id, workflow, title, created in runs:
            add_run(github, run_id, workflow, title, head, created, inputs={
                'unit': REAL_UNIT, 'window': record['cycle']['window'], 'publish': 'true', 'sha': head}
                if workflow == CHAIN_ORDER[0] else {})
            if run_id in REAL_DIGESTS:
                add_artifact(github, run_id, head, EVIDENCE_PREFIX, evidence_zip(REAL_DIGESTS[run_id]))
        return github

    def resume_real(self, github, record, cycle_run, sha, **over):
        cycle = make_resume(github, (REAL_UNIT,), self.dir(), str(cycle_run[0]), '45300009999', sha,
                            config_of=lambda window: record['cycle']['config_sha256'], **over)
        before = len(github.dispatches)
        with contextlib.redirect_stdout(io.StringIO()):
            result = cycle.run()
        return result, workflows_dispatched(github)[before:]

    def test_the_real_complete_cycle_is_proven_again_stage_by_stage_with_the_keys_of_the_real_dispatches(self):
        sha = REAL_DONE['cycle']['source_sha']
        github = self.service(REAL_DONE, REAL_DONE_RUN, REAL_DONE_RUNS, sha)
        result, sent = self.resume_real(github, REAL_DONE, REAL_DONE_RUN, sha)
        self.assertEqual((result['outcome'], sent), ('COMPLETE', []), result['hold'])
        self.assertEqual(self.stages(result), [(stage, 'INHERITED') for stage in runner.STAGES])
        # every key is computed again from the evidence, the release, the runs and the operation, and is the real one
        self.assertEqual([entry['step_sha256'] for entry in result['stages']],
                         [entry['step_sha256'] for entry in REAL_DONE['stages']])
        self.assertEqual([entry['run_id'] for entry in result['stages']], [run[0] for run in REAL_DONE_RUNS])
        self.assertEqual(result['cycle']['window'], 'dev-v2-cycle-r45218662124')
        self.assertEqual(result['continuity']['build_sha'], sha)
        self.assertEqual(result['resumed_from']['summary'], {'inherited': 7, 'dispatched': 0})

    def test_a_digest_that_is_not_the_one_the_real_signature_was_dispatched_with_is_a_hold(self):
        sha = REAL_DONE['cycle']['source_sha']
        github = self.service(REAL_DONE, REAL_DONE_RUN, REAL_DONE_RUNS, sha)
        digests = dict(REAL_DIGESTS[45218732526], **{'python3-13': 'sha256:' + '1' * 64})
        identifier = next(i for i, a in github.artifacts.items() if a['name'] == EVIDENCE_PREFIX)
        github.zips[identifier] = evidence_zip(digests)
        github.artifacts[identifier]['digest'] = 'sha256:' + hashlib.sha256(github.zips[identifier]).hexdigest()
        result, sent = self.resume_real(github, REAL_DONE, REAL_DONE_RUN, sha)
        self.assertEqual((self.code(result), result['hold']['stage'], sent), ('RESUME_KEY_MISMATCH', 'sign', []))

    def test_the_real_hold_at_the_build_finds_the_build_that_ran_and_goes_on_from_it(self):
        sha = REAL_HOLD['cycle']['source_sha']
        github = self.service(REAL_HOLD, REAL_HOLD_RUN, [REAL_BUILD_OF_THE_HOLD], sha)
        count = len(github.runs)
        result, sent = self.resume_real(github, REAL_HOLD, REAL_HOLD_RUN, sha)
        self.assertEqual(result['outcome'], 'COMPLETE', result['hold'])
        self.assertEqual(sent, list(CHAIN_ORDER[1:]))  # the build is not dispatched again: it was found and read back
        build = result['stages'][0]
        self.assertEqual((build['origin'], build['run_id'], build['dispatch_outcome'], build['proof']['by']),
                         ('INHERITED', 45206906317, 'AMBIGUOUS', 'LISTING'))
        self.assertEqual(build['proof']['step'], 'EQUAL')  # the real key of the real AMBIGUOUS dispatch is the one read again
        self.assertEqual(build['step_sha256'], REAL_HOLD['stages'][0]['step_sha256'])
        self.assertEqual(sum(run['workflow'] == CHAIN_ORDER[0] for run in github.runs.values()), 1)
        self.assertEqual(result['cycle']['window'], 'dev-v2-cycle-r45206840659')

    def test_the_real_hold_at_the_build_with_no_build_alive_dispatches_it_once_after_the_quiet_period(self):
        sha = REAL_HOLD['cycle']['source_sha']
        github = self.service(REAL_HOLD, REAL_HOLD_RUN, [], sha)
        result, sent = self.resume_real(github, REAL_HOLD, REAL_HOLD_RUN, sha)
        self.assertEqual((result['outcome'], sent), ('COMPLETE', list(CHAIN_ORDER)), result['hold'])
        # just after the earlier run ended it holds instead
        github = self.service(REAL_HOLD, REAL_HOLD_RUN, [], sha)
        ended = adapter._epoch(REAL_HOLD_RUN[2])
        result, sent = self.resume_real(github, REAL_HOLD, REAL_HOLD_RUN, sha, clock=lambda: ended + 60)
        self.assertEqual((self.code(result), sent), ('RESUME_DISPATCH_UNSETTLED', []))
        # the limit is the QUIET_SECONDS of the module: one second short holds, the limit itself goes on to the dispatch
        self.assertEqual(runner.QUIET_SECONDS, 300)
        result, sent = self.resume_real(github, REAL_HOLD, REAL_HOLD_RUN, sha, clock=lambda: ended + 299)
        self.assertEqual((self.code(result), sent), ('RESUME_DISPATCH_UNSETTLED', []))
        result, sent = self.resume_real(github, REAL_HOLD, REAL_HOLD_RUN, sha, clock=lambda: ended + 300)
        self.assertNotEqual(self.code(result), 'RESUME_DISPATCH_UNSETTLED')
        self.assertEqual(sent, ['build-scan-publish-dev.yml'])


class ResumeFollowsDevelopTests(ResumeCase):
    """The rule of the cut 3a holds for the sha of the resume, and the sha the cycle started at stays the reference."""

    def stopped(self):
        return self.first(prepare=lambda g: reject_at(g, 3))

    def test_a_resume_at_a_head_that_only_changed_inert_paths_is_proven_and_recorded(self):
        head = HEADS[0]
        github, one = self.stopped()
        github.head = head
        github.history = [(SHA, []), (head, ['docs/technical/03-workflows.md'])]
        record, sent, cycle = self.resume(github, sha=head)
        self.assertEqual(record['outcome'], 'COMPLETE', record['hold'])
        self.assertEqual(sent, list(CHAIN_ORDER[2:]))
        advance = record['continuity']['advances'][0]
        self.assertEqual((advance['base'], advance['head'], advance['previous'], advance['before_stage']), (SHA, head, SHA, 'resume'))
        self.assertEqual((record['cycle']['source_sha'], record['cycle']['runner_sha'], record['continuity']['initial_sha']), (SHA, head, SHA))
        self.assertEqual([entry['sha'] for entry in record['stages']], [SHA, SHA] + [head] * 5)
        # the release keeps the sha of its build, and the stages after it name that sha as the source
        build = github.runs[int(record['stages'][0]['run_id'])]
        release = f"r{build['id']}-a1"
        self.assertEqual((github.sources[release], record['continuity']['build_sha'], cycle.build_sha), (SHA, SHA, SHA))
        self.assertEqual(github.dispatches[-1]['body']['inputs']['source_sha'], SHA)
        self.assertEqual(github.dispatches[-1]['body']['inputs']['sha'], head)

    def test_a_resume_at_a_head_that_changed_what_the_chain_consumes_holds_before_anything(self):
        head = HEADS[0]
        for paths, code in ((['pipeline/scripts/cycle_runner.py'], 'DEVELOP_MOVED_CONSUMED'),
                            (['docs/engineering/contrato-composicao-cli-cl-09.md'], 'DEVELOP_MOVED_CONSUMED')):
            with self.subTest(paths=paths):
                github, one = self.stopped()
                github.head = head
                github.history = [(SHA, []), (head, paths)]
                count = len(github.dispatches)
                record, sent, _ = self.resume(github, sha=head)
                self.assertEqual((self.code(record), record['hold']['stage'], sent, len(github.dispatches)), (code, 'resume', [], count))
                self.assertEqual(record['hold']['evidence']['consumed_paths'], paths)
        github, one = self.stopped()
        github.head = head
        record, sent, _ = self.resume(github, sha=head)
        self.assertEqual((self.code(record), sent), ('DEVELOP_MOVED_NOT_READ', []))

    def test_a_resume_after_an_advance_the_earlier_cycle_accepted_keeps_the_chain_of_shas(self):
        first, second = HEADS[0], HEADS[1]
        github = FakeGitHub()
        github.history = [(SHA, []), (first, ['docs/a.md']), (second, ['docs/b.md'])]
        advance_after(github, 'sign-dev.yml', first)
        github, one = self.first(github=github, prepare=lambda g: reject_at(g, 4))
        self.assertEqual((self.code(one), [a['head'] for a in one['continuity']['advances']]), ('REJECTED', [first]))
        # a resume at the head the cycle was at adds no advance
        github.head = first
        record, sent, _ = self.resume(github, sha=first, prepare=lambda g: reject_at(g, len(g.dispatches) + 1))
        self.assertEqual((self.code(record), [a['head'] for a in record['continuity']['advances']]), ('REJECTED', [first]))
        self.assertEqual(compares_read(github), [f'/repos/{R}/compare/{SHA}...{first}'])
        # a resume at a later head adds one, proven against the start sha and against the last head of the record
        add_cycle_run(github, record, self.RESUME_RUN, resume=RUN_ID)
        github.head = second
        reads = len(compares_read(github))
        done, sent, _ = self.resume(github, sha=second, target=self.RESUME_RUN, run_id='45200019999')
        self.assertEqual(done['outcome'], 'COMPLETE', done['hold'])
        self.assertEqual([a['head'] for a in done['continuity']['advances']], [first, second])
        self.assertEqual(done['continuity']['advances'][1]['before_stage'], 'resume')
        self.assertEqual(compares_read(github)[reads:], [f'/repos/{R}/compare/{SHA}...{second}', f'/repos/{R}/compare/{first}...{second}'])
        self.assertEqual((done['cycle']['source_sha'], done['continuity']['build_sha']), (SHA, SHA))

    def test_a_head_back_at_the_start_sha_or_a_rewrite_of_the_last_head_is_not_followed(self):
        first = HEADS[0]
        github = FakeGitHub()
        github.history = [(SHA, []), (first, ['docs/a.md'])]
        advance_after(github, 'sign-dev.yml', first)
        github, one = self.first(github=github, prepare=lambda g: reject_at(g, 4))
        github.head = SHA
        record, sent, _ = self.resume(github, sha=SHA)
        self.assertEqual((self.code(record), record['hold']['stage'], sent), ('DEVELOP_MOVED_NOT_AHEAD', 'resume', []))
        self.assertEqual(record['hold']['detail'], 'develop is back at the sha the cycle started at')
        self.assertEqual(compares_read(github), [f'/repos/{R}/compare/{SHA}...{first}'])  # only the one of the first cycle
        # the head of the resume is an advance of the start sha that does not contain the last head of the record
        github.head = HEADS[2]
        github.history = [(SHA, []), (HEADS[2], ['docs/c.md'])]
        record, sent, _ = self.resume(github, sha=HEADS[2])
        self.assertEqual((self.code(record), sent), ('DEVELOP_MOVED_NOT_READ', []))

    def test_develop_that_moves_during_a_resume_is_followed_or_held_like_in_a_cycle(self):
        for paths, code in ((['docs/a.md'], 'COMPLETE'), (['src/x.py'], 'DEVELOP_MOVED_CONSUMED')):
            with self.subTest(paths=paths):
                github, one = self.stopped()
                github.history = [(SHA, []), (HEADS[0], paths)]
                advance_after(github, 'release-register-dev.yml', HEADS[0])
                record, sent, _ = self.resume(github)
                self.assertEqual(record['outcome'] if code == 'COMPLETE' else self.code(record), code, record['hold'])
                if code == 'COMPLETE':
                    self.assertEqual(record['continuity']['advances'][0]['before_stage'], 'consumer_smoke')
                    self.assertEqual(record['continuity']['build_sha'], SHA)
                else:
                    self.assertEqual(sent, ['release-register-dev.yml'])

    def test_the_cycle_follows_at_most_six_advances_counting_the_ones_of_the_earlier_runs(self):
        github, one = self.stopped()
        record = copy.deepcopy(one)
        previous = SHA
        for number in range(6):
            head = str(number + 1) * 40
            record['continuity']['advances'].append({'base': SHA, 'head': head, 'previous': previous, 'commits': 1, 'files': 1,
                                                      'inert_paths': ['docs/a.md'], 'before_stage': 'sign'})
            previous = head
        self.relist(github, record)
        github.head = HEADS[6]
        github.history = [(SHA, []), (HEADS[6], ['docs/z.md'])]
        result, sent, _ = self.resume(github, sha=HEADS[6])
        self.assertEqual((self.code(result), sent), ('DEVELOP_MOVED_LIMIT', []))


class ResumeCommandTests(ResumeCase):
    """The command line of the workflow: ``--from-run``."""

    def invoke(self, github, extra, run_id='45200009999', sha=SHA, attempt='1', env=None):
        out, err = io.StringIO(), io.StringIO()
        clock = Clock()
        with tempfile.TemporaryDirectory() as tmp:
            argv = ['run', '--sha', sha, '--units', 'alpha', '--cli', 'unused', '--workflows', str(WORKFLOWS),
                    '--out-dir', str(Path(tmp) / 'record'), '--journal-dir', str(Path(tmp) / 'journal'), *extra]
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                status = runner.main(argv, env or environment(attempt, run_id, sha), reader=github, transport=github,
                                     fetcher=github, ask=ask, sleep=clock.sleep, monotonic=clock.monotonic)
            record = Path(tmp) / 'record/cycle-record.json'
            return status, out.getvalue(), err.getvalue(), json.loads(record.read_text(encoding='utf-8')) if record.exists() else None

    def test_the_command_resumes_a_cycle_with_the_window_of_the_record_and_exits_0(self):
        github, one = self.first(prepare=lambda g: reject_at(g, 3))
        status, out, err, record = self.invoke(github, ['--from-run', RUN_ID])
        self.assertEqual((status, record['outcome']), (0, 'COMPLETE'), err)
        self.assertEqual(record['cycle']['window'], one['cycle']['window'])
        self.assertEqual(record['cycle']['run_id'], '45200009999')
        for secret in (ACCOUNT, ROLE, ROLE_NAME, BUCKET):
            self.assertEqual([line for line in out.splitlines() if secret in line and not line.startswith('::add-mask::')], [])

    def test_the_command_exits_3_on_a_hold_of_the_resume_and_2_on_a_context_that_is_not_the_cycle_workflow(self):
        github, one = self.first(prepare=lambda g: reject_at(g, 3))
        github.fail[('release-register-dev.yml', None)] = 'failure'
        status, out, err, record = self.invoke(github, ['--from-run', RUN_ID])
        self.assertEqual((status, record['hold']['stage'], record['hold']['code']), (3, 'register', 'RUN_NOT_SUCCESS'))
        self.assertIn('cycle HOLD', err)
        for env in (environment(GITHUB_EVENT_NAME='push'), environment(GITHUB_REF='refs/heads/other'),
                    environment(GITHUB_WORKFLOW_REF=f'{R}/.github/workflows/promote-dev.yml@refs/heads/develop')):
            status, out, err, record = self.invoke(github, ['--from-run', RUN_ID], env=env)
            self.assertEqual((status, record), (2, None))



# ---- #235 and #238: RETRY, REMEDIATE, reconciliation and FinOps in the runner ----------------------------

def smoke_timeout(github):
    github.fail[('consumer-smoke-dev.yml', None)] = 'timed_out'


def finops_params(**over):
    """The FinOps parameters of #238 as the runner reads them: a reading of the consumption taken a minute ago."""
    document = {'budget_usd': 500, 'hold_percent': 80, 'rates': {'x64': '0.008', 'arm64': '0.005'}, 'max_age_seconds': 3600,
                'limits': {'max_attempts': 3, 'max_duration_seconds': 1800, 'max_concurrent_jobs': 4},
                'planned_jobs': [{'arch': 'x64', 'minutes': 11}], 'alert_destination': 'record',
                'consumed': {'usd': '100', 'origin': 'COBRANCA_REAL'}, 'observed_at': time_text(-60)}
    document.update(over)
    return runner.cycle_finops.load_params(json.dumps(document))


def writer_cancelled_mid_step(github, workflow):
    """The writer job of ``workflow`` is cancelled while its second step runs: a runner lost during the write."""
    def shape(run, jobs):
        if run['workflow'] != workflow:
            return jobs
        steps = [{'number': 1, 'name': 'Check the dispatch inputs', 'status': 'completed', 'conclusion': 'success'},
                 {'number': 2, 'name': 'Write', 'status': 'completed', 'conclusion': 'cancelled'},
                 {'number': 3, 'name': 'Read back', 'status': 'completed', 'conclusion': 'skipped'}]
        return [dict(item, conclusion='cancelled', steps=steps) if item['name'] != 'job' else item for item in jobs]
    github.shape_jobs = shape


def writer_not_listed(github, workflow):
    """The jobs of ``workflow`` do not list the writer job at all (a name that changed, a job that was never planned)."""
    def shape(run, jobs):
        return [item for item in jobs if item['name'] == 'job'] if run['workflow'] == workflow else jobs
    github.shape_jobs = shape


def technical_params(**over):
    """The FinOps parameters with the limits only: no budget, no rate, no reading of the consumption (D60 section 8)."""
    document = {'limits': {'max_attempts': 3, 'max_duration_seconds': 1800, 'max_concurrent_jobs': 4}}
    document.update(over)
    return runner.cycle_finops.load_params(json.dumps(document))


def writer_never_started(github, workflow):
    """The writer job of ``workflow`` was skipped: nothing of the stage reached the destination."""
    def shape(run, jobs):
        if run['workflow'] != workflow:
            return jobs
        return [dict(item, conclusion='skipped', steps=[]) if item['name'] != 'job' else item for item in jobs]
    github.shape_jobs = shape


class RetryTests(ResumeCase):
    """RETRY and REMEDIATE (#235): the policy decides, the table of stages says what the runner may dispatch again."""

    def failed_once(self, workflow, conclusion='timed_out', names=('alpha',), shape=None):
        def prepare(github):
            github.fail[(workflow, None)] = conclusion
            if shape:
                shape(github, workflow)
        github, one = self.first(names, prepare=prepare)
        self.assertEqual(self.code(one), 'RUN_NOT_SUCCESS')
        return github, one

    def decision(self, record, index=-1):
        return record['decisions'][index]

    def test_a_transient_stage_that_wrote_nothing_is_dispatched_again_and_the_cycle_goes_on(self):
        github, one = self.failed_once('consumer-smoke-dev.yml')
        failed = one['stages'][-1]['run_id']
        ticker = Clock()
        record, sent, _ = self.resume(github, prepare=lambda g: g.fail.clear(), ticker=ticker)
        self.assertEqual((record['outcome'], sent), ('COMPLETE', list(CHAIN_ORDER[3:])), record['hold'])
        smoke = next(entry for entry in record['stages'] if entry['stage'] == 'consumer_smoke')
        self.assertEqual((smoke['origin'], smoke['conclusion'], smoke['run_id'] > failed), ('DISPATCHED', 'success', True))
        self.assertEqual(smoke['retried_runs'], [{'run_id': failed, 'attempt': 1, 'conclusion': 'timed_out', 'code': 'TIMEOUT',
                                                  'effect': 'NONE', 'policy': 'RETRY', 'action': 'RERUN_SAME_OP_ID'}])
        row = self.decision(record)
        self.assertEqual((row['stage'], row['run_id'], row['attempt'], row['code'], row['basis'], row['effect'], row['policy'],
                          row['action'], row['delay_seconds'], row['executed'], row['hold']),
                         ('consumer_smoke', failed, 1, 'TIMEOUT', 'RUN_CONCLUSION_TIMED_OUT', 'NONE', 'RETRY',
                          'RERUN_SAME_OP_ID', 30, 'REDISPATCH_REQUESTED', None))
        self.assertGreaterEqual(ticker.moment - 1000, 30)   # the backoff of the policy was waited, not skipped
        runs = [run for run in github.runs.values() if run['workflow'] == 'consumer-smoke-dev.yml']
        self.assertEqual(len(runs), 2)
        self.assertEqual(runs[0]['inputs'], runs[1]['inputs'])   # the same step, the same values
        self.assertEqual(runs[0]['display_title'], runs[1]['display_title'])

    def test_a_create_once_stage_that_may_have_written_is_reconciled_by_its_own_run_and_not_blindly_repeated(self):
        for workflow, stage in (('release-register-dev.yml', 'register'), ('approve-policy-dev.yml', 'approve')):
            with self.subTest(stage=stage):
                github, one = self.failed_once(workflow)
                record, sent, _ = self.resume(github, prepare=lambda g: g.fail.clear())
                self.assertEqual((record['outcome'], sent), ('COMPLETE', list(CHAIN_ORDER[CHAIN_ORDER.index(workflow):])),
                                 record['hold'])
                row = self.decision(record)
                self.assertEqual((row['stage'], row['code'], row['effect'], row['failure_class'], row['policy'], row['action'],
                                  row['delay_seconds'], row['executed']),
                                 (stage, 'TIMEOUT', 'UNKNOWN', 'REMEDIABLE', 'REMEDIATE', 'RECONCILE', 0, 'REDISPATCH_REQUESTED'))
                runs = [run for run in github.runs.values() if run['workflow'] == workflow]
                self.assertEqual((len(runs), runs[0]['inputs'] == runs[1]['inputs']), (2, True))

    def test_a_writer_lost_during_the_write_is_reconciled_before_anything_is_repeated(self):
        # the run was cancelled while a step of the writer ran: the effect is unknown, the cause is an interrupted operation
        github, one = self.failed_once('release-register-dev.yml', 'cancelled', shape=writer_cancelled_mid_step)
        record, sent, _ = self.resume(github, prepare=lambda g: g.fail.clear())
        self.assertEqual((record['outcome'], sent), ('COMPLETE', list(CHAIN_ORDER[2:])), record['hold'])
        row = self.decision(record)
        self.assertEqual((row['code'], row['basis'], row['effect'], row['policy'], row['action'], row['executed']),
                         ('INTERRUPTED_OPERATION', 'WRITER_JOB_CANCELLED_WHILE_A_STEP_RAN', 'UNKNOWN', 'REMEDIATE', 'RECONCILE',
                          'REDISPATCH_REQUESTED'))
        # nothing later ran before the stage that may have written was read again by its own run
        order = [run['workflow'] for run in sorted(github.runs.values(), key=lambda run: run['id'])
                 if run['workflow'] in CHAIN_ORDER]
        self.assertEqual(order[:5], list(CHAIN_ORDER[:3]) + ['release-register-dev.yml', 'consumer-smoke-dev.yml'])

    def test_the_stages_with_no_read_that_reconciles_them_are_held_and_nothing_is_dispatched(self):
        cases = (
            # (workflow, conclusion, shape, hold code, class of the cause)
            ('sign-dev.yml', 'timed_out', None, 'RECONCILE_NOT_AVAILABLE', 'REMEDIABLE'),
            ('sign-dev.yml', 'cancelled', writer_cancelled_mid_step, 'RECONCILE_NOT_AVAILABLE', 'REMEDIABLE'),
            ('promote-dev.yml', 'timed_out', None, 'PROMOTE_NOT_REDISPATCHED', 'REMEDIABLE'),
            ('promote-dev.yml', 'cancelled', writer_cancelled_mid_step, 'PROMOTE_NOT_REDISPATCHED', 'REMEDIABLE'),
            # a promotion that provably wrote nothing is still not dispatched again
            ('promote-dev.yml', 'timed_out', writer_never_started, 'PROMOTE_NOT_REDISPATCHED', 'TRANSIENT'),
        )
        for workflow, conclusion, shape, hold, klass in cases:
            with self.subTest(workflow=workflow, conclusion=conclusion, shape=getattr(shape, '__name__', None)):
                github, one = self.failed_once(workflow, conclusion, shape=shape)
                record, sent, _ = self.resume(github, prepare=lambda g: g.fail.clear())
                self.assertEqual((record['outcome'], self.code(record), sent), ('HOLD', hold, []))
                row = self.decision(record)
                self.assertEqual((row['failure_class'], row['executed'], row['hold']), (klass, None, hold))
                self.assertEqual(self.stages(record)[-1], (STAGE_OF[workflow], 'CARRIED'))
                self.assertEqual(record['stages'][-1]['run_id'], one['stages'][-1]['run_id'])

    def test_a_refusal_of_a_gate_or_a_cause_nobody_proved_is_never_dispatched_again_at_any_stage(self):
        for workflow in CHAIN_ORDER:
            for conclusion in ('failure', 'cancelled'):
                with self.subTest(workflow=workflow, conclusion=conclusion):
                    github, one = self.failed_once(workflow, conclusion)
                    record, sent, _ = self.resume(github, prepare=lambda g: g.fail.clear())
                    self.assertEqual((record['outcome'], self.code(record), sent), ('HOLD', 'RETRY_NOT_AUTHORIZED', []))
                    row = self.decision(record)
                    self.assertEqual((row['code'], row['policy'], row['reason'], row['hold'], row['executed']),
                                     (None, 'HOLD', 'UNKNOWN_CAUSE', 'RETRY_NOT_AUTHORIZED', None))

    def test_the_causes_that_the_policy_calls_permanent_are_held_even_when_the_api_proves_them(self):
        class Named(runner.Cycle):
            cause = None

            def failure_code(self, stage, observation):
                return self.cause
        for cause in ('SCAN_FAILED', 'TRUST_FAILED', 'POLICY_REFUSED', 'ACCESS_DENIED', 'INTEGRITY_VIOLATION'):
            with self.subTest(cause=cause):
                github, one = self.failed_once('consumer-smoke-dev.yml')
                Named.cause = cause
                record, sent, _ = self.resume(github, prepare=lambda g: g.fail.clear(), cls=Named)
                self.assertEqual((self.code(record), sent, self.decision(record)['reason']), ('RETRY_NOT_AUTHORIZED', [], cause))

    def test_the_cause_is_read_from_the_jobs_by_get_and_never_from_a_log(self):
        github, one = self.failed_once('consumer-smoke-dev.yml')
        failed = one['stages'][-1]['run_id']
        before = len(github.reads)
        record, sent, _ = self.resume(github, prepare=lambda g: g.fail.clear())
        reads = [path for path, _ in github.reads[before:]]
        jobs = [path for path in reads if path == f'/repos/{R}/actions/runs/{failed}/attempts/1/jobs']
        self.assertGreaterEqual(len(jobs), 2)    # the read-back of the run and the read of the evidence
        self.assertEqual([path for path in reads if '/logs' in path or 'annotations' in path or 'check-runs' in path], [])

    def test_the_evidence_is_read_once_per_run_and_never_reused_for_another_run(self):
        github = FakeGitHub()
        with tempfile.TemporaryDirectory() as tmp:
            cycle = make_cycle(github, ('alpha',), tmp)
        cycle._writers = []
        for number, conclusion, code in ((1, 'timed_out', 'TIMEOUT'), (2, 'failure', None), (3, 'timed_out', 'TIMEOUT')):
            run = add_run(github, 45200000300 + number, 'consumer-smoke-dev.yml', 'x', SHA, time_text(-5), conclusion)
            observation = {'run': {'id': run['id'], 'run_attempt': 1}, 'conclusion': conclusion}
            before = len(github.reads)
            self.assertEqual(cycle.failure_code('consumer_smoke', observation), code)
            self.assertEqual(cycle.failure_code('consumer_smoke', observation), code)
            self.assertEqual(len(github.reads) - before, 1)   # the second question is answered from what was read

    def test_the_decision_names_the_steps_that_did_not_succeed_and_nothing_else_of_the_jobs(self):
        github, one = self.failed_once('sign-dev.yml', 'cancelled', shape=writer_cancelled_mid_step)
        record, sent, _ = self.resume(github, prepare=lambda g: g.fail.clear())
        self.assertEqual((self.code(record), sent), ('RECONCILE_NOT_AVAILABLE', []))
        evidence = record['hold']['evidence']
        self.assertEqual((evidence['cause'], evidence['cause_basis'], evidence['attempt']),
                         ('INTERRUPTED_OPERATION', 'WRITER_JOB_CANCELLED_WHILE_A_STEP_RAN', 1))
        writer = next(job for job in evidence['jobs'] if job['name'] != 'job')
        self.assertEqual((writer['conclusion'], writer['steps'], writer['steps_ran'], writer['steps_not_success']),
                         ('cancelled', 3, 2, [{'number': 2, 'name': 'Write', 'conclusion': 'cancelled'}]))
        text = json.dumps(record)
        for secret in (ACCOUNT, ROLE, ROLE_NAME, BUCKET):
            self.assertNotIn(secret, text)

    def test_the_policy_limit_of_attempts_counts_the_failed_runs_of_the_stage_and_holds_at_the_limit(self):
        for earlier, outcome in ((1, 'COMPLETE'), (2, 'HOLD')):   # 2 failed attempts so far still retry, 3 do not
            with self.subTest(earlier=earlier):
                github, one = self.failed_once('consumer-smoke-dev.yml')
                failed = one['stages'][-1]
                title, inputs = github.runs[failed['run_id']]['display_title'], github.runs[failed['run_id']]['inputs']
                lineage = []
                for number in range(1, earlier + 1):   # earlier attempts of the stage, failed, that the record names
                    add_run(github, 45200000040 + number, 'consumer-smoke-dev.yml', title, SHA, time_text(-700 + number),
                            'timed_out', inputs=inputs)
                    lineage.append({'run_id': 45200000040 + number, 'attempt': 1, 'conclusion': 'timed_out'})
                shortened = copy.deepcopy(one)
                shortened['stages'][-1]['retried_runs'] = copy.deepcopy(lineage)
                self.relist(github, shortened)
                count = len(github.dispatches)
                record, sent, _ = self.resume(github, prepare=lambda g: g.fail.clear())
                self.assertEqual(record['outcome'], outcome, record['hold'])
                row = self.decision(record)
                self.assertEqual(row['attempt'], earlier + 1)
                if outcome == 'HOLD':
                    self.assertEqual((self.code(record), row['reason'], row['policy'], len(github.dispatches)),
                                     ('RETRY_NOT_AUTHORIZED', 'MAX_ATTEMPTS', 'HOLD', count))
                else:
                    smoke = next(entry for entry in record['stages'] if entry['stage'] == 'consumer_smoke')
                    self.assertEqual([item['run_id'] for item in smoke['retried_runs']],
                                     [item['run_id'] for item in lineage] + [failed['run_id']])

    def test_a_stage_that_keeps_failing_is_dispatched_again_once_per_resume_and_the_resumes_are_limited(self):
        github, one = self.failed_once('consumer-smoke-dev.yml')
        previous, target, runs = one, RUN_ID, [one['stages'][-1]['run_id']]
        for number in (1, 2):
            run_id = f'4520000{number}999'
            record, sent, _ = self.resume(github, target=target, run_id=run_id)   # the failure persists
            self.assertEqual((self.code(record), sent), ('RUN_NOT_SUCCESS', ['consumer-smoke-dev.yml']), number)
            smoke = record['stages'][-1]
            self.assertEqual([item['run_id'] for item in smoke['retried_runs']], runs)   # the lineage grows by the failed run
            runs.append(smoke['run_id'])
            add_cycle_run(github, record, run_id, resume=target)
            previous, target = record, run_id
        self.assertEqual(len(runs), 3)
        count = len(github.dispatches)
        third, sent, _ = self.resume(github, target=target, run_id='45200039999')
        self.assertEqual((self.code(third), sent, len(github.dispatches)), ('RESUME_LIMIT', [], count))

    def test_the_stage_of_a_retried_run_is_proven_again_by_a_later_resume_without_taking_the_failed_run_for_it(self):
        github, one = self.failed_once('consumer-smoke-dev.yml')
        def prepare(g):   # the smoke is dispatched again and succeeds, the dispatch of the approval is rejected
            g.fail.clear()
            return reject_at(g, len(g.dispatches) + 2)
        record, sent, _ = self.resume(github, prepare=prepare)
        self.assertEqual((self.code(record), record['hold']['stage'], sent), ('REJECTED', 'approve',
                                                                           ['consumer-smoke-dev.yml', 'approve-policy-dev.yml']))
        add_cycle_run(github, record, self.RESUME_RUN, resume=RUN_ID)
        again, sent, _ = self.resume(github, target=self.RESUME_RUN, run_id='45200019999')
        self.assertEqual((again['outcome'], sent), ('COMPLETE', list(CHAIN_ORDER[4:])), again['hold'])
        smoke = next(entry for entry in again['stages'] if entry['stage'] == 'consumer_smoke')
        self.assertEqual((smoke['origin'], smoke['proof']['by']), ('INHERITED', 'RECORD'))

    def test_the_lineage_of_a_stage_is_checked_against_the_listing(self):
        github, one = self.failed_once('consumer-smoke-dev.yml')
        failed = one['stages'][-1]
        title = github.runs[failed['run_id']]['display_title']
        shortened = copy.deepcopy(one)
        shortened['stages'][-1]['retried_runs'] = [{'run_id': 45200000041, 'attempt': 1, 'conclusion': 'timed_out'}]
        self.relist(github, shortened)
        count = len(github.dispatches)
        record, sent, _ = self.resume(github, prepare=lambda g: g.fail.clear())    # the run it names is not listed
        self.assertEqual((self.code(record), sent, len(github.dispatches)), ('RESUME_STAGE_DIVERGED', [], count))
        add_run(github, 45200000041, 'consumer-smoke-dev.yml', title, SHA, time_text(-700), 'timed_out', inputs={})
        add_run(github, 45200000042, 'consumer-smoke-dev.yml', title, SHA, time_text(-690), 'timed_out', inputs={})
        record, sent, _ = self.resume(github, prepare=lambda g: g.fail.clear(), run_id='45200001999')   # one the record does not name
        self.assertEqual((self.code(record), sent, len(github.dispatches)), ('STAGE_RUN_AMBIGUOUS', [], count))

    def test_a_lineage_that_is_not_of_the_shape_is_an_invalid_record(self):
        github, one = self.failed_once('consumer-smoke-dev.yml')
        run_id = one['stages'][-1]['run_id']
        good = {'run_id': 45200000041, 'attempt': 1, 'conclusion': 'timed_out'}
        for name, lineage in (('not a list', 'x'), ('not objects', [1]), ('no run', [{'attempt': 1, 'conclusion': 'x'}]),
                              ('no attempt', [{'run_id': 4, 'conclusion': 'x'}]), ('no conclusion', [{'run_id': 4, 'attempt': 1}]),
                              ('boolean run', [dict(good, run_id=True)]), ('duplicate', [good, good]),
                              ('the run itself', [dict(good, run_id=run_id)])):
            with self.subTest(case=name):
                bad = copy.deepcopy(one)
                bad['stages'][-1]['retried_runs'] = lineage
                self.relist(github, bad)
                record, sent, _ = self.resume(github, prepare=lambda g: g.fail.clear())
                self.assertEqual((self.code(record), sent), ('RESUME_RECORD_INVALID', []))

    def test_a_second_writer_is_refused_the_destination_in_use_holds_the_retry_and_it_is_dispatched_later_once(self):
        github, one = self.failed_once('release-register-dev.yml')
        failed = one['stages'][-1]['run_id']
        busy = add_run(github, 45200000050, 'promote-dev.yml', 'promote DEV r1-a1 window x', SHA, time_text(-30),
                       status='in_progress')
        count = len(github.dispatches)
        record, sent, _ = self.resume(github, prepare=lambda g: g.fail.clear())
        self.assertEqual((record['outcome'], self.code(record), sent, len(github.dispatches)), ('HOLD', 'DESTINATION_BUSY', [], count))
        entry = record['stages'][-1]
        self.assertEqual((entry['stage'], entry['run_id'], entry['dispatch_outcome']), ('register', None, 'DESTINATION_BUSY'))
        self.assertEqual([item['run_id'] for item in entry['retried_runs']], [failed])   # the failed run is not lost
        self.assertEqual(self.decision(record)['executed'], 'REDISPATCH_REQUESTED')
        busy.update(status='completed', conclusion='success')    # the writer that held the group ended
        add_cycle_run(github, record, self.RESUME_RUN, resume=RUN_ID)
        again, sent, _ = self.resume(github, target=self.RESUME_RUN, run_id='45200019999')
        self.assertEqual((again['outcome'], sent), ('COMPLETE', list(CHAIN_ORDER[2:])), again['hold'])
        register = next(item for item in again['stages'] if item['stage'] == 'register')
        self.assertEqual([item['run_id'] for item in register['retried_runs']], [failed])   # counted once, not twice
        self.assertEqual(len([run for run in github.runs.values() if run['workflow'] == 'release-register-dev.yml']), 2)

    def test_the_budget_check_that_holds_a_retry_keeps_the_failed_run_and_the_next_resume_retries_once(self):
        github, one = self.failed_once('consumer-smoke-dev.yml')
        failed = one['stages'][-1]['run_id']
        at_cap = finops_params(consumed={'usd': '500', 'origin': 'COBRANCA_REAL'})
        count = len(github.dispatches)
        record, sent, _ = self.resume(github, prepare=lambda g: g.fail.clear(), finops_params=at_cap)
        self.assertEqual((record['outcome'], self.code(record), sent, len(github.dispatches)), ('HOLD', 'BUDGET_HOLD', [], count))
        kept = record['stages'][-1]
        self.assertEqual((kept['stage'], kept['run_id'], kept['origin'], kept['conclusion']), ('consumer_smoke', failed, 'CARRIED', 'timed_out'))
        self.assertNotIn('retried_runs', kept)   # the failed run is the entry itself: it is counted once
        add_cycle_run(github, record, self.RESUME_RUN, resume=RUN_ID)
        again, sent, _ = self.resume(github, target=self.RESUME_RUN, run_id='45200019999', finops_params=finops_params())
        self.assertEqual((again['outcome'], sent), ('COMPLETE', list(CHAIN_ORDER[3:])), again['hold'])
        smoke = next(item for item in again['stages'] if item['stage'] == 'consumer_smoke')
        self.assertEqual([item['run_id'] for item in smoke['retried_runs']], [failed])

    def test_the_limits_of_attempts_and_duration_are_configurable_and_hold_the_retry(self):
        github, one = self.failed_once('consumer-smoke-dev.yml')
        failed = one['stages'][-1]
        github.runs[45200000041] = dict(github.runs[failed['run_id']], id=45200000041, created_at=time_text(-700),
                                        run_started_at=time_text(-700))
        seeded = copy.deepcopy(one)   # one earlier attempt that the record names: the failed run in hand is the second
        seeded['stages'][-1]['retried_runs'] = [{'run_id': 45200000041, 'attempt': 1, 'conclusion': 'timed_out'}]
        self.relist(github, seeded)
        count = len(github.dispatches)
        record, sent, _ = self.resume(github, prepare=lambda g: g.fail.clear(), limits=runner.retry.RetryLimits(max_attempts=2),
                                      run_id='45200001999')
        self.assertEqual((self.code(record), sent, len(github.dispatches), self.decision(record)['reason']),
                         ('RETRY_NOT_AUTHORIZED', [], count, 'MAX_ATTEMPTS'))
        # the same record with the limit of the policy by default (3) is retried: the limit is the parameter
        record, sent, _ = self.resume(github, prepare=lambda g: g.fail.clear(), run_id='45200002999')
        self.assertEqual((record['outcome'], sent[0]), ('COMPLETE', 'consumer-smoke-dev.yml'), record['hold'])
        # the duration: a backoff that does not fit in max_duration_seconds is a HOLD, not a wait that goes nowhere
        github, one = self.failed_once('consumer-smoke-dev.yml')
        record, sent, _ = self.resume(github, prepare=lambda g: g.fail.clear(),
                                      limits=runner.retry.RetryLimits(max_duration_seconds=10))
        self.assertEqual((self.code(record), sent, self.decision(record)['reason']),
                         ('RETRY_NOT_AUTHORIZED', [], 'MAX_DURATION_BEFORE_NEXT'))

    def test_the_effect_is_none_only_with_the_writer_job_listed_and_not_begun(self):
        # review of #282: with the writer job absent from the listing a timed out sign used to be dispatched again
        for workflow, stage in (('sign-dev.yml', 'sign'), ('build-scan-publish-dev.yml', 'build')):
            with self.subTest(stage=stage):
                github, one = self.failed_once(workflow, 'timed_out', shape=writer_not_listed)
                count = len(github.dispatches)
                record, sent, _ = self.resume(github, prepare=lambda g: g.fail.clear())
                self.assertEqual((record['outcome'], self.code(record), sent, len(github.dispatches)),
                                 ('HOLD', 'RECONCILE_NOT_AVAILABLE', [], count))
                row = self.decision(record)
                self.assertEqual((row['code'], row['effect'], row['policy'], row['executed']), ('TIMEOUT', 'UNKNOWN', 'REMEDIATE', None))
        # the writer listed and skipped is the positive proof: the build is dispatched again
        github, one = self.failed_once('build-scan-publish-dev.yml', 'timed_out', shape=writer_never_started)
        record, sent, _ = self.resume(github, prepare=lambda g: g.fail.clear())
        self.assertEqual((record['outcome'], sent[0]), ('COMPLETE', 'build-scan-publish-dev.yml'), record['hold'])
        self.assertEqual((self.decision(record)['effect'], self.decision(record)['policy']), ('NONE', 'RETRY'))

    def test_a_stage_dispatched_again_and_inherited_keeps_its_failed_attempts_through_the_next_resumes(self):
        # review of #282, P2-1: the inherited entry lost retried_runs and the third resume stopped on STAGE_RUN_AMBIGUOUS
        github, one = self.failed_once('consumer-smoke-dev.yml')
        failed = one['stages'][-1]['run_id']
        limits = runner.retry.RetryLimits(max_attempts=5)

        def reject_approve(g):   # the smoke is dispatched again and succeeds, the dispatch of the approval is rejected
            g.fail.clear()
            return reject_at(g, len(g.dispatches) + 2)
        first, _, _ = self.resume(github, prepare=reject_approve, run_id='45200001999', limits=limits)
        self.assertEqual((self.code(first), first['hold']['stage']), ('REJECTED', 'approve'))
        add_cycle_run(github, first, '45200001999', resume=RUN_ID)
        second, sent, _ = self.resume(github, target='45200001999', run_id='45200002999', limits=limits,
                                      prepare=lambda g: reject_at(g, len(g.dispatches) + 1))
        self.assertEqual((self.code(second), sent), ('REJECTED', ['approve-policy-dev.yml']), second['hold'])
        inherited = next(entry for entry in second['stages'] if entry['stage'] == 'consumer_smoke')
        self.assertEqual((inherited['origin'], [item['run_id'] for item in inherited['retried_runs']]), ('INHERITED', [failed]))
        self.assertIn(str(failed), second['finops']['measurement']['by_run'])   # the failed attempt is still measured
        add_cycle_run(github, second, '45200002999', resume='45200001999')
        third, sent, _ = self.resume(github, target='45200002999', run_id='45200003999', limits=limits)
        self.assertEqual((third['outcome'], sent), ('COMPLETE', list(CHAIN_ORDER[4:])), third['hold'])
        smoke = next(entry for entry in third['stages'] if entry['stage'] == 'consumer_smoke')
        self.assertEqual([item['run_id'] for item in smoke['retried_runs']], [failed])
        self.assertIn(str(failed), third['finops']['measurement']['by_run'])

    def test_the_duration_is_counted_from_the_start_of_the_run_that_decides_and_the_edge_is_the_limit(self):
        for elapsed, outcome in ((1760, 'COMPLETE'), (1770, 'HOLD')):   # the 30 s of backoff must still fit in 1800 s
            with self.subTest(elapsed=elapsed):
                github, one = self.failed_once('consumer-smoke-dev.yml')
                cycle = make_resume(github, ('alpha',), self.dir(), RUN_ID, self.RESUME_RUN)
                github.fail.clear()
                cycle.started -= elapsed   # the time that went by since this run started, when it decides
                with contextlib.redirect_stdout(io.StringIO()):
                    record = cycle.run()
                self.assertEqual(record['outcome'], outcome, record['hold'])
                if outcome == 'HOLD':
                    self.assertEqual((self.code(record), self.decision(record)['reason']),
                                     ('RETRY_NOT_AUTHORIZED', 'MAX_DURATION_BEFORE_NEXT'))
        beyond = make_resume(FakeGitHub(), ('alpha',), self.dir(), RUN_ID, self.RESUME_RUN, clock=lambda: 12345.0)
        self.assertEqual(beyond.started, 12345.0)   # the anchor is the clock of the run when it starts

    def test_the_repair_a_create_once_stage_may_get_is_a_reconciliation_and_nothing_else(self):
        with tempfile.TemporaryDirectory() as tmp:
            cycle = make_cycle(FakeGitHub(), ('alpha',), tmp)
        policy = runner.retry
        for stage in ('register', 'approve'):
            for action, allowed in (('RECONCILE', True), ('REPLAN', False), ('REPRODUCE_EVIDENCE', False), ('RERUN_SAME_OP_ID', False), (None, False)):
                with self.subTest(stage=stage, action=action):
                    decision = policy.Decision(policy.REMEDIATE, 'X', policy.REMEDIABLE, action)
                    refusal = cycle.may_redispatch(stage, decision)
                    self.assertEqual(refusal is None, allowed)
                    if not allowed:
                        self.assertEqual(refusal[0], 'RECONCILE_NOT_AVAILABLE')
        for stage in runner.STAGES:   # a RETRY is a new dispatch of every stage but the promotion
            retry_decision = policy.Decision(policy.RETRY, 'TIMEOUT', policy.TRANSIENT, 'RERUN_SAME_OP_ID')
            self.assertEqual(cycle.may_redispatch(stage, retry_decision) is None, stage != 'promote', stage)

    def test_the_decisions_kept_in_the_record_are_capped(self):
        github, one = self.failed_once('consumer-smoke-dev.yml', 'failure')
        original = runner.MAX_DECISIONS
        runner.MAX_DECISIONS = 0
        try:
            record, sent, _ = self.resume(github, prepare=lambda g: g.fail.clear())
        finally:
            runner.MAX_DECISIONS = original
        self.assertEqual((self.code(record), record['decisions']), ('RETRY_NOT_AUTHORIZED', []))   # the HOLD itself is not lost
        again, _, _ = self.resume(github, run_id='45200001999')
        self.assertEqual(len(again['decisions']), 1)

    def test_a_hold_of_the_cycle_of_one_unit_does_not_stop_the_cycle_of_another_unit(self):
        github, one = self.failed_once('consumer-smoke-dev.yml', 'failure', names=('alpha',))
        self.assertEqual(one['hold']['stage'], 'consumer_smoke')
        github.fail.clear()
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
            other = make_cycle(github, ('beta',), tmp, run_id='45200000777').run()
        self.assertEqual(other['outcome'], 'COMPLETE', other['hold'])
        self.assertEqual(other['cycle']['units'], ['beta'])



class FinopsInTheCycleTests(ResumeCase):
    """FinOps (#238): the consumption of the cycle is measured, the budget is checked before each dispatch, the alert is emitted."""

    def fresh(self, names=('alpha',), github=None, **over):
        github = github or FakeGitHub()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            record = make_cycle(github, names, self.dir(), **over).run()
        return github, record, out.getvalue()

    def test_without_parameters_the_consumption_is_measured_and_nothing_is_checked(self):
        github, record, out = self.fresh()
        self.assertEqual(record['outcome'], 'COMPLETE')
        finops = record['finops']
        self.assertEqual((finops['configured'], finops['preflights'], finops['alert']), (False, [], None))
        measurement = finops['measurement']
        # the run of the runner is in progress while it measures: it is named, left out, and the report is partial
        self.assertEqual((measurement['complete'], measurement['problems'], measurement['runs_read'],
                          sorted(measurement['by_workflow'])),
                         (False, [f'RUN_IN_PROGRESS_NOT_COUNTED run={RUN_ID}'], 7, sorted(CHAIN_ORDER)))
        self.assertEqual(list(measurement['by_unit']), ['alpha'])
        self.assertEqual(finops['limits'], {'max_attempts': 3, 'max_duration_seconds': 1800})
        self.assertNotIn('FinOps', out)

    def test_a_resume_measures_the_whole_cycle_the_earlier_runs_and_the_failed_attempt_included(self):
        github, one = self.failed_cycle()
        failed = one['stages'][-1]['run_id']
        # the run that is resuming is listed and in progress, as it is while it measures
        add_run(github, int(self.RESUME_RUN), 'cycle-dev.yml', f"cycle DEV alpha at {SHA} resume {RUN_ID}", SHA, time_text(-60),
                status='in_progress')
        record, sent, _ = self.resume(github, prepare=lambda g: g.fail.clear())
        self.assertEqual(record['outcome'], 'COMPLETE', record['hold'])
        measurement = record['finops']['measurement']
        self.assertEqual((measurement['complete'], measurement['problems'], measurement['jobs_not_counted']),
                         (False, [f'RUN_IN_PROGRESS_NOT_COUNTED run={self.RESUME_RUN}'], {}))
        runs = set(measurement['by_run'])
        self.assertIn(str(failed), runs)                  # the failed attempt consumed minutes too
        self.assertIn(RUN_ID, runs)                       # the cycle run of the earlier attempt of the cycle
        self.assertNotIn(self.RESUME_RUN, runs)           # the run in progress has no ended job to count
        self.assertEqual(measurement['runs_read'], 9)     # seven stages, the failed smoke, the earlier cycle run
        self.assertEqual(list(measurement['by_unit']), ['alpha'])

    def failed_cycle(self):
        return self.first(prepare=smoke_timeout)

    def test_a_run_whose_jobs_cannot_be_read_makes_the_measurement_incomplete_and_the_cycle_still_ends_as_it_did(self):
        github = FakeGitHub()
        real = github.get

        def get(path, query):
            return (500, {}) if path.endswith('/jobs') and 'filter' in query else real(path, query)
        github.get = get
        _, record, _ = self.fresh(github=github)
        self.assertEqual(record['outcome'], 'COMPLETE')
        measurement = record['finops']['measurement']
        self.assertEqual((measurement['complete'], len(measurement['problems'])), (False, 8))   # seven runs, and the run in progress

    def test_a_measurement_that_breaks_never_changes_the_outcome(self):
        original = runner.cycle_finops.measure
        runner.cycle_finops.measure = lambda *arguments, **keywords: (_ for _ in ()).throw(RuntimeError('boom'))
        try:
            _, record, _ = self.fresh()
        finally:
            runner.cycle_finops.measure = original
        self.assertEqual(record['outcome'], 'COMPLETE')
        self.assertEqual(record['finops']['measurement'], {'complete': False, 'problems': ['NOT_MEASURED RuntimeError']})

    def test_every_dispatch_is_checked_first_with_the_attempt_it_is_for(self):
        github, record, out = self.fresh(finops_params=finops_params())
        self.assertEqual(record['outcome'], 'COMPLETE')
        checks = record['finops']['preflights']
        self.assertEqual([(item['stage'], item['attempt'], item['decision']) for item in checks],
                         [(stage, 1, 'PASS') for stage, _ in runner.planned(['alpha'])])
        self.assertEqual(len(checks), len(github.dispatches))
        self.assertTrue(record['finops']['configured'])

    def test_a_retry_is_checked_as_the_attempt_it_is_and_the_limits_of_the_parameters_are_the_limits_of_the_cycle(self):
        github, one = self.failed_cycle()
        params = finops_params()
        record, sent, _ = self.resume(github, prepare=lambda g: g.fail.clear(), finops_params=params,
                                      limits=runner.retry.RetryLimits(max_attempts=3, max_duration_seconds=1800))
        smoke = [item for item in record['finops']['preflights'] if item['stage'] == 'consumer_smoke']
        self.assertEqual([(item['attempt'], item['decision']) for item in smoke], [(2, 'PASS')])

    def test_the_estimate_of_the_threshold_is_reported_and_stops_nothing_by_default(self):
        crossing = finops_params(consumed={'usd': '420', 'origin': 'COBRANCA_REAL'})
        github, record, out = self.fresh(finops_params=crossing)
        self.assertEqual(record['outcome'], 'COMPLETE', record['hold'])
        self.assertTrue(all(item['reported'] == ['ACIMA_DO_LIMIAR'] and item['blocking'] == []
                            for item in record['finops']['preflights']))
        self.assertIn('the budget check reports ACIMA_DO_LIMIAR and does not stop the dispatch', out)

    def test_the_threshold_holds_the_cycle_before_the_first_dispatch_when_the_owner_asks_and_it_is_a_hold_not_a_bypass(self):
        crossing = finops_params(consumed={'usd': '420', 'origin': 'COBRANCA_REAL'}, on_threshold='hold')
        github, record, _ = self.fresh(finops_params=crossing)
        self.assertEqual((record['outcome'], record['hold']['code'], record['hold']['stage']), ('HOLD', 'BUDGET_HOLD', 'build'))
        self.assertEqual((github.dispatches, record['stages']), ([], []))
        self.assertEqual(record['hold']['evidence']['finops']['blocking'], ['ACIMA_DO_LIMIAR'])

    def test_the_cap_and_a_limit_hold_in_every_mode_and_nothing_is_dispatched(self):
        for name, over, reason in (
                ('cap', {'consumed': {'usd': '500', 'origin': 'COBRANCA_REAL'}}, 'TETO_ATINGIDO'),
                ('duration', {'planned_jobs': [{'arch': 'x64', 'minutes': 31}]}, 'DURACAO_ACIMA_DO_LIMITE')):
            for mode in ('report', 'hold'):
                with self.subTest(case=name, mode=mode):
                    github, record, _ = self.fresh(finops_params=finops_params(on_threshold=mode, **over))
                    self.assertEqual((record['outcome'], record['hold']['code'], github.dispatches), ('HOLD', 'BUDGET_HOLD', []))
                    self.assertIn(reason, record['hold']['evidence']['finops']['blocking'])

    def test_a_budget_hold_in_the_middle_of_the_cycle_stops_the_next_dispatch_and_the_ones_before_stay_proven(self):
        github = FakeGitHub()
        params = finops_params()
        original = runner.cycle_finops.check
        calls = []

        def check(parameters, **keywords):   # the cap is reached after the registration
            calls.append(keywords['attempts'])
            result = original(parameters, **keywords)
            if len(calls) == 4:
                result = dict(result, decision='HOLD', blocking=['TETO_ATINGIDO'], reasons=['TETO_ATINGIDO'])
            return result
        runner.cycle_finops.check = check
        try:
            _, record, _ = self.fresh(github=github, finops_params=params)
        finally:
            runner.cycle_finops.check = original
        self.assertEqual((record['hold']['code'], record['hold']['stage']), ('BUDGET_HOLD', 'consumer_smoke'))
        self.assertEqual(workflows_dispatched(github), list(CHAIN_ORDER[:3]))
        self.assertEqual([entry['conclusion'] for entry in record['stages']], ['success'] * 3)

    def test_the_alert_is_emitted_once_to_the_declared_destination_with_no_amount(self):
        params = finops_params(consumed={'usd': '480', 'origin': 'COBRANCA_REAL'}, alert_destination='log')
        github, record, out = self.fresh(finops_params=params)
        lines = [line for line in out.splitlines() if 'FinOps' in line and line.startswith('::')]
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].startswith('::warning::FinOps: the consumption read is at the 90% level of the budget'))
        self.assertEqual((record['finops']['alert']['level'], record['finops']['alert']['destination']), (90, 'log'))
        for amount in ('480', '500'):
            self.assertNotIn(amount, json.dumps(record['finops']) + out)
        quiet, record, out = self.fresh(finops_params=finops_params(consumed={'usd': '300', 'origin': 'COBRANCA_REAL'}))
        self.assertEqual((record['finops']['alert']['level'], 'FinOps' in out), (50, False))   # the record destination: no annotation

    def test_the_alert_is_emitted_even_when_the_cycle_is_held_before_it_dispatches(self):
        params = finops_params(consumed={'usd': '500', 'origin': 'COBRANCA_REAL'}, alert_destination='log')
        github, record, out = self.fresh(finops_params=params)
        self.assertEqual((record['hold']['code'], github.dispatches), ('BUDGET_HOLD', []))
        self.assertEqual(len([line for line in out.splitlines() if line.startswith('::warning::FinOps')]), 1)

    def test_the_alert_of_a_cycle_is_said_once_not_once_per_resume(self):
        said = lambda out: [line for line in out.splitlines() if line.startswith('::') and 'FinOps' in line]
        params = finops_params(consumed={'usd': '300', 'origin': 'COBRANCA_REAL'}, alert_destination='log')
        github = FakeGitHub()
        smoke_timeout(github)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            one = make_cycle(github, ('alpha',), self.dir(), finops_params=params).run()
        self.assertEqual((one['hold']['code'], len(said(out.getvalue())), one['finops']['alert']['emitted_levels']), ('RUN_NOT_SUCCESS', 1, [50]))
        add_cycle_run(github, one)
        github.fail.clear()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            two = make_resume(github, ('alpha',), self.dir(), RUN_ID, self.RESUME_RUN, finops_params=params).run()
        self.assertEqual((two['outcome'], said(out.getvalue()), two['finops']['alert']['emitted_levels'], two['finops']['alert']['level']),
                         ('COMPLETE', [], [50], 50))    # the level is in the record, nothing is said again
        # a higher level is a new thing to say, once
        github2 = FakeGitHub()
        smoke_timeout(github2)
        with contextlib.redirect_stdout(io.StringIO()):
            one = make_cycle(github2, ('alpha',), self.dir(), finops_params=params).run()
        add_cycle_run(github2, one)
        github2.fail.clear()
        higher = finops_params(consumed={'usd': '480', 'origin': 'COBRANCA_REAL'}, alert_destination='log')
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            two = make_resume(github2, ('alpha',), self.dir(), RUN_ID, self.RESUME_RUN, finops_params=higher).run()
        self.assertEqual((len(said(out.getvalue())), two['finops']['alert']['emitted_levels']), (1, [50, 90]))

    def test_a_resume_that_could_not_read_its_earlier_record_says_nothing_it_cannot_know(self):
        github, one = self.first(prepare=smoke_timeout)
        params = finops_params(consumed={'usd': '300', 'origin': 'COBRANCA_REAL'}, alert_destination='log')
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            record = make_resume(github, ('alpha',), self.dir(), '45299999998', self.RESUME_RUN, finops_params=params).run()
        self.assertEqual(record['hold']['stage'], 'resume')
        self.assertEqual([line for line in out.getvalue().splitlines() if 'FinOps' in line], [])
        self.assertEqual(record['finops']['alert']['level'], 50)

    def test_without_the_financial_block_the_cycle_is_checked_on_the_technical_limits_and_never_held_for_money(self):
        github, record, out = self.fresh(finops_params=technical_params())
        self.assertEqual(record['outcome'], 'COMPLETE', record['hold'])
        finops = record['finops']
        self.assertEqual((finops['configured'], finops['financial'], finops['alert']), (True, False, None))
        self.assertTrue(all(item['financial'] is False and item['reasons'] == [] and item['projected_percent_of_budget'] is None
                            for item in finops['preflights']))
        self.assertEqual(len(finops['preflights']), 7)
        self.assertNotIn('FinOps', out)
        text = json.dumps(record)
        for word in ('budget_usd', '"rates"', '"usd"', 'cost'):
            self.assertNotIn(word, text)
        # the technical limit still holds: planned job longer than max_duration_seconds
        github, record, _ = self.fresh(finops_params=technical_params(planned_jobs=[{'arch': 'x64', 'minutes': 31}]))
        self.assertEqual((record['hold']['code'], github.dispatches), ('BUDGET_HOLD', []))

    def test_a_cap_read_from_an_estimate_does_not_hold_by_default_and_a_real_one_does(self):
        github, record, _ = self.fresh(finops_params=finops_params(consumed={'usd': '500', 'origin': 'ESTIMADO'}))
        self.assertEqual(record['outcome'], 'COMPLETE', record['hold'])
        self.assertIn('TETO_ATINGIDO', record['finops']['preflights'][0]['reported'])

    def test_no_reading_of_the_consumption_means_no_alert_and_a_report_that_it_is_missing(self):
        bare = finops_params()
        bare = bare.__class__(**dict(bare.__dict__, consumed=None, observed_at=None))
        github, record, out = self.fresh(finops_params=bare)
        self.assertEqual((record['outcome'], record['finops']['alert']), ('COMPLETE', None))
        self.assertEqual(record['finops']['preflights'][0]['reported'], ['CONSUMO_AUSENTE_OU_ILEGIVEL', 'LEITURA_SEM_HORARIO'])

    def test_the_limit_of_resumes_per_window_is_the_max_attempts_of_the_limits_given(self):
        github, one = self.first(prepare=lambda g: reject_at(g, 1))
        limits = runner.retry.RetryLimits(max_attempts=2)
        record, _, _ = self.resume(github, run_id='45200001999', prepare=lambda g: reject_at(g, len(g.dispatches) + 1), limits=limits)
        self.assertEqual(self.code(record), 'REJECTED')
        add_cycle_run(github, record, '45200001999', resume=RUN_ID)
        third, sent, _ = self.resume(github, target='45200001999', run_id='45200002999', limits=limits)
        self.assertEqual((self.code(third), sent, third['hold']['evidence']), ('RESUME_LIMIT', [], {'attempts': 3, 'max_attempts': 2}))


class FinopsCommandTests(unittest.TestCase):
    """``--finops-params``: the file is read before anything is dispatched, and what it says reaches the cycle."""

    def invoke(self, github, document, text=None):
        out, err = io.StringIO(), io.StringIO()
        clock = Clock()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'finops.json'
            if document is not None:
                path.write_text(text if text is not None else json.dumps(document), encoding='utf-8')
            argv = ['run', '--sha', SHA, '--units', 'alpha', '--cli', 'unused', '--workflows', str(WORKFLOWS),
                    '--out-dir', str(Path(tmp) / 'record'), '--journal-dir', str(Path(tmp) / 'journal'),
                    '--finops-params', str(path)]
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                status = runner.main(argv, environment(), reader=github, transport=github, fetcher=github, ask=ask,
                                     sleep=clock.sleep, monotonic=clock.monotonic)
            record = Path(tmp) / 'record/cycle-record.json'
            return status, out.getvalue(), err.getvalue(), json.loads(record.read_text(encoding='utf-8')) if record.exists() else None

    def document(self, **over):
        document = {'budget_usd': 500, 'hold_percent': 80, 'rates': {'x64': '0.008', 'arm64': '0.005'}, 'max_age_seconds': 3600,
                    'limits': {'max_attempts': 2, 'max_duration_seconds': 900, 'max_concurrent_jobs': 4},
                    'planned_jobs': [{'arch': 'x64', 'minutes': 11}], 'alert_destination': 'log',
                    'consumed': {'usd': '300', 'origin': 'COBRANCA_REAL'}, 'observed_at': time_text(-60)}
        document.update(over)
        return document

    def test_the_parameters_reach_the_cycle_the_limits_the_checks_and_the_alert(self):
        github = FakeGitHub()
        github.expected = (runner.cycle_window(RUN_ID), bash_config_sha256(runner.cycle_window(RUN_ID)))
        status, out, err, record = self.invoke(github, self.document())
        self.assertEqual((status, record['outcome']), (0, 'COMPLETE'), err)
        self.assertEqual(record['finops']['limits'], {'max_attempts': 2, 'max_duration_seconds': 900})
        self.assertEqual(len(record['finops']['preflights']), 7)
        self.assertIn('::notice::FinOps:', out)

    def test_parameters_that_are_not_usable_exit_2_and_dispatch_nothing(self):
        github = FakeGitHub()
        cases = {'not json': (self.document(), 'not json'), 'no file': (None, None),
                 'a limit above the ceiling': (self.document(limits={'max_attempts': 2, 'max_duration_seconds': 3001, 'max_concurrent_jobs': 4}), None),
                 'attempts above the policy ceiling': (self.document(limits={'max_attempts': 11, 'max_duration_seconds': 900, 'max_concurrent_jobs': 4}), None),
                 'an unknown destination': (self.document(alert_destination='email'), None),
                 'the ambiguous name': (self.document(limits={'max_attempts': 2, 'max_concurrency': 1, 'max_concurrent_jobs': 4}), None)}
        for name, (document, text) in cases.items():
            with self.subTest(case=name):
                status, out, err, record = self.invoke(github, document, text)
                self.assertEqual((status, record), (2, None))
                self.assertIn('the FinOps parameters are not usable', err)
        self.assertEqual(github.dispatches, [])


class GovernedManualResumeTests(ResumeCase):
    def cli_resume(self, github):
        return CommandTests().invoke(github, env=environment(run_id=self.RESUME_RUN), extra=['--from-run', RUN_ID])

    def test_from_run_cannot_restart_an_initial_governed_refusal_with_zero_stages_as_a_legacy_manual_cycle(self):
        github, original = self.first(register=False)
        token = 'r123-a1.456.' + 'a' * 64 + '.' + 'b' * 64
        original.update(outcome='HOLD', stages=[], hold={'stage': 'schedule', 'code': 'GOVERNED_ADMISSION_REFUSED',
                                                        'cause': 'GOVERNED_PREFLIGHT_FOUNDATION', 'decision': token, 'dispatches': 0})
        add_cycle_run(github, original)
        github.runs[int(RUN_ID)]['display_title'] += ' decision ' + token
        before = len(github.dispatches)
        status, _, err, record, _ = self.cli_resume(github)
        self.assertEqual((status, record['hold']['code'], record['stages']), (3, 'GOVERNED_RESUME_NOT_ADMITTED', []), err)
        self.assertEqual(record['governed_origin']['decision'], token)
        self.assertEqual(len(github.dispatches), before)

    def test_a_historical_resume_rebuilds_dev_result_from_existing_runs_and_zips_with_no_new_post(self):
        from unittest.mock import patch
        github, complete = GovernedRecoveryTests().run_failure('no failure', 'failure')
        token = 'r123-a1.456.' + 'a' * 64 + '.' + 'b' * 64
        service, key = runner.ScheduledDispatch.from_token(token, SHA, github, github, time.time)
        old = int(time.time()) - 2 * 86400
        stamp = lambda at: time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(at))
        service.evaluated_at, service.expires_at = old, old + 12 * 3600
        complete['schedule_decision'] = service.intent({'key': key, 'unit': 'alpha', 'window': stamp(old - old % 86400)})
        for index, entry in enumerate(complete['stages']):
            github.runs[entry['run_id']].update(created_at=stamp(old + index + 1), run_started_at=stamp(old + index + 1))
        expected = complete['dev_result']
        complete['stages'].pop()  # the last dispatch is absent from the record but its run and ZIP already exist
        complete.update(outcome='HOLD', hold={'stage': 'independent_read', 'code': 'RUN_NOT_READ'})
        complete.pop('dev_result')
        add_cycle_run(github, complete, created=stamp(old), updated=stamp(old+60))
        github.runs[int(RUN_ID)]['display_title'] += ' decision ' + token
        count = len(github.dispatches)
        fetched = []
        download = github.artifact_zip
        def get_zip(repo, identifier):
            fetched.append(identifier)
            return download(repo, identifier)
        github.artifact_zip = get_zip
        with patch.object(runner, 'historical_schedule_intent', return_value=(service, complete['schedule_decision'])):
            status, _, err, record, _ = self.cli_resume(github)
        self.assertEqual((status, record['outcome'], len(github.dispatches)), (0, 'COMPLETE', count), err)
        self.assertEqual([entry['origin'] for entry in record['stages']], ['INHERITED'] * 7)
        self.assertEqual(record['dev_result'], expected)
        self.assertTrue({expected['independent_evidence']['artifact_id'], expected['build_evidence']['artifact_id']} <= set(fetched))

    def test_after_a_proven_build_a_manual_resume_with_governed_origin_requires_the_first_writers_own_binding(self):
        from unittest.mock import patch
        github, original = self.first(prepare=lambda g: reject_at(g, 2), register=False)
        token = 'r123-a1.456.' + 'a' * 64 + '.' + 'b' * 64
        service, _ = runner.ScheduledDispatch.from_token(token, SHA, github, github, lambda: time.time())
        original['schedule_decision'] = service.intent({'key': 'b' * 64, 'unit': 'alpha', 'window': '2026-11-30T00:00:00Z'})
        add_cycle_run(github, original)
        github.runs[int(RUN_ID)]['display_title'] += ' decision ' + token
        before = len(github.dispatches)
        # Without parent proof the normal CLI refuses before any dispatch.
        status, _, err, record, _ = self.cli_resume(github)
        self.assertEqual((status, record['hold']['code']), (3, 'GOVERNED_RESUME_NOT_ADMITTED'), err)
        self.assertEqual(len(github.dispatches), before)
        # Isolate the next gate after a positively confirmed origin. sign-dev is a writer with no accepted preflight.
        with patch.object(runner, 'historical_schedule_intent', return_value=(service, original['schedule_decision'])):
            status, _, err, record, _ = self.cli_resume(github)
        self.assertEqual((status, record['hold']['code']), (3, 'GOVERNED_RECOVERY_WRITER_PREFLIGHT'), err)
        self.assertEqual(record['schedule_decision'], original['schedule_decision'])
        self.assertEqual(len(github.dispatches), before)


class GovernedRecoveryTests(unittest.TestCase):
    def run_failure(self, workflow, conclusion, clear=False, *, independent=True, shape=None):
        github = FakeGitHub()
        if shape:
            shape(github, workflow)
        if independent:
            def publish_report(run, inputs, name, units):
                FakeGitHub.after(github, run, inputs, name, units)
                if name != 'independent-read-dev.yml':
                    return
                with zipfile.ZipFile(ROOT / 'build_tests/baseline_real/independent-read-reports.zip') as archive:
                    raw = archive.read('independent-read.json').decode()
                fixture = json.loads(raw)
                translations = {fixture['units'][0]: units[0], fixture['release_id']: inputs['release'], fixture['source_sha']: inputs['source_sha'],
                                fixture['operation']: inputs['operation'], fixture['operation_sha']: inputs['operation_sha'],
                                fixture['collector']['run']: f"r{run['id']}-a1", fixture['config_sha256']: inputs['config_sha256']}
                digests = github.evidence(github.build_of(inputs['release']))
                for m in fixture['members']:
                    translations[m['digest']] = digests[m['member'].replace(fixture['units'][0], units[0])]
                for before, after in translations.items():
                    raw = raw.replace(before, after)
                add_artifact(github, run['id'], run['head_sha'], f"factory-v2-dev-independent-read-reports-r{run['id']}-a1",
                             record_zip(json.loads(raw), 'independent-read.json'))
            github.after = publish_report
        github.fail[(workflow, None)] = conclusion
        def on_dispatch(world):
            if clear and sum(item['path'].endswith(f'/{workflow}/dispatches') for item in world.dispatches) == 2:
                world.fail.clear()
        github.on_dispatch = on_dispatch
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
            cycle = make_cycle(github, ('alpha',), tmp)
            cycle.record['schedule_decision'] = {'key': 'a' * 64}
            record = cycle.run()
        return github, record

    def test_structured_timeout_of_smoke_retries_in_same_cycle_with_a_journal_and_no_duplicate_publish_or_promote(self):
        github, record = self.run_failure('consumer-smoke-dev.yml', 'timed_out', clear=True)
        self.assertEqual(record['outcome'], 'COMPLETE', record['hold'])
        self.assertEqual([item['path'].split('/')[-2] for item in github.dispatches], list(CHAIN_ORDER[:4] + CHAIN_ORDER[3:]))
        self.assertEqual(github.dispatches[3], github.dispatches[4])
        smoke = record['stages'][3]
        previous, = smoke['retried_runs']
        self.assertNotEqual(previous['run_id'], smoke['run_id'])
        self.assertEqual((previous['code'], previous['policy'], smoke['conclusion']), ('TIMEOUT', 'RETRY', 'success'))

    def test_only_a_complete_governed_cycle_exports_the_observed_release_digests_and_stage_identities(self):
        github, complete = self.run_failure('consumer-smoke-dev.yml', 'timed_out', clear=True)
        result = complete['dev_result']
        build = github.runs[complete['stages'][0]['run_id']]
        artifact, = [item for item in github.artifacts.values() if item['workflow_run']['id'] == build['id']]
        self.assertEqual((result['release'], result['source_sha'], result['units']), (f"r{build['id']}-a1", build['head_sha'], ['alpha']))
        self.assertEqual(result['digests'], github.evidence(build))
        self.assertEqual(result['build_evidence'], {'run_id': build['id'], 'attempt': 1, 'artifact_id': artifact['id'],
             'name': 'publish-evidence-1', 'digest': artifact['digest'], 'member_files': {'alpha': 'alpha.json', 'alpha-dev': 'alpha-dev.json'}})
        for stage, entry in zip(('approve', 'promote', 'independent_read'), complete['stages'][-3:]):
            self.assertEqual(result['stages'][stage], {'workflow': entry['workflow'], 'run_id': entry['run_id'],
                                                       'attempt': entry['attempt'], 'head_sha': entry['sha']})
        _, held = self.run_failure('independent-read-dev.yml', 'cancelled')
        self.assertEqual((held['outcome'], held['hold']['stage']), ('HOLD', 'independent_read'))
        self.assertNotIn('dev_result', held)

    def test_green_seventh_run_without_the_official_zip_is_a_hold_without_dev_result(self):
        _, record = self.run_failure('consumer-smoke-dev.yml', 'timed_out', clear=True, independent=False)
        self.assertEqual((record['outcome'], record['hold']['code']), ('HOLD', 'INDEPENDENT_EVIDENCE_MISSING'))
        self.assertNotIn('dev_result', record)

    def test_official_independent_zip_binds_the_collector_attempt_operation_and_stable_to_the_build(self):
        data = (ROOT / 'build_tests/baseline_real/independent-read-reports.zip').read_bytes()
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            real = json.loads(archive.read('independent-read.json'))
        run_id = int(real['collector']['run'][1:].split('-a')[0])
        observed = {'run': {'id': run_id, 'run_attempt': 1, 'head_sha': real['collector']['sha']}, 'artifacts': []}
        github = FakeGitHub()
        name = f'factory-v2-dev-independent-read-reports-r{run_id}-a1'
        # GET /actions/runs/45036145750/artifacts: the actual ID and ZIP digest of this retained fixture.
        identifier = 14759806592
        github.zips[identifier] = data
        metadata = {'id': identifier, 'name': name, 'expired': False, 'of_this_attempt': True,
                    'digest': 'sha256:5d7d41decace46755dc8d64ba016ee39e46513a202d9d5f7b5c9128bffba18a7'}
        observed['artifacts'] = [metadata]
        digests = {m['member']: m['digest'] for m in real['members']}
        def read():
            return runner.independent_evidence(github, observed, real['units'], digests, real['release_id'], real['source_sha'],
                                               real['operation'], real['operation_sha'], real['config_sha256'])
        self.assertEqual(read()['stable'], digests)
        for change in (lambda doc: doc['collector'].update(run=f'r{run_id}-a2'), lambda doc: doc.update(operation_sha='0'*40),
                       lambda doc: doc.update(release_id='r42-a1'), lambda doc: doc['promotion']['units'][0]['members'][0].update(stable_digest='sha256:'+'0'*64)):
            damaged = copy.deepcopy(real)
            change(damaged)
            blob = record_zip(damaged, 'independent-read.json')
            github.zips[identifier], metadata['digest'] = blob, 'sha256:' + hashlib.sha256(blob).hexdigest()
            with self.assertRaisesRegex(runner.Hold, 'INDEPENDENT_EVIDENCE_REFUSED'):
                read()
        github.zips[identifier] = data
        with self.assertRaisesRegex(runner.Hold, 'INDEPENDENT_EVIDENCE_REFUSED'):
            read()

    def test_cancellation_and_uncertain_promotion_never_redispatch(self):
        for workflow, conclusion in [('consumer-smoke-dev.yml', 'cancelled'), ('promote-dev.yml', 'timed_out')]:
            with self.subTest(workflow=workflow):
                github, record = self.run_failure(workflow, conclusion)
                self.assertEqual(record['outcome'], 'HOLD')
                self.assertEqual(sum(item['path'].endswith(f'/{workflow}/dispatches') for item in github.dispatches), 1)

    def test_governed_cycle_holds_when_the_register_writer_is_cancelled_mid_step_and_dispatches_once(self):
        # Ungoverned, the same failure is REMEDIATE and the stage is run again (see RetryTests). Governed, the
        # service cannot rule out a deliberate cancellation: HOLD, one dispatch, record and decision kept.
        # ``clear=True`` would let a second dispatch succeed, so a wrongly allowed repeat shows as a COMPLETE cycle.
        workflow = 'release-register-dev.yml'
        github, record = self.run_failure(workflow, 'cancelled', clear=True, shape=writer_cancelled_mid_step)
        self.assertEqual(record['outcome'], 'HOLD', 'a repeat of the register stage was allowed')
        self.assertEqual((record['hold']['code'], record['hold']['stage']), ('GOVERNED_CANCELLED', 'register'))
        self.assertEqual(sum(item['path'].endswith(f'/{workflow}/dispatches') for item in github.dispatches), 1)
        self.assertEqual([item['path'].split('/')[-2] for item in github.dispatches], list(CHAIN_ORDER[:3]))
        register = record['stages'][-1]                       # the failed run stays in the record, not erased
        self.assertEqual((register['stage'], register['conclusion']), ('register', 'cancelled'))
        self.assertNotIn('retried_runs', register)
        row = record['decisions'][-1]                         # the policy said REMEDIATE/RECONCILE; the guard refused it
        self.assertEqual((row['code'], row['effect'], row['policy'], row['action'], row['executed'], row['hold']),
                         ('INTERRUPTED_OPERATION', 'UNKNOWN', 'REMEDIATE', 'RECONCILE', None, 'GOVERNED_CANCELLED'))
        self.assertNotIn('dev_result', record)

    def test_persistent_transient_failures_stop_at_the_policy_attempt_limit(self):
        github, record = self.run_failure('consumer-smoke-dev.yml', 'timed_out')
        self.assertEqual((record['outcome'], record['hold']['code']), ('HOLD', 'RETRY_NOT_AUTHORIZED'))
        smoke = [r for r in record['stages'] if r['stage'] == 'consumer_smoke']
        self.assertEqual((len(smoke), len(smoke[0]['retried_runs'])), (1, runner.retry.DEFAULT_LIMITS.max_attempts - 1))
        self.assertEqual(sum(item['path'].endswith('/consumer-smoke-dev.yml/dispatches') for item in github.dispatches),
                         runner.retry.DEFAULT_LIMITS.max_attempts)


class ScheduledDispatchTests(unittest.TestCase):
    # The service forms are those of real evaluator run 46352376514. Only the evaluator selection is stubbed here.
    parent, child = 46352376514, 46352376515
    selected = {'action': 'CYCLE', 'key': 'a' * 64, 'unit': 'alpha', 'window': '2026-11-30T00:00:00Z'}
    now = adapter._epoch('2026-11-30T04:19:24Z')
    created = '2026-11-30T04:19:24Z'

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.github = FakeGitHub()
        self.pins = []
        self.posts = []
        add_run(self.github, 8, 'ci.yml', 'CI', SHA, self.created, event='push')
        self.admit(self.parent)

    def admit(self, parent, event='workflow_dispatch'):
        add_run(self.github, parent, 'cycle-schedule.yml', 'Schedule', SHA, self.created, event=event)
        artifact = add_artifact(self.github, parent, SHA, f'cycle-schedule-decision-r{parent}-a1',
                                record_zip({'trigger': {'event': event},
                                            'evaluation': {'run_id': str(parent), 'attempt': '1', 'sha': SHA,
                                                           'evaluated_at': self.created, 'window': {'id': self.created[:10] + 'T00:00:00Z'}},
                                            'budget': {'cycle_runs_per_day': {'limit': 12}}}, 'cycle-schedule-decision.json'))
        self.service = runner.ScheduledDispatch(SHA, parent, 1, artifact, self.github.artifacts[artifact]['digest'][7:],
                                                 self.github, self.github, lambda: self.now)
        self.slept = []                  # the waits of the rereads of a count gap (#179): never slept in a test
        self.service.gap_sleep = self.slept.append
        self.service.schedule.scheduled_selection = lambda record, **context: self.selected
        self.service.schedule.scheduled_pin_requests = lambda record, **context: self.pins
        self.folder = Path(self.temp.name) / str(parent)
        self.folder.mkdir()
        self.env = environment(run_id=str(parent), RUNNER_TEMP=str(self.folder), EXECUTE_SELECTED='true',
                               GITHUB_OUTPUT=str(self.folder / 'outputs'),
                               GITHUB_WORKFLOW_REF=f'{R}/{runner.SCHEDULE_PATH}@refs/heads/develop')
        if event == 'schedule':
            self.env.update(GITHUB_EVENT_NAME=event, CYCLE_DEV_SCHEDULE_ENABLED='true',
                            SCHEDULE_CRON='17 */2 * * *')
        self.args = types.SimpleNamespace(prepare_intent=str(self.folder / 'intent.json'), intent_artifact_id=None,
                                          intent_artifact_sha256=None, receipt_out=None)

    def handle(self):
        self.service.handle(self.args, self.env, self, lambda _: None)

    def upload(self, name, member):
        return add_artifact(self.github, self.service.run, SHA, name, record_zip(json.loads((self.folder / member).read_bytes()), member))

    def prepare(self):
        self.handle()
        intent = self.upload(self.service.intent_name(self.selected['key']), 'intent.json')
        self.args = types.SimpleNamespace(prepare_intent=None, intent_artifact_id=intent,
                                          intent_artifact_sha256=self.github.artifacts[intent]['digest'][7:],
                                          receipt_out=str(self.folder / 'dispatch-receipt.json'))

    def dispatch(self, request):
        self.posts.append(copy.deepcopy(request))
        if self.mode != 'uncertain':
            add_run(self.github, self.child, 'cycle-dev.yml', self.service.request(self.selected)['correlation']['expected_display_title'],
                    SHA, self.created, status='in_progress')
        if self.mode == 'ack':
            return {'status': 200, 'body': {'workflow_run_id': self.child}}
        raise TimeoutError()

    def test_ack_and_timeout_with_a_visible_run_have_one_receipt_and_a_second_runner_only_reads(self):
        for mode in ('ack', 'visible'):
            with self.subTest(mode=mode):
                if self.posts:
                    self.setUp()
                self.mode = mode
                self.prepare()
                self.handle()
                self.upload(self.service.receipt_name(self.selected['key']), 'dispatch-receipt.json')
                receipt = json.loads((self.folder / 'dispatch-receipt.json').read_bytes())
                self.assertEqual(receipt['child']['id'], self.child)
                first = self.folder
                self.admit(self.parent + 2)
                self.handle()
                self.assertNotEqual(first, self.folder)
                self.assertFalse((self.folder / 'intent.json').exists())
                self.assertIn('action=ALREADY_DISPATCHED', (self.folder / 'outputs').read_text())
                self.assertEqual(len(self.posts), 1)

    def test_two_pending_schedule_events_and_the_next_slot_cannot_dispatch_the_same_key_twice(self):
        first, second, third = self.parent + 10, self.parent + 11, self.parent + 12
        self.admit(first, 'schedule')
        add_run(self.github, second, 'cycle-schedule.yml', 'Schedule', SHA, self.created,
                event='schedule', status='queued', conclusion=None)
        self.prepare()
        self.mode = 'ack'
        self.handle()
        self.upload(self.service.receipt_name(self.selected['key']), 'dispatch-receipt.json')
        for parent, created in ((second, self.created), (third, '2026-11-30T06:19:24Z')):
            with self.subTest(parent=parent):
                self.created, self.now = created, adapter._epoch(created)
                self.admit(parent, 'schedule')
                self.handle()
                self.assertFalse((self.folder / 'intent.json').exists())
                self.assertIn('action=ALREADY_DISPATCHED', (self.folder / 'outputs').read_text())
        self.assertEqual(len(self.posts), 1)

    def test_schedule_with_no_action_writes_neither_intent_nor_post(self):
        self.admit(self.parent + 10, 'schedule')
        self.selected = None
        self.handle()
        self.assertIn('action=NONE', (self.folder / 'outputs').read_text())
        self.assertFalse((self.folder / 'intent.json').exists())
        self.assertEqual(self.posts, [])

    def test_final_live_get_crosses_age_or_utc_window_so_the_sender_never_posts(self):
        for evaluated, boundary in [('2026-11-30T04:18:24Z', '2026-11-30T16:18:24Z'),
                                    ('2026-11-30T23:58:12Z', '2026-12-01T00:00:00Z')]:
            with self.subTest(boundary=boundary):
                self.created = evaluated
                self.now = adapter._epoch(boundary) - 1
                self.admit(self.parent + 2)
                self.prepare()
                get = self.github.get
                seen = []
                def delayed(path, query):
                    response = get(path, query)
                    if path.endswith('/cycle-dev.yml/runs') and str(query.get('created', '')).startswith('>=2026-09'):
                        seen.append(path)
                        if len(seen) == 2:  # the last listing in the final live check
                            self.now += 3
                    return response
                self.github.get = delayed
                with self.assertRaisesRegex(runner.Hold, 'SCHEDULE_DECISION_NOT_ACTIONABLE'):
                    self.handle()
                self.assertEqual((len(seen), self.posts), (2, []))
                self.setUp()

    def test_expiration_on_the_final_get_in_the_consumers_second_build_authorization_dispatches_no_build(self):
        from unittest.mock import patch
        self.mode = 'ack'
        self.prepare()
        self.handle()
        self.upload(self.service.receipt_name(self.selected['key']), 'dispatch-receipt.json')
        self.service.rollout = lambda: None
        self.now = adapter._epoch(self.created) + self.service.schedule.DECISION_MAX_AGE_MINUTES * 60 - 1
        get = self.github.get
        seen = []
        def delayed(path, query):
            response = get(path, query)
            if path.endswith(f'/runs/{self.child}/artifacts'):
                seen.append(path)
                if len(seen) == 3:  # consumer admission, adapter authorizer, final adapter authorizer
                    self.now += 3
            return response
        self.github.get = delayed
        token = self.service.token_prefix + self.selected['key']
        with patch.object(runner.ScheduledDispatch, 'from_token', return_value=(self.service, self.selected['key'])):
            status, _, err, record, _ = CommandTests().invoke(self.github, env=environment(run_id=str(self.child)), extra=['--decision', token])
        self.assertEqual((status, record['hold']['code'], self.github.dispatches), (3, 'GOVERNED_DECISION_EXPIRED', []), err)
        self.assertEqual((len(seen), len(self.posts)), (3, 1))

    def test_governed_smoke_retry_does_not_send_after_the_backoff_crosses_expiry(self):
        now = int(time.time())
        self.service.selection()
        self.service.evaluated_at, self.service.expires_at = now - 60, now + 1
        current = [now]
        self.service.clock = lambda: current[0]
        github = FakeGitHub(polls=0)
        github.fail[('consumer-smoke-dev.yml', None)] = 'timed_out'
        timer = Clock()
        def sleep(seconds):
            if any(r['conclusion'] == 'timed_out' for r in github.runs.values()):
                current[0] += seconds
            timer.sleep(seconds)
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
            cycle = make_cycle(github, ('alpha',), tmp, clock=timer, sleep=sleep)
            cycle.clock = self.service.clock
            cycle.record['schedule_decision'] = self.service.intent(self.selected)
            cycle.schedule_origin = self.service
            record = cycle.run()
        self.assertEqual((record['hold']['code'], record['hold']['stage']), ('GOVERNED_DECISION_EXPIRED', 'consumer_smoke'))
        self.assertGreaterEqual(current[0], self.service.expires_at)
        self.assertEqual(workflows_dispatched(github), list(CHAIN_ORDER[:4]))

    def test_first_post_of_each_later_stage_is_refused_when_the_previous_stage_ends_after_expiry(self):
        for target, previous in zip(CHAIN_ORDER[1:], CHAIN_ORDER):
            with self.subTest(target=target):
                github = FakeGitHub(polls=0)
                current = [int(time.time())]
                self.service.selection()
                self.service.evaluated_at, self.service.expires_at = current[0] - 60, current[0] + 1
                self.service.clock = lambda: current[0]
                after = github.after
                def finish(run, inputs, workflow, units):
                    after(run, inputs, workflow, units)
                    if workflow == previous:
                        current[0] += 2
                github.after = finish
                with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
                    cycle = make_cycle(github, ('alpha',), tmp)
                    cycle.clock = self.service.clock
                    cycle.schedule_origin = self.service
                    cycle.record['schedule_decision'] = self.service.intent(self.selected)
                    record = cycle.run()
                self.assertEqual((record['hold']['code'], record['hold']['stage']), ('GOVERNED_DECISION_EXPIRED', STAGE_OF[target]))
                self.assertEqual(workflows_dispatched(github), list(CHAIN_ORDER[:CHAIN_ORDER.index(target)]))
                evidence = record['hold']['evidence']
                self.assertEqual((evidence['next_stage'], evidence['exclusive_deadline'], evidence['resume_from']),
                                 (STAGE_OF[target], self.service.expires_at, RUN_ID))
                self.assertEqual(evidence['required_for_new_dispatch'], 'FRESH_POSITIVE_DECISION_AFTER_RECONCILIATION')

    def test_late_receipt_proves_only_its_terminal_child_and_without_another_post(self):
        self.mode = 'ack'
        self.prepare()
        self.handle()
        self.service.rollout = lambda: None
        token = self.service.token_prefix + self.selected['key']
        ctx = context(run_id=str(self.child))
        with self.assertRaisesRegex(runner.Hold, 'SCHEDULE_DISPATCH_RECEIPT_PENDING'):
            self.service.consumer(self.selected['key'], 'alpha', ctx, wait=True, sleep=lambda _: None)
        self.github.runs[self.child].update(status='completed', conclusion='failure', updated_at=self.created)
        from unittest.mock import patch
        with patch.object(runner.ScheduledDispatch, 'from_token', return_value=(self.service, self.selected['key'])):
            def confirmed():
                return runner.confirm_late_schedule_receipt(self.github, self.github, token=token, sha=SHA, unit='alpha', child=self.child, attempt=1)
            self.assertFalse(confirmed())
            id_ = self.upload(self.service.receipt_name(self.selected['key']), 'dispatch-receipt.json')
            self.assertTrue(confirmed())
            self.github.zips[id_] += b'changed'
            self.assertFalse(confirmed())
        self.assertEqual(len(self.posts), 1)

    def test_completed_or_held_manual_cycle_after_the_snapshot_invalidates_the_pending_selection(self):
        for kind in ('COMPLETE', 'HOLD', 'UNKNOWN', 'REFUSAL', 'OTHER'):
            with self.subTest(kind=kind):
                self.prepare()
                unit = 'beta' if kind == 'OTHER' else 'alpha'
                with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
                    record = make_cycle(FakeGitHub(), (unit,), tmp).run()
                record['cycle'].update(run_id=str(self.child), op_id=runner.cycle_op_id(str(self.child), '1'))
                if kind == 'HOLD':
                    record.update(outcome='HOLD', hold={'stage': 'register', 'code': 'CYCLE_DEADLINE'})
                elif kind == 'REFUSAL':
                    record.update(outcome='HOLD', hold={'stage':'resume', 'code':'RESUME_NOT_THE_SAME_CYCLE'}, stages=[])
                add_cycle_run(self.github, record, run_id=str(self.child), resume='123' if kind == 'REFUSAL' else None,
                              created=self.created, updated=self.created, with_record=(kind != 'UNKNOWN'))
                self.mode = 'uncertain'
                with self.assertRaises(runner.Hold) as caught:
                    self.handle()
                if kind in ('REFUSAL', 'OTHER'):
                    self.assertEqual((caught.exception.code, len(self.posts)), ('SCHEDULE_POST_UNCONFIRMED', 1))
                else:
                    self.assertEqual((caught.exception.code, len(self.posts)), (
                        'SCHEDULE_INTERVENING_UNKNOWN' if kind == 'UNKNOWN' else 'SCHEDULE_INTERVENING_CYCLE', 0))
                self.setUp()

    def test_second_attempt_of_an_older_cycle_completed_at_the_evaluation_boundary_invalidates_the_intent(self):
        self.prepare()
        unit, prior = 'alpha', self.child + 1
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
            complete = make_cycle(FakeGitHub(), (unit,), tmp).run()
        complete['cycle'].update(run_id=str(prior), attempt='2')
        add_run(self.github, prior, 'cycle-dev.yml', f'cycle DEV {unit} at {SHA}', SHA, '2026-11-01T00:00:00Z',
                updated=self.created, attempt=2)
        add_artifact(self.github, prior, SHA, f'cycle-dev-record-r{prior}-a2', record_zip(complete))
        with self.assertRaisesRegex(runner.Hold, 'SCHEDULE_INTERVENING_CYCLE'):
            self.handle()
        self.assertEqual(self.posts, [])

    def test_a_later_refused_resume_attempt_does_not_hide_an_earlier_effect_after_the_decision(self):
        prior = self.child + 100
        self.prepare()
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
            complete = make_cycle(FakeGitHub(), ('alpha',), tmp).run()
        complete['cycle'].update(run_id=str(prior))
        refused = copy.deepcopy(complete)
        refused.update(outcome='HOLD', stages=[], hold={'stage': 'resume', 'code': 'RESUME_ALREADY_EXISTS'})
        refused['cycle'].update(attempt='2', op_id=runner.cycle_op_id(str(prior), '2'))
        add_run(self.github, prior, 'cycle-dev.yml', f'cycle DEV alpha at {SHA} resume 123', SHA, '2026-11-01T00:00:00Z',
                updated=self.created, attempt=2, conclusion='failure')
        add_artifact(self.github, prior, SHA, f'cycle-dev-record-r{prior}-a1', record_zip(complete))
        add_artifact(self.github, prior, SHA, f'cycle-dev-record-r{prior}-a2', record_zip(refused))
        read = self.github.get
        path = f'/repos/{R}/actions/runs/{prior}/attempts/'
        def attempts(route, query):
            if route in (path + '1', path + '2'):
                attempt = int(route[-1])
                return 200, dict(self.github.body(self.github.runs[prior]), run_attempt=attempt,
                                 conclusion='success' if attempt == 1 else 'failure', updated_at=self.created)
            if route == path + '2/jobs':
                return self.github.page('jobs', [], query)
            return read(route, query)
        self.github.get = attempts
        with self.assertRaisesRegex(runner.Hold, 'SCHEDULE_INTERVENING_CYCLE'):
            self.handle()
        self.assertEqual(self.posts, [])

    def test_old_run_with_new_attempt_on_the_snapshot_boundary_is_not_excluded_by_creation_date(self):
        self.prepare()
        prior = self.child + 10
        add_run(self.github, prior, 'cycle-dev.yml', f'cycle DEV alpha at {SHA}', SHA, '2026-11-01T00:00:00Z',
                updated=self.created, attempt=2)
        with self.assertRaisesRegex(runner.Hold, 'SCHEDULE_INTERVENING_UNKNOWN'):
            self.handle()
        self.assertEqual(self.posts, [])
        self.github.runs[prior]['updated_at'] = '2026-11-30T04:19:23Z'
        self.mode = 'uncertain'
        with self.assertRaisesRegex(runner.Hold, 'SCHEDULE_POST_UNCONFIRMED'):
            self.handle()
        self.assertEqual(len(self.posts), 1)

    def test_matching_title_and_receipt_from_another_workflow_do_not_prove_previous_delivery(self):
        self.mode = 'ack'
        self.prepare()
        self.handle()
        self.upload(self.service.receipt_name(self.selected['key']), 'dispatch-receipt.json')
        self.github.runs[self.parent]['path'] = WORKFLOW_PATH.format('another-workflow.yml')
        self.admit(self.parent + 2)
        with self.assertRaisesRegex(runner.Hold, 'decision producer differs'):
            self.handle()
        self.assertEqual(len(self.posts), 1)

    def test_unknown_post_and_lost_runner_keep_hold_with_the_shared_producer_intent(self):
        self.mode = 'uncertain'
        self.prepare()
        with self.assertRaisesRegex(runner.Hold, 'not confirmed'):
            self.handle()
        self.admit(self.parent + 2)
        with self.assertRaisesRegex(runner.Hold, 'previous dispatch'):
            self.handle()
        self.assertEqual(len(self.posts), 1)
        query = [q for path, q in self.github.reads if path.endswith('cycle-schedule.yml/runs')][-1]
        self.assertEqual(query['created'], '>=2026-09-26T00:00:00Z')

    def test_prior_day_producer_rerun_on_the_current_day_and_second_page_are_checked(self):
        for n in range(100):
            add_run(self.github, 100 + n, 'cycle-schedule.yml', 'Evaluate', SHA, '2026-11-01T00:00:00Z',
                    updated='2026-11-01T00:01:00Z')
        earlier = self.parent - 1
        add_run(self.github, earlier, 'cycle-schedule.yml', 'Evaluate', SHA, '2026-11-05T00:00:00Z',
                updated=self.created, attempt=2)
        add_artifact(self.github, earlier, SHA, f"cycle-schedule-intent-{self.selected['key']}-r{earlier}-a2",
                     record_zip({}, 'intent.json'))
        with self.assertRaisesRegex(runner.Hold, 'previous dispatch'):
            self.handle()
        self.assertEqual([q['page'] for path, q in self.github.reads if path.endswith('cycle-schedule.yml/runs')], [1, 2])
        self.assertEqual(self.posts, [])

    def test_deleted_intent_after_dispatch_step_produces_hold_and_preserves_the_only_post(self):
        self.mode = 'uncertain'
        self.prepare()
        with self.assertRaises(runner.Hold):
            self.handle()
        del self.github.artifacts[self.args.intent_artifact_id]
        self.github.shape_jobs = lambda run, jobs: [dict(jobs[0], name='Dispatch the eligible DEV cycle', steps=[
            {'name': runner.SCHEDULE_POST_STEP, 'status': 'completed', 'conclusion': 'failure'}])]
        self.admit(self.parent + 2)
        with self.assertRaisesRegex(runner.Hold, 'prior sender'):
            self.handle()
        self.assertEqual(len(self.posts), 1)

    def test_digest_and_moving_develop_or_busy_destination_hold_before_submission(self):
        self.admit(self.parent + 10, 'schedule')
        self.prepare()
        self.args.intent_artifact_sha256 = '0' * 64
        with self.assertRaisesRegex(runner.Hold, 'another origin, id or digest'):
            self.handle()
        self.args.intent_artifact_sha256 = self.github.artifacts[self.args.intent_artifact_id]['digest'][7:]
        self.github.head = OTHER_SHA
        with self.assertRaisesRegex(runner.Hold, 'develop no longer'):
            self.handle()
        self.github.head = SHA
        add_run(self.github, self.child, 'cycle-dev.yml', f'cycle DEV beta at {SHA}', SHA, self.created, status='in_progress')
        with self.assertRaisesRegex(runner.Hold, 'destination is busy'):
            self.handle()
        self.assertEqual(self.posts, [])

    @contextlib.contextmanager
    def active_pages(self, answer):
        """Serve only the active-run queries; untouched queries use the usual simulated GitHub."""
        from unittest.mock import patch
        calls = []
        original = self.github.get

        def get(path, query):
            if path == f'/repos/{R}/actions/runs' and 'status' in query:
                calls.append((query['status'], query['page']))
                result = answer(query, calls)
                if result is not None:
                    return result
            return original(path, query)

        with patch.object(self.github, 'get', get):
            yield calls

    def test_one_incomplete_active_listing_is_rescanned_from_the_first_status_and_submits_once(self):
        self.mode = 'ack'
        self.prepare()
        original = (self.folder / 'intent.json').read_bytes()

        def changed(query, calls):
            if calls == [('in_progress', 1), ('pending', 1)]:
                return inconsistent(query)

        with self.active_pages(changed) as calls, contextlib.redirect_stdout(io.StringIO()) as log:
            self.handle()
        complete = [(status, 1) for status in adapter.ACTIVE_STATUSES]
        self.assertEqual(calls, complete[:2] + complete + complete)
        self.assertIn('managed destination reread', log.getvalue())
        self.assertEqual((len(self.posts), (self.folder / 'intent.json').read_bytes()), (1, original))

    def scans_of(self, calls):
        return len([call for call in calls if call == ('in_progress', 1)])

    def test_a_queued_count_without_rows_that_clears_after_the_waits_is_free_and_submits_once(self):
        """#179, the slot of 05/12 02:17Z: ``queued`` said total 1 with no row in two readings one second apart, and the guard held a free destination."""
        self.mode = 'ack'
        self.prepare()
        original = (self.folder / 'intent.json').read_bytes()

        def lag(query, calls):
            if query['status'] == 'queued' and self.scans_of(calls) <= 2:       # the scan and the immediate reread both see it
                return 200, {'total_count': 1, 'workflow_runs': []}
        with self.active_pages(lag) as calls, contextlib.redirect_stdout(io.StringIO()) as log:
            self.handle()
        self.assertEqual(self.scans_of(calls), 4)                      # scan, reread, the scan after the first wait (coherent), and the read of the submission
        self.assertEqual(self.slept, [runner.DESTINATION_GAP_WAITS[0]])
        self.assertIn('managed destination reread', log.getvalue())
        self.assertEqual((len(self.posts), (self.folder / 'intent.json').read_bytes()), (1, original))

    def read_gap(self, answer, **over):
        slept = []
        kwargs = dict(gap_waits=runner.DESTINATION_GAP_WAITS, sleep=slept.append, except_child=46541924815)
        kwargs.update(over)
        with self.active_pages(answer) as calls:
            result = runner.read_active_destination(self.github, R, [runner.CYCLE_WORKFLOW_PATH], **kwargs)
        return result, slept, calls

    def test_the_waits_are_for_a_count_gap_only_and_every_other_doubt_stops_at_the_immediate_reread(self):
        child = {'id': 46541924815, 'path': runner.CYCLE_WORKFLOW_PATH}
        writer = {'id': 77, 'path': runner.CYCLE_WORKFLOW_PATH}

        def gap(q, _):
            return 200, {'total_count': 1, 'workflow_runs': []}
        result, slept, _ = self.read_gap(gap)                                     # the control: the gap alone waits, three times
        self.assertEqual((result['state'], len(result['readings']), slept), ('UNKNOWN', 5, [5, 15, 30]))
        self.assertEqual(sum(runner.DESTINATION_GAP_WAITS), 50)                    # the whole wait is under a minute

        def writer_seen(q, calls):                                                 # a writer seen in a scan that then looks short
            if q['status'] == 'queued':
                return 200, {'total_count': 2, 'workflow_runs': [writer]}
        def page_problem(q, _):
            return 500, {}
        def changed_total(q, calls):
            if q['status'] == 'in_progress':
                return 200, {'total_count': 2 if q['page'] == 1 else 3, 'workflow_runs': [child] if q['page'] == 1 else [child, writer]}
        def excess(q, _):
            return 200, {'total_count': 1, 'workflow_runs': [child, writer]}
        def several_pages(q, _):                                                   # a total of more than one page is never a "gap"
            return 200, {'total_count': 250, 'workflow_runs': []}
        for name, answer in (('writer seen', writer_seen), ('page problem', page_problem), ('changed total', changed_total),
                             ('excess rows', excess), ('several pages', several_pages)):
            with self.subTest(name):
                result, slept, _ = self.read_gap(answer)
                self.assertNotEqual(result['state'], 'FREE')
                self.assertEqual(slept, [], name)
                self.assertLessEqual(len(result['readings']), 2)
        self.github.last_rate = {'remaining': 0, 'reset': 1234}                    # a spent rate limit does not wait for more reads
        result, slept, _ = self.read_gap(gap)
        self.assertEqual((result['state'], slept), ('UNKNOWN', []))
        self.github.last_rate = None
        result, slept, _ = self.read_gap(gap, gap_waits=())                       # a reader that gives no waits keeps the single reread
        self.assertEqual((result['state'], len(result['readings']), slept), ('UNKNOWN', 2, []))

    def fell(self, scans_at_two, first_page2=1, writer_after=False):
        """The listing of ``in_progress`` of the slot of 06/12 01:54Z (#179): the parent of the schedule, still running its self-healing, is
        counted in the total and has no row of the cycle workflow in it. The first ``scans_at_two`` scans say total 2 with one row on page 1;
        the second of them says total 1 on page 2 (the parent ended between the pages); later scans say total 1."""
        child = {'id': 46541924815, 'path': runner.CYCLE_WORKFLOW_PATH}
        writer = {'id': 77, 'path': runner.CYCLE_WORKFLOW_PATH}

        def answer(q, calls):
            if q['status'] != 'in_progress':
                return None
            scans = self.scans_of(calls)
            if scans < scans_at_two:
                return 200, {'total_count': 2, 'workflow_runs': [child] if q['page'] == 1 else []}
            if scans == scans_at_two:
                if q['page'] == 1:
                    return 200, {'total_count': 2, 'workflow_runs': [child]}
                return 200, {'total_count': first_page2, 'workflow_runs': []}
            rows = [child] + ([writer] if writer_after else [])
            return 200, {'total_count': len(rows), 'workflow_runs': rows if q['page'] == 1 else []}
        return answer

    def test_a_total_that_fell_between_pages_because_a_run_ended_waits_and_is_free_when_a_scan_is_coherent(self):
        """#179, the cycle of 06/12 01:51Z: scan one saw total 2 and one row, the reread saw total 2 and then total 1 (the parent of the schedule
        finished at that instant), and the guard held a destination that was free."""
        result, slept, calls = self.read_gap(self.fell(scans_at_two=2))
        self.assertEqual((result['state'], slept), ('FREE', [5]))
        self.assertEqual([r['state'] for r in result['readings']], ['UNKNOWN', 'UNKNOWN', 'FREE'])
        self.assertEqual(result['readings'][1]['reason'], 'the reported total changed between pages')

    def test_a_total_that_fell_is_never_accepted_without_a_coherent_scan_and_the_waits_are_bounded(self):
        result, slept, _ = self.read_gap(self.fell(scans_at_two=99))               # the scans never agree
        self.assertEqual((result['state'], slept, len(result['readings'])), ('UNKNOWN', [5, 15, 30], 5))
        result, slept, _ = self.read_gap(self.fell(scans_at_two=2, writer_after=True))   # a writer is there once the total is steady
        self.assertEqual(result['state'], 'BUSY')
        self.assertEqual([row['id'] for row in result['active']], [77])

    def test_a_total_that_rose_between_pages_stays_a_hold_without_waiting(self):
        child = {'id': 46541924815, 'path': runner.CYCLE_WORKFLOW_PATH}

        def rose(q, calls):
            if q['status'] == 'in_progress':
                return 200, {'total_count': 2 if q['page'] == 1 else 3, 'workflow_runs': [child] if q['page'] == 1 else []}
        result, slept, _ = self.read_gap(rose)
        self.assertEqual((result['state'], slept, len(result['readings'])), ('UNKNOWN', [], 2))
        self.assertEqual(result['reason'], 'the reported total changed between pages')

    def test_a_rise_after_a_fall_between_pages_is_a_rise_and_no_scan_frees_the_destination(self):
        """Codex C (#411): the totals 4, 3, 4 of successive pages: the last is above the page before it, a run that appeared."""
        child = {'id': 46541924815, 'path': runner.CYCLE_WORKFLOW_PATH}
        other = lambda n: {'id': 100 + n, 'path': '.github/workflows/ci.yml'}

        def wave(q, calls):
            if q['status'] != 'in_progress':
                return None
            if self.scans_of(calls) > 1:
                return 200, {'total_count': 1, 'workflow_runs': [child] if q['page'] == 1 else []}
            return 200, {'total_count': {1: 4, 2: 3, 3: 4}[q['page']],
                         'workflow_runs': {1: [child], 2: [other(0)], 3: [other(1), other(2)]}[q['page']]}
        result, slept, _ = self.read_gap(wave)
        self.assertNotEqual(result['state'], 'FREE')
        self.assertEqual(slept, [])

    def test_a_rise_on_the_first_scan_is_not_freed_by_a_coherent_reread(self):
        child = {'id': 46541924815, 'path': runner.CYCLE_WORKFLOW_PATH}

        def rising(q, calls):
            if q['status'] != 'in_progress':
                return None
            if self.scans_of(calls) == 1:
                return 200, {'total_count': 2 if q['page'] == 1 else 3, 'workflow_runs': [child] if q['page'] == 1 else []}
            return 200, {'total_count': 1, 'workflow_runs': [child] if q['page'] == 1 else []}
        result, slept, _ = self.read_gap(rising)
        self.assertEqual((result['state'], result['reason'], slept), ('UNKNOWN', 'the reported total changed between pages', []))

    def test_a_fall_with_more_rows_than_the_total_stays_a_hold_without_waiting(self):
        other = {'id': 5, 'path': '.github/workflows/ci.yml'}

        def excess(q, calls):
            if q['status'] == 'in_progress':
                return 200, {'total_count': 3 if q['page'] == 1 else 2, 'workflow_runs': [other] * 3 if q['page'] == 1 else []}
        result, slept, _ = self.read_gap(excess)
        self.assertEqual((result['state'], slept, len(result['readings'])), ('UNKNOWN', [], 2))

    def test_a_fall_with_a_spent_rate_limit_or_without_waits_does_not_wait(self):
        self.github.last_rate = {'remaining': 0, 'reset': 1234}
        result, slept, _ = self.read_gap(self.fell(scans_at_two=2))
        self.assertEqual((result['state'], slept), ('UNKNOWN', []))
        self.github.last_rate = None
        result, slept, _ = self.read_gap(self.fell(scans_at_two=2), gap_waits=())
        self.assertEqual((result['state'], slept), ('UNKNOWN', []))

    def test_each_wait_is_preceded_by_the_revalidation_and_a_refusal_there_ends_the_reading(self):
        order = []
        def gap(q, _):
            return 200, {'total_count': 1, 'workflow_runs': []}
        slept = []
        with self.active_pages(gap):
            result = runner.read_active_destination(self.github, R, [runner.CYCLE_WORKFLOW_PATH], gap_waits=(5, 15, 30),
                                                    sleep=lambda seconds: (order.append(('sleep', seconds)), slept.append(seconds)),
                                                    before_wait=lambda: order.append('revalidate'))
        self.assertEqual(order, ['revalidate', ('sleep', 5), 'revalidate', ('sleep', 15), 'revalidate', ('sleep', 30)])

        def refused():
            raise runner.Hold('SCHEDULE_SELECTION_CHANGED', 'moved')
        with self.active_pages(gap), self.assertRaises(runner.Hold) as stopped:
            runner.read_active_destination(self.github, R, [runner.CYCLE_WORKFLOW_PATH], gap_waits=(5,), sleep=slept.append,
                                           before_wait=refused)
        self.assertEqual(stopped.exception.code, 'SCHEDULE_SELECTION_CHANGED')

    def test_persistent_page_mismatch_keeps_the_intent_and_no_child_can_be_submitted_by_a_later_parent(self):
        self.prepare()
        with self.active_pages(lambda query, _: inconsistent(query)) as calls, self.assertRaises(runner.Hold) as refused:
            self.handle()
        self.assertEqual(calls, [('in_progress', 1)] * 5)         # the scan, the immediate reread and one more after each wait
        self.assertEqual(self.slept, list(runner.DESTINATION_GAP_WAITS))
        error = refused.exception
        self.assertEqual((error.code, error.evidence['state']), ('SCHEDULE_DESTINATION_NOT_FREE', 'UNKNOWN'))
        self.assertEqual(len(error.evidence['readings']), 5)      # every reading is in the evidence
        for reading in error.evidence['readings']:
            self.assertEqual(reading['active_ids'], [])
            self.assertEqual(untimed(reading['listings']), [{'status': 'in_progress', 'page': 1, 'http': 200,
                                                            'total_count': 1, 'rows': 0, 'without_path': 0}])
        self.admit(self.parent + 2)
        with self.assertRaisesRegex(runner.Hold, 'SCHEDULE_PRIOR_INTENT_UNKNOWN'):
            self.handle()
        self.assertEqual(self.posts, [])

    def test_a_writer_seen_on_an_earlier_status_or_in_the_partial_page_is_never_cleared_by_another_scan(self):
        self.prepare()
        writer = {'id': 73, 'path': '.github/workflows/promote-dev.yml', 'status': 'in_progress'}
        for partial in (False, True):
            def active(query, calls):
                if calls == [('in_progress', 1)]:
                    return 200, {'total_count': 2 if partial else 1, 'workflow_runs': [writer]}
                if partial:
                    return 200, {'total_count': 2, 'workflow_runs': []}
                return inconsistent(query)

            with self.subTest(partial=partial), self.active_pages(active) as calls, self.assertRaises(runner.Hold) as refused:
                self.handle()
            self.assertEqual(calls, [('in_progress', 1), ('in_progress', 2) if partial else ('pending', 1)])
            self.assertEqual(refused.exception.evidence['state'], 'UNKNOWN')
            self.assertEqual(refused.exception.evidence['readings'][0]['active_ids'], [73])
            self.assertEqual(self.posts, [])

    def test_a_new_writer_on_the_second_scan_is_busy_before_journaling_or_dispatch(self):
        self.prepare()

        def reader(query, calls):
            if len(calls) == 1:
                return inconsistent(query)
            if len(calls) == 2:
                return 200, {'total_count': 1, 'workflow_runs': [{'id': 77, 'path': '.github/workflows/sign-dev.yml'}]}

        with self.active_pages(reader), self.assertRaises(runner.Hold) as refused:
            self.handle()
        evidence = refused.exception.evidence
        self.assertEqual(evidence['state'], 'BUSY')
        self.assertEqual([r['active_ids'] for r in evidence['readings']], [[], [77]])
        self.assertFalse((self.folder / 'cycle-schedule-submission').exists())
        self.assertEqual(self.posts, [])

    def test_shrinking_count_that_matches_the_last_page_is_not_a_complete_free_listing(self):
        self.prepare()
        def shrinking(query, calls):
            if query['status'] == 'in_progress':
                if query['page'] == 1:
                    return 200, {'total_count': 2, 'workflow_runs': [{'id': 5, 'path': '.github/workflows/ci.yml'}]}
                return 200, {'total_count': 1, 'workflow_runs': []}

        with self.active_pages(shrinking), self.assertRaises(runner.Hold) as refused:
            self.handle()
        # the divergence persists in every scan: the immediate reread and one after each wait (#179), and the hold stays
        self.assertEqual([r['state'] for r in refused.exception.evidence['readings']], ['UNKNOWN'] * 5)
        self.assertEqual(self.posts, [])

    def test_own_child_does_not_make_a_shrinking_listing_safe_for_the_governed_consumer(self):
        self.prepare()
        def shrinking(query, _):
            if query['status'] == 'in_progress':
                if query['page'] == 1:
                    return 200, {'total_count': 2, 'workflow_runs': [{'id': self.child, 'path': runner.CYCLE_WORKFLOW_PATH}]}
                return 200, {'total_count': 1, 'workflow_runs': []}

        with self.active_pages(shrinking), self.assertRaises(runner.Hold) as refused:
            self.service.live(self.selected, except_child=self.child)
        self.assertEqual([(r['state'], r['active_ids']) for r in refused.exception.evidence['readings']],
                         [('UNKNOWN', [self.child])] * 5)       # persistent: the scan, the reread and one after each wait
        self.assertEqual(refused.exception.evidence['reason'], 'the reported total changed between pages')
        self.assertEqual(self.posts, [])

    def test_each_complete_status_and_a_child_seen_in_two_statuses_are_free_only_for_its_consumer(self):
        writer_path = '.github/workflows/promote-dev.yml'
        paths = [runner.CYCLE_WORKFLOW_PATH, writer_path]
        child_id = 46541924815  # hosted D54 child, attempt 1 (#179)
        child = {'id': child_id, 'path': runner.CYCLE_WORKFLOW_PATH}
        for statuses in [(s,) for s in adapter.ACTIVE_STATUSES] + [('in_progress', 'queued')]:
            for caller, state, reason in [(child_id, 'FREE', 'only the authenticated child is active'),
                                          (None, 'BUSY', 'a managed workflow is active')]:
                def active(q, _):
                    rows = [child] if q['status'] in statuses else []
                    return 200, {'total_count': len(rows), 'workflow_runs': rows}
                with self.subTest(statuses=statuses, caller=caller), self.active_pages(active) as calls:
                    result = runner.read_active_destination(self.github, R, paths, except_child=caller)
                self.assertEqual((result['state'], result['reason']), (state, reason))
                self.assertEqual([r['id'] for r in result['active']], [] if caller else [child_id])
                self.assertEqual([(r['reason'], r['active_ids']) for r in result['readings']], [(reason, [child_id])])
                self.assertEqual(calls, [(s, 1) for s in adapter.ACTIVE_STATUSES])

        def other_writer(q, _):
            if q['status'] == 'pending':
                rows = [child] if q['page'] == 1 else [{'id': child_id + 1, 'path': writer_path}]
                return 200, {'total_count': 2, 'workflow_runs': rows}
        with self.active_pages(other_writer):
            result = runner.read_active_destination(self.github, R, paths, except_child=child_id)
        self.assertEqual((result['state'], [r['id'] for r in result['active']]), ('BUSY', [child_id + 1]))

        def contradictory(q, _):
            rows = {'in_progress': [dict(child, path=writer_path)], 'queued': [child]}.get(q['status'], [])
            return 200, {'total_count': len(rows), 'workflow_runs': rows}
        with self.active_pages(contradictory):
            result = runner.read_active_destination(self.github, R, paths, except_child=child_id)
        self.assertEqual((result['state'], result['reason']), ('UNKNOWN', 'the child ID appeared under another workflow'))

    def test_child_transition_during_pagination_requires_one_coherent_second_scan(self):
        child_id = 46541924815  # hosted D54 child, attempt 1 (#179)
        child = {'id': child_id, 'path': runner.CYCLE_WORKFLOW_PATH}
        unrelated = {'id': 42, 'path': '.github/workflows/ci.yml'}
        def moves(q, calls):
            if len(calls) <= 2:  # the child leaves this status between pages
                return 200, {'total_count': 2, 'workflow_runs': [child] if q['page'] == 1 else []}
            if q['status'] == 'pending':  # it is now on the next status's second page
                return 200, {'total_count': 2, 'workflow_runs': [unrelated] if q['page'] == 1 else [child]}
            if q['status'] == 'queued':  # the same child can migrate again during this complete scan
                return 200, {'total_count': 1, 'workflow_runs': [child]}
            return 200, {'total_count': 0, 'workflow_runs': []}
        with self.active_pages(moves) as calls:
            result = runner.read_active_destination(self.github, R, [runner.CYCLE_WORKFLOW_PATH], except_child=child_id)
        self.assertEqual([(r['state'], r['reason'], r['active_ids']) for r in result['readings']], [
            ('UNKNOWN', 'the listing was not read to its end', [child_id]),
            ('FREE', 'only the authenticated child is active', [child_id])])
        self.assertEqual((result['state'], result['active']), ('FREE', []))
        self.assertEqual(calls, [('in_progress', 1), ('in_progress', 2), ('in_progress', 1), ('pending', 1),
                                 ('pending', 2), ('queued', 1), ('requested', 1), ('waiting', 1)])

    def test_duplicate_in_one_status_is_unknown_to_parent_and_child_even_when_distinct_ids_match_total(self):
        child = {'id': self.child, 'path': runner.CYCLE_WORKFLOW_PATH}
        unrelated = {'id': 42, 'path': '.github/workflows/ci.yml'}
        reason = 'one status returned more rows than its reported total'
        for split in (False, True):
            def duplicates(q, _):
                if q['status'] == 'in_progress':
                    if not split:
                        return 200, {'total_count': 1, 'workflow_runs': [child, child]}
                    return 200, {'total_count': 2, 'workflow_runs': [child] if q['page'] == 1 else [child, unrelated]}
            scan = [(s, 1) for s in adapter.ACTIVE_STATUSES]
            if split:
                scan.insert(1, ('in_progress', 2))
            for caller, attempts in [(self.child, 2), (None, 1)]:
                with self.subTest(split=split, caller=caller), self.active_pages(duplicates) as calls:
                    result = runner.read_active_destination(self.github, R, [runner.CYCLE_WORKFLOW_PATH], except_child=caller)
                self.assertEqual((result['state'], result['reason'], calls), ('UNKNOWN', reason, scan * attempts))
                self.assertEqual([(r['state'], r['reason'], r['active_ids']) for r in result['readings']],
                                 [('UNKNOWN', reason, [self.child])] * attempts)
        record, _ = self.governed_child_readings({1: duplicates})
        self.assertEqual((record['stages'], record['hold']['dispatches'], record['hold']['evidence']['reason']), ([], 0, reason))

    def test_only_a_coherent_reread_can_clear_duplicate_child_rows_and_a_hidden_writer_forbids_it(self):
        child = {'id': self.child, 'path': runner.CYCLE_WORKFLOW_PATH}
        writer = {'id': 73, 'path': '.github/workflows/promote-dev.yml'}
        paths = [child['path'], writer['path']]
        for final, state in [(child, 'FREE'), (writer, 'BUSY')]:
            def settles(q, calls):
                if q['status'] == 'in_progress':
                    return 200, {'total_count': 1, 'workflow_runs': [child, child] if len(calls) == 1 else [final]}
            with self.subTest(final=final), self.active_pages(settles) as calls:
                result = runner.read_active_destination(self.github, R, paths, except_child=self.child)
            self.assertEqual([r['state'] for r in result['readings']], ['UNKNOWN', state])
            self.assertEqual(calls, [(s, 1) for s in adapter.ACTIVE_STATUSES] * 2)

        def hides_writer(q, _):
            if q['status'] == 'in_progress':
                rows = [writer] if q['page'] == 1 else [dict(writer, path='.github/workflows/ci.yml'), child]
                return 200, {'total_count': 2, 'workflow_runs': rows}
        with self.active_pages(hides_writer) as calls:
            result = runner.read_active_destination(self.github, R, paths, except_child=self.child)
        self.assertEqual(result['reason'], 'one status returned more rows than its reported total')
        self.assertEqual([(r['state'], r['active_ids']) for r in result['readings']], [('UNKNOWN', [73, self.child])])
        self.assertEqual(calls.count(('in_progress', 1)), 1)
        self.prepare()
        with self.active_pages(hides_writer), self.assertRaises(runner.Hold) as refusal:
            self.handle()
        self.assertEqual(refusal.exception.evidence['reason'], result['reason'])
        self.assertEqual(self.posts, [])

    def test_apparently_free_result_with_invalid_id_or_over_the_filter_cap_cannot_release_the_sender(self):
        self.prepare()
        for oversized in (False, True):
            def unreadable(query, _):
                if query['status'] == 'in_progress':
                    if not oversized:
                        return 200, {'total_count': 1, 'workflow_runs': [{'id': True, 'path': '.github/workflows/ci.yml'}]}
                    # Even a response that claims complete pagination beyond the filtered listing cap is unusable.
                    start = (query['page'] - 1) * query['per_page']
                    rows = [{'id': i + 1, 'path': '.github/workflows/ci.yml'} for i in range(start, min(start + query['per_page'], 1001))]
                    return 200, {'total_count': 1001, 'workflow_runs': rows}

            with self.subTest(oversized=oversized), self.active_pages(unreadable), self.assertRaises(runner.Hold) as refused:
                self.handle()
            self.assertEqual([r['state'] for r in refused.exception.evidence['readings']], ['UNKNOWN'])
        self.assertEqual(self.posts, [])

    def test_governed_cli_emits_the_safe_destination_shape_in_the_annotation_and_summary(self):
        from unittest.mock import patch
        self.prepare()
        self.github.last_rate = {'remaining': 0, 'reset': 1234, 'cookie': 'private-marker'}
        summary = self.folder / 'summary.md'
        args = ['dispatch-scheduled', '--sha', SHA, '--decision-run', str(self.parent), '--decision-attempt', '1',
                '--artifact-id', str(self.service.artifact), '--artifact-sha256', self.service.digest,
                '--intent-artifact-id', str(self.args.intent_artifact_id),
                '--intent-artifact-sha256', self.args.intent_artifact_sha256, '--receipt-out', self.args.receipt_out]
        with self.active_pages(lambda q, _: inconsistent(q)) as calls, patch.object(runner, 'ScheduledDispatch', return_value=self.service):
            with contextlib.redirect_stderr(io.StringIO()) as err:
                status = runner.main(args, dict(self.env, GITHUB_STEP_SUMMARY=str(summary)), reader=self.github, transport=self)
        self.assertEqual((status, len(calls), self.posts), (3, 1, []))
        for text in (summary.read_text(), err.getvalue()):
            evidence = json.loads(text.split('SCHEDULE_DESTINATION_NOT_FREE ', 1)[1])
            self.assertEqual(evidence['state'], 'UNKNOWN')
            self.assertEqual(evidence['reason'], 'the listing was not read to its end')
            self.assertEqual(evidence['readings'][0]['reason'], evidence['reason'])
            self.assertEqual(evidence['readings'][0]['listings'][0]['rate'], {'remaining': 0, 'reset': 1234})
            self.assertNotIn('private-marker', text)

    def governed_child_readings(self, responses):
        from unittest.mock import patch
        self.mode = 'ack'
        self.prepare()
        self.handle()
        self.upload(self.service.receipt_name(self.selected['key']), 'dispatch-receipt.json')
        self.service.rollout = lambda: None
        self.github.last_rate = {'remaining': 19, 'reset': 1234, 'cookie': 'private-marker'}
        live, scans = self.service.live, []
        def observe(*args, **kwargs):
            answer = responses.get(len(scans) + 1, lambda query, calls: None)
            with self.active_pages(answer) as calls:
                scans.append(calls)
                return live(*args, **kwargs)
        token = self.service.token_prefix + self.selected['key']
        with patch.object(self.service, 'live', observe), patch.object(
                runner.ScheduledDispatch, 'from_token', return_value=(self.service, self.selected['key'])):
            status, _, err, record, summary = CommandTests().invoke(self.github, env=environment(run_id=str(self.child)),
                                                                   extra=['--decision', token])
        self.assertEqual((status, self.github.dispatches, len(self.posts)), (3, [], 1), err)
        hold = record['hold']
        self.assertEqual(hold['cause'], 'SCHEDULE_DESTINATION_NOT_FREE')
        evidence = hold['evidence']
        for report in (summary, err):
            self.assertEqual(json.loads(report.split('(SCHEDULE_DESTINATION_NOT_FREE) ', 1)[1]), evidence)
        self.assertNotIn('private-marker', err + summary + json.dumps(record))
        return record, scans

    def test_child_admission_retains_busy_or_unknown_in_record_summary_and_log(self):
        def busy(query, calls):
            if query['status'] == 'in_progress':
                return 200, {'total_count': 2, 'workflow_runs': [
                    {'id': self.child, 'path': runner.CYCLE_WORKFLOW_PATH}, {'id': 77, 'path': '.github/workflows/sign-dev.yml',
                                                                            'display_title': 'private-marker'}]}
        for state, response, active in [('BUSY', busy, [77, self.child]), ('UNKNOWN', lambda q, _: inconsistent(q), [])]:
            with self.subTest(state=state):
                if self.posts:
                    self.setUp()
                record, scans = self.governed_child_readings({1: response})
                hold = record['hold']
                self.assertEqual((hold['code'], hold['stage'], hold['dispatches'], record['stages']),
                                 ('GOVERNED_ADMISSION_REFUSED', 'schedule', 0, []))
                evidence = hold['evidence']
                self.assertEqual(evidence['state'], state)
                reason = 'a managed workflow is active' if state == 'BUSY' else 'the listing was not read to its end'
                self.assertEqual(evidence['reason'], reason)
                self.assertTrue(all(r['reason'] == reason for r in evidence['readings']))
                self.assertEqual([r['active_ids'] for r in evidence['readings']], [active] if state == 'BUSY' else [[]] * 5)
                self.assertEqual(scans, [[(status, 1) for status in adapter.ACTIVE_STATUSES]] if state == 'BUSY'
                                 else [[('in_progress', 1)] * 5])
                for observation in evidence['readings']:
                    self.assertEqual(observation['listings'][0]['rate'], {'remaining': 19, 'reset': 1234})
                # The evaluator also sees earlier records that lack these diagnostics.
                for old in (False, True):
                    doc = copy.deepcopy(record)
                    if old:
                        del doc['hold']['evidence']
                    read = runner.check_record(doc)
                    child = dict(self.github.body(self.github.runs[self.child]), conclusion='failure')
                    self.assertFalse(self.service.schedule.Evaluation._governed_preflight_refusal(None, doc, child, read))

    def test_final_child_build_authorization_keeps_unknown_after_its_one_allowed_rescan_was_used(self):
        def transient(query, calls):
            return inconsistent(query) if len(calls) == 1 else None
        record, scans = self.governed_child_readings({1: transient, 3: lambda q, _: inconsistent(q)})
        self.assertEqual((record['hold']['code'], record['hold']['stage'], record['hold']['evidence']['state']),
                         ('NOT_AUTHORIZED', 'build', 'UNKNOWN'))
        complete = [(s, 1) for s in adapter.ACTIVE_STATUSES]
        self.assertEqual(scans, [[('in_progress', 1)] + complete, complete, [('in_progress', 1)]])
        self.assertEqual([(row['dispatch_outcome'], row['run_id']) for row in record['stages']], [('NOT_AUTHORIZED', None)])

    def test_http_quota_timeout_malformed_and_truncated_listings_do_not_get_a_retry_or_expose_response_text(self):
        self.prepare()
        cases = [('TimeoutError', TimeoutError('private-value')), ('ReadError', type('private-value', (Exception,), {})()),
                 ('HTTP 403', (403, {'message': 'private-value'})), ('HTTP 429', (429, {})),
                 ('malformed active listing', (200, {'total_count': 'private-value', 'workflow_runs': []})),
                 ('active run lacks a valid ID or workflow', (200, {'total_count': 1, 'workflow_runs': [{'id': 23}]})),
                 ('active listing exceeds the readable limit', (200, {'total_count': 1001, 'workflow_runs': []}))]
        for reason, case in cases:
            def fail(query, calls):
                if isinstance(case, Exception):
                    raise case
                return case

            with self.subTest(case=case), self.active_pages(fail) as calls, self.assertRaises(runner.Hold) as refused:
                self.handle()
            self.assertEqual(len(calls), 1)
            self.assertEqual(refused.exception.evidence['state'], 'UNKNOWN')
            self.assertEqual(refused.exception.evidence['reason'], reason)
            self.assertEqual(refused.exception.evidence['readings'][0]['reason'], reason)
            self.assertNotIn('private-value', json.dumps(refused.exception.evidence))
        self.assertEqual(self.posts, [])

    def test_expired_decision_prevents_or_stops_the_one_reread(self):
        for expire_on in (1, 6):
            with self.subTest(expire_on=expire_on):
                self.now = type(self).now
                self.setUp()
                self.prepare()

                def expires(query, calls):
                    if len(calls) == expire_on:
                        self.now = self.service.expires_at
                    if len(calls) == 1:
                        return inconsistent(query)

                with self.active_pages(expires) as calls, self.assertRaisesRegex(runner.Hold, 'SCHEDULE_DECISION_NOT_ACTIONABLE'):
                    self.handle()
                self.assertEqual(len(calls), expire_on)
                self.assertEqual(self.posts, [])

    def test_both_live_checks_before_one_post_share_at_most_one_additional_scan(self):
        self.prepare()
        with self.active_pages(lambda q, calls: inconsistent(q) if len(calls) in (1, 7) else None) as calls:
            with self.assertRaisesRegex(runner.Hold, 'SCHEDULE_DESTINATION_NOT_FREE'):
                self.handle()
        self.assertEqual(len(calls), 7)
        self.assertEqual(self.posts, [])

    def test_pins_may_coexist_with_a_cycle_or_be_the_only_output(self):
        self.pins = [{'unit': 'beta', 'key': 'b' * 64, 'pins': ['upstream']}]
        self.handle()
        self.assertEqual(json.loads((self.folder / 'pin-update-request.json').read_bytes())['requests'], self.pins)
        self.assertTrue((self.folder / 'intent.json').exists())
        self.admit(self.parent + 2)
        self.selected = None
        self.handle()
        self.assertFalse((self.folder / 'intent.json').exists())
        self.assertIn('action=PIN_UPDATE_REQUEST', (self.folder / 'outputs').read_text())
        self.assertEqual(self.posts, [])

    def test_child_rechecks_the_parent_receipt_for_its_own_identity_and_rejects_a_copied_input(self):
        self.mode = 'ack'
        self.prepare()
        self.handle()
        self.service.rollout = lambda: None  # this test varies only the child identity
        key = self.selected['key']
        ctx = context(run_id=str(self.child))
        with self.assertRaisesRegex(runner.Hold, 'absent'):
            self.service.consumer(key, 'alpha', ctx)
        self.upload(self.service.receipt_name(key), 'dispatch-receipt.json')
        self.assertEqual(self.service.consumer(key, 'alpha', ctx)['key'], key)
        for wrong_key, unit, wrong_ctx in [(key, 'alpha', context(run_id=str(self.child + 1))), ('e' * 64, 'alpha', ctx),
                                          (key, 'beta', ctx), (key, 'alpha', context(attempt='2', run_id=str(self.child)))]:
            with self.subTest(key=wrong_key, unit=unit, context=wrong_ctx):
                with self.assertRaises(runner.Hold):
                    self.service.consumer(wrong_key, unit, wrong_ctx)
        self.assertEqual(len(self.posts), 1)

    def test_rolling_daily_quota_counts_manual_cycles_from_the_prior_utc_day_and_counts_the_child_once(self):
        self.mode = 'ack'
        self.prepare()
        for n in range(11):
            add_run(self.github, 100 + n, 'cycle-dev.yml', f'cycle DEV beta at {SHA}', SHA, '2026-11-29T05:00:00Z')
        add_run(self.github, 98, 'cycle-dev.yml', f'cycle DEV beta at {SHA}', SHA, '2026-11-29T04:19:23Z')
        self.handle()
        self.upload(self.service.receipt_name(self.selected['key']), 'dispatch-receipt.json')
        self.service.rollout = lambda: None
        self.service.consumer(self.selected['key'], 'alpha', context(run_id=str(self.child)))
        add_run(self.github, 99, 'cycle-dev.yml', f'cycle DEV beta at {SHA}', SHA, '2026-11-29T04:19:24Z')
        with self.assertRaisesRegex(runner.Hold, 'daily run budget'):
            self.service.consumer(self.selected['key'], 'alpha', context(run_id=str(self.child)))
        self.github.runs.pop(self.child)
        with self.assertRaisesRegex(runner.Hold, 'daily run budget'):
            self.service.live(self.selected)
        self.assertEqual(len(self.posts), 1)

    def test_conflict_and_pre_effect_refusals_leave_classifiable_cli_records(self):
        token = self.service.token_prefix + self.selected['key']
        status, _, err, record, summary = CommandTests().invoke(self.github, extra=['--from-run', '123', '--decision', token])
        self.assertEqual((status, record['outcome'], record['stages']), (3, 'HOLD', []), err)
        self.assertEqual((record['hold']['stage'], record['hold']['code'], record['hold']['dispatches']),
                         ('resume', 'GOVERNED_RESUME_CONFLICT', 0))
        self.assertIn('GOVERNED_RESUME_CONFLICT', summary)
        status, _, err, record, summary = CommandTests().invoke(self.github, extra=['--decision', token])
        self.assertEqual((status, record['outcome'], record['stages']), (3, 'HOLD', []), err)
        self.assertEqual((record['hold']['stage'], record['hold']['code'], record['hold']['dispatches'], record['hold']['decision']),
                         ('schedule', 'GOVERNED_ADMISSION_REFUSED', 0, token))
        self.assertEqual(runner.check_record(record)['entries'], [])
        self.assertIn(record['hold']['cause'], summary)
        self.assertEqual(self.github.dispatches, [])

    def test_governed_finops_allows_no_financial_block_and_refuses_relaxed_policy_or_thresholds(self):
        token = self.service.token_prefix + self.selected['key']
        path = self.folder / 'finops.json'
        doc = FinopsCommandTests().document
        technical = {'limits': {'max_attempts': 3, 'max_duration_seconds': 1800, 'max_concurrent_jobs': 4}}
        documents = [technical, doc(), doc(limits=dict(technical['limits'], max_attempts=4)),
                     doc(limits=dict(technical['limits'], max_duration_seconds=1801)), doc(on_threshold='hold'),
                     doc(alert_percents=[50, 90])]
        for i, record_params in enumerate(documents):
            with self.subTest(case=i):
                path.write_text(json.dumps(record_params))
                status, out, err, record, summary = CommandTests().invoke(self.github, extra=['--decision', token, '--finops-params', str(path)])
                self.assertEqual((status, record['stages']), (3, []), err)
                self.assertEqual(record['hold']['cause'] == 'GOVERNED_FINOPS_PARAMS', i >= 2)
                self.assertIn(record['hold']['cause'], summary)
                self.assertNotIn('COBRANCA_REAL', err + out + summary)
        self.assertEqual(self.github.dispatches, [])

    def test_every_reviewed_preflight_pin_is_the_sha256_of_its_file_in_this_repository(self):
        """#179 (05/12, 12:17Z): the lock of apko (#384) changed build-scan-publish-dev.yml and not its pin, and every scheduled cycle held at
        GOVERNED_PREFLIGHT_NOT_INTEGRATED. A pin that is not the file of the commit is a red CI, not a held slot."""
        pins = dict(runner.PREFLIGHT_FILES)
        for writer, expected in runner.RECOVERY_PREFLIGHT.items():
            pins[f'.github/workflows/{runner.STAGE_WORKFLOW[writer]}'] = expected
        self.assertEqual(len(pins), len(runner.PREFLIGHT_FILES) + len(runner.RECOVERY_PREFLIGHT))      # six different files, none shared
        for name, expected in pins.items():
            with self.subTest(name):
                self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), expected,
                                 f'{name} changed: review it and move its pin in cycle_runner.py')
        for writer in ('build', *runner.RECOVERY_PREFLIGHT):                                             # the rollout of the real checkout
            with self.subTest(rollout=writer):
                try:
                    self.service.rollout(ROOT, writer=writer)
                except runner.Hold as hold:                  # a later check (the foundation, by the clock) may hold; not the binding
                    self.assertNotEqual(hold.evidence and hold.evidence.get('cause') or hold.code, 'GOVERNED_PREFLIGHT_NOT_INTEGRATED')
                    self.assertNotIn('first-writer binding', str(hold))

    def test_unknown_rollout_blocks_and_manual_event_needs_explicit_opt_in(self):
        with self.assertRaisesRegex(runner.Hold, 'first-writer binding'):
            self.service.rollout(self.folder)
        self.env['EXECUTE_SELECTED'] = 'false'
        with self.assertRaisesRegex(runner.Hold, 'not enabled'):
            self.handle()
        self.assertEqual(self.posts, [])


class PinDeliveryTests(unittest.TestCase):
    created = '2026-12-01T11:19:24Z'
    parent = 46512333848

    def setUp(self):
        from unittest.mock import patch
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.folder = Path(self.temp.name)
        self.github = FakeGitHub()
        self.checkpoints = {}
        self.consumer_numbers = {}
        body = self.github.body
        def numbered(run):
            if run['workflow'] == runner.PIN_WORKFLOW:
                number = self.consumer_numbers.setdefault(run['id'], len(self.consumer_numbers) + 1)
            else:
                number = run['id'] - self.parent + 19  # #324 predated the first producer (sequence 19)
            return dict(body(run), run_number=number)
        self.github.body = numbered
        self.original_get = self.github.get
        self.github.get = self.history_get
        self.api_reads = 0
        download = self.github.artifact_zip
        def artifact_zip(repository, identifier):
            self.api_reads += 2
            return download(repository, identifier)
        self.github.artifact_zip = artifact_zip
        self.schedule = runner._sibling('cycle_schedule')
        self.patch = patch.dict(sys.modules, cycle_schedule=self.schedule)
        self.patch.start()
        self.addCleanup(self.patch.stop)
        self.now = adapter._epoch(self.created)
        self.pins = []
        for major in ('22', '24'):
            unit = 'nodejs' + major
            changes = [{'package': f'image-base-nodejs-{major}', 'pinned': major + '.1.0', 'available': major + '.2.0'}]
            self.pins.append({'unit': unit, 'pins': changes, 'key': self.schedule.pin_update_key(unit, changes)})
        self.schedule.scheduled_pin_requests = lambda record, **context: copy.deepcopy(self.pins)
        self.schedule.scheduled_selection = lambda record, **context: {'action': 'CYCLE', 'unit': 'python3-13'}
        self.mode, self.posts = 'ack', []
        self.steps = {}
        self.github.shape_jobs = lambda run, jobs: [dict(jobs[0], name='Dispatch the eligible DEV cycle', run_id=run['id'], steps=[
            {'name': 'Upload the PIN history checkpoint', 'number': 1, 'status': 'completed',
             'conclusion': 'success' if run['id'] in self.checkpoints else 'skipped'},
            *self.steps.get(run['id'], [{'name': 'Produce'}])])]
        self.admit(self.parent)

    def history_get(self, path, query):
        self.api_reads += 1
        base = f'/repos/{R}/actions'
        if path == base + '/artifacts':
            rows = [row for row in self.github.artifacts.values() if row['name'] == query['name']]
            return self.github.page('artifacts', sorted(rows, key=lambda r: -r['id']), query)
        if path.startswith(base + '/artifacts/'):
            row = self.github.artifacts.get(int(path.rsplit('/', 1)[1]))
            return (200, row) if row else (404, {})
        if path.startswith(base + '/workflows/') and not query.get('branch'):
            workflow = path.split('/')[-2]
            rows = [self.github.body(run) for run in self.github.runs.values() if run['workflow'] == workflow]
            return self.github.page('workflow_runs', sorted(rows, key=lambda r: -r['run_number']), query)
        return self.original_get(path, query)

    def admit(self, run, *, observe_merge=False):
        self.root = self.folder / str(run)
        self.root.mkdir()
        add_run(self.github, run, 'cycle-schedule.yml', 'schedule', SHA, self.created, event='schedule')
        self.steps[run] = [{'name': runner.PIN_POST_STEP + ' '.join(sorted(p['key'] for p in self.pins)), 'status': 'in_progress'}]
        self.env = environment(run_id=str(run), GITHUB_EVENT_NAME='schedule', RUNNER_TEMP=str(self.root),
                               GITHUB_WORKFLOW_REF=f'{R}/{runner.SCHEDULE_PATH}@refs/heads/develop',
                               CYCLE_DEV_SCHEDULE_ENABLED='true', SCHEDULE_CRON=self.schedule.SCHEDULE_CRONS[0],
                               GITHUB_STEP_SUMMARY=str(self.root / 'summary'), GITHUB_OUTPUT=str(self.root / 'outputs'),
                               GITHUB_REPOSITORY_ID='12345')
        if observe_merge:
            self.env['MECHANICAL_UPDATE_ENABLED'] = 'true'
        decision = {'record': self.schedule.RECORD, 'schema_version': self.schedule.SCHEMA, 'trigger': {'event': 'schedule'},
                    'repository': R, 'gates': {'active_runs': {'state': 'OK'}},
                    'verdict': {'decision': 'ELIGIBLE', 'eligible': [], 'pin_updates': [
                        {'unit': pin['unit'], 'action': 'PIN_UPDATE_REQUEST', 'dedup_key': pin['key'], 'packages': pin['pins']}
                        for pin in self.pins]},
                    'units': [{'unit': pin['unit'], 'decision': 'ELIGIBLE', 'action': 'PIN_UPDATE_REQUEST', 'dedup_key': pin['key'],
                               'pin_update': {'dedup_key': pin['key'], 'packages': pin['pins']}} for pin in self.pins],
                    'evaluation': {'sha': SHA, 'attempt': '1', 'run_id': str(run), 'evaluated_at': self.created,
                    'window': {'id': self.created[:10] + 'T00:00:00Z'}}, 'budget': {'cycle_runs_per_day': {'limit': 12}}}
        self.did = add_artifact(self.github, run, SHA, f'cycle-schedule-decision-r{run}-a1', record_zip(decision, 'cycle-schedule-decision.json'))
        self.envelope = {'record': 'cycle-schedule-pin-requests', 'schema_version': 1, 'repository': R, 'sha': SHA,
                         'decision_run': run, 'decision_attempt': 1, 'artifact_id': self.did,
                         'artifact_sha256': self.digest(self.did), 'requests': copy.deepcopy(self.pins)}
        self.rid = add_artifact(self.github, run, SHA, f'cycle-schedule-pin-requests-r{run}-a1', record_zip(self.envelope, 'pin-update-request.json'))
        for identifier in (self.did, self.rid):
            self.github.artifacts[identifier]['workflow_run'].update(head_branch='develop', repository_id=12345, head_repository_id=12345)

        self.checkpoint(run)

    def checkpoint(self, run):
        output, out = self.root / 'checkpoint-outputs', self.root / 'pin-history.json'
        argv = ['checkpoint-pin-history', '--sha', SHA, '--decision-run', str(run), '--decision-attempt', '1', '--artifact-id',
                str(self.did), '--artifact-sha256', self.digest(self.did), '--out', str(out)]
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            code = runner.main(argv, dict(self.env, GITHUB_OUTPUT=str(output)), reader=self.github, fetcher=self.github, transport=self)
        controls = dict(line.split('=', 1) for line in output.read_text().splitlines())
        if controls['history_written'] == 'true':
            self.assertEqual(code, 0)
            document = json.loads(out.read_bytes())
            self.assertEqual(int(controls['history_reads']), document['reads'])
            hid = add_artifact(self.github, run, SHA, 'cycle-schedule-pin-history-v1', record_zip(document, 'pin-history.json'))
            self.github.artifacts[hid]['workflow_run'].update(head_branch='develop', repository_id=12345, head_repository_id=12345)
            self.checkpoints[run] = (hid, self.digest(hid))
        self.env['PIN_HISTORY_READS'] = controls['history_reads']

    def complete(self, identifier, pin, result='OPENED', **changes):
        child = self.github.runs[identifier]
        child.update(status='completed', conclusion='success' if result in ('OPENED', 'EXISTING', 'NOOP') else 'failure')
        version = pin['pins'][0]['available']
        doc = dict(receipt='mechanical-update-open', schema_version=1, key=pin['key'], unit=pin['unit'], version=version,
                   result=result, reasons=[], pr=None if result in ('NOOP', 'HOLD') else 373,
                   branch=f"mechanical/{pin['unit']}-{version}", head_sha=None if result == 'NOOP' else OTHER_SHA,
                   trusted_sha=SHA, package_sha256='9' * 64, base_sha=SHA, run_id=str(identifier), run_attempt=str(child['run_attempt']),
                   exit={'NOOP':'0', 'OPENED':'0', 'EXISTING':'0', 'OPEN_INCOMPLETE':'3', 'HOLD':'2'}[result],
                   decision={'run':self.env['GITHUB_RUN_ID'], 'attempt':'1', 'artifact_id':str(self.did), 'artifact_sha256':self.digest(self.did)},
                   request={'artifact_id':str(self.rid), 'artifact_sha256':self.digest(self.rid)})
        doc.update(changes)
        name = f"factory-v2-mechanical-update-open-receipt-r{identifier}-a{child['run_attempt']}"
        artifact = add_artifact(self.github, identifier, child['head_sha'], name, record_zip(doc, 'open-receipt.json'))
        self.github.artifacts[artifact]['workflow_run'].update(head_branch='develop', repository_id=12345, head_repository_id=12345)
        return artifact

    def digest(self, identifier):
        return self.github.artifacts[identifier]['digest'][7:]

    def invoke(self, *, command='dispatch-pin-requests', transport=None, **over):
        hid, hdigest = self.checkpoints.get(int(self.env['GITHUB_RUN_ID']), (999999999991, '0' * 64))
        values = {'sha': SHA, 'decision_run': self.env['GITHUB_RUN_ID'], 'decision_attempt': '1',
                  'artifact_id': self.did, 'artifact_sha256': self.digest(self.did),
                  'request_artifact_id': self.rid, 'request_artifact_sha256': self.digest(self.rid),
                  'history_artifact_id': hid, 'history_artifact_sha256': hdigest, **over}
        argv = [command]
        for key, value in values.items():
            argv.extend(('--' + key.replace('_', '-'), str(value)))
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
            code = runner.main(argv, self.env, reader=self.github, fetcher=self.github, transport=transport or self,
                               clock=lambda: self.now, sleep=lambda _: None)
        return code, out.getvalue() + err.getvalue()

    def dispatch(self, request):
        self.posts.append(copy.deepcopy(request))
        inputs = request['body']['inputs']
        identifier = 46390000000 + len(self.posts)
        if self.mode != 'unknown':
            add_run(self.github, identifier, runner.PIN_WORKFLOW, f'mechanical update open {inputs["unit"]} {inputs["key"]}',
                    SHA, self.created, status='in_progress')
        if self.mode != 'ack':
            if self.mode == 'false_ack':
                return {'status': 200, 'body': {'workflow_run_id': identifier, 'html_url': f'https://github.com/{R}/actions/runs/1'}}
            raise TimeoutError()
        return {'status': 200, 'body': {'workflow_run_id': identifier}}

    def test_separate_zips_real_run_ids_and_repetition_from_another_cron(self):
        self.mode = 'visible'
        code, output = self.invoke()
        self.assertEqual(code, 0, output)
        self.assertEqual(len(self.posts), 2)
        for number, (pin, post) in enumerate(zip(self.pins, self.posts), 1):
            self.assertEqual(post['path'], f'/repos/{R}/actions/workflows/mechanical-update-open.yml/dispatches')
            self.assertEqual(post['body'], {'ref': 'develop', 'inputs': {'key': pin['key'], 'unit': pin['unit'],
                'decision_run': str(self.parent), 'decision_attempt': '1', 'decision_artifact_id': str(self.did),
                'request_artifact_id': str(self.rid), 'decision_artifact_sha256': self.digest(self.did),
                'request_artifact_sha256': self.digest(self.rid)}})
            self.assertIn(str(46390000000 + number), (self.root / 'summary').read_text())
        self.assertIn('RECONCILED_BY_LISTING', output)
        self.admit(self.parent + 1)
        code, output = self.invoke()
        self.assertEqual(code, 0, output)
        self.assertEqual((output.count('ALREADY_OBSERVED'), len(self.posts)), (2, 2))

    def test_prior_key_with_uncertain_post_and_lost_zip_never_posts_again(self):
        self.mode = 'unknown'
        code, output = self.invoke()
        self.assertEqual((code, output.count('PIN_POST_UNCONFIRMED'), len(self.posts)), (3, 2, 2))
        self.assertEqual(self.invoke()[0], 3)
        del self.github.artifacts[self.rid]
        self.admit(self.parent + 1)
        code, output = self.invoke()
        self.assertEqual((code, output.count('PIN_PRIOR_SUBMISSION_UNKNOWN'), len(self.posts)), (3, 2, 2))

    def test_terminal_failure_with_truncated_steps_or_missing_sender_job_cannot_clear_an_uncertain_submission(self):
        self.mode = 'unknown'
        self.assertEqual((self.invoke()[0], len(self.posts)), (3, 2))
        self.github.runs[self.parent].update(conclusion='failure')
        self.steps[self.parent] = [{'name': 'Set up job', 'status': 'completed', 'conclusion': 'success'}]
        self.admit(self.parent + 1)
        self.mode = 'ack'
        code, output = self.invoke()
        self.assertEqual((code, len(self.posts)), (3, 2), output)
        self.assertIn('PIN_HISTORY_UNKNOWN', output)
        original = self.github.shape_jobs
        def without_sender(run, jobs):
            if run['id'] == self.parent:
                return [dict(jobs[0], name='Evaluate the cycle schedule', steps=[{'name': 'Evaluate'}])]
            return original(run, jobs)
        with unittest.mock.patch.object(self.github, 'shape_jobs', without_sender):
            code, output = self.invoke()
        self.assertEqual((code, len(self.posts)), (3, 2), output)
        self.assertIn('PIN_HISTORY_UNKNOWN', output)

    def test_an_explicitly_skipped_job_and_a_skipped_sender_step_allow_the_next_cron(self):
        self.steps[self.parent] = [{'name': runner.PIN_POST_STEP.rstrip(), 'status': 'completed', 'conclusion': 'skipped'}]
        second = self.parent + 1
        add_run(self.github, second, 'cycle-schedule.yml', 'schedule', SHA, self.created, event='schedule')
        original = self.github.shape_jobs
        def skipped_job(run, jobs):
            if run['id'] == second:
                return [dict(jobs[0], name='Dispatch the eligible DEV cycle', status='completed', conclusion='skipped', steps=[])]
            return original(run, jobs)
        with unittest.mock.patch.object(self.github, 'shape_jobs', skipped_job):
            self.admit(second + 1)
            code, output = self.invoke()
        self.assertEqual((code, len(self.posts)), (0, 2), output)

    def test_two_historical_runs_without_a_sender_need_one_verified_pre_sender_blob_at_their_sha(self):
        import base64
        self.steps[self.parent] = [{'name': runner.PIN_POST_STEP.rstrip(), 'status': 'completed', 'conclusion': 'skipped'}]
        for offset in (1, 2):
            add_run(self.github, self.parent + offset, 'cycle-schedule.yml', 'schedule', OTHER_SHA, self.created, event='schedule')
            self.steps[self.parent + offset] = [{'name': 'Evaluate'}]
        self.admit(self.parent + 3)  # the contents API has not served a known blob yet
        get, reads = self.github.get, []
        data = b'name: legacy schedule\n'
        blob = hashlib.sha1(b'blob %d\0' % len(data) + data, usedforsecurity=False).hexdigest()
        body = {'type': 'file', 'encoding': 'base64', 'content': base64.b64encode(data).decode(), 'size': len(data), 'sha': blob}
        def with_blob(path, query):
            if path == f'/repos/{R}/contents/{runner.SCHEDULE_PATH}':
                reads.append(query)
                return 200, body
            return get(path, query)
        with unittest.mock.patch.object(self.github, 'get', with_blob):
            code, output = self.invoke()
            self.assertEqual((code, self.posts), (3, []), output)  # intact Git blob, unrecognized workflow bytes
            with unittest.mock.patch.object(runner, 'PRE_PIN_SCHEDULE_SHA256', hashlib.sha256(data).hexdigest()):
                with unittest.mock.patch.dict(body, sha='0' * 40):
                    code, output = self.invoke()
                    self.assertEqual((code, self.posts), (3, []), output)  # recognized bytes with incorrect Git blob identity
                reads.clear()
                code, output = self.invoke()
        self.assertEqual((code, len(self.posts), reads), (0, 2, [{'ref': OTHER_SHA}]), output)

    def test_an_older_parent_cannot_repeat_a_newer_parents_uncertain_submission(self):
        earlier = self.root, self.env, self.did, self.rid
        self.github.runs[self.parent].update(status='in_progress', conclusion=None, left=10 ** 6)
        self.steps[self.parent] = [{'name': runner.PIN_POST_STEP.rstrip(), 'status': 'completed', 'conclusion': 'skipped'}]
        self.admit(self.parent + 1)
        self.mode = 'unknown'
        self.assertEqual((self.invoke()[0], len(self.posts)), (3, 2))
        self.root, self.env, self.did, self.rid = earlier
        self.steps[self.parent] = copy.deepcopy(self.steps[self.parent + 1])
        code, output = self.invoke()
        self.assertEqual((code, output.count('PIN_PRIOR_SUBMISSION_UNKNOWN'), len(self.posts)), (3, 2, 2))

    def test_pending_later_parent_without_rendered_keys_keeps_the_sender_closed(self):
        later = self.parent + 1
        add_run(self.github, later, 'cycle-schedule.yml', 'schedule', SHA, self.created, event='schedule', status='queued')
        self.steps[later] = [{'name': 'Evaluate', 'status': 'in_progress'}]
        code, output = self.invoke()
        self.assertEqual((code, output.count('"code":"PIN_HISTORY_UNKNOWN"'), self.posts), (3, 2, []))

    def test_the_three_zips_and_the_checkpoint_debit_are_distinct_authenticated_inputs(self):
        for changes in ({'history_artifact_id': self.rid}, {'history_artifact_id': self.did},
                        {'history_artifact_sha256': '9' * 64}, {'history_artifact_id': 9999998}):
            code, output = self.invoke(**changes)
            self.assertEqual((code, self.posts), (3, []), output)
        for claimed in ('0', '400', str(int(self.env['PIN_HISTORY_READS']) - 1)):
            with unittest.mock.patch.dict(self.env, PIN_HISTORY_READS=claimed):
                code, output = self.invoke()
            self.assertEqual((code, self.posts), (3, []), output)
            self.assertIn('PIN_HISTORY_UNKNOWN', output)

    def test_an_absent_checkpoint_upload_records_the_prepared_keys_as_unsent(self):
        keys = ' '.join(sorted(pin['key'] for pin in self.pins))
        with unittest.mock.patch.dict(self.env, PIN_KEYS=keys, PIN_HISTORY_READS=''):
            code, output = self.invoke(history_artifact_id='', history_artifact_sha256='')
        self.assertEqual((code, self.posts, (self.root / 'outputs').read_text().strip()), (3, [], 'unsubmitted_pin_keys=' + keys))
        self.assertIn('PIN_ARTIFACT_IDENTITY', output)

    def test_a_cron_without_a_pin_can_renew_the_checkpoint_without_any_transport_or_selection(self):
        self.pins = []
        with unittest.mock.patch.object(self.schedule, 'scheduled_selection', side_effect=AssertionError('not a dispatch decision')):
            self.admit(self.parent + 1)
        self.assertIn(self.parent + 1, self.checkpoints)
        self.assertEqual(self.posts, [])

    def hidden_checkpoint(self, *, predecessor, omit_per_run):
        first = self.parent
        skipped = [{'name': runner.PIN_POST_STEP.rstrip(), 'number': 2, 'status': 'completed', 'conclusion': 'skipped'}]
        if not predecessor:
            # This older cron never wrote a checkpoint. Its explicit upload skip is visible to both reads.
            empty_id, _ = self.checkpoints.pop(first)
            del self.github.artifacts[empty_id]
        self.steps[first] = skipped
        child = 46399000001
        pin = self.pins[0]
        add_run(self.github, child, runner.PIN_WORKFLOW, f'mechanical update open {pin["unit"]} {pin["key"]}',
                SHA, self.created, event='workflow_dispatch')
        self.admit(first + 1)
        saved = json.loads((self.root / 'pin-history.json').read_bytes())
        self.assertEqual((saved['streams'][runner.PIN_WORKFLOW]['tip'], saved['children'][pin['key']]), (1, [child]))
        generation, _ = self.checkpoints[first + 1]
        self.steps[first + 1] = skipped
        del self.github.runs[child]
        before = self.api_reads
        if omit_per_run:
            del self.github.artifacts[generation]
            self.admit(first + 2)
        else:
            get = self.github.get
            def omit_global(path, query):
                if path == f'/repos/{R}/actions/artifacts':
                    self.api_reads += 1
                    rows = [row for row in self.github.artifacts.values() if row['name'] == query['name'] and row['id'] != generation]
                    return self.github.page('artifacts', sorted(rows, key=lambda row: -row['id']), query)
                return get(path, query)
            with unittest.mock.patch.object(self.github, 'get', omit_global):
                self.admit(first + 2)
        code, output = self.invoke()
        self.assertEqual((code, len(self.posts)), (3, 0), output)
        if omit_per_run:
            self.assertIn('history_written=false', (self.root / 'checkpoint-outputs').read_text())
            self.assertFalse((self.root / 'pin-history.json').exists())
        else:
            saved = json.loads((self.root / 'pin-history.json').read_bytes())
            self.assertEqual((saved['streams'][runner.PIN_WORKFLOW]['tip'], saved['children'][pin['key']]), (1, [child]))
        self.assertLessEqual(self.api_reads - before, 400)

    def test_a_confirmed_upload_and_vanished_manual_child_prevent_an_empty_genesis(self):
        self.hidden_checkpoint(predecessor=False, omit_per_run=True)

    def test_a_confirmed_upload_and_vanished_manual_child_prevent_rollback_to_the_previous_zip(self):
        self.hidden_checkpoint(predecessor=True, omit_per_run=True)

    def test_the_cron_recovers_a_globally_omitted_zip_with_the_vanished_manual_child_by_run(self):
        self.hidden_checkpoint(predecessor=True, omit_per_run=False)

    def test_upload_observer_gets_the_same_jobs_page_before_the_sender_parser_refuses(self):
        service = runner.ScheduledPins(SHA, self.parent, 1, self.did, self.digest(self.did), self.github, self.github, lambda: self.now)
        service.authorize_cron(self.env)
        run = self.github.body(self.github.runs[self.parent])
        self.steps[self.parent] = [{'name': 'Set up job'}]
        seen = []
        before = self.api_reads
        with self.assertRaises(runner.Hold):
            service.pin_sender_keys(run, observe_jobs=lambda source, jobs: seen.append((source['id'], jobs)))
        self.assertEqual(self.api_reads - before, 1)
        self.assertEqual(len(seen), 1)
        identifier, jobs = seen[0]
        self.assertEqual((identifier, jobs[0]['steps'][0]['conclusion']), (self.parent, 'success'))
        prior = dict(run, id=self.parent - 1, head_sha=OTHER_SHA)
        service.pre_pin_workflows[OTHER_SHA] = True
        self.assertEqual(service.pin_sender_keys(prior, observe_jobs=lambda source, jobs: seen.append((source['id'], jobs))), set())
        self.assertEqual((seen[-1], self.api_reads - before), ((self.parent - 1, None), 1))

    def test_a_partial_checkpoint_resumes_over_400_parents_and_only_the_unseen_request_can_post(self):
        self.steps[self.parent] = [{'name': runner.PIN_POST_STEP.rstrip(), 'status': 'completed', 'conclusion': 'skipped'}]
        for offset in range(1, 425):
            parent = self.parent + offset
            add_run(self.github, parent, 'cycle-schedule.yml', 'schedule', SHA, self.created, event='schedule')
            self.steps[parent] = [{'name': runner.PIN_POST_STEP.rstrip(), 'status': 'completed', 'conclusion': 'skipped'}]
        # A possible POST beyond the first bounded scan must survive into the completed prefix.
        self.steps[self.parent + 400] = [{'name': runner.PIN_POST_STEP + self.pins[0]['key'], 'status': 'completed', 'conclusion': 'failure'}]
        partial = self.parent + 425
        before = self.api_reads
        self.admit(partial)
        code, output = self.invoke()
        self.assertEqual((code, self.posts), (3, []), output)
        self.assertLessEqual(self.api_reads - before, 400)
        snapshot = json.loads((self.root / 'pin-history.json').read_bytes())
        self.assertLess(snapshot['streams']['cycle-schedule.yml']['cursor'], 19 + 400)
        keys = ' '.join(sorted(p['key'] for p in self.pins))
        self.assertIn('unsubmitted_pin_keys=' + keys, (self.root / 'outputs').read_text())
        self.steps[partial] = [{'name': runner.PIN_POST_STEP + keys, 'number': 3, 'status': 'completed', 'conclusion': 'failure'},
                               {'name': runner.PIN_UNSENT_STEP + keys, 'number': 4, 'status': 'completed', 'conclusion': 'success'}]
        before = self.api_reads
        self.admit(partial + 1)
        self.mode = 'ack'
        code, output = self.invoke()
        self.assertEqual((code, len(self.posts)), (3, 1), output)
        self.assertIn('PIN_PRIOR_SUBMISSION_UNKNOWN', output)
        self.assertEqual(self.posts[0]['body']['inputs']['key'], self.pins[1]['key'])
        self.assertLessEqual(self.api_reads - before, 400)

    def test_a_successful_old_consumer_without_its_receipt_cannot_resolve_a_key(self):
        self.assertEqual(self.invoke()[0], 0)
        for run in self.github.runs.values():
            if run['workflow'] == runner.PIN_WORKFLOW:
                run.update(status='completed', conclusion='success', head_sha=OTHER_SHA)
        self.admit(self.parent + 1)
        code, output = self.invoke()
        self.assertEqual((code, output.count('PIN_CONSUMER_RECEIPT_UNKNOWN'), len(self.posts)), (3, 2, 2))

    def test_completed_keys_require_the_old_parents_two_zips_and_return_the_proven_pr_or_noop(self):
        self.assertEqual(self.invoke()[0], 0)
        old_request, old_decision = self.rid, self.did
        self.complete(46390000001, self.pins[0], 'OPENED')
        self.complete(46390000002, self.pins[1], 'NOOP')
        self.admit(self.parent + 1)
        code, output = self.invoke()
        self.assertEqual((code, len(self.posts)), (0, 2), output)
        self.assertIn('"pr":373', output)
        self.assertIn('"result":"OPENED"', output)
        self.assertIn('"result":"NOOP"', output)
        for artifact_id in (old_request, old_decision):
            with unittest.mock.patch.dict(self.github.artifacts[artifact_id]['workflow_run'], head_branch='other'):
                code, output = self.invoke()
            self.assertEqual((code, output.count('PIN_CONSUMER_RECEIPT_UNKNOWN'), len(self.posts)), (3, 2, 2))

    def test_a_mismatched_receipt_or_an_incomplete_open_never_confirms_the_pr(self):
        self.assertEqual(self.invoke()[0], 0)
        self.complete(46390000001, self.pins[0], 'EXISTING', branch='mechanical/other')
        self.complete(46390000002, self.pins[1], 'OPEN_INCOMPLETE')
        self.admit(self.parent + 1)
        code, output = self.invoke()
        self.assertEqual((code, output.count('PIN_CONSUMER_RECEIPT_UNKNOWN'), output.count('PIN_CONSUMER_HOLD'), len(self.posts)),
                         (3, 1, 1, 2))

    def test_first_dispatch_requires_both_zips_to_have_develop_and_the_same_repository(self):
        for identifier in (self.did, self.rid):
            for field, value in (('head_branch', 'other'), ('repository_id', 1), ('head_repository_id', 2)):
                with unittest.mock.patch.dict(self.github.artifacts[identifier]['workflow_run'], {field: value}):
                    code, output = self.invoke()
                self.assertEqual((code, self.posts), (3, []))
                self.assertIn('PIN_ARTIFACT_IDENTITY', output)

    def opened_merge(self, open_base=SHA):
        self.assertEqual(self.invoke()[0], 0)
        self.complete(46390000001, self.pins[0], 'OPENED', base_sha=open_base, trusted_sha=open_base)
        self.complete(46390000002, self.pins[1], 'NOOP')
        self.github.runs[self.parent]['created_at'] = '2026-12-01T11:18:40Z'
        self.steps[self.parent].extend([
            {'name': runner.PIN_MERGE_UPLOAD_STEP, 'number': 3, 'status': 'completed', 'conclusion': 'skipped'},
            {'name': runner.PIN_MERGE_POST_STEP.rstrip(), 'number': 4, 'status': 'completed', 'conclusion': 'skipped'},
        ])
        self.admit(self.parent + 1)
        self.schedule.scheduled_selection = lambda record, **context: {
            'action': 'PIN_UPDATE_REQUEST', 'window': None, **self.pins[0]}
        self.env['MECHANICAL_UPDATE_ENABLED'] = 'true'
        unit = self.pins[0]['unit']
        version = self.pins[0]['pins'][0]['available']
        self.merge_commit = 'e' * 40
        self.merge_base = SHA
        self.pr = {'number': 373, 'state': 'open', 'merged': False, 'draft': False, 'mergeable_state': 'clean',
                   'head': {'sha': OTHER_SHA, 'ref': f'mechanical/{unit}-{version}', 'repo': {'full_name': R}},
                   'base': {'sha': SHA, 'ref': 'develop', 'repo': {'full_name': R}}}
        policy = json.loads((ROOT / 'pipeline/mechanical-update/D19.json').read_bytes())
        self.checks = [{'id': n, 'name': name, 'status': 'completed', 'conclusion': 'success',
                        'head_sha': OTHER_SHA, 'app': {'slug': policy['required_checks_app']}}
                       for n, name in enumerate(policy['required_checks'], 1)]
        read = self.github.get

        def mechanical_get(path, query):
            base = f'/repos/{R}'
            if path == base + '/contents/' + runner.SCHEDULE_PATH:
                self.api_reads += 1
                data = b'run: cycle_runner.py dispatch-pin-merge\n'
                return 200, {'type': 'file', 'encoding': 'base64', 'content': base64.b64encode(data).decode(), 'size': len(data),
                             'sha': hashlib.sha1(b'blob %d\0' % len(data) + data, usedforsecurity=False).hexdigest()}
            if path == base + '/actions/workflows/cycle-schedule.yml/runs' and query.get('created'):
                self.api_reads += 1
                rows = [self.github.body(run) for run in self.github.runs.values() if run['workflow'] == 'cycle-schedule.yml' and
                        run['event'] == 'schedule' and run['created_at'] >= query['created'].removeprefix('>=')]
                return self.github.page('workflow_runs', rows, query)
            if path == base + '/pulls/373':
                self.api_reads += 1
                return 200, copy.deepcopy(self.pr)
            if path == base + f'/commits/{OTHER_SHA}/check-runs':
                self.api_reads += 1
                return self.github.page('check_runs', self.checks, query)
            if path == base + '/commits/' + self.merge_commit:
                self.api_reads += 1
                return 200, {'sha': self.merge_commit, 'parents': [{'sha': self.merge_base}, {'sha': OTHER_SHA}]}
            return read(path, query)

        self.github.get = mechanical_get

    def prepare_merge_attempt(self):
        path = self.root / 'prepared.json'
        code, output = self.invoke(prepare_merge=path)
        self.assertEqual(code, 0, output)
        self.assertIn('MERGE_READY', output)
        intent = json.loads(path.read_bytes())
        run = int(self.env['GITHUB_RUN_ID'])
        op = intent['operation']
        identifier = add_artifact(self.github, run, SHA, runner.PIN_MERGE_INTENT + op, record_zip(intent, 'merge-intent.json'))
        self.github.artifacts[identifier]['workflow_run'].update(head_branch='develop', repository_id=12345, head_repository_id=12345)
        self.steps[run].extend([
            {'name': runner.PIN_MERGE_UPLOAD_STEP, 'number': 3, 'status': 'completed', 'conclusion': 'success'},
            {'name': runner.PIN_MERGE_POST_STEP + op, 'number': 4, 'status': 'in_progress', 'started_at': self.created},
        ])
        return intent, {'merge_operation': op, 'merge_intent_id': identifier, 'merge_intent_sha256': self.digest(identifier),
                        'merge_reads': intent['reads']}

    def seal_merge_child(self, identifier, result, reasons=(), *, multiline=False, **changes):
        add_run(self.github, identifier, runner.PIN_MERGE_WORKFLOW, 'mechanical update PR 373', SHA, self.created,
                conclusion='success' if result in ('MERGED', 'ALREADY_MERGED') else 'failure')
        doc = {'receipt': 'mechanical-update-merge', 'schema_version': 2, 'run_id': str(identifier), 'run_attempt': '1',
               'pr': '373', 'unit': self.pins[0]['unit'], 'version': self.pins[0]['pins'][0]['available'], 'head_sha': OTHER_SHA,
               'expected_head_sha': OTHER_SHA, 'observed_head_sha': OTHER_SHA, 'base_sha': self.merge_base,
               'trusted_sha': self.merge_base, 'decision_sha256': 'a' * 64,
               'merge_commit_sha': self.merge_commit if result in ('MERGED', 'ALREADY_MERGED') else None,
               'result': result, 'exit': runner.PIN_MERGE_EXITS[result], 'reasons': [{'code': code, 'detail': ''} for code in reasons]}
        doc.update(changes)
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, 'w') as archive:
            archive.writestr('merge-receipt.json', json.dumps(doc, sort_keys=True, indent=2 if multiline else None) + '\n')
        artifact = add_artifact(self.github, identifier, SHA, f'factory-v2-mechanical-update-merge-receipt-r{identifier}-a1', buffer.getvalue())
        self.github.artifacts[artifact]['workflow_run'].update(head_branch='develop', repository_id=12345, head_repository_id=12345)
        return artifact

    def test_mechanical_merge_uses_an_authenticated_intent_and_reads_the_exact_terminal_receipt(self):
        self.opened_merge()
        intent, fields = self.prepare_merge_attempt()
        self.assertEqual((intent['subject']['child_run'], intent['subject']['head_sha'], intent['subject']['key']),
                         (46390000001, OTHER_SHA, self.pins[0]['key']))
        self.assertNotEqual(intent['decision']['artifact_id'], intent['request']['artifact_id'])
        identifier = 46390000003

        class MergeTransport:
            def dispatch(transport, request):
                self.posts.append(request)
                self.seal_merge_child(identifier, 'MERGED')
                self.pr.update(state='closed', merged=True, merge_commit_sha=self.merge_commit)
                self.github.head = self.merge_commit
                return {'status': 200, 'body': {'workflow_run_id': identifier}}

        with unittest.mock.patch.object(self.schedule.Evaluation, 'ci', return_value={'state': 'OK'}):
            code, output = self.invoke(command='dispatch-pin-merge', transport=MergeTransport(), **fields)
            self.assertEqual(code, 0, output)
            self.assertIn('"result":"MERGED"', output)
            self.assertIn('"merge_run":46390000003', output)
            self.assertEqual(self.posts[-1]['body'], {'ref': 'develop', 'inputs': {'pr': '373', 'expected_head_sha': OTHER_SHA}})
            self.assertEqual(len(self.posts), 3)
            code, output = self.invoke(command='dispatch-pin-merge', transport=MergeTransport(), **fields)
            self.assertEqual((code, len(self.posts)), (3, 3), output)
            self.assertIn('PIN_MERGE_PRIOR_INTENT_UNKNOWN', output)

    def test_mechanical_merge_pending_checks_do_not_create_an_intent_or_dispatch(self):
        self.opened_merge()
        self.checks[0].update(status='in_progress', conclusion=None)
        path = self.root / 'prepared.json'
        code, output = self.invoke(prepare_merge=path)
        self.assertEqual((code, len(self.posts)), (0, 2), output)
        self.assertIn('CI_INCONCLUSIVE', output)
        self.assertFalse(path.exists())

    def test_mechanical_merge_lost_intent_and_inconclusive_effect_never_dispatch_again(self):
        self.opened_merge()
        intent, fields = self.prepare_merge_attempt()
        self.steps[self.parent + 1][-1].update(status='completed', conclusion='failure', completed_at=self.created)
        self.admit(self.parent + 2)
        self.env['MECHANICAL_UPDATE_ENABLED'] = 'true'
        path = self.root / 'prepared.json'
        for lose in (False, True):
            if lose:
                del self.github.artifacts[fields['merge_intent_id']]
            code, output = self.invoke(prepare_merge=path)
            self.assertEqual((code, len(self.posts)), (0, 2), output)
            self.assertIn('PIN_MERGE_PRIOR_INTENT_UNKNOWN', output)
            self.assertFalse(path.exists())
        self.assertEqual(intent['subject']['key'], self.pins[0]['key'])

    def test_mechanical_merge_retry_requires_an_authenticated_pending_receipt(self):
        self.opened_merge()
        first, _ = self.prepare_merge_attempt()
        self.steps[self.parent + 1][-1].update(status='completed', conclusion='success', completed_at=self.created)
        pending = self.seal_merge_child(46390000003, 'HOLD', ['PR_NOT_CLEAN'])
        self.admit(self.parent + 2)
        self.env['MECHANICAL_UPDATE_ENABLED'] = 'true'
        second, _ = self.prepare_merge_attempt()
        self.assertEqual(second['subject'], first['subject'])
        self.assertEqual(second['previous'], {'id': pending, 'digest': 'sha256:' + self.digest(pending)})
        self.assertNotEqual(second['operation'], first['operation'])
        self.assertEqual(len(self.posts), 2)

    def test_mechanical_merge_receipt_of_another_head_holds_without_new_submission(self):
        self.opened_merge()
        self.prepare_merge_attempt()
        self.steps[self.parent + 1][-1].update(status='completed', conclusion='success', completed_at=self.created)
        self.seal_merge_child(46390000003, 'HOLD', ['PR_NOT_CLEAN'], observed_head_sha='f' * 40)
        self.admit(self.parent + 2)
        self.env['MECHANICAL_UPDATE_ENABLED'] = 'true'
        path = self.root / 'prepared.json'
        code, output = self.invoke(prepare_merge=path)
        self.assertEqual((code, len(self.posts)), (0, 2), output)
        self.assertIn('PIN_MERGE_RECEIPT_UNKNOWN', output)
        self.assertFalse(path.exists())

    def test_mechanical_merge_preserves_binding_across_a_new_base(self):
        self.opened_merge(open_base='a' * 40)
        intent, fields = self.prepare_merge_attempt()
        self.assertEqual(intent['subject']['base_sha'], 'a' * 40)
        self.assertEqual(intent['producer']['sha'], SHA)
        identifier = 46390000003
        base_seen_by_verifier = 'b' * 40

        class MergeTransport:
            def dispatch(transport, request):
                self.posts.append(request)
                self.merge_base = base_seen_by_verifier
                self.seal_merge_child(identifier, 'MERGED')
                self.pr.update(state='closed', merged=True, merge_commit_sha=self.merge_commit)
                self.github.head = self.merge_commit
                return {'status': 200, 'body': {'workflow_run_id': identifier}}

        with unittest.mock.patch.object(self.schedule.Evaluation, 'ci', return_value={'state': 'OK'}):
            code, output = self.invoke(command='dispatch-pin-merge', transport=MergeTransport(), **fields)
        self.assertEqual((code, len(self.posts)), (0, 3), output)
        self.assertIn('"result":"MERGED"', output)
        self.assertIn(f'"merge_base_sha":"{base_seen_by_verifier}"', output)

    def test_mechanical_merge_head_moved_before_verify_stays_held(self):
        self.opened_merge()
        _, fields = self.prepare_merge_attempt()
        identifier = 46390000003
        observed_head = 'f' * 40

        class MergeTransport:
            def dispatch(transport, request):
                self.posts.append(request)
                self.seal_merge_child(identifier, 'HOLD', ['EXPECTED_HEAD_DIVERGED'], observed_head_sha=observed_head, head_sha=None,
                                      unit=None, version=None, base_sha=None, decision_sha256=None)
                self.pr['head']['sha'] = observed_head
                return {'status': 200, 'body': {'workflow_run_id': identifier}}

        with unittest.mock.patch.object(self.schedule.Evaluation, 'ci', return_value={'state': 'OK'}):
            code, output = self.invoke(command='dispatch-pin-merge', transport=MergeTransport(), **fields)
        self.assertEqual((code, len(self.posts)), (0, 3), output)
        self.assertIn('"result":"HOLD"', output)
        self.assertIn(f'"observed_head_sha":"{observed_head}"', output)
        self.assertIn('EXPECTED_HEAD_DIVERGED', output)
        self.assertEqual(self.pr['merged'], False)

    def test_mechanical_merge_only_accepts_the_v2_receipt_bound_to_the_opened_head(self):
        self.opened_merge()
        intent, _ = self.prepare_merge_attempt()
        identifier = 46390000003
        service = runner.ScheduledPinMerge(SHA, self.parent + 1, 1, self.did, self.digest(self.did),
                                           self.github, self.github, lambda: self.now)
        service.authorize_cron(self.env)
        for change in ({'schema_version': 1}, {'expected_head_sha': 'f' * 40}, {'observed_head_sha': None}, {'head_sha': 'f' * 40},
                       {'exit': '3'}, {'merge_commit_sha': 'abcd'}, {'trusted_sha': 'f' * 40},
                       {'run_id': '1'}, {'pr': 373}, {'extra': 'unknown'}, {'multiline': True}):
            with self.subTest(change=change):
                artifact = self.seal_merge_child(identifier, 'MERGED', **change)
                try:
                    with self.assertRaises(runner.Hold) as hold:
                        service.merge_receipt(self.github.runs[identifier], intent['subject'], SHA)
                    self.assertEqual(hold.exception.code, 'PIN_MERGE_RECEIPT_UNKNOWN')
                finally:
                    del self.github.artifacts[artifact]
        artifact = self.seal_merge_child(identifier, 'ALREADY_MERGED')
        receipt = service.merge_receipt(self.github.runs[identifier], intent['subject'], SHA)
        self.assertEqual((receipt['result'], receipt['observed_head_sha'], receipt['merge_artifact']['id']),
                         ('ALREADY_MERGED', OTHER_SHA, artifact))

    def test_mechanical_merge_cannot_clear_old_attempt_if_the_child_was_rerun(self):
        self.opened_merge()
        self.prepare_merge_attempt()
        self.steps[self.parent + 1][-1].update(status='completed', conclusion='success', completed_at=self.created)
        self.seal_merge_child(46390000003, 'HOLD', ['PR_NOT_CLEAN'])
        self.github.runs[46390000003]['run_attempt'] = 2
        self.admit(self.parent + 2)
        self.env['MECHANICAL_UPDATE_ENABLED'] = 'true'
        path = self.root / 'prepared.json'
        code, output = self.invoke(prepare_merge=path)
        self.assertEqual((code, len(self.posts)), (0, 2), output)
        self.assertIn('PIN_MERGE_PRIOR_INTENT_UNKNOWN', output)
        self.assertFalse(path.exists())

    def test_mechanical_merge_missing_intent_reads_the_original_open_sender_even_if_created_before_the_open(self):
        self.opened_merge()
        service = runner.ScheduledPinMerge(SHA, self.parent + 1, 1, self.did, self.digest(self.did),
                                           self.github, self.github, lambda: self.now)
        operation = service.merge_op({'key': self.pins[0]['key'], 'pr': 373, 'head_sha': OTHER_SHA}, None)
        self.steps[self.parent][-1].update(name=runner.PIN_MERGE_POST_STEP + operation, conclusion='failure')
        path = self.root / 'prepared.json'
        code, output = self.invoke(prepare_merge=path)
        self.assertEqual((code, len(self.posts)), (0, 2), output)
        self.assertIn('PIN_MERGE_PRIOR_INTENT_UNKNOWN', output)
        self.assertFalse(path.exists())
        del self.steps[self.parent][-1]
        code, output = self.invoke(prepare_merge=path)
        self.assertEqual((code, len(self.posts)), (0, 2), output)
        self.assertIn('PIN_MERGE_HISTORY_UNKNOWN', output)
        self.assertFalse(path.exists())

    def test_mechanical_merge_only_reconciles_unknown_effect_from_the_same_parents_and_protected_ref(self):
        self.opened_merge()
        self.prepare_merge_attempt()
        self.steps[self.parent + 1][-1].update(status='completed', conclusion='failure', completed_at=self.created)
        artifact = self.seal_merge_child(46390000003, 'MERGE_OUTCOME_UNKNOWN', ['MERGER_NO_EXIT'])
        self.admit(self.parent + 2)
        self.env['MECHANICAL_UPDATE_ENABLED'] = 'true'
        path = self.root / 'prepared.json'
        code, output = self.invoke(prepare_merge=path)
        self.assertEqual((code, len(self.posts)), (0, 2), output)
        self.assertIn('PIN_MERGE_EFFECT_UNKNOWN', output)

        self.pr.update(state='closed', merged=True, merge_commit_sha=self.merge_commit)
        self.github.head = self.merge_commit
        self.merge_base = 'b' * 40
        code, output = self.invoke(prepare_merge=path)
        self.assertEqual((code, len(self.posts)), (0, 2), output)
        self.assertIn('PIN_MERGE_EFFECT_UNKNOWN', output)
        self.assertIn(f'"decided_merge_base_sha":"{SHA}"', output)
        self.assertIn(f'"observed_merge_parents":["{self.merge_base}","{OTHER_SHA}"]', output)

        self.merge_base = SHA
        tip = 'f' * 40
        self.github.head = tip
        self.github.compares[self.merge_commit, tip] = (200, compare_body(self.merge_commit, tip, [], [], 'identical', 0, 0))
        code, output = self.invoke(prepare_merge=path)
        self.assertEqual((code, len(self.posts)), (0, 2), output)
        self.assertIn('PIN_MERGE_EFFECT_UNKNOWN', output)

        self.github.history = [(self.merge_commit, []), (tip, ['pipeline/recipes/example.yml'])]
        del self.github.compares[self.merge_commit, tip]
        code, output = self.invoke(prepare_merge=path)
        self.assertEqual((code, len(self.posts)), (0, 2), output)
        self.assertIn('MERGE_RECONCILED', output)
        self.assertIn(f'"id":{artifact}', output)
        self.assertIn('"merge_run":46390000003', output)
        self.assertFalse(path.exists())

    def test_mechanical_merge_with_closed_pr_still_requires_a_nominal_v2_receipt(self):
        self.opened_merge()
        self.prepare_merge_attempt()
        self.steps[self.parent + 1][-1].update(status='completed', conclusion='success', completed_at=self.created)
        self.seal_merge_child(46390000003, 'MERGED', schema_version=1)
        self.pr.update(state='closed', merged=True, merge_commit_sha=self.merge_commit)
        self.github.head = self.merge_commit
        self.admit(self.parent + 2)
        self.env['MECHANICAL_UPDATE_ENABLED'] = 'true'
        path = self.root / 'prepared.json'
        code, output = self.invoke(prepare_merge=path)
        self.assertEqual((code, len(self.posts)), (0, 2), output)
        self.assertIn('PIN_MERGE_RECEIPT_UNKNOWN', output)
        self.assertNotIn('MERGE_RECONCILED', output)
        self.assertFalse(path.exists())

    def test_mechanical_merge_refuses_immediate_readback_of_another_decided_base(self):
        self.opened_merge()
        _, fields = self.prepare_merge_attempt()
        child = 46390000003

        class MergeTransport:
            def dispatch(transport, request):
                self.posts.append(request)
                self.seal_merge_child(child, 'MERGED_UNVERIFIED', ['MERGE_READ_BACK'])
                self.merge_base = 'b' * 40
                self.pr.update(state='closed', merged=True, merge_commit_sha=self.merge_commit)
                self.github.head = self.merge_commit
                return {'status': 200, 'body': {'workflow_run_id': child}}

        with unittest.mock.patch.object(self.schedule.Evaluation, 'ci', return_value={'state': 'OK'}):
            code, output = self.invoke(command='dispatch-pin-merge', transport=MergeTransport(), **fields)
        self.assertEqual((code, len(self.posts)), (3, 3), output)
        self.assertIn('PIN_MERGE_EFFECT_UNKNOWN', output)
        self.assertIn('"receipt_result":"MERGED_UNVERIFIED"', output)
        self.assertNotIn('MERGE_RECONCILED', output)

    def test_mechanical_merge_rereads_late_receipt_on_a_cron_without_any_pin(self):
        self.opened_merge()
        intent, fields = self.prepare_merge_attempt()
        child = 46390000003

        class MergeTransport:
            def dispatch(transport, request):
                self.posts.append(request)
                add_run(self.github, child, runner.PIN_MERGE_WORKFLOW, 'mechanical update PR 373', SHA, self.created,
                        status='in_progress')
                return {'status': 200, 'body': {'workflow_run_id': child}}

        with unittest.mock.patch.object(self.schedule.Evaluation, 'ci', return_value={'state': 'OK'}):
            code, output = self.invoke(command='dispatch-pin-merge', transport=MergeTransport(), **fields)
        self.assertEqual((code, len(self.posts)), (0, 3), output)
        self.assertIn('MERGE_IN_FLIGHT', output)
        self.assertIn(f'factory-v2-mechanical-update-merge-receipt-r{child}-a1', output)

        self.steps[self.parent + 1][-1].update(status='completed', conclusion='success', completed_at=self.created)
        artifact = self.seal_merge_child(child, 'MERGED')
        self.pr.update(state='closed', merged=True, merge_commit_sha=self.merge_commit)
        self.github.head = self.merge_commit
        self.pins = []
        for offset in range(2, 6):
            parent = self.parent + offset
            self.admit(parent)
            self.github.runs[parent].update(status='completed', conclusion='startup_failure' if offset == 4 else 'success')
            self.steps[parent] = [{'name': runner.PIN_POST_STEP.rstrip(), 'number': 2, 'status': 'completed',
                                   'conclusion': 'skipped'}]
        before = self.api_reads
        with unittest.mock.patch.object(self.schedule, 'scheduled_selection', side_effect=AssertionError('read-only recovery')):
            self.admit(self.parent + 6, observe_merge=True)
        summary = (self.root / 'summary').read_text()
        self.assertIn(f'"operation":"{intent["operation"]}"', summary)
        self.assertIn(f'"merge_run":{child}', summary)
        self.assertIn(f'"id":{artifact}', summary)
        self.assertIn('"result":"MERGED"', summary)
        self.assertEqual(self.api_reads - before, int(self.env['PIN_HISTORY_READS']))
        self.assertLessEqual(int(self.env['PIN_HISTORY_READS']), self.schedule.SCHEDULE_AUTHORIZED['max_requests'])
        self.assertEqual(len(self.posts), 3)

        intent_id = fields['merge_intent_id']
        original_zip = self.github.zips[intent_id]
        swapped = dict(intent, decision=intent['request'], request=intent['decision'])
        altered_zip = record_zip(swapped, 'merge-intent.json')
        self.github.zips[intent_id] = altered_zip
        self.github.artifacts[intent_id]['digest'] = 'sha256:' + hashlib.sha256(altered_zip).hexdigest()
        self.admit(self.parent + 7, observe_merge=True)
        summary = (self.root / 'summary').read_text()
        self.assertIn('PIN_ARTIFACT_IDENTITY', summary)
        self.assertNotIn('"result":"MERGED"', summary)

        self.github.zips[intent_id] = original_zip
        self.github.artifacts[intent_id]['digest'] = 'sha256:' + hashlib.sha256(original_zip).hexdigest()
        del self.github.artifacts[intent['request']['artifact_id']]
        self.admit(self.parent + 8, observe_merge=True)
        summary = (self.root / 'summary').read_text()
        self.assertIn('PIN_ARTIFACT_IDENTITY', summary)
        self.assertNotIn('"result":"MERGED"', summary)
        self.assertEqual(len(self.posts), 3)

    def test_mechanical_merge_binds_the_order_and_priority_of_the_former_selection(self):
        self.opened_merge()
        intent, _ = self.prepare_merge_attempt()
        reader = runner.ScheduledPinMerge(SHA, self.parent + 1, 1, self.did, self.digest(self.did),
                                          self.github, self.github, lambda: self.now)
        reader.authorize_cron(self.env)
        artifacts = [item for item in self.github.artifacts.values() if item['workflow_run']['id'] == self.parent + 1]
        reader.observed_merge_inputs(intent, artifacts)
        with zipfile.ZipFile(io.BytesIO(self.github.zips[self.did])) as archive:
            decision = json.loads(archive.read('cycle-schedule-decision.json'))

        reversed_decision = dict(decision, units=list(reversed(decision['units'])),
                                 verdict=dict(decision['verdict'], pin_updates=list(reversed(decision['verdict']['pin_updates']))))
        with_cycle = dict(decision, units=[decision['units'][0], dict(decision['units'][1], action='CYCLE')])
        for changed in (reversed_decision, with_cycle):
            with self.subTest(units=changed['units']):
                decision_zip = record_zip(changed, 'cycle-schedule-decision.json')
                decision_hash = hashlib.sha256(decision_zip).hexdigest()
                request_zip = record_zip(dict(self.envelope, artifact_sha256=decision_hash), 'pin-update-request.json')
                request_hash = hashlib.sha256(request_zip).hexdigest()
                for artifact, raw, digest in ((self.did, decision_zip, decision_hash), (self.rid, request_zip, request_hash)):
                    self.github.zips[artifact] = raw
                    self.github.artifacts[artifact]['digest'] = 'sha256:' + digest
                altered = dict(intent, decision={'artifact_id': self.did, 'sha256': decision_hash},
                               request={'artifact_id': self.rid, 'sha256': request_hash})
                with self.assertRaises(runner.Hold) as refused:
                    reader.observed_merge_inputs(altered, artifacts)
                self.assertEqual(refused.exception.code, 'PIN_MERGE_PRIOR_INTENT_UNKNOWN')
        self.assertEqual(len(self.posts), 2)

    def test_unrelated_malformed_title_cannot_block_a_different_authenticated_unit_and_key(self):
        add_run(self.github, 9999, runner.PIN_WORKFLOW, 'mechanical update open bad-unit malformed-key', SHA, self.created)
        add_run(self.github, 9998, runner.PIN_WORKFLOW, 'mechanical update open node js99 ' + 'b' * 64, SHA, self.created)
        code, output = self.invoke()
        self.assertEqual((code, len(self.posts)), (0, 2), output)

    def test_ambiguous_unit_with_this_exact_key_holds_only_that_key(self):
        key = self.pins[0]['key']
        add_run(self.github, 9998, runner.PIN_WORKFLOW, 'mechanical update open node js99 ' + key, SHA, self.created)
        code, output = self.invoke()
        self.assertEqual((code, output.count('PIN_HISTORY_UNKNOWN'), len(self.posts)), (3, 1, 1))
        self.assertEqual(self.posts[0]['body']['inputs']['key'], self.pins[1]['key'])

    def test_only_a_reservation_created_here_can_prove_expiry_before_transport(self):
        first, second = [p['key'] for p in self.pins]
        folder = self.root / 'cycle-pin-submission'
        folder.mkdir()
        self.assertTrue(adapter.FileJournal(folder).begin(first, {}))
        begin = adapter.FileJournal.begin
        def expired(journal, key, value):
            ok = begin(journal, key, value)
            if ok:
                self.now += self.schedule.DECISION_MAX_AGE_MINUTES * 60
            return ok
        with unittest.mock.patch.object(adapter.FileJournal, 'begin', expired):
            code, output = self.invoke()
        self.assertEqual((code, self.posts, (self.root / 'outputs').read_text().strip()), (3, [], 'unsubmitted_pin_keys=' + second))
        self.assertIn('SCHEDULE_DECISION_NOT_ACTIONABLE', output)

    def test_only_individually_proven_unsent_keys_are_released_after_a_transient_read_failure(self):
        get = self.github.get
        def transient(path, query):
            if self.posts and path.endswith(f'/{runner.PIN_WORKFLOW}/runs'):
                return 404, {}
            return get(path, query)
        self.mode = 'unknown'
        with unittest.mock.patch.object(self.github, 'get', transient):
            code, output = self.invoke()
        self.assertEqual((code, len(self.posts)), (3, 1), output)
        safe_key = self.pins[1]['key']
        self.assertEqual((self.root / 'outputs').read_text().strip(), 'unsubmitted_pin_keys=' + safe_key)
        step = self.steps[self.parent][0]
        step.update(number=3, status='completed', conclusion='failure')
        marker = dict(name=runner.PIN_UNSENT_STEP + safe_key, number=4, status='completed', conclusion='success')
        self.steps[self.parent].append(marker)
        # This job is still finishing. Every sender re-reads its mutable step history.
        self.github.runs[self.parent].update(status='in_progress', conclusion=None, left=10 ** 6)
        self.admit(self.parent + 1)
        self.mode = 'ack'
        for changes in ({'number': 2}, {'conclusion': 'failure'}):
            with unittest.mock.patch.dict(marker, changes):
                code, output = self.invoke()
                self.assertEqual((code, output.count('PIN_PRIOR_SUBMISSION_UNKNOWN'), len(self.posts)), (3, 2, 1))
        code, output = self.invoke()
        self.assertEqual((code, output.count('PIN_PRIOR_SUBMISSION_UNKNOWN'), len(self.posts)), (3, 1, 2))
        self.assertEqual(self.posts[-1]['body']['inputs']['key'], safe_key)

    def test_early_unreadable_decision_can_only_attest_unsent_keys_from_the_prepared_step(self):
        keys = ' '.join(sorted(p['key'] for p in self.pins))
        self.env['PIN_KEYS'] = keys
        del self.github.artifacts[self.did]['workflow_run']['head_branch']
        code, output = self.invoke()
        self.assertEqual((code, self.posts, (self.root / 'outputs').read_text().strip()), (3, [], 'unsubmitted_pin_keys=' + keys))

    def test_wrong_digest_swapped_ids_and_modified_envelope_do_not_post(self):
        for fields in ({'request_artifact_sha256': '0' * 64}, {'request_artifact_id': self.did},
                       {'artifact_id': self.rid, 'request_artifact_id': self.did}):
            self.assertEqual(self.invoke(**fields)[0], 3)
        self.envelope['requests'][0]['unit'] = 'other'
        data = record_zip(self.envelope, 'pin-update-request.json')
        self.github.zips[self.rid] = data
        self.github.artifacts[self.rid]['digest'] = 'sha256:' + hashlib.sha256(data).hexdigest()
        code, output = self.invoke()
        self.assertEqual(code, 3)
        self.assertIn('PIN_REQUEST_MISMATCH', output)
        self.assertEqual(self.posts, [])

    def test_manual_disabled_rerun_and_head_movement_do_not_post(self):
        for name, value in (('GITHUB_EVENT_NAME', 'workflow_dispatch'), ('CYCLE_DEV_SCHEDULE_ENABLED', 'false'),
                            ('GITHUB_RUN_ATTEMPT', '2'), ('SCHEDULE_CRON', 'wrong')):
            with unittest.mock.patch.dict(self.env, {name: value}):
                code, output = self.invoke(decision_attempt=self.env['GITHUB_RUN_ATTEMPT'])
                self.assertEqual(code, 3, output)
                self.assertIn('SCHEDULE_NOT_AUTHORIZED', output)
        self.github.head = OTHER_SHA
        self.assertIn('SCHEDULE_DEVELOP_MOVED', self.invoke()[1])
        self.assertEqual(self.posts, [])

    def test_truncated_history_and_missing_key_identity_do_not_post(self):
        get = self.github.get
        def short(path, query):
            if path.endswith('/cycle-schedule.yml/runs'):
                return 200, {'total_count': 1, 'workflow_runs': []}
            return get(path, query)
        with unittest.mock.patch.object(self.github, 'get', short):
            self.assertIn('PIN_HISTORY_UNKNOWN', self.invoke()[1])
        self.steps[self.parent] = [{'name': runner.PIN_POST_STEP.strip(), 'status': 'in_progress'}]
        self.assertIn('PIN_HISTORY_UNKNOWN', self.invoke()[1])
        self.assertEqual(self.posts, [])

    def test_expiry_on_last_get_stops_the_posts(self):
        get = self.github.get
        def late(path, query):
            result = get(path, query)
            if path.endswith('/branches/develop'):
                self.now = adapter._epoch(self.created) + self.schedule.DECISION_MAX_AGE_MINUTES * 60
            return result
        with unittest.mock.patch.object(self.github, 'get', late):
            self.assertIn('SCHEDULE_DECISION_NOT_ACTIONABLE', self.invoke()[1])
        self.assertEqual(self.posts, [])

    def test_ack_is_bound_to_its_observed_consumer(self):
        code, output = self.invoke()
        self.assertEqual((code, output.count('"result":"DISPATCHED"'), len(self.posts)), (0, 2, 2))

    def test_false_ack_does_not_confirm_another_child(self):
        self.mode = 'false_ack'
        code, output = self.invoke()
        self.assertEqual((code, output.count('PIN_POST_UNCONFIRMED'), len(self.posts)), (3, 2, 2))

    def test_hard_read_budget_stops_all_submissions(self):
        with unittest.mock.patch.dict(self.schedule.SCHEDULE_AUTHORIZED, max_requests=8):
            code, output = self.invoke()
        self.assertEqual((code, self.posts), (3, []))
        self.assertIn('PIN_HISTORY_UNKNOWN', output)

    def test_missing_parent_in_sequence_is_unknown_and_new_offer_survives_a_different_prior_key(self):
        self.admit(self.parent + 2)
        code, output = self.invoke()
        self.assertEqual((code, output.count('PIN_HISTORY_UNKNOWN'), self.posts), (3, 2, []))
        add_run(self.github, self.parent + 1, 'cycle-schedule.yml', 'manual', SHA, self.created)
        self.steps[self.parent] = [{'name': runner.PIN_POST_STEP + '0' * 64, 'status': 'completed', 'conclusion': 'failure'}]
        code, output = self.invoke()
        self.assertEqual((code, output.count('"result":"DISPATCHED"'), len(self.posts)), (0, 2, 2))


if __name__ == '__main__':
    unittest.main()
