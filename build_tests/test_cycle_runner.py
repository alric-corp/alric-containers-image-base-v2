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
CATALOG = (('alpha', ('alpha', 'alpha-dev')), ('beta', ('beta', 'beta-dev')), ('gamma', ('gamma', 'gamma-dev')))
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
                    if run['path'] == WORKFLOW_PATH.format(match[1]) and run['head_branch'] == query['branch']
                    and run['event'] == query['event']]
            return self.page('workflow_runs', rows, query)
        if path == f'{base}/actions/runs':
            self.settle_all()
            rows = [self.body(run) for run in self.runs.values() if run['status'] == query['status']]
            return self.page('workflow_runs', rows, query)
        match = re.fullmatch(re.escape(base) + r'/actions/runs/(\d+)(?:/attempts/1(/jobs)?|/artifacts)?', path)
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
                return self.page('jobs', [self.job(run)], query)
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
            'repository': {'full_name': R}, 'triggering_actor': {'login': 'github-actions[bot]'}}

    def job(self, run):
        return {'id': run['id'] * 10, 'name': 'job', 'status': run['status'], 'conclusion': run['conclusion'],
                'run_attempt': 1, 'head_sha': run['head_sha'], 'steps': [{}, {}]}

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


if __name__ == '__main__':
    unittest.main()
