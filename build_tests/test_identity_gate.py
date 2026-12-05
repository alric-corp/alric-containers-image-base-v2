"""Tests of pipeline/scripts/identity_gate.py, the protected identity gate of the #234 (D60 5).

The gate runs for real in a scratch world: a "server" git repository with the base commit and the pull request
as ``refs/pull/<n>/head``, a checkout of the base (what actions/checkout gives), the verifier of the base, and a
fake GitHub API that records every check it is asked to write. What the tests prove, one by one:

- the pull request is data: a verifier edited by the PR is never run (a marker proves it), a symlink or a
  submodule is refused, the blobs are read raw (filters and ``export-ignore`` change nothing);
- the verifier that judges is the base's, on the tree of the PR, and the PR cannot weaken what it reads;
- the evaluation is IDEMPOTENT: the same SHA gives the same verdict in ``opened``, ``ready_for_review``,
  ``reopened`` and a re-run, against an API that returns what the gate wrote; the gate reads neither reviews nor the
  checks already on the SHA, and only NOTES the protected paths in the summary (the review is the native one);
- the check is written on the HEAD SHA of the event, never on the base;
- a moved head on an open PR, a head that does not contain the base, a base that is not the protected branch, a fetch
  that fails or times out, a malformed object: all are failures (fail closed);
- the token is never on a command line nor in the environment of any child but the one that fetches; the hosts and
  the protected branch are constants; nothing of the PR reaches the log or the summary as a runner command.

No network, no AWS: the "remote" is a local directory.

Run from the repository root:
    <python> -m unittest discover -s build_tests -t build_tests -p 'test_identity_gate.py' -v
"""
import base64
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]


def _load():
    spec = importlib.util.spec_from_file_location('identity_gate', ROOT / 'pipeline' / 'scripts' / 'identity_gate.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


gate = _load()
SCRIPT_TEXT = (ROOT / 'pipeline' / 'scripts' / 'identity_gate.py').read_text(encoding='utf-8')
NUMBER = 7
RUN_ID = '1234567'
AUTHOR = 'author-login'
TOKEN = 'token-value-0123456789'
TOOLS = ('pipeline/scripts/identity_policy_check.py', 'pipeline/scripts/identity_gate.py',
         'pipeline/identity/matriz-identidades-autonomia.json')


def run_git(*args, cwd, **env):
    environment = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull,
                       GIT_AUTHOR_NAME='t', GIT_AUTHOR_EMAIL='t@example.invalid',
                       GIT_COMMITTER_NAME='t', GIT_COMMITTER_EMAIL='t@example.invalid', **env)
    done = subprocess.run(['git', *args], cwd=cwd, env=environment, capture_output=True, text=True, check=True)
    return done.stdout.strip()


class FakeApi:
    """The slice of the GitHub API the gate uses, answering from the real git repositories of the world."""

    def __init__(self, world):
        self.world = world
        self.created, self.calls, self.compared = [], [], []
        self.statuses = []
        self.state, self.base_ref = 'open', 'develop'
        self.head_sequence = None       # a list of head SHAs the PR reports, one per call (a moving head)
        self.behind = 0
        self.files_override = None
        self.fail_create = False
        self.fail_status = False

    def pull(self, number):
        self.calls.append('pull')
        head = self.world.head
        if self.head_sequence:
            head = self.head_sequence.pop(0)
        return {'head': {'sha': head}, 'base': {'ref': self.base_ref}, 'state': self.state}

    def compare(self, base_sha, head_sha):
        self.calls.append('compare')
        self.compared.append((base_sha, head_sha))
        return {'behind_by': self.behind}

    def pull_files(self, number):
        self.calls.append('files')
        if self.files_override is not None:
            return self.files_override
        names = run_git('diff', '--name-only', '--no-renames', self.world.base, self.world.head, cwd=self.world.server).splitlines()
        return [{'filename': name} for name in names]

    def check_runs(self, sha):
        """What the gate wrote before on this SHA (an API that echoes). The gate must never call it."""
        self.calls.append('check_runs')
        return [{'name': 'identity-gate', 'head_sha': item['head_sha']} for item in self.created if item['head_sha'] == sha]

    def reviews(self, number):
        """The gate must never call it."""
        self.calls.append('reviews')
        return []

    def create_check(self, head_sha, conclusion, title, summary):
        self.calls.append('create')
        if self.fail_create:
            raise gate.GateError('API POST /check-runs failed: URLError')
        self.created.append({'head_sha': head_sha, 'conclusion': conclusion, 'title': title, 'summary': summary})

    def create_verdict_status(self, head_sha, state, run_id):
        if self.fail_status:
            raise gate.GateError('API POST /statuses failed: URLError')
        self.statuses.append((head_sha, state, run_id))


_BASE = {}


def setUpModule():
    """The base commit is built once (real verifier, matrix, gate and workflows of this tree) and copied per test."""
    root = Path(tempfile.mkdtemp(prefix='identity-gate-base-'))
    server = root / 'server'
    server.mkdir()
    run_git('init', '-q', '-b', 'develop', cwd=server)
    for path in sorted((ROOT / '.github/workflows').glob('*.yml')):
        World.write(server, f'.github/workflows/{path.name}', path.read_bytes())
    for path in TOOLS:
        World.write(server, path, (ROOT / path).read_bytes())
    World.write(server, 'docs/readme.md', b'hello\n')
    run_git('add', '-A', cwd=server)
    run_git('commit', '-q', '-m', 'base', cwd=server)
    _BASE.update(root=root, server=server, sha=run_git('rev-parse', 'HEAD', cwd=server))


def tearDownModule():
    shutil.rmtree(_BASE['root'], True)


class World:
    def __init__(self, case):
        self.dir = Path(tempfile.mkdtemp(prefix='identity-gate-'))
        case.addCleanup(shutil.rmtree, self.dir, True)
        self.server = self.dir / 'server'
        self.base_dir = self.dir / 'base'
        shutil.copytree(_BASE['server'], self.server)
        shutil.copytree(_BASE['server'], self.base_dir, ignore=shutil.ignore_patterns('.git'))
        self.base = _BASE['sha']
        self.head = self.base
        self.api = FakeApi(self)
        self.python = sys.executable

    @staticmethod
    def write(root, path, data):
        target = Path(root) / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data if isinstance(data, bytes) else data.encode())

    def pr(self, changes=None, symlinks=None, gitlinks=None, delete=(), message='pr', attributes=None):
        """Make the head of the pull request: a commit on the base with the given changes, as refs/pull/N/head."""
        work = self.dir / 'prwork'
        if work.exists():
            shutil.rmtree(work)
        run_git('clone', '-q', str(self.server), str(work), cwd=self.dir)
        for path, data in (changes or {}).items():
            self.write(work, path, data)
        for path in delete:
            (shutil.rmtree if (work / path).is_dir() else Path.unlink)(work / path)
        for path, target in (symlinks or {}).items():
            (work / path).parent.mkdir(parents=True, exist_ok=True)
            os.symlink(target, work / path)
        if attributes:
            self.write(work, '.gitattributes', attributes)
        run_git('add', '-A', cwd=work)
        for path, sha in (gitlinks or {}).items():
            run_git('update-index', '--add', '--cacheinfo', f'160000,{sha},{path}', cwd=work)
        run_git('commit', '-q', '--allow-empty', '-m', message, cwd=work)
        self.head = run_git('rev-parse', 'HEAD', cwd=work)
        run_git('fetch', '-q', str(work), 'HEAD', cwd=self.server)
        run_git('update-ref', f'refs/pull/{NUMBER}/head', self.head, cwd=self.server)
        return self.head

    def event(self, **override):
        pull = {'number': NUMBER, 'head': {'sha': self.head}, 'base': {'sha': self.base, 'ref': 'develop'},
                'user': {'login': AUTHOR}}
        payload = {'action': 'synchronize', 'pull_request': pull, 'repository': {'full_name': 'org/repo'}}
        payload.update(override)
        path = self.dir / 'event.json'
        path.write_text(json.dumps(payload), encoding='utf-8')
        return path

    def run(self, **override):
        environ = {'GITHUB_EVENT_PATH': str(self.event(**override)), 'GATE_TOKEN': TOKEN,
                   'GATE_PYTHON': self.python, 'GITHUB_WORKSPACE': str(self.base_dir), 'GITHUB_RUN_ID': RUN_ID}
        return gate.main(environ, self.api, remote=f'file://{self.server}')

    def pr_with_a_malformed_commit(self):
        """A commit that git accepts but ``fsck`` refuses (an author line with no e-mail) over the tree of the base."""
        tree = run_git('rev-parse', f'{self.base}^{{tree}}', cwd=self.server)
        body = f'tree {tree}\nparent {self.base}\nauthor x 1 +0000\ncommitter x <x@example.invalid> 1 +0000\n\nm\n'
        done = subprocess.run(['git', 'hash-object', '-t', 'commit', '-w', '--literally', '--stdin'], cwd=self.server,
                              input=body.encode(), capture_output=True, check=True,
                              env=dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull))
        self.head = done.stdout.decode().strip()
        run_git('update-ref', f'refs/pull/{NUMBER}/head', self.head, cwd=self.server)
        return self.head

    def verdicts(self):
        return [(item['head_sha'], item['conclusion']) for item in self.api.created]


class TheVerdictIsTheCheckOnTheHeadSha(unittest.TestCase):
    def test_a_clean_pull_request_passes_with_one_check_on_the_head_sha(self):
        world = World(self)
        world.pr({'docs/readme.md': 'changed\n'})
        self.assertEqual(world.run(), 0)
        self.assertEqual(world.verdicts(), [(world.head, 'success')])
        self.assertEqual(world.api.created[0]['title'], 'identity-gate: pass')
        self.assertIn('No protected path touched.', world.api.created[0]['summary'])
        self.assertNotEqual(world.head, world.base)

    def test_the_check_is_written_once_with_the_required_name_and_never_on_the_base(self):
        world = World(self)
        world.pr({'docs/readme.md': 'changed\n'})
        world.run()
        self.assertEqual(world.api.calls.count('create'), 1)
        self.assertEqual(gate.CHECK_NAME, 'identity-gate')
        self.assertNotIn(world.base, [item['head_sha'] for item in world.api.created])

    def test_a_blocked_pull_request_writes_a_failure_on_the_head_sha_and_the_job_still_exits_zero(self):
        world = World(self)
        world.pr({'.github/workflows/new.yml': 'name: x\non:\n  workflow_dispatch:\npermissions:\n  contents: read\njobs: {}\n'})
        self.assertEqual(world.run(), 0)
        self.assertEqual(world.verdicts(), [(world.head, 'failure')])

    def test_when_the_check_cannot_be_written_the_job_fails_so_the_required_check_stays_missing(self):
        world = World(self)
        world.pr({'docs/readme.md': 'x\n'})
        world.api.fail_create = True
        self.assertEqual(world.run(), 3)
        self.assertEqual(world.api.created, [])
        self.assertEqual(world.api.statuses, [(world.head, 'success', RUN_ID)])

    def test_when_the_status_cannot_be_written_the_required_check_is_still_reported(self):
        world = World(self)
        world.pr({'docs/readme.md': 'x\n'})
        world.api.behind = 1
        world.api.fail_status = True
        self.assertEqual(world.run(), 3)
        self.assertEqual(world.verdicts(), [(world.head, 'failure')])
        self.assertEqual(world.api.statuses, [])


class ThePullRequestIsData(unittest.TestCase):
    def test_a_verifier_edited_by_the_pr_is_never_run_the_base_verifier_judges(self):
        world = World(self)
        marker = world.dir / 'ran'
        evil = f'import pathlib\npathlib.Path({str(marker)!r}).write_text("ran")\nraise SystemExit(0)\n'
        world.pr({'pipeline/scripts/identity_policy_check.py': evil})
        self.assertEqual(world.run(), 0)
        self.assertFalse(marker.exists(), 'code of the pull request ran')
        self.assertEqual(world.verdicts(), [(world.head, 'success')])   # the gate passes it; the review of a code owner is the native one
        self.assertIn('pipeline/scripts/identity_policy_check.py', world.api.created[0]['summary'])

    def test_the_pr_cannot_weaken_the_matrix_it_is_judged_by(self):
        world = World(self)
        matrix = json.loads((ROOT / gate.MATRIX).read_text(encoding='utf-8'))
        matrix['rules']['untrusted_triggers'] = []
        world.pr({gate.MATRIX: json.dumps(matrix)})
        world.run()
        self.assertEqual(world.verdicts(), [(world.head, 'failure')])
        self.assertIn('V-10 rules.untrusted_triggers', world.api.created[0]['summary'])

    def test_a_privileged_workflow_on_pull_request_is_refused_by_the_verifier_of_the_base(self):
        world = World(self)
        world.pr({'.github/workflows/zz-evil.yml': 'name: x\non:\n  pull_request:\npermissions:\n  id-token: write\njobs:\n'
                                                   '  a:\n    steps:\n      - uses: aws-actions/configure-aws-credentials@v4\n'})
        world.run()
        self.assertEqual(world.verdicts(), [(world.head, 'failure')])
        self.assertIn('zz-evil.yml', world.api.created[0]['summary'])

    def test_the_verifier_runs_isolated_in_an_empty_folder_with_no_token_in_its_environment(self):
        world = World(self)
        probe = world.dir / 'probe.json'
        verifier = (f'import json, os, sys\nopen({str(probe)!r}, "w").write(json.dumps({{"env": sorted(os.environ), '
                    f'"cwd": os.listdir("."), "isolated": sys.flags.isolated, "argv": sys.argv[1:]}}))\n'
                    'print("0 violation(s)")\n')
        world.write(world.base_dir, 'pipeline/scripts/identity_policy_check.py', verifier)
        world.pr({'docs/readme.md': 'x\n'})
        world.run()
        seen = json.loads(probe.read_text(encoding='utf-8'))
        self.assertEqual(seen['isolated'], 1)
        self.assertEqual(seen['cwd'], [])
        self.assertNotIn('GATE_TOKEN', seen['env'])
        self.assertFalse([name for name in seen['env'] if 'TOKEN' in name or 'GITHUB' in name])
        self.assertEqual(seen['argv'][0], '--repo-root')
        self.assertEqual(seen['argv'][2], '--base-matrix')
        self.assertTrue(seen['argv'][3].startswith(str(world.base_dir)))   # the matrix of the BASE
        self.assertFalse(seen['argv'][1].startswith(str(world.base_dir)))  # the data folder is elsewhere

    def test_the_interpreter_must_be_an_absolute_executable_path(self):
        world = World(self)
        world.pr({'docs/readme.md': 'x\n'})
        for value in ('', 'python', 'python3', './python', str(world.dir / 'missing')):
            world.api.created.clear()
            world.python = value
            world.run()
            self.assertEqual(world.verdicts(), [(world.head, 'failure')], value)
            self.assertIn('absolute executable', world.api.created[0]['summary'])

    def test_blobs_are_read_raw_filters_attributes_and_export_ignore_change_nothing(self):
        world = World(self)
        matrix_text = (ROOT / gate.MATRIX).read_text(encoding='utf-8')
        world.pr({gate.MATRIX: matrix_text}, attributes='* text eol=crlf\n.github/workflows/identity-gate.yml export-ignore\n'
                                                       'pipeline/identity/** export-ignore filter=evil\n')
        world.run()
        self.assertEqual(world.verdicts(), [(world.head, 'success')])

    def test_materialize_writes_the_exact_bytes(self):
        world = World(self)
        data = b'name: x\r\non:\r\n  workflow_dispatch:\r\n\x00\xff'
        world.pr({'.github/workflows/raw.yml': data})
        repo_dir = world.dir / 'pr.git'
        gate.fetch_head(repo_dir, f'file://{world.server}', NUMBER, world.head, 'tok')
        chosen = [item for item in gate.read_set(gate.list_tree(repo_dir)) if item[2] == '.github/workflows/raw.yml']
        gate.materialize(repo_dir, chosen, world.dir / 'out')
        self.assertEqual((world.dir / 'out/.github/workflows/raw.yml').read_bytes(), data)

    def test_a_path_that_would_leave_the_data_folder_is_refused_on_write_even_if_it_got_that_far(self):
        # Defense in depth: check_paths already refuses these, materialize refuses them again.
        world = World(self)
        world.pr({'docs/readme.md': 'x\n'})
        repo_dir = world.dir / 'pr.git'
        gate.fetch_head(repo_dir, f'file://{world.server}', NUMBER, world.head, 'tok')
        sha = next(item[2] for item in gate.list_tree(repo_dir) if item[3] == 'docs/readme.md')
        for path in ('../escape.txt', 'a/../../escape.txt', '/tmp/escape.txt'):
            with self.assertRaises(gate.GateError, msg=path):
                gate.materialize(repo_dir, [('100644', sha, path)], world.dir / 'out')
        self.assertFalse((world.dir / 'escape.txt').exists())

    def test_a_blob_larger_than_the_limit_is_refused(self):
        world = World(self)
        world.pr({'.github/workflows/big.yml': b'#' * (gate.MAX_BLOB_BYTES + 1)})
        world.run()
        self.assertEqual(world.verdicts(), [(world.head, 'failure')])
        self.assertIn('larger than', world.api.created[0]['summary'])

    def test_the_head_must_be_the_sha_of_the_event(self):
        world = World(self)
        world.pr({'docs/readme.md': 'x\n'})
        real = world.head
        world.head = world.base      # the event says the base, refs/pull/N/head says the real head
        world.api.created.clear()
        world.run(pull_request={'number': NUMBER, 'head': {'sha': world.base}, 'base': {'sha': world.base, 'ref': 'develop'},
                                'user': {'login': AUTHOR}})
        self.assertEqual(world.verdicts(), [(world.base, 'failure')])
        self.assertNotEqual(real, world.base)

    def test_a_fetch_that_fails_is_a_failure(self):
        world = World(self)
        world.pr({'docs/readme.md': 'x\n'})
        run_git('update-ref', '-d', f'refs/pull/{NUMBER}/head', cwd=world.server)
        world.run()
        self.assertEqual(world.verdicts(), [(world.head, 'failure')])
        self.assertIn('git fetch failed', world.api.created[0]['summary'])


class SymlinksAndSubmodules(unittest.TestCase):
    def test_a_symlink_in_a_guarded_folder_is_refused(self):
        for path in ('.github/workflows/link.yml', 'pipeline/identity/link.json', 'pipeline/scripts/x.py', 'policies/p.json'):
            world = World(self)
            world.pr(symlinks={path: '/etc/passwd'})
            world.run()
            self.assertEqual(world.verdicts(), [(world.head, 'failure')], path)
            self.assertIn(f'symlink in a guarded folder: {path}', world.api.created[0]['summary'])

    def test_a_symlink_that_replaces_the_matrix_is_refused(self):
        world = World(self)
        world.pr(symlinks={gate.MATRIX: '../../README.md'}, delete=(gate.MATRIX,))
        world.run()
        self.assertEqual(world.verdicts(), [(world.head, 'failure')])

    def test_a_symlink_outside_the_guarded_folders_is_allowed(self):
        world = World(self)
        world.pr(symlinks={'docs/link.md': 'readme.md'})
        world.run()
        self.assertEqual(world.verdicts(), [(world.head, 'success')])

    def test_a_submodule_anywhere_is_refused(self):
        for path in ('vendor/sub', '.github/sub', 'docs/x/y'):
            world = World(self)
            world.pr(gitlinks={path: 'a' * 40})
            world.run()
            self.assertEqual(world.verdicts(), [(world.head, 'failure')], path)
            self.assertIn(f'submodule: {path}', world.api.created[0]['summary'])

    def test_the_matrix_must_be_in_the_pull_request(self):
        world = World(self)
        world.pr(delete=(gate.MATRIX,))
        world.run()
        self.assertEqual(world.verdicts(), [(world.head, 'failure')])
        self.assertIn('is not in the pull request', world.api.created[0]['summary'])

    def test_parse_tree_and_check_paths_unit(self):
        raw = (b'100644 blob ' + b'a' * 40 + b'\tdocs/a.md\x00120000 blob ' + b'b' * 40 + b'\t.github/x\x00160000 commit '
               + b'c' * 40 + b'\tsub\x00')
        entries = gate.parse_tree(raw)
        self.assertEqual(len(entries), 3)
        self.assertEqual(len(gate.check_paths(entries)), 2)
        for bad in (b'garbage', b'100644 blob zz\tx\0', b'999999 blob ' + b'a' * 40 + b'\tx\0', b'100644 tree ' + b'a' * 40 + b'\tx\0'):
            with self.assertRaises(gate.GateError):
                gate.parse_tree(bad)
        for path in ('../x', '/abs', 'a//b', './a', 'a/../b'):
            self.assertTrue(gate.check_paths([('100644', 'blob', 'a' * 40, path)]), path)

    def test_the_read_set_is_the_matrix_the_top_workflows_and_the_local_actions_only(self):
        entries = [('100644', 'blob', 'a' * 40, path) for path in (
            gate.MATRIX, '.github/workflows/a.yml', '.github/workflows/B.YAML', '.github/workflows/sub/c.yml',
            '.github/workflows/readme.md', '.github/actions/x/action.yml', 'docs/a.yml', 'pipeline/identity/other.json')]
        self.assertEqual(sorted(path for _m, _s, path in gate.read_set(entries)),
                         sorted([gate.MATRIX, '.github/workflows/a.yml', '.github/workflows/B.YAML', '.github/actions/x/action.yml']))


class ProtectedPathsAreNotedNotJudged(unittest.TestCase):
    """The gate does not judge the review (it blocked itself and cannot see code owners): it notes the paths."""

    def protected_pr(self, world):
        world.pr({'.github/workflows/ci.yml': (ROOT / '.github/workflows/ci.yml').read_text(encoding='utf-8') + '\n# touched\n'})

    def test_every_protected_path_is_recognised(self):
        for path in ('.github/workflows/x.yml', '.github/actions/a/action.yml', '.github/CODEOWNERS', 'pipeline/identity/m.json',
                     'pipeline/recipe_generator/cli.py', 'pipeline/hom/runtime.py', 'pipeline/hom/foundation.sha256',
                     'pipeline/requirements/aws-sdk.txt', 'policies/p.json', 'pipeline/scripts/identity_policy_check.py',
                     'pipeline/scripts/identity_gate.py', 'pipeline/scripts/prefetch_candidate.py',
                     'pipeline/scripts/sign_selection.py', 'pipeline/scripts/oci_artifact.py', 'pipeline/scripts/other.py',
                     'pipeline/melange/melange-version.txt', 'pipeline/melange/keys/k.pub', 'pipeline/melange/image-base-nodejs-26.yaml',
                     'pipeline/melange/image-base-java-21.yaml', 'pipeline/frameworks/go1-26.yaml', 'pipeline/release/nodejs24/x.json',
                     'pipeline/reports/a.json', 'pipeline/upload-layouts/a', 'pipeline/upload-sbom/a', 'pipeline/reports-version.txt',
                     'pipeline/cycle-schedule-structural.json', 'pipeline/reevaluation.json', 'pipeline/cycle-baselines.json',
                     'hosted/ecr_conformance/run_conformance.py', 'hosted/ecr_model_conformance/harness.py',
                     'hosted/s3_conformance/x.py', 'tools/smoke/go1-26/main.go', 'tools/catalog_support/schema.py',
                     'tools/wolfi_monitor/observations.py', 'tests/reference_ecr/model.py', 'setup.py', 'pyproject.toml',
                     'pipeline/mechanical-update/D19.json', 'pipeline/route-origins.json', 'pipeline/route-origins-evidence.json',
                     'build_tests/baseline_real/sbom-and-build-inputs-1.zip', 'build_tests/test_cycle_baseline.py', 'build_tests/test_cycle_schedule.py', 'setup.cfg', 'MANIFEST.in',
                     'tests/architecture/test_boundaries.py',
                     'build_tests/test_identity_policy_check.py', 'tests/contracts/test_identity_gate_workflow.py'):
            self.assertTrue(gate.is_protected(path), path)
        for path in ('docs/readme.md', '.github/artifact-retention.json', 'src/a.py', 'src/distroless_factory/lifecycle/model.py',
                     'build_tests/test_other.py', '.github/workflow/x.yml', 'policies2/p.json', 'tools/projects_sync/x.py',
                     'pipeline/hom-old/x.py', 'pipeline/recipe_generator_old/cli.py', 'hosted2/x.py', 'tools/smoke2/x', 'pipeline/scriptsx/a.py',
                     'pipeline/route-origins.json2', 'tests/architecture2/x.py', 'setup.py.bak', 'xsetup.py', 'pyproject.toml2', 'sub/setup.py', 'pipeline/mechanical-updates/D19.json'):
            self.assertFalse(gate.is_protected(path), path)

    def test_the_mechanical_update_files_are_not_protected_but_the_rest_of_their_folder_is(self):
        # D60 5: the exact files of the D19 mechanical update are covered by its own contract; nothing else of the folder is.
        self.assertEqual(gate.MECHANICAL_PATHS, ('pipeline/melange/image-base-nodejs-22.yaml', 'pipeline/melange/image-base-nodejs-24.yaml'))
        self.assertEqual(gate.MECHANICAL_PATHS, gate.mechanical_paths())
        for path in gate.MECHANICAL_PATHS:
            self.assertFalse(gate.is_protected(path), path)
            self.assertEqual(gate.protected_touched([{'filename': path}]), [])
        for path in ('pipeline/melange/image-base-nodejs-26.yaml', 'pipeline/melange/image-base-nodejs-22.yaml.bak',
                     'pipeline/melange/keys/image-base-nodejs-22.yaml', 'pipeline/melange/image-base-java-21.yaml',
                     'pipeline/melange/certificates/anchors/a.pem', 'pipeline/melange/melange-version.txt'):
            self.assertTrue(gate.is_protected(path), path)
        # a rename out of the mechanical file or onto a protected name is still seen
        self.assertEqual(gate.protected_touched([{'filename': 'pipeline/melange/image-base-nodejs-22.yaml',
                                                  'previous_filename': 'pipeline/scripts/x.py'}]), ['pipeline/scripts/x.py'])

    @staticmethod
    def d19(*paths, units=None):
        """A D19 document whose ``paths`` are the given patterns, each with the units ``units`` (default: one unit, major 1)."""
        return {'paths': {pattern: {'units': units or {'u': '1'}} for pattern in paths}}

    def test_the_mechanical_paths_are_derived_from_the_d19_document_and_not_written_in_the_gate(self):
        # round 5 (coordination): no literal of a route package in the gate; the document that says what is merged without a
        # human says what has no code owner.
        self.assertNotIn('image-base-nodejs', Path(gate.__file__).read_text(encoding='utf-8'))
        document = self.d19('pipeline/melange/b-{major}.yaml', units={'u1': '1', 'u2': '2'})
        document['paths']['pipeline/melange/c-{major}.yaml'] = {'units': {'u3': '9', 'u4': '9'}}
        self.assertEqual(gate.mechanical_exception(document),
                         (('pipeline/melange/b-1.yaml', 'pipeline/melange/b-2.yaml', 'pipeline/melange/c-9.yaml'), None))
        self.assertEqual(gate.mechanical_exception({'paths': {}}), ((), None))           # D19 states no path: no exception, no alarm
        # a missing, malformed or hostile document gives NO exception (every path stays protected), and says why
        for bad in ({}, {'paths': 3}, {'paths': {'a-{major}': {'units': 3}}}, {'paths': {'a-{major}': {}}}, [], 'text',
                    self.d19('pipeline/melange/x-{major}.yaml', units={'u': 1})):
            self.assertEqual(gate.mechanical_paths(bad), (), bad)
        self.assertEqual(gate.mechanical_exception({})[1], 'D19 does not have the expected structure')
        with mock.patch.object(gate.Path, 'read_text', side_effect=OSError('missing')):
            self.assertEqual(gate.mechanical_exception(), ((), 'D19 is missing or unreadable'))
        with mock.patch.object(gate.Path, 'read_text', return_value='{'):
            self.assertEqual(gate.mechanical_exception(), ((), 'D19 is not valid JSON'))

    # Round 6 (P2 of the review of 290): a valid but WIDENED D19 must not open the exception to any file. The ceiling is in code.
    WIDENED = ('pipeline/scripts/identity_gate.py', 'pipeline/scripts/identity_policy_check.py',
               'pipeline/identity/matriz-identidades-autonomia.json', 'setup.py', 'pyproject.toml', 'policies/p.json',
               'hosted/ecr_conformance/run_conformance.py', 'pipeline/melange/keys/k.rsa.pub', 'pipeline/melange/certificates/c.pem',
               'pipeline/melange/keys/k.yaml', 'pipeline/melange/certificates/c.yaml', 'pipeline/mechanical-update/D19.json',
               'pipeline/mechanical-update/x.yaml', '.github/workflows/ci.yml', '.github/CODEOWNERS', 'tools/smoke/go1-26/main.go',
               'pipeline/melange/a/b.yaml', 'pipeline/melange/x.yml', 'pipeline/melange/x.yaml.bak', 'pipeline/melange/.x.yaml',
               'pipeline/melange/x', 'pipeline/melange/', 'pipeline/melange', 'pipeline/melange/x.YAML', './pipeline/melange/x.yaml',
               '.pipeline/melange/x.yaml', '/pipeline/melange/x.yaml', 'pipeline/melange/../scripts/x.yaml', 'pipeline/melange/x y.yaml',
               'pipeline/frameworks/go1-26.yaml', 'pipeline/melange2/x.yaml', 'xpipeline/melange/x.yaml')

    def test_a_widened_d19_does_not_open_the_exception_to_any_file_outside_the_ceiling(self):
        good = 'pipeline/melange/image-x-{major}.yaml'
        for target in self.WIDENED:
            for document in (self.d19(target), self.d19(good, target), self.d19(target, good), self.d19(target.replace('x', '{major}'))):
                paths, reason = gate.mechanical_exception(document)
                self.assertEqual(paths, (), (target, document))                      # ONE entry outside voids the WHOLE exception
                self.assertIsNotNone(reason, target)
        # the targets of the review are protected for real once the exception is void
        for target in ('pipeline/scripts/identity_gate.py', 'pipeline/scripts/identity_policy_check.py',
                       'pipeline/identity/matriz-identidades-autonomia.json', 'setup.py', 'pyproject.toml', 'policies/p.json',
                       'hosted/ecr_conformance/run_conformance.py', 'pipeline/melange/keys/k.rsa.pub',
                       'pipeline/mechanical-update/D19.json'):
            paths, _reason = gate.mechanical_exception(self.d19(target))
            with mock.patch.object(gate, 'MECHANICAL_PATHS', paths):
                self.assertTrue(gate.is_protected(target), target)
        # what stays inside: a recipe of one level, with the units expanded
        self.assertEqual(gate.mechanical_exception(self.d19('pipeline/melange/image-x-{major}.yaml', units={'a': '3', 'b': '4'}))[0],
                         ('pipeline/melange/image-x-3.yaml', 'pipeline/melange/image-x-4.yaml'))

    def test_one_bad_entry_voids_the_whole_exception_whatever_its_place(self):
        for bad in ('pipeline/scripts/x.py', './pipeline/melange/x.yaml', 'pipeline/melange/.x.yaml'):
            for order in ((bad, 'pipeline/melange/a.yaml', 'pipeline/melange/b-{major}.yaml'),
                          ('pipeline/melange/a.yaml', bad, 'pipeline/melange/b-{major}.yaml'),
                          ('pipeline/melange/a.yaml', 'pipeline/melange/b-{major}.yaml', bad)):
                self.assertEqual(gate.mechanical_paths(self.d19(*order)), (), (bad, order))
        self.assertEqual(gate.mechanical_paths(self.d19('pipeline/melange/a.yaml', 'pipeline/melange/b-{major}.yaml')),
                         ('pipeline/melange/a.yaml', 'pipeline/melange/b-1.yaml'))

    def test_an_empty_exception_is_said_in_the_summary_and_why(self):
        # P3 of the reviews of 290: a D19 that cannot be read on the base must not make the exception vanish in silence
        self.assertNotIn('EMPTY', gate.summary_lines([], []))
        reason = gate.mechanical_exception({})[1]
        with mock.patch.object(gate, 'MECHANICAL_NOTE', reason):
            for problems, touched in (([], []), (['x'], ['setup.py'])):
                summary = gate.summary_lines(problems, touched)
                self.assertIn('The mechanical exception is EMPTY, every path is protected: D19 does not have the expected structure.', summary)
        with mock.patch.object(gate, 'MECHANICAL_NOTE', 'D19 names `a`:: b\nc, outside'):
            summary = gate.summary_lines([], [])
            self.assertNotIn('`', summary)
            self.assertNotIn('::', summary)
            self.assertEqual(len(summary.splitlines()), 2)
        world = World(self)
        world.pr({'docs/readme.md': 'x\n'})
        with mock.patch.object(gate, 'MECHANICAL_NOTE', reason):
            world.run()
        self.assertIn('The mechanical exception is EMPTY', world.api.created[0]['summary'])
        self.assertEqual(world.verdicts(), [(world.head, 'success')])                   # an empty exception blocks nothing by itself

    def test_a_rename_counts_both_names(self):
        files = [{'filename': 'docs/new.md', 'previous_filename': 'pipeline/identity/old.json'}]
        self.assertEqual(gate.protected_touched(files), ['pipeline/identity/old.json'])
        self.assertEqual(gate.protected_touched([{'filename': '.github/workflows/z.yml', 'previous_filename': 'docs/a'}]),
                         ['.github/workflows/z.yml'])
        self.assertEqual(gate.protected_touched([{'filename': 'docs/a.md'}]), [])

    def test_a_pr_that_touches_a_protected_path_passes_the_gate_and_the_summary_says_so(self):
        world = World(self)
        self.protected_pr(world)
        world.run()
        self.assertEqual(world.verdicts(), [(world.head, 'success')])
        self.assertIn('Protected paths touched: .github/workflows/ci.yml', world.api.created[0]['summary'])
        self.assertIn('not by this check', world.api.created[0]['summary'])

    def test_the_title_of_a_pass_says_when_a_protected_path_is_touched_and_the_check_name_does_not_change(self):
        # P3 of the reviews of 290: a PR that touches a protected path had the same title as one that did not
        plain, protected = World(self), World(self)
        plain.pr({'docs/readme.md': 'x\n'})
        self.protected_pr(protected)
        plain.run()
        protected.run()
        self.assertEqual(plain.api.created[0]['title'], 'identity-gate: pass')
        self.assertEqual(protected.api.created[0]['title'], 'identity-gate: pass (protected paths touched)')
        self.assertEqual((plain.verdicts(), protected.verdicts()), ([(plain.head, 'success')], [(protected.head, 'success')]))
        self.assertEqual(gate.CHECK_NAME, 'identity-gate')                         # the required check is by NAME, not by title
        blocked = World(self)
        blocked.pr({'docs/readme.md': 'x\n'})
        blocked.api.behind = 2
        blocked.run()
        self.assertTrue(blocked.api.created[0]['title'].startswith('identity-gate: 1 reason(s) to block'))

    def test_behind_by_is_asked_against_the_current_tip_of_the_protected_branch_by_name(self):
        # P3 of the reviews of 289 and 290: it was asked against the base sha the event carries, which may be old
        world = World(self)
        world.pr({'docs/readme.md': 'x\n'})
        world.run()
        self.assertEqual(world.api.compared, [('develop', world.head)])
        self.assertNotIn(world.base, [item[0] for item in world.api.compared])
        self.assertEqual(world.api.compared[0][0], gate.DEFAULT_BRANCH)

    def test_a_pr_that_touches_nothing_protected_says_so(self):
        world = World(self)
        world.pr({'docs/readme.md': 'x\n'})
        world.run()
        self.assertIn('No protected path touched.', world.api.created[0]['summary'])

    def test_the_gate_never_reads_reviews_nor_the_checks_already_on_the_sha(self):
        world = World(self)
        self.protected_pr(world)
        world.run()
        self.assertNotIn('reviews', world.api.calls)
        self.assertNotIn('check_runs', world.api.calls)

    def test_the_summary_lists_at_most_ten_protected_paths(self):
        world = World(self)
        world.pr({f'policies/p{i}.json': '{}' for i in range(12)})
        world.run()
        self.assertIn(', ...', world.api.created[0]['summary'])


class TheEvaluationIsIdempotent(unittest.TestCase):
    """P2 of both reviews of 290: the gate blocked itself on any second evaluation of the same SHA."""

    ACTIONS = ('opened', 'ready_for_review', 'reopened', 'synchronize', 'synchronize')

    def evaluate_every_event(self, world):
        out = []
        for action in self.ACTIONS:
            world.run(action=action)
            out.append(world.api.created[-1]['conclusion'])
        return out

    def test_a_mechanical_pr_is_a_success_in_every_event_on_the_same_sha(self):
        world = World(self)
        world.pr({'docs/readme.md': 'x\n'})
        self.assertEqual(self.evaluate_every_event(world), ['success'] * 5)
        self.assertEqual({item['head_sha'] for item in world.api.created}, {world.head})
        self.assertEqual(world.api.calls.count('create'), 5)
        self.assertEqual(world.api.statuses, [(world.head, 'success', RUN_ID)] * 5)
        self.assertNotIn('check_runs', world.api.calls)

    def test_a_protected_pr_gives_the_same_verdict_every_time_not_a_failure_after_the_first(self):
        world = World(self)
        world.pr({'.github/workflows/ci.yml': (ROOT / '.github/workflows/ci.yml').read_text(encoding='utf-8') + '\n# t\n'})
        self.assertEqual(self.evaluate_every_event(world), ['success'] * 5)

    def test_a_blocked_pr_is_blocked_every_time_with_the_same_reasons(self):
        world = World(self)
        world.pr(symlinks={'policies/x': '/etc/passwd'})
        self.assertEqual(self.evaluate_every_event(world), ['failure'] * 5)
        self.assertEqual(world.api.statuses, [(world.head, 'failure', RUN_ID)] * 5)
        self.assertEqual(len({item['summary'] for item in world.api.created}), 1)

    def test_the_verdict_is_a_function_of_the_sha_not_of_the_checks_already_there(self):
        world = World(self)
        world.pr({'docs/readme.md': 'x\n'})
        world.api.created.extend([{'head_sha': world.head, 'conclusion': 'failure', 'title': 't', 'summary': 's'}] * 3)
        world.run(action='reopened')
        self.assertEqual(world.api.created[-1]['conclusion'], 'success')


class TheStateOfThePullRequest(unittest.TestCase):
    def test_the_head_that_moved_is_a_failure_on_the_sha_of_the_event_never_a_success(self):
        for moved_at in ('the start', 'the end'):
            world = World(self)
            world.pr({'docs/readme.md': 'x\n'})
            world.api.head_sequence = ['f' * 40] if moved_at == 'the start' else [world.head, 'f' * 40]
            world.run()
            self.assertEqual(world.verdicts(), [(world.head, 'failure')], moved_at)
            self.assertIn('moved', world.api.created[0]['summary'])

    def test_closed_at_either_read_skips_publication_even_if_the_head_moved(self):
        for closed_at in ('first', 'last'):
            for moved in (False, True):
                with self.subTest(closed_at=closed_at, moved=moved):
                    world = World(self)
                    world.pr({'docs/readme.md': 'x'})
                    opened = world.api.pull(NUMBER)
                    closed = dict(opened, state='closed', head={'sha': 'f' * 40 if moved else world.head})
                    reads = [closed] if closed_at == 'first' else [opened, closed]
                    with mock.patch.object(world.api, 'pull', side_effect=reads) as pull:
                        self.assertEqual(world.run(), 0)
                    self.assertEqual(pull.call_count, len(reads))
                    self.assertEqual(world.verdicts(), [])
                    self.assertEqual(world.api.statuses, [])

    def test_invalid_or_missing_state_at_either_read_fails_closed(self):
        for invalid in ({'state': 'unexpected'}, {}):
            for invalid_at in ('first', 'last'):
                with self.subTest(invalid=invalid, invalid_at=invalid_at):
                    world = World(self)
                    world.pr({'docs/readme.md': 'x'})
                    opened = world.api.pull(NUMBER)
                    reads = [invalid] if invalid_at == 'first' else [opened, invalid]
                    with mock.patch.object(world.api, 'pull', side_effect=reads):
                        world.run()
                    self.assertEqual(world.verdicts(), [(world.head, 'failure')])
                    self.assertIn('state is missing or invalid', world.api.created[0]['summary'])

    def test_a_head_that_does_not_contain_the_base_is_blocked(self):
        world = World(self)
        world.pr({'docs/readme.md': 'x\n'})
        world.api.behind = 3
        world.run()
        self.assertEqual(world.verdicts(), [(world.head, 'failure')])
        self.assertIn('behind_by 3', world.api.created[0]['summary'])
        world.api.created.clear()
        world.api.behind = None
        world.run()
        self.assertEqual(world.verdicts(), [(world.head, 'failure')])

    def test_a_pull_request_that_is_not_open_when_the_gate_reads_it_gets_no_check_at_all(self):
        # P3 of the integration of 298 and the defect found in the review of 301: the event ready_for_review ran after the merge and
        # wrote a failure saying "No protected path touched", which is false. A neutral check is not the answer either: a check
        # belongs to the SHA, not to the pull request, so a neutral written for a closed pull request on a head that an open pull
        # request shares could replace its failure for a required check that accepts neutral. No check, a line in the log, exit 0.
        for action in ('ready_for_review', 'synchronize', 'opened'):
            world = World(self)
            world.pr({'docs/readme.md': 'x\n'})
            world.api.state = 'closed'                                                  # the API says `closed` for closed and for merged
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = world.run(action=action)
            self.assertEqual(code, 0, action)
            self.assertEqual(world.api.created, [], action)                            # nothing written, of any conclusion
            self.assertNotIn('create', world.api.calls)
            self.assertIn('identity-gate: not judged (the pull request is not open); no verdict published', out.getvalue())
            self.assertEqual(world.api.statuses, [], action)
            self.assertNotIn('files', world.api.calls)                                  # no list of files was read, no path was looked at
        # the case of the defect: two pull requests with the SAME head. The open one is blocked; the closed one writes nothing,
        # so the failure of the open one is the only check on the SHA
        world = World(self)
        world.pr({'docs/readme.md': 'x\n'})
        world.api.behind = 3
        world.run()                                                                     # the open pull request: failure on the head
        self.assertEqual(world.verdicts(), [(world.head, 'failure')])
        world.api.state, world.api.behind = 'closed', 0                                  # the closed pull request, same head, later
        world.run(action='ready_for_review')
        self.assertEqual(world.verdicts(), [(world.head, 'failure')])                  # unchanged: no neutral, no success on top of it
        self.assertEqual(len(world.api.created), 1)
        # an error while judging (not a closed PR) is a failure, and its summary says the paths were not examined
        world = World(self)
        world.pr({'docs/readme.md': 'x\n'})
        world.api.head_sequence = ['f' * 40]
        world.run()
        self.assertEqual(world.verdicts(), [(world.head, 'failure')])
        self.assertIn('The paths of this pull request were not examined.', world.api.created[0]['summary'])
        self.assertNotIn('No protected path touched', world.api.created[0]['summary'])
        # a real verdict keeps saying what it examined
        world = World(self)
        world.pr({'docs/readme.md': 'x\n'})
        world.run()
        self.assertIn('No protected path touched.', world.api.created[0]['summary'])
        # a pull request that was closed and is reopened is judged again, by the event reopened
        world = World(self)
        world.pr({'docs/readme.md': 'x\n'})
        world.run(action='reopened')
        self.assertEqual(world.verdicts(), [(world.head, 'success')])

    def test_two_runs_on_the_same_sha_an_open_one_with_a_violation_and_a_closed_one_never_end_on_success_or_neutral(self):
        # P2 of the review 7194377207 of 301: the check belongs to the SHA. The open pull request has a REAL violation of the verifier
        # of the base (a workflow outside the matrix, V-5); the closed one shares the head. Whatever the order of the two runs, the last
        # conclusion on the SHA is the failure, and the sequence has no success and no neutral.
        violation = {'.github/workflows/new.yml': 'name: x\non:\n  workflow_dispatch:\npermissions:\n  contents: read\njobs: {}\n'}
        for order, events in (('open, then closed', ('open', 'closed')), ('closed, then open', ('closed', 'open')),
                              ('closed, open, closed (a reopen)', ('closed', 'open', 'closed'))):
            world = World(self)
            world.pr(violation)
            sequence = []
            for state in events:
                world.api.state = state
                world.run(action='reopened' if state == 'open' else 'ready_for_review')
                sequence = [item['conclusion'] for item in world.api.created]
            self.assertTrue(sequence, order)
            self.assertEqual(set(sequence), {'failure'}, order)                          # every check ever written on the SHA is the failure
            self.assertNotIn(sequence[-1], ('success', 'neutral'), order)               # the last conclusion on the SHA
            self.assertEqual({item['head_sha'] for item in world.api.created}, {world.head}, order)
            self.assertEqual(len(world.api.created), events.count('open'), order)       # the closed pull request wrote nothing at all
            self.assertEqual(world.api.statuses, [(world.head, 'failure', RUN_ID)] * events.count('open'), order)
            self.assertIn('V-5', world.api.created[-1]['summary'], order)

    def test_a_closed_pull_request_and_a_base_that_is_not_the_protected_branch(self):
        world = World(self)
        world.pr({'docs/readme.md': 'x\n'})
        world.api.state = 'closed'
        world.run()
        self.assertEqual(world.verdicts(), [])                                         # not judged: no check at all, see below
        world.api.created.clear()
        world.api.state, world.api.base_ref = 'open', 'feature'
        world.run()
        self.assertEqual(world.verdicts(), [(world.head, 'failure')])
        world.api.created.clear()
        world.api.base_ref = 'develop'
        world.run(pull_request={'number': NUMBER, 'head': {'sha': world.head}, 'base': {'sha': world.base, 'ref': 'feature'},
                                'user': {'login': AUTHOR}})
        self.assertEqual(world.verdicts(), [(world.head, 'failure')])

    def test_the_api_failing_while_judging_is_a_failure(self):
        world = World(self)
        world.pr({'docs/readme.md': 'x\n'})

        def broken(number):
            raise gate.GateError('API GET /pulls failed: URLError')
        world.api.pull_files = broken
        world.run()
        self.assertEqual(world.verdicts(), [(world.head, 'failure')])
        self.assertEqual(world.api.statuses, [(world.head, 'failure', RUN_ID)])

    def test_an_unexpected_exception_is_a_failure_without_its_text(self):
        world = World(self)
        world.pr({'docs/readme.md': 'x\n'})
        world.api.pull_files = lambda number: 1 / 0
        world.run()
        self.assertEqual(world.verdicts(), [(world.head, 'failure')])
        self.assertTrue(world.api.created[0]['summary'].startswith('- unexpected error: ZeroDivisionError'))
        self.assertNotIn('division', world.api.created[0]['summary'])


class TheEvent(unittest.TestCase):
    PAYLOAD = {'action': 'synchronize', 'repository': {'full_name': 'org/repo'},
               'pull_request': {'number': 7, 'head': {'sha': 'a' * 40}, 'base': {'sha': 'b' * 40, 'ref': 'develop'},
                                'user': {'login': 'someone'}}}

    def mutated(self, path, value):
        payload = json.loads(json.dumps(self.PAYLOAD))
        target = payload
        for key in path[:-1]:
            target = target[key]
        target[path[-1]] = value
        return payload

    def test_a_good_event_is_parsed(self):
        event = gate.parse_event(self.PAYLOAD)
        self.assertEqual((event['number'], event['head_sha'], event['base_ref']), (7, 'a' * 40, 'develop'))

    def test_every_identifier_is_validated(self):
        bad = (('action', 'closed'), ('action', 'labeled'), (('pull_request', 'number'), True), (('pull_request', 'number'), 0),
               (('pull_request', 'number'), '7'), (('pull_request', 'head', 'sha'), 'A' * 40), (('pull_request', 'head', 'sha'), 'a' * 39),
               (('pull_request', 'head', 'sha'), 'a' * 40 + '\n'), (('pull_request', 'base', 'sha'), 'xyz'),
               (('pull_request', 'base', 'ref'), '../x'), (('pull_request', 'base', 'ref'), 'a b'), (('pull_request', 'base', 'ref'), 'a\nb'),
               (('pull_request', 'user', 'login'), 'a b'), (('pull_request', 'user', 'login'), '$(id)'), (('pull_request', 'user', 'login'), ''),
               (('repository', 'full_name'), 'a'), (('repository', 'full_name'), 'a/b/c'), (('repository', 'full_name'), 'a/b;c'))
        for path, value in bad:
            path = (path,) if isinstance(path, str) else path
            with self.assertRaises(gate.GateError, msg=(path, value)):
                gate.parse_event(self.mutated(path, value))

    def test_a_missing_part_and_a_non_object_are_refused(self):
        for payload in ({}, {'action': 'synchronize'}, {'action': 'opened', 'pull_request': 3, 'repository': {}}, None, []):
            with self.assertRaises(gate.GateError):
                gate.parse_event(payload)

    def test_bot_authors_are_accepted_as_authors(self):
        payload = self.mutated(('pull_request', 'user', 'login'), 'dependabot[bot]')
        self.assertEqual(gate.parse_event(payload)['author'], 'dependabot[bot]')

    def test_main_exits_two_on_an_unreadable_event(self):
        world = World(self)
        for content in ('{', '[]', '{"action": "opened"}'):
            path = world.dir / 'bad.json'
            path.write_text(content, encoding='utf-8')
            self.assertEqual(gate.main({'GITHUB_EVENT_PATH': str(path)}, world.api), 2, content)
        self.assertEqual(gate.main({'GITHUB_EVENT_PATH': str(world.dir / 'missing.json')}, world.api), 2)
        self.assertEqual(world.api.created, [])


class TheApiClient(unittest.TestCase):
    def test_the_api_url_must_be_https(self):
        for url in ('http://api.github.com', 'file:///x', '', 'ftp://x'):
            with self.assertRaises(gate.GateError):
                gate.HttpApi(url, 'org/repo', 'tok')
        gate.HttpApi('https://api.github.com/', 'org/repo', 'tok')

    def test_the_client_posts_the_check_to_the_head_sha_with_the_required_name(self):
        calls = []
        api = gate.HttpApi('https://api.github.com', 'org/repo', 'tok')
        api._call = lambda method, path, body=None: calls.append((method, path, body)) or {}
        api.create_check('a' * 40, 'success', 'title', 'summary')
        method, path, body = calls[0]
        self.assertEqual((method, path), ('POST', '/check-runs'))
        self.assertEqual((body['name'], body['head_sha'], body['conclusion'], body['status']), ('identity-gate', 'a' * 40, 'success', 'completed'))

    def test_the_client_posts_a_separate_status_on_the_head_sha_with_the_run_url(self):
        api = gate.HttpApi('https://api.github.com', 'org/repo', 'tok')
        with mock.patch.object(api, '_call') as request:
            api.create_verdict_status('a' * 40, 'failure', RUN_ID)
            request.assert_called_once_with('POST', '/statuses/' + 'a' * 40, {
                'context': 'identity-gate/verdict', 'state': 'failure',
                'description': 'Protected identity gate verdict', 'target_url': f'https://github.com/org/repo/actions/runs/{RUN_ID}',
            })
            request.reset_mock()
            api.create_verdict_status('a' * 40, 'success', 'https://other.example/run')
            self.assertNotIn('target_url', request.call_args.args[2])

    def test_the_authorization_header_is_not_resent_on_a_redirect(self):
        # P3 of the reviews of 290: urllib copies the headers when it follows a redirect, so the token would go to wherever the
        # answer points. The client refuses a 3xx; the second request never happens.
        seen = []

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append((self.path, self.headers.get('Authorization')))
                if self.path.startswith('/repos/'):
                    self.send_response(302)
                    self.send_header('Location', '/elsewhere')
                    self.end_headers()
                else:
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b'{}')

            def log_message(self, *args):
                pass
        server = HTTPServer(('127.0.0.1', 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            api = gate.HttpApi('https://api.github.com', 'org/repo', 'tok')
            api.base = f'http://127.0.0.1:{server.server_address[1]}'
            env = {key: value for key, value in os.environ.items() if 'proxy' not in key.lower()}
            with mock.patch.dict(os.environ, env, clear=True), self.assertRaises(gate.GateError) as caught:
                api.pull(1)
        finally:
            server.shutdown()
            server.server_close()
        self.assertEqual(seen, [('/repos/org/repo/pulls/1', 'Bearer tok')])
        self.assertIn('HTTPError', str(caught.exception))
        self.assertNotIn('tok', str(caught.exception))

    def test_the_redirect_handler_follows_nothing(self):
        handler = gate._NoRedirect()
        request = gate.urllib.request.Request('https://api.github.com/x', headers={'Authorization': 'Bearer tok'})
        for code in (301, 302, 303, 307, 308):
            self.assertIsNone(handler.redirect_request(request, None, code, 'x', {}, 'https://elsewhere.example/'), code)

    def test_pagination_stops_at_the_limit_and_fails_closed(self):
        api = gate.HttpApi('https://api.github.com', 'org/repo', 'tok')
        api._call = lambda method, path, body=None: [{'filename': 'a'}] * 100
        with self.assertRaises(gate.GateError):
            api.pull_files(1)
        api._call = lambda method, path, body=None: [{'filename': 'a'}] * 40
        self.assertEqual(len(api.pull_files(1)), 40)


class TheTokenAndTheChildren(unittest.TestCase):
    """P3 of both reviews of 290: the token is not on a command line, not in the environment of any child but the
    fetch, and never reaches the verifier; every git has a time limit."""

    def shim(self, world, body=''):
        """A ``git`` first on PATH that logs argv and environment of every call, then runs the real one."""
        real = shutil.which('git')
        directory = world.dir / 'shim'
        directory.mkdir()
        log = world.dir / 'git-calls.jsonl'
        script = directory / 'git'
        script.write_text(f'#!{sys.executable}\nimport json, os, sys\n'
                          f'open({str(log)!r}, "a").write(json.dumps({{"argv": sys.argv[1:], "env": dict(os.environ)}}) + "\\n")\n'
                          f'{body}os.execv({real!r}, [{real!r}] + sys.argv[1:])\n', encoding='utf-8')
        script.chmod(0o755)
        return directory, log

    def calls(self, log):
        return [json.loads(line) for line in log.read_text(encoding='utf-8').splitlines()]

    def test_the_token_is_on_no_command_line_and_only_the_fetch_has_it_in_its_environment(self):
        world = World(self)
        world.pr({'docs/readme.md': 'x\n'})
        world.api.files_override = [{'filename': 'docs/readme.md'}]    # the helper of the test must not run git inside the shim
        directory, log = self.shim(world)
        # In production the token is in the environment of the PROCESS (GATE_TOKEN): no child but the fetch may get it.
        with mock.patch.dict(os.environ, {'PATH': f'{directory}{os.pathsep}{os.environ["PATH"]}', 'GATE_TOKEN': TOKEN}):
            world.run()
        header = base64.b64encode(f'x-access-token:{TOKEN}'.encode()).decode()
        calls = self.calls(log)
        self.assertGreaterEqual(len(calls), 5)
        for call in calls:
            self.assertNotIn(TOKEN, ' '.join(call['argv']))
            self.assertNotIn(header, ' '.join(call['argv']))
            self.assertNotIn('extraheader', ' '.join(call['argv']))
            has_token = any(TOKEN in value or header in value for value in call['env'].values())
            self.assertEqual(has_token, 'fetch' in call['argv'], call['argv'])   # only the fetch
        self.assertEqual(world.verdicts(), [(world.head, 'success')])

    def test_the_environment_of_every_git_child_is_the_fixed_one(self):
        world = World(self)
        world.pr({'docs/readme.md': 'x\n'})
        world.api.files_override = [{'filename': 'docs/readme.md'}]    # the helper of the test must not run git under the hostile environment
        directory, log = self.shim(world)
        with mock.patch.dict(os.environ, {'PATH': f'{directory}{os.pathsep}{os.environ["PATH"]}', 'GIT_DIR': '/nope',
                                          'GIT_EXEC_PATH': '/nope', 'GIT_SSH_COMMAND': 'evil', 'GITHUB_TOKEN': 'leak',
                                          'GATE_TOKEN': TOKEN, 'GIT_ASKPASS': 'evil', 'HOME': '/nope-home'}):
            world.run()
        for call in self.calls(log):
            env = call['env']
            self.assertEqual(env['GIT_CONFIG_NOSYSTEM'], '1')
            self.assertEqual(env['GIT_CONFIG_GLOBAL'], os.devnull)
            self.assertEqual(env['GIT_TERMINAL_PROMPT'], '0')
            self.assertEqual(env['GIT_ATTR_NOSYSTEM'], '1')
            for name in ('GIT_DIR', 'GIT_EXEC_PATH', 'GIT_SSH_COMMAND', 'GITHUB_TOKEN', 'GIT_ASKPASS'):
                self.assertNotIn(name, env, name)
            self.assertNotEqual(env['HOME'], '/nope-home')

    def test_the_verifier_gets_no_variable_of_the_job_even_with_a_token_in_the_process_environment(self):
        world = World(self)
        probe = world.dir / 'probe.json'
        world.write(world.base_dir, 'pipeline/scripts/identity_policy_check.py',
                    f'import json, os\nopen({str(probe)!r}, "w").write(json.dumps(sorted(os.environ)))\nprint("0 violation(s)")\n')
        world.pr({'docs/readme.md': 'x\n'})
        with mock.patch.dict(os.environ, {'GATE_TOKEN': TOKEN, 'GITHUB_TOKEN': 'leak', 'ACTIONS_RUNTIME_TOKEN': 'leak',
                                          'GITHUB_EVENT_PATH': 'x', 'AWS_SECRET_ACCESS_KEY': 'leak'}):
            world.run()
        self.assertEqual(set(json.loads(probe.read_text(encoding='utf-8'))) - {'PATH', 'LC_ALL', 'LANG', '__CF_USER_TEXT_ENCODING'}, set())

    def test_a_git_that_does_not_answer_is_a_failure_by_timeout_not_a_hang(self):
        world = World(self)
        world.pr({'docs/readme.md': 'x\n'})
        directory, _log = self.shim(world, body='if "fetch" in sys.argv:\n    import time\n    time.sleep(30)\n')
        real_git = gate.git

        def git_with_short_fetch_timeout(args, **kwargs):
            if 'fetch' in args:
                with mock.patch.object(gate, 'GIT_TIMEOUT', 1):
                    return real_git(args, **kwargs)
            return real_git(args, **kwargs)

        with mock.patch.dict(os.environ, {'PATH': f'{directory}{os.pathsep}{os.environ["PATH"]}'}), \
                mock.patch.object(gate, 'git', git_with_short_fetch_timeout):
            world.run()
        self.assertEqual(world.verdicts(), [(world.head, 'failure')])
        self.assertIn('git fetch timed out', world.api.created[0]['summary'])

    def test_the_verifier_of_the_base_that_does_not_answer_is_a_failure_by_timeout(self):
        world = World(self)
        world.write(world.base_dir, 'pipeline/scripts/identity_policy_check.py', 'import time\ntime.sleep(30)\n')
        world.pr({'docs/readme.md': 'x\n'})
        with mock.patch.object(gate, 'GIT_TIMEOUT', 2):
            world.run()
        self.assertEqual(world.verdicts(), [(world.head, 'failure')])
        self.assertIn('verifier of the base timed out', world.api.created[0]['summary'])

    def test_a_malformed_object_is_refused_by_fsck_at_the_fetch(self):
        world = World(self)
        world.pr_with_a_malformed_commit()
        world.run()
        self.assertEqual(world.verdicts(), [(world.head, 'failure')])
        self.assertIn('git fetch failed', world.api.created[0]['summary'])

    def test_the_malformed_object_would_have_passed_without_fsck(self):
        # The counter-proof: the same head with the check of transfer.fsckObjects off is a success, so the failure above
        # is the work of fsck and of nothing else (that is what the mutant that removes it is for).
        world = World(self)
        world.pr_with_a_malformed_commit()
        repo_dir = world.dir / 'pr.git'
        run_git('init', '-q', '--bare', str(repo_dir), cwd=world.dir)
        run_git('fetch', '-q', '--no-tags', '--depth=1', f'file://{world.server}', f'+refs/pull/{NUMBER}/head:refs/gate/head', cwd=repo_dir)
        self.assertEqual(run_git('rev-parse', 'refs/gate/head', cwd=repo_dir), world.head)

    def test_a_relative_interpreter_is_refused_even_when_it_exists_from_the_working_folder(self):
        world = World(self)
        world.pr({'docs/readme.md': 'x\n'})
        here = Path.cwd()
        (world.dir / 'pyrel').symlink_to(sys.executable)
        os.chdir(world.dir)
        try:
            for value in ('pyrel', './pyrel'):
                world.api.created.clear()
                world.python = value
                world.run()
                self.assertEqual(world.verdicts(), [(world.head, 'failure')], value)
                self.assertIn('absolute executable', world.api.created[0]['summary'])
        finally:
            os.chdir(here)


class NothingOfThePrReachesTheLogOrTheSummaryAsACommand(unittest.TestCase):
    """P3-1 of both reviews of 290 and the leaks of paths of the runner."""

    EVIL = '.github/x\n::add-mask::secret\n::warning::y `tick` | pipe'

    def test_the_summary_shows_thirty_reasons_and_counts_the_rest(self):
        # mutants G05 and G15 of the review of 290: the cut of the summary was not pinned
        lines = gate.summary_lines([f'reason {i}' for i in range(45)], []).splitlines()
        self.assertEqual([line for line in lines if line.startswith('- reason')], [f'- reason {i}' for i in range(30)])
        self.assertIn('- and 15 more', lines)
        self.assertEqual(len(gate.summary_lines([f'r{i}' for i in range(30)], []).splitlines()), 31)    # 30 + the note; no "more"
        self.assertNotIn('more', gate.summary_lines([f'r{i}' for i in range(30)], []))

    def test_every_git_call_and_the_verifier_get_the_timeout_constant(self):
        seen = []
        real = subprocess.run

        def spy(*args, **kwargs):
            seen.append((args[0][:3], kwargs.get('timeout')))
            return real(*args, **kwargs)
        world = World(self)
        world.pr({'docs/readme.md': 'x\n'})
        with mock.patch.object(gate.subprocess, 'run', spy):
            world.run()
        self.assertGreaterEqual(len(seen), 5)
        # (the `git diff` is the test's own world building the pull request, not the gate)
        self.assertEqual([item for item in seen if item[1] != gate.GIT_TIMEOUT and item[0][1] != 'diff'], [])

    def test_a_file_name_with_runner_commands_is_cleaned_in_the_log_and_in_the_summary(self):
        world = World(self)
        world.pr(symlinks={self.EVIL: '/etc/passwd'})
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            world.run()
        summary = world.api.created[0]['summary']
        for text in (out.getvalue(), summary):
            self.assertNotIn('::', text)
            self.assertNotIn('`', text)
            self.assertNotIn('add-mask::', text)
        for line in out.getvalue().splitlines():
            self.assertTrue(line.startswith(('BLOCK ', 'identity-gate:')), line)
        for line in summary.splitlines():
            self.assertTrue(line.startswith(('- ', 'Protected paths touched', 'No protected path touched')), line)

    def test_clean_unit(self):
        self.assertEqual(gate.clean('a\r\nb\x00c\x1b[31m'), 'a b c [31m')
        self.assertNotIn('::', gate.clean('::add-mask::x::::y'))
        self.assertEqual(gate.clean('a\u2028b\u202ec'), 'a b c')
        self.assertEqual(len(gate.clean('x' * 1000)), gate.LINE_LIMIT)
        self.assertTrue(gate.clean('x' * 1000).endswith('...'))
        self.assertEqual(gate.clean('ok'), 'ok')
        self.assertNotIn(tempfile.gettempdir(), gate.clean(f'{tempfile.gettempdir()}/gate-abc/data/x'))
        self.assertNotIn('/work/dir', gate.clean('error in /work/dir/data', work_dir='/work/dir'))

    def test_the_temporary_paths_of_the_runner_do_not_reach_the_summary(self):
        world = World(self)
        world.pr({gate.MATRIX: '{ not json'})
        world.run()
        summary = world.api.created[0]['summary']
        self.assertEqual(world.verdicts(), [(world.head, 'failure')])
        self.assertNotIn(tempfile.gettempdir(), summary)
        self.assertNotIn('gate-cwd-', summary)

    def test_the_input_error_of_the_event_is_cleaned_too(self):
        world = World(self)
        path = world.dir / 'bad.json'
        path.write_text(json.dumps({'action': 'closed\n::warning::x', 'pull_request': {}, 'repository': {}}), encoding='utf-8')
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(gate.main({'GITHUB_EVENT_PATH': str(path)}, world.api), 2)
        self.assertNotIn('::', err.getvalue())


class TheHostsAndTheBranchAreConstants(unittest.TestCase):
    """P3 of both reviews of 290: no variable of the job may send the token somewhere else."""

    def test_the_constants(self):
        self.assertEqual((gate.API_URL, gate.SERVER_URL, gate.DEFAULT_BRANCH), ('https://api.github.com', 'https://github.com', 'develop'))
        # the limits are values, not just names: a huge timeout or line limit would pass every test that patches them
        self.assertEqual((gate.GIT_TIMEOUT, gate.LINE_LIMIT), (120, 300))

    def test_the_environment_does_not_change_the_api_host_the_remote_nor_the_protected_branch(self):
        world = World(self)
        world.pr({'docs/readme.md': 'x\n'})
        seen = {}

        class Spy(gate.HttpApi):
            def __init__(self, base, repo, token):
                seen['api'] = base
                super().__init__(base, repo, token)

            def pull(self, number):
                raise gate.GateError('stop here')

            def create_check(self, *args):
                seen['created'] = args

            def create_verdict_status(self, *args):
                seen['status'] = args
        environ = {'GITHUB_EVENT_PATH': str(world.event()), 'GATE_TOKEN': TOKEN, 'GATE_PYTHON': sys.executable,
                   'GITHUB_WORKSPACE': str(world.base_dir), 'GITHUB_API_URL': 'https://evil.example', 'GATE_REMOTE': 'https://evil.example/x.git',
                   'GITHUB_SERVER_URL': 'https://evil.example', 'GITHUB_REF_NAME': 'feature'}
        with mock.patch.object(gate, 'HttpApi', Spy), mock.patch.object(gate, 'fetch_head') as fetch:
            gate.main(environ)
        self.assertEqual(seen['api'], 'https://api.github.com')
        self.assertEqual(seen['created'][1], 'failure')
        self.assertEqual(seen['status'], (world.head, 'failure', ''))
        fetch.assert_not_called()
        # and the remote the fetch would use, when it gets that far
        world.api.created.clear()
        with mock.patch.object(gate, 'fetch_head', side_effect=gate.GateError('stop')) as fetch:
            gate.main(environ, world.api)
        self.assertEqual(fetch.call_args[0][1], 'https://github.com/org/repo.git')

    def test_the_source_reads_none_of_those_variables(self):
        text = SCRIPT_TEXT
        for name in ('GITHUB_API_URL', 'GATE_REMOTE', 'GITHUB_SERVER_URL', 'GITHUB_REF_NAME'):
            self.assertNotIn(name, text.split('"""', 2)[2], name)

    def test_the_base_must_be_develop_whatever_the_job_says(self):
        world = World(self)
        world.pr({'docs/readme.md': 'x\n'})
        world.api.base_ref = 'feature'
        world.run(pull_request={'number': NUMBER, 'head': {'sha': world.head}, 'base': {'sha': world.base, 'ref': 'feature'},
                                'user': {'login': AUTHOR}})
        self.assertEqual(world.verdicts(), [(world.head, 'failure')])
        self.assertIn('not the protected branch', world.api.created[0]['summary'])

    def test_an_api_that_cannot_be_built_does_not_end_in_a_traceback(self):
        world = World(self)
        world.pr({'docs/readme.md': 'x\n'})

        def boom(base, repo, token):
            raise gate.GateError('API url is not https')
        environ = {'GITHUB_EVENT_PATH': str(world.event()), 'GATE_TOKEN': TOKEN, 'GATE_PYTHON': sys.executable,
                   'GITHUB_WORKSPACE': str(world.base_dir)}
        with mock.patch.object(gate, 'HttpApi', boom), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(gate.main(environ), 3)


class MoreOnTheShapeOfTheTree(unittest.TestCase):
    def test_a_symlink_named_like_a_guarded_folder_is_refused(self):
        world = World(self)
        world.pr(symlinks={'policies': 'docs'})
        world.run()
        self.assertEqual(world.verdicts(), [(world.head, 'failure')])
        self.assertIn('symlink in a guarded folder: policies', world.api.created[0]['summary'])

    def test_a_symlink_that_replaces_the_github_folder_or_the_pipeline_folder_is_refused(self):
        for name in ('.github', 'pipeline'):
            world = World(self)
            world.pr(symlinks={name: 'docs'}, delete=(name,))
            world.run()
            self.assertEqual(world.verdicts(), [(world.head, 'failure')], name)
            self.assertIn(f'symlink in a guarded folder: {name}', world.api.created[0]['summary'])

    def test_a_dot_git_component_is_refused_by_the_gate_itself(self):
        for path in ('.git/config', 'docs/.GIT/x', 'a/.git'):
            self.assertTrue([item for item in gate.check_paths([('100644', 'blob', 'a' * 40, path)]) if '.git' in item], path)
        self.assertEqual(gate.check_paths([('100644', 'blob', 'a' * 40, 'docs/.gitignore')]), [])
        self.assertEqual(gate.check_paths([('100644', 'blob', 'a' * 40, '.github/workflows/x.yml')]), [])

    def test_the_guarded_first_components(self):
        self.assertEqual(gate.GUARDED_FIRST, ('.github', 'pipeline', 'policies'))
        for path in ('docs/link', 'src/link', 'pipelines/link', '.githubx/link'):
            self.assertEqual(gate.check_paths([('120000', 'blob', 'a' * 40, path)]), [], path)


if __name__ == '__main__':
    unittest.main()
