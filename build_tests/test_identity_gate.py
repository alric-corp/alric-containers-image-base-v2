"""Tests of pipeline/scripts/identity_gate.py, the protected identity gate of the #234 (D60 5).

The gate runs for real in a scratch world: a "server" git repository with the base commit and the pull request
as ``refs/pull/<n>/head``, a checkout of the base (what actions/checkout gives), the verifier of the base, and a
fake GitHub API that records every check it is asked to write. What the tests prove, one by one:

- the pull request is data: a verifier edited by the PR is never run (a marker proves it), a symlink or a
  submodule is refused, the blobs are read raw (filters and ``export-ignore`` change nothing);
- the verifier that judges is the base's, on the tree of the PR, and the PR cannot weaken what it reads;
- a protected path needs a valid approval (exact head, not the author, trusted association, no change request);
- the check is written on the HEAD SHA of the event, never on the base, never twice, never when the head moved;
- a homonymous check, a moved head, a head that does not contain the base, a closed PR, a base that is not the
  protected branch, a fetch that fails: all are failures (fail closed).

No network, no AWS: the "remote" is a local directory.

Run from the repository root:
    <python> -m unittest discover -s build_tests -t build_tests -p 'test_identity_gate.py' -v
"""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


def _load():
    spec = importlib.util.spec_from_file_location('identity_gate', ROOT / 'pipeline' / 'scripts' / 'identity_gate.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


gate = _load()
NUMBER = 7
AUTHOR = 'author-login'
TOOLS = ('pipeline/scripts/identity_policy_check.py', 'pipeline/scripts/identity_gate.py',
         'pipeline/identity/matriz-identidades-autonomia.json')


def run_git(*args, cwd, **env):
    environment = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull,
                       GIT_AUTHOR_NAME='t', GIT_AUTHOR_EMAIL='t@example.invalid',
                       GIT_COMMITTER_NAME='t', GIT_COMMITTER_EMAIL='t@example.invalid', **env)
    done = subprocess.run(['git', *args], cwd=cwd, env=environment, capture_output=True, text=True, check=True)
    return done.stdout.strip()


def review(user, state='APPROVED', commit=None, association='COLLABORATOR', when='2026-11-25T01:00:00Z', ident=1):
    return {'id': ident, 'state': state, 'user': {'login': user}, 'commit_id': commit, 'author_association': association,
            'submitted_at': when}


class FakeApi:
    """The slice of the GitHub API the gate uses, answering from the real git repositories of the world."""

    def __init__(self, world):
        self.world = world
        self.created, self.calls = [], []
        self.state, self.base_ref = 'open', 'develop'
        self.head_sequence = None       # a list of head SHAs the PR reports, one per call (a moving head)
        self.behind = 0
        self.reviews_list, self.homonyms, self.files_override = [], [], None
        self.fail_create = False

    def pull(self, number):
        self.calls.append('pull')
        head = self.world.head
        if self.head_sequence:
            head = self.head_sequence.pop(0)
        return {'head': {'sha': head}, 'base': {'ref': self.base_ref}, 'state': self.state}

    def compare(self, base_sha, head_sha):
        self.calls.append('compare')
        return {'behind_by': self.behind}

    def pull_files(self, number):
        self.calls.append('files')
        if self.files_override is not None:
            return self.files_override
        names = run_git('diff', '--name-only', '--no-renames', self.world.base, self.world.head, cwd=self.world.server).splitlines()
        return [{'filename': name} for name in names]

    def reviews(self, number):
        self.calls.append('reviews')
        return self.reviews_list

    def check_runs(self, sha):
        self.calls.append('check_runs')
        return self.homonyms

    def create_check(self, head_sha, conclusion, title, summary):
        self.calls.append('create')
        if self.fail_create:
            raise gate.GateError('API POST /check-runs failed: URLError')
        self.created.append({'head_sha': head_sha, 'conclusion': conclusion, 'title': title, 'summary': summary})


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
            (work / path).unlink()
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
        environ = {'GITHUB_EVENT_PATH': str(self.event(**override)), 'GATE_TOKEN': 'token-value',
                   'GATE_PYTHON': self.python, 'GITHUB_WORKSPACE': str(self.base_dir), 'GITHUB_REF_NAME': 'develop',
                   'GATE_REMOTE': f'file://{self.server}', 'PATH': os.environ['PATH']}
        return gate.main(environ, self.api)

    def verdicts(self):
        return [(item['head_sha'], item['conclusion']) for item in self.api.created]


class TheVerdictIsTheCheckOnTheHeadSha(unittest.TestCase):
    def test_a_clean_pull_request_passes_with_one_check_on_the_head_sha(self):
        world = World(self)
        world.pr({'docs/readme.md': 'changed\n'})
        self.assertEqual(world.run(), 0)
        self.assertEqual(world.verdicts(), [(world.head, 'success')])
        self.assertEqual(world.api.created[0]['title'], 'identity-gate: pass')
        self.assertIn('no protected path changed', world.api.created[0]['summary'])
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


class ThePullRequestIsData(unittest.TestCase):
    def test_a_verifier_edited_by_the_pr_is_never_run_the_base_verifier_judges(self):
        world = World(self)
        marker = world.dir / 'ran'
        evil = f'import pathlib\npathlib.Path({str(marker)!r}).write_text("ran")\nraise SystemExit(0)\n'
        world.pr({'pipeline/scripts/identity_policy_check.py': evil})
        world.api.reviews_list = [review('approver', commit=world.head)]
        self.assertEqual(world.run(), 0)
        self.assertFalse(marker.exists(), 'code of the pull request ran')
        self.assertEqual(world.verdicts(), [(world.head, 'success')])   # the approval is what lets a protected file in

    def test_the_pr_cannot_weaken_the_matrix_it_is_judged_by(self):
        world = World(self)
        matrix = json.loads((ROOT / gate.MATRIX).read_text(encoding='utf-8'))
        matrix['rules']['untrusted_triggers'] = []
        world.pr({gate.MATRIX: json.dumps(matrix)})
        world.api.reviews_list = [review('approver', commit=world.head)]    # even approved, the verifier of the base refuses
        world.run()
        self.assertEqual(world.verdicts(), [(world.head, 'failure')])
        self.assertIn('V-10 rules.untrusted_triggers', world.api.created[0]['summary'])

    def test_a_privileged_workflow_on_pull_request_is_refused_by_the_verifier_of_the_base(self):
        world = World(self)
        world.pr({'.github/workflows/zz-evil.yml': 'name: x\non:\n  pull_request:\npermissions:\n  id-token: write\njobs:\n'
                                                   '  a:\n    steps:\n      - uses: aws-actions/configure-aws-credentials@v4\n'})
        world.api.reviews_list = [review('approver', commit=world.head)]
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
        world.api.reviews_list = [review('approver', commit=world.head)]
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
            world.api.reviews_list = [review('approver', commit=world.head)]
            world.run()
            self.assertEqual(world.verdicts(), [(world.head, 'failure')], path)
            self.assertIn(f'symlink in a guarded folder: {path}', world.api.created[0]['summary'])

    def test_a_symlink_that_replaces_the_matrix_is_refused(self):
        world = World(self)
        world.pr(symlinks={gate.MATRIX: '../../README.md'}, delete=(gate.MATRIX,))
        world.api.reviews_list = [review('approver', commit=world.head)]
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
        world.api.reviews_list = [review('approver', commit=world.head)]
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


class ProtectedPathsNeedAValidApproval(unittest.TestCase):
    def blocked(self, world):
        return world.verdicts() == [(world.head, 'failure')]

    def protected_pr(self, world):
        world.pr({'.github/workflows/ci.yml': (ROOT / '.github/workflows/ci.yml').read_text(encoding='utf-8') + '\n# touched\n'})

    def test_every_protected_path_is_recognised(self):
        for path in ('.github/workflows/x.yml', '.github/CODEOWNERS', 'pipeline/identity/m.json', 'policies/p.json',
                     'pipeline/scripts/identity_policy_check.py', 'pipeline/scripts/identity_gate.py',
                     'build_tests/test_identity_policy_check.py', 'tests/contracts/test_identity_gate_workflow.py'):
            self.assertTrue(gate.is_protected(path), path)
        for path in ('docs/readme.md', 'pipeline/scripts/other.py', '.github/artifact-retention.json', 'src/a.py',
                     'build_tests/test_other.py', '.github/workflow/x.yml', 'policies2/p.json'):
            self.assertFalse(gate.is_protected(path), path)

    def test_a_rename_counts_both_names(self):
        files = [{'filename': 'docs/new.md', 'previous_filename': 'pipeline/identity/old.json'}]
        self.assertEqual(gate.protected_touched(files), ['pipeline/identity/old.json'])
        self.assertEqual(gate.protected_touched([{'filename': '.github/workflows/z.yml', 'previous_filename': 'docs/a'}]),
                         ['.github/workflows/z.yml'])
        self.assertEqual(gate.protected_touched([{'filename': 'docs/a.md'}]), [])

    def test_without_an_approval_the_pull_request_is_blocked(self):
        world = World(self)
        self.protected_pr(world)
        world.run()
        self.assertTrue(self.blocked(world))
        self.assertIn('protected path changed without a valid approval', world.api.created[0]['summary'])

    def test_a_valid_approval_lets_it_pass(self):
        world = World(self)
        self.protected_pr(world)
        world.api.reviews_list = [review('approver', commit=world.head)]
        world.run()
        self.assertEqual(world.verdicts(), [(world.head, 'success')])
        self.assertIn('with a valid approval', world.api.created[0]['summary'])

    def test_a_pr_that_touches_nothing_protected_asks_no_review_at_all(self):
        world = World(self)
        world.pr({'docs/readme.md': 'x\n'})
        world.run()
        self.assertNotIn('reviews', world.api.calls)     # a healthy mechanical PR needs no human and no review lookup

    def test_the_author_cannot_approve_their_own_pull_request(self):
        world = World(self)
        self.protected_pr(world)
        world.api.reviews_list = [review(AUTHOR, commit=world.head), review(AUTHOR.upper(), commit=world.head, ident=2)]
        world.run()
        self.assertTrue(self.blocked(world))

    def test_an_approval_of_another_commit_is_stale(self):
        world = World(self)
        self.protected_pr(world)
        world.api.reviews_list = [review('approver', commit=world.base), review('b', commit=None, ident=2)]
        world.run()
        self.assertTrue(self.blocked(world))

    def test_only_a_trusted_association_counts(self):
        for association in ('NONE', 'CONTRIBUTOR', 'FIRST_TIME_CONTRIBUTOR', 'MANNEQUIN', None):
            world = World(self)
            self.protected_pr(world)
            world.api.reviews_list = [review('approver', commit=world.head, association=association)]
            world.run()
            self.assertTrue(self.blocked(world), association)
        for association in ('OWNER', 'MEMBER', 'COLLABORATOR'):
            world = World(self)
            self.protected_pr(world)
            world.api.reviews_list = [review('approver', commit=world.head, association=association)]
            world.run()
            self.assertEqual(world.verdicts(), [(world.head, 'success')], association)

    def test_a_later_change_request_or_dismissal_cancels_an_approval(self):
        for later in ('CHANGES_REQUESTED', 'DISMISSED'):
            world = World(self)
            self.protected_pr(world)
            world.api.reviews_list = [review('approver', commit=world.head, when='2026-11-25T01:00:00Z'),
                                      review('approver', state=later, commit=world.head, when='2026-11-25T02:00:00Z', ident=2)]
            world.run()
            self.assertTrue(self.blocked(world), later)

    def test_a_later_approval_replaces_an_earlier_change_request_of_the_same_reviewer(self):
        world = World(self)
        self.protected_pr(world)
        world.api.reviews_list = [review('approver', state='CHANGES_REQUESTED', commit=world.head, when='2026-11-25T01:00:00Z'),
                                  review('approver', commit=world.head, when='2026-11-25T02:00:00Z', ident=2)]
        world.run()
        self.assertEqual(world.verdicts(), [(world.head, 'success')])

    def test_a_change_request_of_another_reviewer_blocks_even_with_an_approval(self):
        world = World(self)
        self.protected_pr(world)
        world.api.reviews_list = [review('approver', commit=world.head),
                                  review('other', state='CHANGES_REQUESTED', commit=world.head, ident=2)]
        world.run()
        self.assertTrue(self.blocked(world))

    def test_comments_do_not_count(self):
        world = World(self)
        self.protected_pr(world)
        world.api.reviews_list = [review('approver', state='COMMENTED', commit=world.head)]
        world.run()
        self.assertTrue(self.blocked(world))

    def test_valid_approval_unit(self):
        head = 'a' * 40
        self.assertTrue(gate.valid_approval([review('x', commit=head)], 'me', head))
        self.assertFalse(gate.valid_approval([], 'me', head))
        self.assertFalse(gate.valid_approval([{'state': 'APPROVED', 'user': None, 'commit_id': head}], 'me', head))
        self.assertFalse(gate.valid_approval([{'state': 'APPROVED', 'user': {'login': 7}, 'commit_id': head,
                                              'author_association': 'OWNER'}], 'me', head))


class HomonymousChecksAndTheStateOfThePullRequest(unittest.TestCase):
    def test_a_check_with_the_name_of_the_gate_on_the_head_is_a_failure(self):
        world = World(self)
        world.pr({'docs/readme.md': 'x\n'})
        world.api.homonyms = [{'name': 'identity-gate', 'app': {'slug': 'github-actions'}}]
        world.run()
        self.assertEqual(world.verdicts(), [(world.head, 'failure')])
        self.assertIn('homonymous check', world.api.created[0]['summary'])

    def test_the_head_that_moved_is_a_failure_on_the_sha_of_the_event_never_a_success(self):
        for moved_at in ('the start', 'the end'):
            world = World(self)
            world.pr({'docs/readme.md': 'x\n'})
            world.api.head_sequence = ['f' * 40] if moved_at == 'the start' else [world.head, 'f' * 40]
            world.run()
            self.assertEqual(world.verdicts(), [(world.head, 'failure')], moved_at)
            self.assertIn('moved', world.api.created[0]['summary'])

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

    def test_a_closed_pull_request_and_a_base_that_is_not_the_protected_branch(self):
        world = World(self)
        world.pr({'docs/readme.md': 'x\n'})
        world.api.state = 'closed'
        world.run()
        self.assertIn('not open', world.api.created[0]['summary'])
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

    def test_an_unexpected_exception_is_a_failure_without_its_text(self):
        world = World(self)
        world.pr({'docs/readme.md': 'x\n'})
        world.api.reviews = None
        world.api.pull_files = lambda number: 1 / 0
        world.run()
        self.assertEqual(world.verdicts(), [(world.head, 'failure')])
        self.assertEqual(world.api.created[0]['summary'], '- unexpected error: ZeroDivisionError')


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
        api.check_runs('b' * 40)
        self.assertIn('check_name=identity-gate', calls[1][1])

    def test_pagination_stops_at_the_limit_and_fails_closed(self):
        api = gate.HttpApi('https://api.github.com', 'org/repo', 'tok')
        api._call = lambda method, path, body=None: [{'filename': 'a'}] * 100
        with self.assertRaises(gate.GateError):
            api.pull_files(1)
        api._call = lambda method, path, body=None: [{'filename': 'a'}] * 40
        self.assertEqual(len(api.pull_files(1)), 40)


if __name__ == '__main__':
    unittest.main()
