import contextlib
import io
import json
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import unittest

from projects_sync import PLAN_SCHEMA
from projects_sync.__main__ import main
from projects_sync.sources import dump_json, normalize_github, sha256_text
from projects_sync.tests import fixtures as f


class CliTests(unittest.TestCase):

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.dir = pathlib.Path(directory.name)
        snapshot, _, writer_state = f.in_sync('IN-90', frente='IN', agente='Kiro Worker', status='Precisa de você')
        body = f.issue_body('IN-90')
        values = {'title': '[IN-90] Tarefa sintética', 'status': 'Precisa de você', 'status_cause': None, 'frente': 'IN',
                  'prioridade': 'P1 Alta', 'agente': 'Kiro Worker'}
        files = {'github.json': dump_json(normalize_github(snapshot)), 'export.yaml': f.LEDGER_EXPORT, 'update.yaml': f.LEDGER_UPDATE,
                 'IN-90.md': body, 'state.json': dump_json(writer_state),
                 'manifest.json': dump_json({'schema': 'factory-distroless.pilot-manifest.v2',
                                             'repository': '%s/%s' % (f.ORG, f.REPO), 'issues': [dict(
                                                 values, file='IN-90.md', task='IN-90', sha256=sha256_text(body),
                                                 approval=dict(values, by='owner', sha256=sha256_text(body)))]})}
        for name, text in files.items():
            (self.dir / name).write_text(text, encoding='utf-8')
        self.git = f.fake_git_runner(set(f.SHAS.values()))

    def run_cli(self, *args, gh=None):
        out, err = io.StringIO(), io.StringIO()
        code = main(['plan', '--git-dir', str(self.dir)] + list(args), gh=gh, git=self.git, stdout=out, stderr=err)
        return code, out.getvalue(), err.getvalue()

    def offline(self, *extra):
        return self.run_cli('--github-snapshot', str(self.dir / 'github.json'), '--ledger', str(self.dir / 'export.yaml'),
                            '--ledger-update', str(self.dir / 'update.yaml'), '--manifest', str(self.dir / 'manifest.json'),
                            '--state', str(self.dir / 'state.json'), *extra)

    def test_offline_plan_is_written_and_deterministic(self):
        code, out, err = self.offline()
        self.assertEqual(code, 0)
        plan = json.loads(out)
        self.assertEqual((plan['schema'], plan['mode'], plan['operations'], plan['conflicts']),
                         (PLAN_SCHEMA, 'dry-run', [], []))
        self.assertEqual(list(plan['inputs']['ledger']['replaced']), ['CO-90-F'])
        self.assertEqual([source['kind'] for source in plan['inputs']['ledger']['sources']], ['export', 'update'])
        self.assertIn('0 operations (0 executable), 0 conflicts', err)
        self.assertEqual(self.offline()[1], out)

    def test_out_and_save_snapshot_write_files_inside_the_output_directory(self):
        code, out, _ = self.offline('--output-dir', str(self.dir), '--out', 'plan.json', '--save-snapshot',
                                    str(self.dir / 'snap.json'))
        self.assertEqual((code, out), (0, ''))
        self.assertEqual(json.loads((self.dir / 'plan.json').read_text(encoding='utf-8'))['mode'], 'dry-run')
        self.assertEqual(json.loads((self.dir / 'snap.json').read_text(encoding='utf-8'))['issues'][0]['number'], 1)
        self.assertEqual(stat.S_IMODE(os.stat(self.dir / 'plan.json').st_mode), 0o600)
        self.assertEqual(sorted(path.name for path in self.dir.iterdir() if path.name.startswith('.')), [])

    def test_live_mode_reads_through_gh_queries_only(self):
        gh = f.FakeGh(workflows_enabled=True)
        code, out, err = self.run_cli('--live', '--manifest', str(self.dir / 'manifest.json'), gh=gh)
        self.assertEqual(code, 0)
        self.assertTrue(all(call[:2] == ['api', 'graphql'] and call[3].startswith('query=query(') for call in gh.calls))
        plan = json.loads(out)
        self.assertEqual([operation['op'] for operation in plan['operations']],
                         ['create_issue', 'add_to_project', 'set_field', 'set_field', 'set_field', 'set_field'])
        self.assertFalse(any(operation['executable'] for operation in plan['operations']))
        self.assertIn('0 executable', err)

    def test_partial_read_exits_3_and_no_credential_reaches_the_output(self):
        gh = f.FakeGh(item_pages=[[f.item_node(1)], [f.item_node(2)]], fail_on=('items', 1))
        code, out, err = self.run_cli('--live', gh=gh)
        self.assertEqual(code, 3)
        self.assertTrue(json.loads(out)['partial'])
        self.assertIn('partial read', err)
        for text in (out, err):
            self.assertNotIn(f.FAKE_TOKEN, text)
            self.assertNotIn(f.FAKE_BEARER, text)
        self.assertIn('[REDACTED]', out)

    def test_format_error_exits_4_without_traceback(self):
        (self.dir / 'bad.yaml').write_text('tarefas:\n  - id: CO-90-F\n', encoding='utf-8')
        code, out, err = self.run_cli('--github-snapshot', str(self.dir / 'github.json'), '--ledger', str(self.dir / 'bad.yaml'))
        self.assertEqual((code, out), (4, ''))
        self.assertEqual(err, 'projects_sync: bad.yaml:2: values must be double-quoted strings\n')

    def test_missing_file_and_wrong_schema_exit_4(self):
        code, _, err = self.run_cli('--github-snapshot', str(self.dir / 'none.json'))
        self.assertEqual(code, 4)
        self.assertIn('No such file', err)
        code, _, err = self.run_cli('--github-snapshot', str(self.dir / 'state.json'))
        self.assertEqual((code, err), (4, 'projects_sync: state.json: schema must be factory-distroless.github-snapshot.v1\n'))

    def test_not_a_clone_exits_4(self):
        self.git = f.fake_git_runner(set(), heads={})
        code, _, err = self.offline()
        self.assertEqual(code, 4)
        self.assertIn('is not a worktree of a Git clone', err)

    def test_usage_errors_exit_2(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(['plan', '--git-dir', str(self.dir)], git=self.git), 2)
            self.assertEqual(main(['push'], git=self.git), 2)
        code, _, err = self.run_cli('--github-snapshot', str(self.dir / 'github.json'),
                                    '--ledger-update', str(self.dir / 'update.yaml'))
        self.assertEqual((code, err), (2, 'projects_sync: --ledger-update needs --ledger\n'))


    def test_pins_decide_the_ledger_provenance(self):
        export = sha256_text(f.LEDGER_EXPORT)
        update = sha256_text(f.LEDGER_UPDATE)
        for pins, expected in (([], False), ([export], False), ([export, update], True)):
            with self.subTest(pins=len(pins)):
                code, out, _ = self.offline(*[value for pin in pins for value in ('--ledger-sha256', pin)])
                self.assertEqual(code, 0)
                found = {p['id']: p['ok'] for p in json.loads(out)['preconditions']}
                self.assertIs(found['ledger-provenance'], expected)
        self.assertEqual(self.offline('--ledger-sha256', 'ABC')[0], 2)


class F8OutputDestinationTests(unittest.TestCase):
    """F8: files are written only inside --output-dir, outside Git, without following links."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = pathlib.Path(directory.name).resolve()
        self.area = self.root / 'out'
        self.area.mkdir()
        self.snapshot = self.root / 'github.json'
        self.snapshot.write_text(dump_json(normalize_github(f.github())), encoding='utf-8')
        self.repository = self.root / 'sacrificial'
        (self.repository / '.git' / 'refs' / 'heads').mkdir(parents=True)
        self.head = self.repository / '.git' / 'HEAD'
        self.head.write_text('ref: refs/heads/sacrificial\n', encoding='utf-8')
        self.ref = self.repository / '.git' / 'refs' / 'heads' / 'sacrificial'
        self.ref.write_text(f.SHAS['delivery'] + '\n', encoding='utf-8')

    def run_cli(self, *extra):
        err = io.StringIO()
        code = main(['plan', '--github-snapshot', str(self.snapshot), '--git-dir', str(self.repository), *extra],
                     git=f.fake_git_runner(set()), stdout=io.StringIO(), stderr=err)
        return code, err.getvalue()

    def assertUntouched(self):
        self.assertEqual(self.head.read_text(encoding='utf-8'), 'ref: refs/heads/sacrificial\n')
        self.assertEqual(self.ref.read_text(encoding='utf-8'), f.SHAS['delivery'] + '\n')

    def test_refused_destinations_write_nothing(self):
        (self.area / 'head-link.json').symlink_to(self.head)
        (self.area / 'dir-link').symlink_to(self.repository / '.git')
        (self.area / 'directory.json').mkdir()
        cases = {
            'no output directory': ['--out', str(self.ref)],
            'output directory in a Git tree': ['--output-dir', str(self.repository), '--out', 'plan.json'],
            'output directory is a Git directory': ['--output-dir', str(self.repository / '.git'), '--out', 'HEAD'],
            'absolute path outside': ['--output-dir', str(self.area), '--out', str(self.ref)],
            'outside the area and outside Git': ['--output-dir', str(self.area), '--out', str(self.root / 'elsewhere.json')],
            'relative path outside': ['--output-dir', str(self.area), '--out', '../sacrificial/.git/HEAD'],
            'link to a Git file': ['--output-dir', str(self.area), '--save-snapshot', 'head-link.json'],
            'link to a Git directory': ['--output-dir', str(self.area), '--out', 'dir-link/HEAD'],
            'not a regular file': ['--output-dir', str(self.area), '--out', 'directory.json'],
            'same file twice': ['--output-dir', str(self.area), '--out', 'a.json', '--save-snapshot', 'a.json'],
            'an input file': ['--output-dir', str(self.root), '--out', 'github.json'],
            'missing directory': ['--output-dir', str(self.root / 'absent'), '--out', 'plan.json'],
        }
        before = self.snapshot.read_text(encoding='utf-8')
        for name, extra in cases.items():
            with self.subTest(name):
                code, err = self.run_cli(*extra)
                self.assertEqual(code, 2, err)
                self.assertUntouched()
                self.assertEqual(self.snapshot.read_text(encoding='utf-8'), before)
        self.assertEqual(sorted(path.name for path in self.area.iterdir()), ['dir-link', 'directory.json', 'head-link.json'])
        self.assertFalse((self.root / 'elsewhere.json').exists())

    def test_a_destination_replaced_by_a_link_after_the_check_is_not_followed(self):
        code, _ = self.run_cli('--output-dir', str(self.area), '--out', 'plan.json')
        self.assertEqual(code, 0)
        (self.area / 'plan.json').unlink()
        (self.area / 'plan.json').symlink_to(self.head)
        from projects_sync.__main__ import _write
        _write(self.area / 'plan.json', '{}\n')
        self.assertFalse((self.area / 'plan.json').is_symlink())
        self.assertUntouched()


def decisions(plan):
    """A plan without what only the read mode decides: the live precondition, executability and the fingerprint."""
    plan = json.loads(json.dumps(plan))
    for name in ('fingerprint', 'unchanged'):
        plan.pop(name)
    plan['preconditions'] = [p for p in plan['preconditions'] if p['id'] != 'github-live']
    plan['summary'].pop('executable_operations')
    for operation in plan['operations']:
        for name in ('executable', 'blocked_by'):
            operation.pop(name)
    return plan


class F5F9OutputBoundaryTests(unittest.TestCase):
    """F5 and F9 at the command line: a sanitized snapshot replays to the same plan, and errors exit 4."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.dir = pathlib.Path(directory.name)
        self.git = f.fake_git_runner(set(f.SHAS.values()))

    def run_cli(self, *args, gh=None):
        out, err = io.StringIO(), io.StringIO()
        code = main(['plan', '--git-dir', str(self.dir)] + list(args), gh=gh, git=self.git, stdout=out, stderr=err)
        return code, out.getvalue(), err.getvalue()

    def test_a_saved_snapshot_has_no_secret_and_replays_to_the_same_plan(self):
        request = f.message('REVIEW_REQUEST', 'CL-16', f.SHAS['delivery'], solicitante='Kiro Conductor', revisor='Codex',
                            reviewed_sha=f.SHAS['delivery'], base_sha=f.SHAS['base'], free_text='Texto ' + f.FAKE_TOKEN)
        comment = dict(f.comment_node('C1'), body=request)
        node = f.issue_node(1, [comment], body=f.issue_body('CL-16', extra='\n' + f.FAKE_TOKEN))
        gh = f.FakeGh(issue_pages=[[node]])
        code, live, _ = self.run_cli('--live', '--output-dir', str(self.dir), '--save-snapshot', 'snap.json', gh=gh)
        self.assertEqual(code, 0)
        saved = (self.dir / 'snap.json').read_text(encoding='utf-8')
        self.assertNotIn(f.FAKE_TOKEN, saved + live)
        code, replay, _ = self.run_cli('--github-snapshot', str(self.dir / 'snap.json'))
        self.assertEqual(code, 0)
        live, replay = json.loads(live), json.loads(replay)
        self.assertEqual([(o['op'], o['executable']) for o in live['operations']], [('notify_conductor', True)])
        self.assertEqual([(o['op'], o['executable'], o['blocked_by']) for o in replay['operations']],
                         [('notify_conductor', False, ['github-live'])])
        self.assertEqual(decisions(replay), decisions(live))
        code, again, _ = self.run_cli('--github-snapshot', str(self.dir / 'snap.json'))
        self.assertEqual(json.loads(again), replay)

    def test_input_errors_raised_while_planning_exit_4_without_traceback(self):
        integration = f.message('INTEGRATION_REPORT', 'CL-16', f.SHAS['delivery'], integrador='Kiro Worker',
                                integrated_sha=f.SHAS['delivery'], branch_destino='develop', forma='ff', testes='ok')
        snapshot = self.dir / 'github.json'
        snapshot.write_text(dump_json(normalize_github(f.github(issues=[f.issue(1, 'CL-16', comments=[
            f.comment('C1', integration)])]))), encoding='utf-8')
        code, out, err = self.run_cli('--github-snapshot', str(snapshot), '--target-branch', 'a..b')
        self.assertEqual((code, out, err), (4, '', 'projects_sync: refusing an unsafe revision\n'))
        (self.dir / 'ledger.json').write_text('{"tarefas": [{"id": "CL-16", "titulo": "\\ud800"}]}', encoding='utf-8')
        code, out, err = self.run_cli('--github-snapshot', str(snapshot), '--ledger', str(self.dir / 'ledger.json'))
        self.assertEqual((code, out, err), (4, '', 'projects_sync: ledger.json: a string is not valid Unicode text\n'))


    def test_a_snapshot_in_the_earlier_format_exits_4_with_a_diagnostic(self):
        snapshot = self.dir / 'old.json'
        snapshot.write_text(dump_json(f.github(issues=[f.issue(1, 'CL-16')])), encoding='utf-8')
        code, out, err = self.run_cli('--github-snapshot', str(snapshot))
        self.assertEqual((code, out), (4, ''))
        self.assertIn('old.json: not the normalized format written by --save-snapshot', err)


class R205ArgumentDiagnosticTests(unittest.TestCase):
    """R2-05: the argument parser prints nothing itself, and no usage diagnostic repeats a value typed."""

    TOKEN = 'ghp_' + 'SYNTHETICONLY' + 'Q' * 30

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.dir = pathlib.Path(directory.name)
        self.snapshot = self.dir / 'github.json'
        self.snapshot.write_text(dump_json(normalize_github(f.github())), encoding='utf-8')

    def run_cli(self, *args):
        inner, outer = io.StringIO(), io.StringIO()
        with contextlib.redirect_stderr(outer), contextlib.redirect_stdout(io.StringIO()):
            code = main(list(args), git=f.fake_git_runner(set()), stdout=io.StringIO(), stderr=inner)
        return code, inner.getvalue(), outer.getvalue()

    def test_no_diagnostic_repeats_a_credential_shaped_value(self):
        base = ['plan', '--github-snapshot', str(self.snapshot), '--git-dir', str(self.dir)]
        cases = {
            'unknown option': (base + ['--' + self.TOKEN], 'unrecognized arguments'),
            'extra argument': (base + [self.TOKEN], 'unrecognized arguments'),
            'invalid --project': (base + ['--project', self.TOKEN], "argument --project: invalid int value: '…'"),
            'invalid --project with =': (base + ['--project=' + self.TOKEN], "argument --project: invalid int value: '…'"),
            'unknown command': ([self.TOKEN], 'argument command: invalid choice'),
            'missing argument': (['plan', '--github-snapshot', self.TOKEN], 'the following arguments are required: --git-dir'),
            'invalid pin': (base + ['--ledger', str(self.snapshot), '--ledger-sha256', self.TOKEN],
                            '--ledger-sha256 takes 64 lowercase hex characters'),
            'output without area': (base + ['--out', self.TOKEN], '--out and --save-snapshot need --output-dir'),
            'refused destination': (base + ['--output-dir', str(self.dir / self.TOKEN), '--out', 'plan.json'],
                                    '--output-dir does not exist'),
        }
        for name, (argv, message) in cases.items():
            with self.subTest(name):
                code, inner, outer = self.run_cli(*argv)
                self.assertEqual((code, outer), (2, ''))
                self.assertIn(message, inner)
                self.assertNotIn(self.TOKEN, inner)
                self.assertNotIn('SYNTHETICONLY', inner)

    def test_values_without_a_credential_shape_are_not_repeated_either(self):
        base = ['plan', '--github-snapshot', str(self.snapshot), '--git-dir', str(self.dir)]
        for argv in (base + ['--senha-sintetica-123'], base + ['valor-sintetico-solto'], base + ['--project', 'valor-sintetico']):
            with self.subTest(argv=argv[-1]):
                code, inner, outer = self.run_cli(*argv)
                self.assertEqual((code, outer), (2, ''))
                self.assertNotIn('sintetic', inner)

    def test_a_read_error_names_the_path_given_with_credential_shaped_text_masked(self):
        missing = self.dir / (self.TOKEN + '.json')
        code, inner, outer = self.run_cli('plan', '--github-snapshot', str(missing), '--git-dir', str(self.dir))
        self.assertEqual((code, outer), (4, ''))
        self.assertIn('No such file', inner)
        self.assertNotIn('SYNTHETICONLY', inner)


class R206NulPathTests(unittest.TestCase):
    """R2-06: a NUL in a path is a controlled error, with no traceback, no write and no echo."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.dir = pathlib.Path(directory.name)
        self.area = self.dir / 'out'
        self.area.mkdir()
        self.snapshot = self.dir / 'github.json'
        self.snapshot.write_text(dump_json(normalize_github(f.github())), encoding='utf-8')

    def run_cli(self, *extra):
        out, err = io.StringIO(), io.StringIO()
        code = main(['plan', '--github-snapshot', str(self.snapshot), '--git-dir', str(self.dir),
                     '--output-dir', str(self.area), '--out', 'plan.json', *extra],
                    git=f.fake_git_runner(set()), stdout=out, stderr=err)
        return code, out.getvalue(), err.getvalue()

    def test_a_nul_in_a_manifest_draft_name_exits_4(self):
        manifest = self.dir / 'manifest.json'
        manifest.write_text(json.dumps({'schema': 'factory-distroless.pilot-manifest.v2', 'repository': '%s/%s' % (f.ORG, f.REPO),
                                        'issues': [{'task': 'CL-16', 'file': 'segredo\u0000.md', 'sha256': '0' * 64}]}),
                            encoding='utf-8')
        code, out, err = self.run_cli('--manifest', str(manifest))
        self.assertEqual((code, out), (4, ''))
        self.assertIn('"file" must be a relative path inside the drafts directory', err)
        self.assertNotIn('segredo', err)
        self.assertEqual(list(self.area.iterdir()), [])

    def test_a_nul_in_an_argument_exits_2(self):
        for option in ('--manifest', '--state', '--org'):
            with self.subTest(option):
                code, out, err = self.run_cli(option, 'a\x00segredo')
                self.assertEqual((code, out, err), (2, '', 'projects_sync: an argument contains a NUL character\n'))
                self.assertEqual(list(self.area.iterdir()), [])


class R302CommandLineTextTests(unittest.TestCase):
    """R3-02: --org, --repo and --target-branch that are not valid Unicode text are input errors, refused before
    Git, GitHub or the planner see the value, without a traceback and without repeating it."""

    INVALID = os.fsdecode(b'bad-\xed\xa0\x80')  # bytes a POSIX argv may carry, not UTF-8

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.dir = pathlib.Path(directory.name)
        self.snapshot = self.dir / 'snapshot.json'
        self.snapshot.write_text(dump_json(normalize_github(f.github())), encoding='utf-8')
        self.area = self.dir / 'out'
        self.area.mkdir()

    def arguments(self, *extra, live=False):
        source = ['--live'] if live else ['--github-snapshot', str(self.snapshot)]
        return ['plan', *source, '--git-dir', str(self.dir), '--output-dir', str(self.area), '--out', 'plan.json',
                *extra]

    def test_each_option_is_an_input_error_named_without_its_value(self):
        for option in ('--org', '--repo', '--target-branch'):
            for live in (False, True):
                with self.subTest(option=option, live=live):
                    out, err, git, gh = io.StringIO(), io.StringIO(), f.fake_git_runner(set()), f.FakeGh()
                    code = main(self.arguments(option, self.INVALID, live=live), gh=gh, git=git, stdout=out,
                                stderr=err)
                    self.assertEqual((code, out.getvalue()), (4, ''))
                    self.assertEqual(err.getvalue(), 'projects_sync: %s: a string is not valid Unicode text\n' % option)
                    self.assertEqual((git.calls, gh.calls), ([], []))
                    self.assertEqual(list(self.area.iterdir()), [])

    def test_posix_bytes_in_a_real_process_end_without_a_traceback(self):
        wrapper = ('import sys; sys.path.insert(0, sys.argv[1]); from projects_sync.__main__ import main; '
                   'from projects_sync.tests import fixtures as f; '
                   'raise SystemExit(main(sys.argv[2:], git=f.fake_git_runner(set())))')
        tools = str(pathlib.Path(__file__).resolve().parents[2])
        for option in ('--org', '--repo', '--target-branch'):
            with self.subTest(option):
                done = subprocess.run([sys.executable, '-I', '-B', '-c', wrapper, tools,
                                       *self.arguments(option, self.INVALID)], capture_output=True)
                self.assertEqual((done.returncode, done.stdout), (4, b''))
                self.assertEqual(done.stderr,
                                 b'projects_sync: %s: a string is not valid Unicode text\n' % option.encode())
                self.assertEqual(list(self.area.iterdir()), [])


if __name__ == '__main__':
    unittest.main()
