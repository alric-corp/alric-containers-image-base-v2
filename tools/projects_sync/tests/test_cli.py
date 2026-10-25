import contextlib
import io
import json
import pathlib
import tempfile
import unittest

from projects_sync import PLAN_SCHEMA
from projects_sync.__main__ import main
from projects_sync.sources import dump_json, sha256_text
from projects_sync.tests import fixtures as f


class CliTests(unittest.TestCase):

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.dir = pathlib.Path(directory.name)
        snapshot, _, writer_state = f.in_sync('IN-90', frente='IN', agente='Kiro Worker', status='Precisa de você')
        body = f.issue_body('IN-90')
        files = {'github.json': dump_json(snapshot), 'export.yaml': f.LEDGER_EXPORT, 'update.yaml': f.LEDGER_UPDATE,
                 'IN-90.md': body, 'state.json': dump_json(writer_state),
                 'manifest.json': dump_json({'schema': 'factory-distroless.pilot-manifest.v2', 'issues': [{
                     'file': 'IN-90.md', 'task': 'IN-90', 'title': '[IN-90] Tarefa sintética',
                     'status': 'Precisa de você', 'frente': 'IN', 'prioridade': 'P1 Alta', 'agente': 'Kiro Worker',
                     'sha256': sha256_text(body), 'approval': {'by': 'owner', 'sha256': sha256_text(body)}}]})}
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

    def test_out_and_save_snapshot_write_files(self):
        code, out, _ = self.offline('--out', str(self.dir / 'plan.json'), '--save-snapshot', str(self.dir / 'snap.json'))
        self.assertEqual((code, out), (0, ''))
        self.assertEqual(json.loads((self.dir / 'plan.json').read_text(encoding='utf-8'))['mode'], 'dry-run')
        self.assertEqual(json.loads((self.dir / 'snap.json').read_text(encoding='utf-8'))['issues'][0]['number'], 1)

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


if __name__ == '__main__':
    unittest.main()
