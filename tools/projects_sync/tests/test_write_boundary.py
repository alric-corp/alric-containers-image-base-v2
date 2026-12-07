"""Fronteira de escrita do projects_sync (#33, #53).

O pacote só lê. Estes testes falham se surgir (1) qualquer caminho de escrita no Project ou no GitHub
(mutation GraphQL, ``gh issue``/``gh project`` de escrita, outro transporte de rede ou de processo) fora do
que o planner apenas descreve, ou (2) uma operação remota executável sem a confirmação de publicação do
digest exato. Tudo é offline: o ``subprocess.run`` é substituído por um gravador.
"""

import ast
import io
import pathlib
import unittest
from unittest import mock

import projects_sync
from projects_sync import planner, sources
from projects_sync.__main__ import main
from projects_sync.planner import build_plan
from projects_sync.tests import fixtures as f

PACKAGE = pathlib.Path(projects_sync.__file__).resolve().parent
MODULES = sorted(path for path in PACKAGE.glob('*.py'))
REMOTE_WRITES = ('create_issue', 'add_to_project', 'set_field')
KNOWN_OPERATIONS = {'record_mapping', 'reconcile_issue', 'create_issue', 'add_to_project', 'set_field',
                    'notify_conductor'}
FORBIDDEN_IMPORTS = {'socket', 'ssl', 'http', 'urllib', 'requests', 'httpx', 'ftplib', 'smtplib', 'asyncio',
                     'multiprocessing', 'ctypes', 'shutil', 'webbrowser', 'xmlrpc'}
FORBIDDEN_CALLS = {('os', name) for name in ('system', 'popen', 'execv', 'execvp', 'execl', 'execlp', 'spawnv',
                                            'spawnl', 'posix_spawn', 'fork')}
FORBIDDEN_SUBPROCESS = {'Popen', 'call', 'check_call', 'check_output', 'getoutput', 'getstatusoutput'}
WRITE_TOKENS = {'item-edit', 'item-add', 'item-create', 'item-delete', 'item-archive', 'field-create',
                'field-delete', '--method', '-X', 'POST', 'PATCH', 'PUT', 'DELETE', 'mutation', 'subscription'}
GIT = f.FakeGit(commits=tuple(f.SHAS.values()))


def trees():
    return {path.name: ast.parse(path.read_text(encoding='utf-8'), str(path)) for path in MODULES}


def plan_for(snapshot, manifest=None, state=None, ledger=None):
    return build_plan(snapshot, GIT, ledger=ledger, manifest=manifest, state=state)


class StaticBoundaryTests(unittest.TestCase):
    def test_the_package_sources_were_found(self):
        self.assertTrue({'sources.py', 'planner.py', '__main__.py'} <= {path.name for path in MODULES})

    def test_no_other_transport_or_process_api_is_imported_or_called(self):
        for name, tree in trees().items():
            for node in ast.walk(tree):
                imported = []
                if isinstance(node, ast.Import):
                    imported = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and node.level == 0:
                    imported = [node.module or '']
                for module in imported:
                    with self.subTest(file=name, imported=module):
                        self.assertNotIn(module.split('.')[0], FORBIDDEN_IMPORTS)
                        if name != 'sources.py':
                            self.assertNotEqual(module.split('.')[0], 'subprocess')
                if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
                    with self.subTest(file=name, call=node.value.id + '.' + node.attr):
                        self.assertNotIn((node.value.id, node.attr), FORBIDDEN_CALLS)
                        if node.value.id == 'subprocess':
                            self.assertNotIn(node.attr, FORBIDDEN_SUBPROCESS)

    def test_subprocess_run_has_exactly_the_gh_and_git_call_sites(self):
        found = []
        for name, tree in trees().items():
            for function in (n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)):
                for node in ast.walk(function):
                    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                            and isinstance(node.func.value, ast.Name) and node.func.value.id == 'subprocess'):
                        first = node.args[0]
                        self.assertIsInstance(first, ast.BinOp)
                        self.assertIsInstance(first.left, ast.List)
                        found.append((name, function.name, node.func.attr, ast.literal_eval(first.left)))
        self.assertEqual(sorted(found), [('sources.py', 'gh_runner', 'run', ['gh']),
                                         ('sources.py', 'git_runner', 'run', ['git'])])

    def test_no_string_in_the_package_names_a_write_verb_or_a_graphql_mutation(self):
        for name, tree in trees().items():
            for node in ast.walk(tree):
                if isinstance(node, ast.Constant) and isinstance(node.value, str):
                    words = set(node.value.replace('=', ' ').split())
                    if name == 'sources.py' and node.value.startswith(r'\b(?:mutation'):
                        continue  # the guard of require_query names the words it refuses
                    with self.subTest(file=name, line=node.lineno):
                        self.assertFalse(words & WRITE_TOKENS, node.value[:80])
                        self.assertNotRegex(node.value, r'^gh\s+(issue|project|pr|api\s+-X)\b')

    def test_the_git_oracle_lists_only_read_commands(self):
        self.assertEqual(set(sources.GitOracle.COMMANDS), {'cat-file', 'merge-base', 'rev-parse'})


class RuntimeBoundaryTests(unittest.TestCase):
    def test_a_mutation_or_subscription_never_reaches_the_runner(self):
        for document in ('mutation { addProjectV2ItemById(input: {}) { clientMutationId } }',
                         'query { x } mutation { y }', '  mutation M { y }', 'subscription { z }',
                         'query { a }\nmutation { b }', '{ viewer { login } }'):
            runner = mock.Mock(return_value=(0, '{"data": {}}', ''))
            with self.subTest(document=document):
                with self.assertRaises(sources.SourceError):
                    sources.run_query(runner, document, {})
                runner.assert_not_called()

    def test_the_real_runners_only_spawn_gh_graphql_queries_and_read_only_git(self):
        spawned = []

        def record(argv, **options):
            spawned.append(list(argv))
            gh = f.FakeGh(issue_pages=[[f.issue_node(1)]], item_pages=[[f.item_node(1)]])
            if argv[0] == 'gh':
                return mock.Mock(returncode=gh(argv[1:])[0], stdout=gh(argv[1:])[1], stderr='')
            return mock.Mock(returncode=0, stdout=f.SHAS['delivery'] + '\n', stderr='')

        with mock.patch.object(sources.subprocess, 'run', side_effect=record):
            sources.fetch_github(sources.gh_runner, f.ORG, f.REPO, 1)
            oracle = sources.GitOracle('.')
            oracle.commit_exists(f.SHAS['delivery'])
            oracle.resolve('HEAD')
            oracle.is_ancestor(f.SHAS['base'], f.SHAS['delivery'])
            with self.assertRaises(sources.SourceError):
                oracle._run('push', 'origin', 'develop')
            with self.assertRaises(sources.SourceError):
                oracle._run('commit', '-m', 'x')
        gh_calls = [argv for argv in spawned if argv[0] == 'gh']
        git_calls = [argv for argv in spawned if argv[0] == 'git']
        self.assertTrue(gh_calls and git_calls)
        self.assertEqual(len(gh_calls) + len(git_calls), len(spawned))
        for argv in gh_calls:
            self.assertEqual(argv[:4], ['gh', 'api', 'graphql', '-f'])
            self.assertTrue(argv[4].startswith('query=query'))
            self.assertNotRegex(' '.join(argv), r'\b(mutation|subscription)\b')
        for argv in git_calls:
            self.assertIn(argv[4], sources.GitOracle.COMMANDS)

    def test_the_cli_live_run_spawns_nothing_that_writes(self):
        spawned = []
        gh = f.FakeGh(workflows_enabled=True)

        def record(argv, **options):
            spawned.append(list(argv))
            return mock.Mock(returncode=0, stdout=f.SHAS['delivery'] + '\n', stderr='')

        def gh_runner(args):
            spawned.append(['gh'] + list(args))
            return gh(args)

        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(sources.subprocess, 'run', side_effect=record):
            code = main(['plan', '--git-dir', '.', '--live'], gh=gh_runner, stdout=out, stderr=err)
        self.assertEqual(code, 0, err.getvalue())
        self.assertTrue(any(argv[0] == 'gh' for argv in spawned) and any(argv[0] == 'git' for argv in spawned))
        for argv in spawned:
            self.assertIn(argv[0], ('gh', 'git'))
            if argv[0] == 'gh':
                self.assertEqual(argv[1:4], ['api', 'graphql', '-f'])
                self.assertTrue(argv[4].startswith('query=query'))
            else:
                self.assertIn(argv[4], sources.GitOracle.COMMANDS)


class PublicationConfirmationTests(unittest.TestCase):
    """O planner só marca como executável uma escrita remota cujo digest exato foi confirmado."""

    def assert_boundary(self, plan, executable_expected):
        remote = [op for op in plan['operations'] if op['op'] in REMOTE_WRITES]
        self.assertTrue(remote)
        for op in remote:
            confirmed = 'owner-publication-confirmed' in op['requires'] and 'owner-publication-confirmed' not in op['blocked_by']
            self.assertIn('owner-publication-confirmed', op['requires'], op)
            if op['executable']:
                self.assertTrue(confirmed, op)
            self.assertEqual(op['executable'], executable_expected, op)

    def test_the_operation_set_is_closed_and_remote_writes_need_every_remote_precondition(self):
        self.assertEqual(set(planner.OPERATION_ORDER), KNOWN_OPERATIONS)
        self.assertEqual(set(planner.REQUIRES), KNOWN_OPERATIONS)
        for op in REMOTE_WRITES:
            with self.subTest(op=op):
                self.assertEqual(set(planner.REQUIRES[op]), set(planner.REMOTE))

    def test_a_new_approved_draft_without_a_matching_confirmation_is_never_executable(self):
        entry = f.entry('CL-16')
        other = f.entry('CL-17')
        cases = {
            'no ledger': None,
            'ledger without the task': f.ledger(f.published(other)),
            'body hash instead of the digest': f.ledger(dict(f.published(entry), confirmacoes_owner=[
                f.confirmation('publicacao', sha256=entry['declared_sha256'])])),
            'other project': f.ledger(f.published(entry, project_id='PVT_other')),
            'other kind of confirmation': f.ledger(dict(f.published(entry), confirmacoes_owner=[
                f.confirmation('mudanca_de_escopo', sha256=f.digest(entry))])),
            'no confirmations': f.ledger(dict(f.published(entry), confirmacoes_owner=[])),
        }
        for name, ledger in cases.items():
            with self.subTest(name):
                plan = plan_for(f.github(), [entry], ledger=ledger)
                self.assertEqual({op['op'] for op in plan['operations']} & set(REMOTE_WRITES), set(REMOTE_WRITES))
                self.assert_boundary(plan, False)
                self.assertEqual(plan['summary']['executable_operations'], 0)

    def test_only_the_exact_digest_makes_the_same_plan_executable(self):
        entry = f.entry('CL-16')
        self.assert_boundary(plan_for(f.github(), [entry], ledger=f.ledger(f.published(entry))), True)

    def test_a_field_update_on_an_existing_issue_needs_the_digest_of_the_new_values(self):
        snapshot, _, state = f.in_sync()
        changed = f.entry('CL-16', prioridade='P0 Crítica')
        for name, ledger in {'none': None, 'previous values': f.ledger(f.published(f.entry('CL-16')))}.items():
            with self.subTest(name):
                plan = plan_for(snapshot, [changed], state, ledger)
                self.assertEqual([op['op'] for op in plan['operations']], ['set_field'])
                self.assert_boundary(plan, False)
        plan = plan_for(snapshot, [changed], state, f.ledger(f.published(changed)))
        self.assert_boundary(plan, True)

    def test_a_snapshot_replay_never_executes_even_with_the_confirmation(self):
        entry = f.entry('CL-16')
        plan = plan_for(f.github(read='snapshot'), [entry], ledger=f.ledger(f.published(entry)))
        self.assertTrue(plan['operations'])
        self.assertEqual(plan['summary']['executable_operations'], 0)
        self.assertTrue(all('github-live' in op['blocked_by'] for op in plan['operations']))


if __name__ == '__main__':
    unittest.main()
