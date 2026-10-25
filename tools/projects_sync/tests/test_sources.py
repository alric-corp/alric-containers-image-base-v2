import json
import pathlib
import re
import tempfile
import unittest

from projects_sync import LEDGER_SCHEMA
from projects_sync.sources import (GitOracle, InputError, SourceError, dump_json, empty_state, fetch_github,
                                   ledger_entries, load_ledger, load_publication_manifest, load_state,
                                   parse_yaml_subset, read_structured, redact, require_query, sha256_text)
from projects_sync.tests import fixtures as f

PACKAGE = pathlib.Path(__file__).resolve().parents[1]
EXAMPLE = PACKAGE / 'examples' / 'ledger-snapshot.v1.yaml'


class TemporaryFiles(unittest.TestCase):

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.dir = pathlib.Path(directory.name)

    def write(self, name, text):
        path = self.dir / name
        path.write_text(text, encoding='utf-8')
        return path


class YamlSubsetTests(unittest.TestCase):

    def test_synthetic_export_with_the_shape_of_the_v2_export(self):
        document = parse_yaml_subset(f.LEDGER_EXPORT)
        self.assertEqual(document['fonte'], "Work Ledger sintético (3 itens): uma linha com dois-pontos: e 'aspas simples'.")
        self.assertEqual(document['identificadores']['reservas'], {'IN-91': 'reservado; não reutilizar'})
        self.assertEqual([task['id'] for task in document['tarefas']], ['IN-90', 'CO-90-F', 'KI-90'])
        first = document['tarefas'][0]
        self.assertEqual(first['titulo'], 'Tarefa sintética com §13.4 e 1ª entrega')
        self.assertEqual(len(first['revisao']), 2)
        self.assertIsInstance(document['tarefas'][1]['revisao'], str)

    def test_partial_update_indented_like_the_conductor_sends_it(self):
        update = parse_yaml_subset(f.LEDGER_UPDATE)
        self.assertEqual([entry['id'] for entry in update], ['CO-90-F'])
        self.assertEqual(update[0]['sha_entrega'], f.SHAS['fix'])

    def test_example_file_shipped_with_the_package_parses(self):
        value, digest = read_structured(EXAMPLE)
        meta, tasks = ledger_entries(value, EXAMPLE.name)
        self.assertEqual(meta.get('schema'), LEDGER_SCHEMA)
        self.assertTrue(tasks)
        self.assertRegex(digest, '^[0-9a-f]{64}$')

    def test_escapes(self):
        self.assertEqual(parse_yaml_subset('a: "x\\"y\\\\z\\n\\u00e7"'), {'a': 'x"y\\z\nç'})

    def test_refused_constructs_fail_with_the_line(self):
        cases = {
            'tab': 'a:\n\t- "x"',
            'plain value': 'a: x',
            'single quotes': "a: 'x'",
            'flow list': 'a: ["x"]',
            'flow mapping': 'a: {b: "x"}',
            'anchor': 'a: &ref "x"',
            'alias': 'a: *ref',
            'tag': 'a: !!str "x"',
            'block scalar': 'a: |\n  texto',
            'two documents': 'a: "x"\n---\nb: "y"',
            'duplicate key': 'a: "x"\na: "y"',
            'bad indentation': 'a: "x"\n   b: "y"',
            'key without value': 'a:\nb: "y"',
            'unterminated string': 'a: "x',
            'unsupported escape': 'a: "\\q"',
            'text after the quote': 'a: "x" # comentário',
            'two spaces after dash': 'a:\n  -  "x"',
            'empty item': 'a:\n  -',
            'quoted key': '"a": "x"',
            'compact sequence': 'a:\n- "x"',
        }
        for name, text in cases.items():
            with self.subTest(name):
                with self.assertRaisesRegex(InputError, r'^<text>(:\d+)?: '):
                    parse_yaml_subset(text)

    def test_empty_document(self):
        with self.assertRaises(InputError):
            parse_yaml_subset('# só comentários\n\n')


class LedgerTests(TemporaryFiles):

    def test_update_replaces_the_whole_entry_and_records_provenance(self):
        export = self.write('export.yaml', f.LEDGER_EXPORT)
        update = self.write('update.yaml', f.LEDGER_UPDATE)
        ledger = load_ledger(export, [update])
        self.assertEqual(sorted(ledger['tasks']), ['CO-90-F', 'IN-90', 'KI-90'])
        replaced = ledger['tasks']['CO-90-F']
        self.assertTrue(replaced['status'].startswith('REVIEW_PENDING'))
        self.assertNotIn('escopo_da_nova_correcao', replaced)
        digests = [source['sha256'] for source in ledger['sources']]
        self.assertEqual(ledger['replaced'], {'CO-90-F': {'previous_sha256': digests[0], 'by_sha256': digests[1]}})
        self.assertEqual(ledger['provenance']['IN-90'], digests[0])
        self.assertEqual([source['kind'] for source in ledger['sources']], ['export', 'update'])
        self.assertEqual(sorted(ledger['meta']), ['fonte', 'identificadores', 'outros_itens_do_work_ledger',
                                                  'papeis_vigentes', 'regras'])

    def test_update_may_add_a_task(self):
        export = self.write('export.yaml', f.LEDGER_EXPORT)
        update = self.write('update.yaml', '  - id: "CL-90"\n    status: "BACKLOG"\n')
        ledger = load_ledger(export, [update])
        self.assertIn('CL-90', ledger['tasks'])
        self.assertNotIn('CL-90', ledger['replaced'])

    def test_json_is_accepted(self):
        export = self.write('export.json', json.dumps({'tarefas': [{'id': 'IN-90', 'status': 'BACKLOG'}]}))
        self.assertEqual(sorted(load_ledger(export)['tasks']), ['IN-90'])

    def test_entries_need_valid_unique_ids(self):
        for name, text in {'missing id': 'tarefas:\n  - titulo: "x"\n',
                           'invalid id': 'tarefas:\n  - id: "in-90"\n',
                           'duplicate id': 'tarefas:\n  - id: "IN-90"\n  - id: "IN-90"\n',
                           'no tarefas': 'fonte: "x"\n'}.items():
            with self.subTest(name):
                with self.assertRaises(InputError):
                    load_ledger(self.write('bad.yaml', text))

    def test_schema_field_is_optional_but_checked(self):
        good = self.write('good.yaml', 'schema: "%s"\ntarefas:\n  - id: "IN-90"\n' % LEDGER_SCHEMA)
        self.assertIn('IN-90', load_ledger(good)['tasks'])
        with self.assertRaises(InputError):
            load_ledger(self.write('bad.yaml', 'schema: "other"\ntarefas:\n  - id: "IN-90"\n'))


class GithubReadTests(unittest.TestCase):

    def test_every_page_of_issues_comments_and_items_is_read(self):
        gh = f.FakeGh(
            issue_pages=[[f.issue_node(1)], [f.issue_node(2, [f.comment_node('C1')], more_comments=True)],
                         [f.issue_node(3)]],
            comment_pages={'I_2': [[f.comment_node('C2', 1)], [f.comment_node('C3', 2)]]},
            item_pages=[[f.item_node(1)], [f.item_node(2, archived=True)]])
        snapshot = fetch_github(gh, 'alric-corp', 'alric-containers-image-base-v2', 2, now='2026-10-25T12:00:00Z')
        self.assertEqual(snapshot['complete'], {'project': True, 'issues': True, 'comments': True, 'items': True})
        self.assertEqual([issue['number'] for issue in snapshot['issues']], [1, 2, 3])
        self.assertEqual([c['id'] for c in snapshot['issues'][1]['comments']], ['C1', 'C2', 'C3'])
        self.assertEqual([(i['id'], i['archived']) for i in snapshot['items']], [('PVTI_1', False), ('PVTI_2', True)])
        self.assertEqual(snapshot['items'][0]['fields'], {'Status': 'Backlog', 'Agente responsável': 'Codex'})
        self.assertEqual(snapshot['project']['workflows'], [{'number': 1, 'name': 'Item closed', 'enabled': False}])

    def test_a_failed_page_marks_only_that_source_incomplete(self):
        gh = f.FakeGh(issue_pages=[[f.issue_node(1)]], item_pages=[[f.item_node(1)], [f.item_node(2)]],
                      fail_on=('items', 1))
        snapshot = fetch_github(gh, 'alric-corp', 'alric-containers-image-base-v2', 2)
        self.assertEqual(snapshot['complete'], {'project': True, 'issues': True, 'comments': True, 'items': False})
        self.assertEqual([item['id'] for item in snapshot['items']], ['PVTI_1'])
        self.assertEqual([error['source'] for error in snapshot['errors']], ['items'])

    def test_a_failed_issue_listing_leaves_comments_incomplete_too(self):
        gh = f.FakeGh(issue_pages=[[f.issue_node(1)], [f.issue_node(2)]], fail_on=('issues', 1))
        snapshot = fetch_github(gh, 'alric-corp', 'alric-containers-image-base-v2', 2)
        self.assertFalse(snapshot['complete']['issues'])
        self.assertFalse(snapshot['complete']['comments'])

    def test_a_cursor_that_does_not_advance_stops_the_read(self):
        gh = f.FakeGh(issue_pages=[[f.issue_node(1)], [f.issue_node(2)]], stuck_cursor=True)
        snapshot = fetch_github(gh, 'alric-corp', 'alric-containers-image-base-v2', 2)
        self.assertFalse(snapshot['complete']['issues'])
        self.assertIn('the pagination cursor did not advance', snapshot['errors'][0]['message'])

    def test_only_query_documents_reach_the_runner(self):
        gh = f.FakeGh(issue_pages=[[f.issue_node(1, more_comments=True)]], comment_pages={'I_1': [[f.comment_node('C2')]]})
        fetch_github(gh, 'alric-corp', 'alric-containers-image-base-v2', 2)
        self.assertEqual(len(gh.calls), 4)
        for call in gh.calls:
            self.assertEqual(call[:3], ['api', 'graphql', '-f'])
            self.assertTrue(call[3].startswith('query=query('))
            self.assertTrue(all(flag in ('-f', '-F') for flag in call[4::2]))
        for document in ('mutation { addComment(input: {}) { clientMutationId } }',
                         'query { a } mutation { b }', 'subscription { c }', '{ viewer { login } }'):
            with self.subTest(document=document):
                with self.assertRaises(SourceError):
                    require_query(document)

    def test_credentials_in_errors_are_redacted(self):
        gh = f.FakeGh(fail_on=('project', 0))
        snapshot = fetch_github(gh, 'alric-corp', 'alric-containers-image-base-v2', 2)
        text = dump_json(snapshot)
        self.assertNotIn(f.FAKE_TOKEN, text)
        self.assertNotIn(f.FAKE_BEARER, text)
        self.assertIn('[REDACTED]', text)
        for secret in ('github_pat_' + 'b' * 30, 'gho_' + 'c' * 36, 'Bearer ' + 'd' * 20, 'AKIA' + 'E' * 16):
            with self.subTest(secret=secret[:6]):
                self.assertNotIn(secret, redact('erro: ' + secret))


class GitOracleTests(unittest.TestCase):

    def test_only_read_only_commands_and_no_optional_locks(self):
        runner = f.fake_git_runner({f.SHAS['base']})
        git = GitOracle('/repo', runner=runner)
        self.assertTrue(git.commit_exists(f.SHAS['base']))
        self.assertFalse(git.commit_exists(f.SHAS['fix']))
        self.assertFalse(git.commit_exists('not-a-sha'))
        self.assertEqual(git.resolve(f.SHAS['base'][:7]), f.SHAS['base'])
        self.assertFalse(git.is_ancestor(f.SHAS['base'], 'develop'))
        git.commit_exists(f.SHAS['base'])
        self.assertEqual(len(runner.calls), 4)
        for call in runner.calls:
            self.assertEqual(call[:3], ['--no-optional-locks', '-C', '/repo'])
            self.assertIn(call[3], GitOracle.COMMANDS)

    def test_unsafe_revisions_are_refused(self):
        git = GitOracle('/repo', runner=f.fake_git_runner(set()))
        for revision in ('--output=/tmp/x', '-n', '../x', 'a..b', 'a b', ''):
            with self.subTest(revision=revision):
                with self.assertRaises(SourceError):
                    git.resolve(revision)


class ManifestAndStateTests(TemporaryFiles):

    def manifest(self, entries):
        return self.write('manifest.json', dump_json({'schema': 'factory-distroless.pilot-manifest.v2', 'issues': entries}))

    def test_approval_needs_the_owner_and_the_same_hash(self):
        body = f.issue_body('CL-16')
        self.write('CL-16.md', body)
        digest = sha256_text(body)
        base = {'file': 'CL-16.md', 'task': 'CL-16', 'title': '[CL-16] X', 'sha256': digest}
        cases = {'approved': (dict(base, approval={'by': 'owner', 'sha256': digest}), True),
                 'no approval': (dict(base), False),
                 'other approver': (dict(base, approval={'by': 'Kiro Conductor', 'sha256': digest}), False),
                 'other hash': (dict(base, approval={'by': 'owner', 'sha256': 'f' * 64}), False)}
        for name, (raw, approved) in cases.items():
            with self.subTest(name):
                entry = load_publication_manifest(self.manifest([raw]))[0]
                self.assertIs(entry['approved'], approved)
                self.assertEqual(entry['actual_sha256'], digest)

    def test_changed_or_missing_draft_is_detected(self):
        self.write('CL-16.md', 'outro corpo')
        entry = load_publication_manifest(self.manifest([{'file': 'CL-16.md', 'task': 'CL-16', 'sha256': 'f' * 64}]))[0]
        self.assertNotEqual(entry['actual_sha256'], entry['declared_sha256'])
        missing = load_publication_manifest(self.manifest([{'file': 'nada.md', 'task': 'CL-16', 'sha256': 'f' * 64}]))[0]
        self.assertIsNone(missing['actual_sha256'])

    def test_manifest_schema_and_entries(self):
        with self.assertRaises(InputError):
            load_publication_manifest(self.write('m.json', dump_json({'schema': 'other', 'issues': []})))
        with self.assertRaises(InputError):
            load_publication_manifest(self.manifest([{'task': 'CL-16'}]))

    def test_state_schema(self):
        self.assertEqual(load_state(None), empty_state())
        state = load_state(self.write('state.json', dump_json(f.state(processed=['C1']))))
        self.assertEqual(state['processed_comments'], ['C1'])
        for value in ({'schema': 'other'}, dict(empty_state(), mappings=[])):
            with self.subTest(value=value):
                with self.assertRaises(InputError):
                    load_state(self.write('bad.json', dump_json(value)))
        with self.assertRaisesRegex(InputError, r'^broken\.json:1: '):
            load_state(self.write('broken.json', '{'))


class StaticSafetyTests(unittest.TestCase):
    """The package must not contain any path that writes to GitHub or reads credentials."""

    MODULES = sorted(PACKAGE.glob('*.py'))
    WRITE_TOKENS = ('createIssue', 'updateIssue', 'closeIssue', 'reopenIssue', 'deleteIssue', 'transferIssue',
                    'addComment', 'updateIssueComment', 'deleteIssueComment', 'addProjectV2', 'updateProjectV2',
                    'deleteProjectV2', 'archiveProjectV2', 'clearProjectV2', 'issue create', 'issue edit',
                    'issue close', 'issue comment', 'issue delete', 'item-add', 'item-edit', 'item-delete',
                    'item-archive', "'--method'", "'-X'", "'POST'", "'PATCH'", "'PUT'", "'DELETE'", "'push'",
                    "'commit'", "'merge'", "'tag'", "'checkout'", "'reset'", "'fetch'")

    def test_the_package_modules_are_the_expected_ones(self):
        self.assertEqual([path.name for path in self.MODULES],
                         ['__init__.py', '__main__.py', 'markers.py', 'planner.py', 'sources.py'])

    def test_no_write_mutation_or_gh_write_subcommand_in_the_package(self):
        for path in self.MODULES:
            text = path.read_text(encoding='utf-8')
            for token in self.WRITE_TOKENS:
                with self.subTest(module=path.name, token=token):
                    self.assertNotIn(token, text)

    def test_every_graphql_document_is_a_query(self):
        text = (PACKAGE / 'sources.py').read_text(encoding='utf-8')
        documents = re.findall(r"^[A-Z_]+_QUERY = '''(.*?)'''", text, re.S | re.M)
        self.assertEqual(len(documents), 4)
        for document in documents:
            self.assertTrue(document.startswith('query('))

    def test_no_credential_or_environment_is_read(self):
        for path in self.MODULES:
            text = path.read_text(encoding='utf-8')
            for token in ('GH_TOKEN', 'GITHUB_TOKEN', 'environ', 'getenv', '--show-token', 'auth token'):
                with self.subTest(module=path.name, token=token):
                    self.assertNotIn(token, text)

    def test_subprocess_runs_only_gh_and_git(self):
        for path in self.MODULES:
            text = path.read_text(encoding='utf-8')
            calls = re.findall(r'subprocess\.run\(\[(.*?)\]', text)
            self.assertTrue(set(calls) <= {"'gh'", "'git'"}, (path.name, calls))


if __name__ == '__main__':
    unittest.main()
