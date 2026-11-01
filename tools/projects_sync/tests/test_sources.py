import json
import os
import pathlib
import re
import tempfile
import unittest

from projects_sync import LEDGER_SCHEMA
from projects_sync.markers import check_issue_sections, parse_issue_marker, parse_message
from projects_sync.sources import (COMMENTS_QUERY, ISSUES_QUERY, ITEMS_QUERY, PROJECT_QUERY, GitOracle, InputError,
                                   SourceError, dump_json, empty_state, fetch_github, ledger_entries, load_github_snapshot,
                                   load_ledger, load_publication_manifest, load_state, normalize_github,
                                   parse_yaml_subset, protocol_view, read_structured, redact, require_query, sha256_text)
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
        for fake in ('github_pat_' + 'b' * 30, 'gho_' + 'c' * 36, 'Bearer ' + 'd' * 20, 'AKIA' + 'E' * 16,
                     '-----BEGIN RSA ' + 'PRIVATE KEY-----', 'pass' + 'word=hunter2', 'sen' + 'ha: hunter2'):
            with self.subTest(fake=fake[:6]):
                self.assertNotIn(fake, redact('erro: ' + fake))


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

    def test_approval_needs_the_owner_the_same_hash_and_the_same_values(self):
        body = f.issue_body('CL-16')
        self.write('CL-16.md', body)
        digest = sha256_text(body)
        values = dict(f.DESIRED, title='[CL-16] X', status_cause=None)
        base = dict(values, file='CL-16.md', task='CL-16', sha256=digest)
        approval = dict(values, by='owner', sha256=digest)
        cases = {'approved': (dict(base, approval=approval), True, []),
                 'no approval': (dict(base), False, []),
                 'other approver': (dict(base, approval=dict(approval, by='Kiro Conductor')), False,
                                    ['the approval is not by the owner']),
                 'other hash': (dict(base, approval=dict(approval, sha256='f' * 64)), False,
                                ['the approval names another draft hash']),
                 'hash only': (dict(base, approval={'by': 'owner', 'sha256': digest}), False,
                               ['the approval does not cover the current %s' % name for name in
                                ('title', 'status', 'frente', 'prioridade', 'agente')]),
                 'status changed after approval': (dict(base, status='Precisa de você', approval=approval), False,
                                                   ['the approval does not cover the current status'])}
        for name, (raw, approved, problems) in cases.items():
            with self.subTest(name):
                entry = load_publication_manifest(self.manifest([raw]))[0]
                self.assertEqual((entry['approved'], entry['approval_problems']), (approved, problems))
                self.assertEqual(entry['actual_sha256'], digest)
                self.assertEqual(entry['draft']['marker'], {'org': f.ORG, 'repo': f.REPO, 'task': 'CL-16',
                                                            'increment': None})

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


class AlteredGh:
    """Wraps FakeGh and lets a test damage one response, as a malformed or truncated reply would."""

    def __init__(self, change, inner=None):
        self.inner = inner or f.FakeGh()
        self.change = change

    def __call__(self, args):
        status, out, err = self.inner(args)
        payload = json.loads(out)
        self.change(args[3].split('=', 1)[1], payload)
        return status, json.dumps(payload), err


def read(runner):
    return fetch_github(runner, f.ORG, f.REPO, 2, now='2026-10-25T12:00:00Z')


class F1ResponseShapeTests(unittest.TestCase):
    """F1: a missing, null, truncated or malformed part is incomplete, never empty."""

    def assertIncomplete(self, snapshot, source):
        self.assertFalse(snapshot['complete'][source], snapshot['errors'])
        self.assertIn(source, [error['source'] for error in snapshot['errors']])

    def test_a_connection_without_nodes_or_page_info_is_incomplete(self):
        for name, damage in {'empty map': lambda c: c.clear(), 'no pageInfo': lambda c: c.pop('pageInfo'),
                             'no nodes': lambda c: c.pop('nodes'), 'null node': lambda c: c['nodes'].append(None),
                             'no hasNextPage': lambda c: c['pageInfo'].pop('hasNextPage'),
                             'text flag': lambda c: c['pageInfo'].update(hasNextPage='false'),
                             'next page without cursor': lambda c: c['pageInfo'].update(hasNextPage=True, endCursor='')}.items():
            with self.subTest(name):
                def change(document, payload, damage=damage):
                    if document == ISSUES_QUERY:
                        damage(payload['data']['repository']['issues'])
                self.assertIncomplete(read(AlteredGh(change, f.FakeGh(issue_pages=[[f.issue_node(1)]]))), 'issues')

    def test_an_issue_without_its_comments_marks_the_comments_incomplete(self):
        def change(document, payload):
            if document == ISSUES_QUERY:
                payload['data']['repository']['issues']['nodes'][0].pop('comments')
        snapshot = read(AlteredGh(change, f.FakeGh(issue_pages=[[f.issue_node(1)]])))
        self.assertTrue(snapshot['complete']['issues'])
        self.assertIncomplete(snapshot, 'comments')

    def test_a_null_or_absent_comment_page_marks_the_comments_incomplete(self):
        def change(document, payload):
            if document == COMMENTS_QUERY:
                payload['data']['node'] = None
        snapshot = read(AlteredGh(change, f.FakeGh(issue_pages=[[f.issue_node(1, more_comments=True)]],
                                                   comment_pages={'I_1': [[f.comment_node('C2')]]})))
        self.assertIncomplete(snapshot, 'comments')

    def test_missing_or_malformed_workflows_never_prove_them_disabled(self):
        for name, damage in {'absent': lambda p: p.pop('workflows'), 'null': lambda p: p.update(workflows=None),
                             'no totalCount': lambda p: p['workflows'].pop('totalCount'),
                             'truncated': lambda p: p['workflows'].update(totalCount=2),
                             'count below the nodes': lambda p: p['workflows'].update(totalCount=0),
                             'negative count': lambda p: p['workflows'].update(totalCount=-1),
                             'fields count below the nodes': lambda p: p['fields'].update(totalCount=0),
                             'negative fields count': lambda p: p['fields'].update(totalCount=-1),
                             'text flag': lambda p: p['workflows']['nodes'][0].update(enabled='false'),
                             'no project': lambda p: p.clear()}.items():
            with self.subTest(name):
                def change(document, payload, damage=damage):
                    if document == PROJECT_QUERY:
                        damage(payload['data']['organization']['projectV2'])
                snapshot = read(AlteredGh(change))
                self.assertIncomplete(snapshot, 'project')

    def test_field_values_beyond_one_page_mark_the_items_incomplete(self):
        for name, damage in {'next page': lambda v: v['pageInfo'].update(hasNextPage=True, endCursor='v2'),
                             'more than read': lambda v: v.update(totalCount=4),
                             'fewer than read': lambda v: v.update(totalCount=2),
                             'zero': lambda v: v.update(totalCount=0),
                             'negative': lambda v: v.update(totalCount=-1),
                             'no totalCount': lambda v: v.pop('totalCount'),
                             'two values for one field': lambda v: v['nodes'].append(dict(v['nodes'][0]))}.items():
            with self.subTest(name):
                node = f.item_node(1)
                damage(node['fieldValues'])
                self.assertIncomplete(read(f.FakeGh(item_pages=[[node]])), 'items')

    def test_a_body_that_is_not_a_json_object_is_incomplete_without_an_exception(self):
        for body in ('[]', '"texto"', 'null', '{"data": []}', '{"data": null}', '', '{"data": {}} x',
                     '{"a": 1, "a": 2}', '{"data": NaN}'):
            with self.subTest(body=body):
                snapshot = read(lambda args, body=body: (0, body, ''))
                self.assertFalse(any(snapshot['complete'].values()))
                self.assertEqual({error['source'] for error in snapshot['errors']}, {'project', 'issues', 'comments', 'items'})

    def test_malformed_nodes_are_incomplete_without_an_exception(self):
        for name, node in {'number as text': dict(f.issue_node(1), number='1'), 'no id': dict(f.issue_node(1), id=None),
                           'author not a map': dict(f.issue_node(1), author='TomasAlric'),
                           'bad time': dict(f.issue_node(1), createdAt='ontem'), 'body null': dict(f.issue_node(1), body=None),
                           'lone surrogate': dict(f.issue_node(1), body='\ud800')}.items():
            with self.subTest(name):
                snapshot = read(f.FakeGh(issue_pages=[[node]]))
                self.assertIncomplete(snapshot, 'issues')
                self.assertEqual(snapshot['issues'], [])


class F5SnapshotTests(unittest.TestCase):
    """F5: snapshots keep only the protocol lines, masked, and the SHA-256 of the originals."""

    def test_the_snapshot_holds_no_free_text_and_keeps_the_original_hashes(self):
        fake = f.FAKE_TOKEN
        body = f.issue_body('CL-16', extra='\n' + fake)
        comment = dict(f.comment_node('C1'), body='Texto com %s e senha: hunter2' % fake)
        node = f.issue_node(1, [comment], body=body)
        node['title'] = 'Título ' + fake
        item = f.item_node(1)
        item['fieldValues']['nodes'][1]['text'] = fake
        snapshot = read(f.FakeGh(issue_pages=[[node]], item_pages=[[item]]))
        text = dump_json(snapshot)
        for value in (fake, 'hunter2', 'Título', 'Texto com', 'Texto.'):
            self.assertNotIn(value, text)
        issue = snapshot['issues'][0]
        self.assertEqual((issue['body_sha256'], issue['title_sha256'], issue['comments'][0]['body_sha256']),
                         (sha256_text(body), sha256_text(node['title']), sha256_text(comment['body'])))
        self.assertEqual(snapshot['items'][0]['fields']['Agente responsável'], {'non_canonical_sha256': sha256_text(fake)})
        self.assertEqual(parse_issue_marker(issue['body'], f.ORG, f.REPO)['kind'], 'canonical')
        self.assertEqual(check_issue_sections(issue['body']), [])
        self.assertEqual(normalize_github(snapshot), snapshot)

    def _agent_field(self, value):
        item = f.item_node(1)
        item['fieldValues']['nodes'][1]['text'] = value
        snapshot = read(f.FakeGh(issue_pages=[[f.issue_node(1, body=f.issue_body('CL-16'))]], item_pages=[[item]]))
        return snapshot['items'][0]['fields']['Agente responsável']

    def test_github_copilot_is_kept_verbatim_as_a_canonical_project_agent(self):
        self.assertEqual(self._agent_field('GitHub Copilot'), 'GitHub Copilot')

    def test_a_near_miss_github_copilot_agent_is_kept_only_as_a_hash(self):
        for wrong in ('Copilot', 'Github Copilot', 'GitHub copilot', 'GitHub Copilot ', 'Kiro Crew'):
            with self.subTest(wrong=wrong):
                self.assertEqual(self._agent_field(wrong), {'non_canonical_sha256': sha256_text(wrong)})

    def test_the_view_reads_like_the_original_for_every_protocol_rule(self):
        request = f.message('REVIEW_REQUEST', 'CL-16', f.SHAS['delivery'], solicitante='Kiro Conductor', revisor='Codex',
                            reviewed_sha=f.SHAS['delivery'], base_sha=f.SHAS['base'])
        marker = request.split('\n', 1)[0]
        comments = [request, request + '- resultado: PASS\n', 'Olá\n' + request, marker + '\nTexto\n- revisor: Codex\n',
                    marker + '\n## HANDOFF — REVIEW_REQUEST\nTexto\n- revisor: Codex\n',
                    marker + '\n## HANDOFF — REVIEW_REQUEST\n\n  \n- revisor: Codex\n- revisor: Codex\nfim\n- x: y',
                    request + 'cita <!-- factory-distroless:v1 no meio\n', '<!-- factory-distroless:v1 quebrado\n',
                    'texto <!-- factory-distroless:v1 no meio da primeira linha\n', '', 'Comentário comum.']
        for text in comments:
            with self.subTest(text=text[:40]):
                view, tainted = protocol_view(text, 'comment')
                self.assertFalse(tainted)
                self.assertEqual(parse_message(view), parse_message(text))
        bodies = [f.issue_body('CL-16'), f.issue_body('CL-16', extra='\n## Extra\n'), 'Texto\n' + f.issue_body('CL-16'),
                  f.issue_body('CL-16').replace('## 2.', '## 2 .'), '## 1. Identidade\nsem marcador',
                  f.issue_body('CL-16') + 'linha <!-- factory-distroless:v1 abaixo\n', '<!-- factory-distroless:v1 x\n']
        for text in bodies:
            with self.subTest(text=text[:40]):
                view, tainted = protocol_view(text, 'issue')
                self.assertFalse(tainted)
                self.assertEqual(parse_issue_marker(view, f.ORG, f.REPO), parse_issue_marker(text, f.ORG, f.REPO))
                self.assertEqual(check_issue_sections(view), check_issue_sections(text))

    def test_a_masked_protocol_line_taints_the_text(self):
        request = f.message('REVIEW_REQUEST', 'CL-16', f.SHAS['delivery'], solicitante='Kiro Conductor', revisor='Codex',
                            reviewed_sha=f.SHAS['delivery'], base_sha=f.SHAS['base'], referencia='token ' + 'x' * 20)
        view, tainted = protocol_view(request, 'comment')
        self.assertTrue(tainted)
        self.assertNotIn('x' * 20, view)
        view, tainted = protocol_view(f.issue_body('CL-16').replace('## 9. Evidências', '## 9. Evidências ' + f.FAKE_TOKEN),
                                      'issue')
        self.assertTrue(tainted)
        self.assertNotIn(f.FAKE_TOKEN, view)
        self.assertEqual(protocol_view(view, 'issue'), (view, True))

    def test_a_saved_view_edited_to_look_clean_stays_tainted(self):
        request = f.message('REVIEW_REQUEST', 'CL-16', f.SHAS['delivery'], solicitante='Kiro Conductor', revisor='Codex',
                            reviewed_sha=f.SHAS['delivery'], base_sha=f.SHAS['base'], referencia='token ' + 'x' * 20)
        snapshot = normalize_github(f.github(issues=[f.issue(1, 'CL-16', comments=[f.comment('C1', request)])]))
        snapshot['issues'][0]['comments'][0]['tainted'] = False
        self.assertTrue(normalize_github(snapshot)['issues'][0]['comments'][0]['tainted'])


class F7PageOverlapTests(unittest.TestCase):
    """F7: records are deduplicated by their node id across pages."""

    def test_a_comment_repeated_across_pages_is_read_once(self):
        comment = f.comment_node('C1')
        snapshot = read(f.FakeGh(issue_pages=[[f.issue_node(1, [comment], more_comments=True)]],
                                 comment_pages={'I_1': [[comment, f.comment_node('C2', 1)]]}))
        self.assertEqual([c['id'] for c in snapshot['issues'][0]['comments']], ['C1', 'C2'])
        self.assertTrue(snapshot['complete']['comments'])

    def test_a_node_repeated_with_another_content_is_incomplete(self):
        changed = dict(f.comment_node('C1'), body='Outro texto')
        snapshot = read(f.FakeGh(issue_pages=[[f.issue_node(1, [f.comment_node('C1')], more_comments=True)]],
                                 comment_pages={'I_1': [[changed]]}))
        self.assertFalse(snapshot['complete']['comments'])
        issue = f.issue_node(1)
        snapshot = read(f.FakeGh(issue_pages=[[issue], [dict(issue, body='Outro corpo')]]))
        self.assertFalse(snapshot['complete']['issues'])
        repeated = read(f.FakeGh(issue_pages=[[issue], [issue]], item_pages=[[f.item_node(1)], [f.item_node(1)]]))
        self.assertEqual(([i['number'] for i in repeated['issues']], [i['id'] for i in repeated['items']]), ([1], ['PVTI_1']))
        self.assertTrue(all(repeated['complete'].values()))


class R204LiveCommentIdentityTests(unittest.TestCase):
    """R2-04: the same comment id in two Issues leaves the comments incomplete, and neither comment is read."""

    def test_a_comment_id_shared_by_two_issues_is_dropped_and_marks_the_comments_incomplete(self):
        shared = f.comment_node('C_same')
        snapshot = read(f.FakeGh(issue_pages=[[f.issue_node(1, [shared, f.comment_node('C1')]),
                                               f.issue_node(2, [dict(shared, body='Outro texto')])]]))
        self.assertTrue(snapshot['complete']['issues'])
        self.assertFalse(snapshot['complete']['comments'])
        self.assertEqual([[c['id'] for c in issue['comments']] for issue in snapshot['issues']], [['C1'], []])
        self.assertEqual(normalize_github(snapshot), snapshot)


class F9StrictInputTests(TemporaryFiles):
    """F9: invalid text and wrong types are diagnostics with the file and, when known, the line."""

    def test_unicode_escapes_combine_pairs_and_refuse_lone_surrogates(self):
        self.assertEqual(parse_yaml_subset('titulo: "\\uD83D\\uDE00 e \\u00e7"'), {'titulo': '\U0001F600 e ç'})
        for text in ('a: "\\uD83D"', 'a: "\\uDE00"', 'a: "\\uD83D\\u0041"', 'a:\n  - "x"\n  - "\\uDBFF"'):
            with self.subTest(text=text):
                with self.assertRaisesRegex(InputError, r'^<text>:\d+: a \\u escape is a lone surrogate'):
                    parse_yaml_subset(text)

    def test_json_inputs_are_strict(self):
        cases = {'lone surrogate': '{"tarefas": [{"id": "IN-90", "titulo": "\\ud800"}]}',
                 'duplicate key': '{"tarefas": [], "tarefas": []}', 'constant': '{"tarefas": [], "x": NaN}',
                 'nesting': '[' * 100000 + ']' * 100000}
        for name, text in cases.items():
            with self.subTest(name):
                with self.assertRaisesRegex(InputError, r'^bad\.json'):
                    load_ledger(self.write('bad.json', text))
        (self.dir / 'latin.yaml').write_bytes('titulo: "ç"'.encode('latin-1'))
        with self.assertRaisesRegex(InputError, '^latin.yaml: not UTF-8$'):
            load_ledger(self.dir / 'latin.yaml')

    def test_ledger_type_errors_name_the_file_the_line_and_the_field(self):
        cases = {'tarefas:\n  - id: "CL-16"\n    sha_revisado:\n      x: "y"\n': r'^bad\.yaml:3: task CL-16: sha_revisado must be',
                 'tarefas:\n  - id: "CL-16"\n    codigo_status: "PRONTO"\n': r'^bad\.yaml:3: task CL-16: codigo_status must be one of',
                 'tarefas:\n  - id: "CL-16"\n    confirmacoes_owner:\n      - tarefa: "CL-16"\n        tipo: "aceite"\n'
                 '        data: "2026-10-25"\n        sha: "abc"\n': r'^bad\.yaml:7: task CL-16: confirmation 1: sha must be',
                 'tarefas:\n  - id: "CL-16"\n    confirmacoes_owner:\n      - tarefa: "CL-16"\n        tipo: "aceite"\n'
                 '        data: "2026-10-25"\n': r'^bad\.yaml:3: task CL-16: confirmation 1: aceite needs sha, or sha256 with artefato'}
        for text, pattern in cases.items():
            with self.subTest(pattern=pattern):
                with self.assertRaisesRegex(InputError, pattern):
                    load_ledger(self.write('bad.yaml', text))

    def test_pins_mark_the_files_whose_hash_the_operator_received(self):
        export = self.write('export.yaml', f.LEDGER_EXPORT)
        update = self.write('update.yaml', f.LEDGER_UPDATE)
        digests = [sha256_text(f.LEDGER_EXPORT), sha256_text(f.LEDGER_UPDATE)]
        ledger = load_ledger(export, [update], pins=[digests[0], 'e' * 64])
        self.assertEqual([source['pinned'] for source in ledger['sources']], [True, False])
        self.assertEqual(ledger['unused_pins'], ['e' * 64])
        self.assertEqual([s['pinned'] for s in load_ledger(export, [update], pins=digests)['sources']], [True, True])

    def test_a_snapshot_file_must_be_in_the_normalized_format_and_is_always_a_replay(self):
        """Decision 9.1: the earlier format, with original text, is refused; a saved snapshot never reads as live."""
        raw = f.github(issues=[f.issue(1, 'CL-16', body=f.issue_body('CL-16', extra='\nTexto ' + f.FAKE_TOKEN))])
        with self.assertRaisesRegex(InputError, r'^github\.json: not the normalized format written by --save-snapshot'):
            load_github_snapshot(self.write('github.json', dump_json(raw)))
        saved = normalize_github(raw)
        self.assertEqual(saved['read'], 'live')
        loaded = load_github_snapshot(self.write('github.json', dump_json(saved)))
        self.assertEqual(loaded['read'], 'snapshot')
        self.assertEqual(dict(loaded, read='live'), saved)
        self.assertNotIn(f.FAKE_TOKEN, dump_json(loaded))
        for name, edit in {'no issues': lambda s: s.pop('issues'), 'no comments': lambda s: s['issues'][0].pop('comments'),
                           'false completeness': lambda s: s.update(errors=[{'source': 'items', 'message': 'x'}]),
                           'reordered': lambda s: s['issues'].insert(0, dict(s['issues'][0], number=9, id='I_9')),
                           'number as text': lambda s: s['issues'][0].update(number='um')}.items():
            with self.subTest(name):
                edited = json.loads(dump_json(saved))
                edit(edited)
                with self.assertRaisesRegex(InputError, r'^github\.json: '):
                    load_github_snapshot(self.write('github.json', dump_json(edited)))


class R1DraftContainmentTests(TemporaryFiles):
    """R1: drafts are read only inside the manifest's directory, never through a link."""

    def setUp(self):
        super().setUp()
        self.drafts = self.dir / 'drafts'
        (self.drafts / 'sub').mkdir(parents=True)
        self.outside = self.write('private.md', 'conteúdo privado sintético')

    def manifest(self, name):
        path = self.drafts / 'manifest.json'
        path.write_text(dump_json({'schema': 'factory-distroless.pilot-manifest.v2', 'issues': [
            {'task': 'CL-16', 'file': name, 'sha256': '0' * 64}]}), encoding='utf-8')
        return path

    def test_paths_that_leave_the_drafts_directory_are_refused(self):
        (self.drafts / 'link.md').symlink_to(self.outside)
        (self.drafts / 'dir-link').symlink_to(self.dir)
        (self.drafts / 'sub' / 'CL-16.md').write_text(f.issue_body('CL-16'), encoding='utf-8')
        (self.drafts / 'alias').symlink_to(self.drafts / 'sub')
        for name in (str(self.outside), '../private.md', 'sub/../../private.md', './CL-16.md', 'sub//CL-16.md',
                     'link.md', 'dir-link/private.md', 'alias/CL-16.md', '', 'sub\\CL-16.md', 'bad\x00.md'):
            with self.subTest(name=name):
                with self.assertRaisesRegex(InputError, r'^manifest\.json: issue entry 1: '):
                    load_publication_manifest(self.manifest(name))

    def test_a_special_file_is_refused_and_a_contained_draft_is_read(self):
        os.mkfifo(self.drafts / 'fifo.md')
        with self.assertRaisesRegex(InputError, 'not a regular file'):
            load_publication_manifest(self.manifest('fifo.md'))
        (self.drafts / 'sub' / 'CL-16.md').write_text(f.issue_body('CL-16'), encoding='utf-8')
        entry = load_publication_manifest(self.manifest('sub/CL-16.md'))[0]
        self.assertEqual(entry['actual_sha256'], sha256_text(f.issue_body('CL-16')))
        self.assertIsNone(load_publication_manifest(self.manifest('absent.md'))[0]['actual_sha256'])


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
