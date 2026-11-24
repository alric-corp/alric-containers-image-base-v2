"""F1: the temporal order of the observations decides, never the order of the --coleta arguments."""
import contextlib
import datetime
import hashlib
import io
import itertools
import json
import os
import random
import tempfile
import unittest

from tools.wolfi_monitor import __main__ as cli
from tools.wolfi_monitor import observations, report
from tools.wolfi_monitor.tests import fixture, read_fixture

LIST_URL = 'https://github.com/user-attachments/files/34030887/wolfi-withdrawn-packages-20261111.txt'
PAGE_URL = 'https://github.com/orgs/wolfi-dev/discussions/categories/announcements'
NOTICE_URL = 'https://github.com/orgs/wolfi-dev/discussions/78775'
INDEX_URL = 'https://packages.wolfi.dev/os/x86_64/APKINDEX.tar.gz'
KEY_URL = 'https://packages.wolfi.dev/os/wolfi-signing.rsa.pub'
BRANCH_URL = 'https://api.github.com/repos/wolfi-dev/os/branches/main'
TREE_URL = 'https://api.github.com/repos/wolfi-dev/os/git/trees/t'
TEST_KEY_SHA = hashlib.sha256(read_fixture('chave-teste.rsa.pub')).hexdigest()
SOURCES = {  # label: (kind, url, meta, fixture)
    'lista': ('withdrawal_list', LIST_URL, {'discussions': [78775]}, 'lista-amostra.txt'),
    'aviso': ('discussion', NOTICE_URL, {'number': 78775}, 'discussao-78775-amostra.html'),
    'pagina': ('discussions_page', PAGE_URL, {}, 'discussoes-amostra.html'),
    'indice': ('apkindex', INDEX_URL, {'arch': 'x86_64'}, 'APKINDEX-amostra.tar.gz'),
    'chave': ('signing_key', KEY_URL, {}, 'chave-teste.rsa.pub'),
    'ramo': ('recipe_branch', BRANCH_URL, {}, 'ramo-amostra.json'),
    'arvore': ('recipe_tree', TREE_URL, {}, 'arvore-amostra.json'),
}


def instant(hour, minute=0, second=0):
    return datetime.datetime(2026, 11, 3, hour, minute, second, tzinfo=datetime.timezone.utc)


def iso(value):
    return value.isoformat(timespec='microseconds').replace('+00:00', 'Z')


def tree_without(*paths):
    tree = json.loads(read_fixture('arvore-amostra.json'))
    tree['tree'] = [e for e in tree['tree'] if e['path'] not in paths]
    return json.dumps(tree).encode()


class OrderCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = self.tmp.name
        self.manifest = self._manifest()

    def path(self, *parts):
        return os.path.join(self.root, *parts)

    def _manifest(self):
        lock = json.loads(read_fixture('lock-amostra.json'))
        lock['contents']['packages'] = [p for p in lock['contents']['packages'] if p['architecture'] == 'x86_64']
        data = json.dumps(lock).encode()
        with open(self.path('lock.json'), 'wb') as handle:
            handle.write(data)
        manifest = {'schema': 1, 'locks': [{'image': 'java21', 'variant': 'prod', 'build': {'commit': 'c1a845f7'},
                                            'path': 'lock.json', 'expected_sha256': hashlib.sha256(data).hexdigest()}]}
        with open(self.path('locks.json'), 'w', encoding='utf-8') as handle:
            json.dump(manifest, handle)
        return self.path('locks.json')

    def collection(self, name, start, end=None, only=None, failed=(), bodies=None, declared=()):
        """GET records written as the collector writes them, all in the window [start, end].

        ``failed`` maps labels to a failure outcome, ``bodies`` replaces fixture bodies and
        ``declared`` makes those labels declared copies (no observed instant).
        """
        directory = self.path(name)
        os.makedirs(os.path.join(directory, 'files'))
        end = end or start
        failed = dict(failed) if not isinstance(failed, dict) else failed
        records = []
        for label, (kind, url, meta, fixture_name) in SOURCES.items():
            if only is not None and label not in only:
                continue
            record = {'label': label, 'kind': kind, 'url': url, 'meta': dict(meta)}
            if label in failed:
                record.update(method='GET', outcome=failed[label], status=503, started_at=iso(start),
                              finished_at=iso(end))
                records.append(record)
                continue
            body = (bodies or {}).get(label, read_fixture(fixture_name))
            with open(os.path.join(directory, 'files', label), 'wb') as handle:
                handle.write(body)
            record.update(sha256=hashlib.sha256(body).hexdigest(), bytes=len(body), file=f'files/{label}')
            if label in declared:
                record.update(method='declared', outcome='declared', obtained_at_declared='2026-10-28T17:50:52Z',
                              registered_at=iso(start))
            else:
                record.update(method='GET', outcome='ok', status=200, started_at=iso(start), finished_at=iso(end))
            records.append(record)
        with open(os.path.join(directory, 'coleta.json'), 'w', encoding='utf-8') as handle:
            json.dump({'schema': 1, 'records': records}, handle)
        return directory

    def verify(self, collections, **kw):
        kw.setdefault('key_path', fixture('chave-teste.rsa.pub'))
        kw.setdefault('key_sha', TEST_KEY_SHA)
        out = tempfile.mkdtemp(dir=self.root)
        return report.verify(collections, self.manifest, out, clock=lambda: instant(5), **kw)

    def verdicts_in_every_order(self, collections, **kw):
        """Verdict and reasons for every permutation of the collections; they must all be equal."""
        seen = set()
        for order in itertools.permutations(collections):
            result = self.verify(list(order), **kw)
            seen.add((result['verdict']['overall'], tuple(result['withdrawal']['reasons']),
                      tuple(result['mapping'].get('reasons') or ())))
        self.assertEqual(len(seen), 1, seen)
        return result


class ListOrderTest(OrderCase):
    def test_success_then_failure_is_inconclusive_in_any_order(self):
        old = self.collection('antiga', instant(1))
        late = self.collection('falha', instant(2), only={'lista'}, failed={'lista': 'http_5xx'})
        result = self.verdicts_in_every_order([old, late])
        self.assertEqual(result['verdict']['overall'], 'INCONCLUSIVO')
        self.assertIn(f'lista não lida: {LIST_URL} (leitura mais recente: http_5xx)', result['withdrawal']['reasons'])
        self.assertEqual(result['list_failures'][0]['superseded'], False)

    def test_failure_then_success_is_superseded_in_any_order(self):
        early = self.collection('falha', instant(1), only={'lista'}, failed={'lista': 'http_5xx'})
        later = self.collection('depois', instant(2))
        result = self.verdicts_in_every_order([early, later])
        self.assertEqual(result['verdict']['overall'], 'SEM_ACHADO')
        failure = result['list_failures'][0]
        self.assertEqual((failure['outcome'], failure['superseded'], failure['superseded_by']),
                         ('http_5xx', True, 'lista'))

    def test_permutations_of_three_collections(self):
        first = self.collection('c1', instant(1))
        middle = self.collection('c2', instant(2), only={'lista'}, failed={'lista': 'http_429'})
        last = self.collection('c3', instant(3))
        self.assertEqual(self.verdicts_in_every_order([first, middle, last])['verdict']['overall'], 'SEM_ACHADO')
        last_failure = self.collection('c4', instant(4), only={'lista'}, failed={'lista': 'timeout'})
        result = self.verdicts_in_every_order([first, middle, last, last_failure])
        self.assertEqual(result['verdict']['overall'], 'INCONCLUSIVO')

    def test_overlapping_windows_are_inconclusive(self):
        read = self.collection('lida', instant(1), instant(1, 10))
        failure = self.collection('falha', instant(1, 5), instant(1, 6), only={'lista'}, failed={'lista': 'http_5xx'})
        result = self.verdicts_in_every_order([read, failure])
        self.assertEqual(result['verdict']['overall'], 'INCONCLUSIVO')
        self.assertIn(f'lista não lida: {LIST_URL} (ordem das leituras não demonstrada: '
                      f'janelas de leitura sobrepostas)', result['withdrawal']['reasons'])

    def test_touching_windows_are_not_an_order(self):
        read = self.collection('lida', instant(1), instant(2))
        later = self.collection('depois', instant(2), instant(3), only={'lista'}, failed={'lista': 'http_5xx'})
        self.assertEqual(self.verdicts_in_every_order([read, later])['verdict']['overall'], 'INCONCLUSIVO')

    def test_declared_copy_and_a_disagreeing_read(self):
        sealed = self.collection('selada', instant(1), only={'lista'}, declared={'lista'})
        changed = self.collection('hoje', instant(2), bodies={'lista': read_fixture('lista-amostra.txt') + b'x-1-r0.apk\n'})
        result = self.verdicts_in_every_order([sealed, changed])
        self.assertEqual(result['verdict']['withdrawal'], 'INCONCLUSIVO')
        self.assertTrue(any('cópia declarada entre leituras que divergem' in r for r in result['withdrawal']['reasons']))
        failure = self.collection('falha', instant(3), only={'lista'}, failed={'lista': 'http_5xx'})
        result = self.verdicts_in_every_order([sealed, failure])
        self.assertEqual(result['verdict']['withdrawal'], 'INCONCLUSIVO')

    def test_declared_copy_that_agrees_with_the_read_is_one_list(self):
        sealed = self.collection('selada', instant(1), only={'lista'}, declared={'lista'})
        today = self.collection('hoje', instant(2))
        result = self.verdicts_in_every_order([sealed, today])
        self.assertEqual(result['verdict']['overall'], 'SEM_ACHADO')
        self.assertEqual(len(result['lists']), 1)
        source = next(o for o in result['observations'] if o['kind'] == 'withdrawal_list')
        self.assertEqual(source['state'], 'read')
        self.assertEqual(sorted(o['role'] for o in source['observations']), ['current', 'same_content'])
        current = next(o for o in source['observations'] if o['role'] == 'current')
        self.assertIn('started_at', current)  # the observed read stands for the source, not the declared copy

    def test_only_the_current_content_makes_a_finding(self):
        # openjdk-21-jre-21.0.12.1-r2 is locked; v1 of the list announces it, v2 (later) does not
        announced = read_fixture('lista-amostra.txt') + b'openjdk-21-jre-21.0.12.1-r2.apk\n'
        v1 = self.collection('v1', instant(1), bodies={'lista': announced})
        v2 = self.collection('v2', instant(2))
        result = self.verdicts_in_every_order([v1, v2])
        self.assertEqual(result['verdict']['withdrawal'], 'INCONCLUSIVO')
        self.assertEqual(result['withdrawal']['hits'], [])
        self.assertEqual([r['apk_filename'] for r in result['withdrawal']['inconclusive']],
                         ['openjdk-21-jre-21.0.12.1-r2.apk'])
        self.assertTrue(any('não é a leitura atual' in r for r in result['withdrawal']['reasons']))
        v3 = self.collection('v3', instant(3), bodies={'lista': announced})
        result = self.verdicts_in_every_order([v1, v2, v3])
        self.assertEqual(result['verdict']['overall'], 'ACHADO')
        self.assertEqual(result['withdrawal']['affected_apks'], ['openjdk-21-jre-21.0.12.1-r2.apk'])


class PageAndNoticeOrderTest(OrderCase):
    def test_page_read_then_failed(self):
        old = self.collection('antiga', instant(1))
        late = self.collection('falha', instant(2), only={'pagina'}, failed={'pagina': 'http_5xx'})
        result = self.verdicts_in_every_order([old, late])
        self.assertIn('página de discussões não lida (leitura mais recente: http_5xx): avisos novos não detectados',
                      result['withdrawal']['reasons'])

    def test_page_failed_then_read(self):
        early = self.collection('falha', instant(1), only={'pagina'}, failed={'pagina': 'http_5xx'})
        later = self.collection('depois', instant(2))
        self.assertEqual(self.verdicts_in_every_order([early, later])['verdict']['overall'], 'SEM_ACHADO')

    def test_notice_read_then_failed_is_not_cleared_by_the_operator(self):
        old = self.collection('antiga', instant(1))
        late = self.collection('falha', instant(2), only={'aviso'}, failed={'aviso': 'http_404'})
        result = self.verdicts_in_every_order([old, late], acknowledged_notices=[78775])
        self.assertIn('aviso 78775 não lido (leitura mais recente: http_404)', result['withdrawal']['reasons'])
        self.assertEqual(result['acknowledged_notices'], [])

    def test_notice_reads_with_overlapping_windows(self):
        first = self.collection('a', instant(1), instant(1, 30))
        second = self.collection('b', instant(1, 10), instant(1, 20), only={'aviso'},
                                 bodies={'aviso': read_fixture('discussao-78775-amostra.html') + b'<!-- -->'})
        result = self.verdicts_in_every_order([first, second])
        self.assertIn('aviso 78775 não lido (ordem das leituras não demonstrada: janelas de leitura sobrepostas)',
                      result['withdrawal']['reasons'])


class SourceIdentityTest(OrderCase):
    def test_notices_without_meta_number_are_told_apart_by_their_url(self):
        # the development collection of the first delivery recorded notices with meta {'title'} only
        directory = self.collection('sem-numero', instant(1))
        with open(os.path.join(directory, 'coleta.json'), encoding='utf-8') as handle:
            document = json.load(handle)
        body = read_fixture('discussao-63043-amostra.html')
        with open(os.path.join(directory, 'files', 'aviso-2'), 'wb') as handle:
            handle.write(body)
        document['records'].append({'label': 'aviso-2', 'kind': 'discussion', 'method': 'GET', 'outcome': 'ok',
                                    'url': 'https://github.com/orgs/wolfi-dev/discussions/63043', 'meta': {},
                                    'started_at': iso(instant(1)), 'finished_at': iso(instant(1)),
                                    'sha256': hashlib.sha256(body).hexdigest(), 'file': 'files/aviso-2'})
        for record in document['records']:
            if record['kind'] == 'discussion':
                record['meta'] = {'title': 'x'}
        with open(os.path.join(directory, 'coleta.json'), 'w', encoding='utf-8') as handle:
            json.dump(document, handle)
        result = self.verify([directory])
        notices = sorted(o['source'] for o in result['observations'] if o['kind'] == 'discussion')
        self.assertEqual(notices, [63043, 78775])
        self.assertEqual(result['withdrawal']['reasons'], ['aviso 63043 sem lista anexada reconhecida'])

    def test_indexes_without_architecture_do_not_merge(self):
        directory = self.collection('sem-arch', instant(1))
        with open(os.path.join(directory, 'coleta.json'), encoding='utf-8') as handle:
            document = json.load(handle)
        record = next(r for r in document['records'] if r['kind'] == 'apkindex')
        record['meta'] = {}
        other = dict(record, label='indice-arm', url='https://packages.wolfi.dev/os/aarch64/APKINDEX.tar.gz')
        document['records'].append(other)
        with open(os.path.join(directory, 'coleta.json'), 'w', encoding='utf-8') as handle:
            json.dump(document, handle)
        result = self.verify([directory])
        self.assertEqual(sorted(result['mapping']['indexes']), sorted([INDEX_URL, other['url']]))
        self.assertEqual(result['mapping']['recipe_states'], {'index_unavailable': 4})


class IndexAndTreeOrderTest(OrderCase):
    def test_tree_change_follows_the_instants_not_the_arguments(self):
        # the review case: the later tree no longer has openjdk-21.yaml
        old = self.collection('antiga', instant(1))
        new = self.collection('nova', instant(3), bodies={'arvore': tree_without('openjdk-21.yaml')})
        result = self.verdicts_in_every_order([old, new])
        self.assertEqual(result['verdict']['mapping'], 'INCONCLUSIVO')
        row = next(r for r in result['mapping']['rows'] if r['name'] == 'openjdk-21-jre')
        self.assertEqual(row['recipe_state'], 'not_found')
        self.assertEqual(result['mapping']['tree']['label'], 'arvore')
        tree_source = next(o for o in result['observations'] if o['kind'] == 'recipe_tree')
        self.assertEqual([o['role'] for o in tree_source['observations']], ['current', 'earlier'])

    def test_tree_restored_later_is_clear_in_any_order(self):
        old = self.collection('antiga', instant(1), bodies={'arvore': tree_without('openjdk-21.yaml')})
        new = self.collection('nova', instant(3))
        self.assertEqual(self.verdicts_in_every_order([old, new])['verdict']['overall'], 'SEM_ACHADO')

    def test_tree_read_then_failed(self):
        old = self.collection('antiga', instant(1))
        late = self.collection('falha', instant(2), only={'arvore'}, failed={'arvore': 'http_404'})
        result = self.verdicts_in_every_order([old, late])
        self.assertIn('árvore de receitas não lida (leitura mais recente: http_404)', result['mapping']['reasons'])
        self.assertEqual(set(result['mapping']['recipe_states']), {'tree_unavailable'})

    def test_trees_with_overlapping_windows(self):
        first = self.collection('a', instant(1), instant(2))
        second = self.collection('b', instant(1, 30), instant(1, 40), only={'arvore'},
                                 bodies={'arvore': tree_without('tzdata.yaml')})
        result = self.verdicts_in_every_order([first, second])
        self.assertIn('árvore de receitas não lida (ordem das leituras não demonstrada: janelas de leitura '
                      'sobrepostas)', result['mapping']['reasons'])

    def test_declared_tree_and_a_disagreeing_read(self):
        declared = self.collection('declarada', instant(1), only={'arvore'}, declared={'arvore'})
        read = self.collection('lida', instant(2), bodies={'arvore': tree_without('tzdata.yaml')})
        result = self.verdicts_in_every_order([declared, read])
        self.assertTrue(any(r.startswith('árvore de receitas não lida (ordem das leituras não demonstrada: cópia '
                                         'declarada') for r in result['mapping']['reasons']))

    def test_index_read_then_failed(self):
        old = self.collection('antiga', instant(1))
        late = self.collection('falha', instant(2), only={'indice'}, failed={'indice': 'http_5xx'})
        result = self.verdicts_in_every_order([old, late])
        self.assertIn('APKINDEX x86_64 sem leitura verificada (leitura mais recente: http_5xx)',
                      result['mapping']['reasons'])
        self.assertEqual(result['mapping']['recipe_states'], {'index_unavailable': 4})

    def test_a_later_index_that_fails_verification_is_not_replaced_by_an_older_one(self):
        old = self.collection('antiga', instant(1))
        raw = read_fixture('APKINDEX-amostra.tar.gz')
        broken = raw[:-1] + bytes([raw[-1] ^ 0xFF])  # another content, which no longer verifies
        late = self.collection('nova', instant(2), only={'indice'}, bodies={'indice': broken})
        result = self.verdicts_in_every_order([old, late])
        info = result['mapping']['indexes']['x86_64']
        self.assertEqual((info['label'], info['verification']['verified']), ('indice', False))
        self.assertEqual([a['role'] for a in info['attempts']], ['current', 'earlier'])
        self.assertEqual(result['verdict']['mapping'], 'INCONCLUSIVO')

    def test_an_altered_earlier_body_is_refused_even_when_a_later_read_is_current(self):
        # F3: every read body is checked at load, not only the current one
        old = self.collection('antiga', instant(1))
        new = self.collection('nova', instant(2))
        for label in ('pagina', 'aviso', 'lista', 'arvore'):
            with self.subTest(label):
                body = os.path.join(old, 'files', label)
                with open(body, 'rb') as handle:
                    original = handle.read()
                with open(body, 'ab') as handle:
                    handle.write(b' ')
                with self.assertRaises(report.InputError):
                    self.verify([old, new])
                with open(body, 'wb') as handle:
                    handle.write(original)
        self.assertEqual(self.verify([old, new])['verdict']['overall'], 'SEM_ACHADO')

    def test_tree_source_roles_follow_the_branch_failure(self):
        # the failed GET of branches/main stands for the tree in its window (RUNBOOK §§4.2/6)
        old = self.collection('antiga', instant(1))
        late = self.collection('falha-ramo', instant(2), only={'ramo'}, failed={'ramo': 'http_5xx'})
        result = self.verify([late, old])
        source = next(o for o in result['observations'] if o['kind'] == 'recipe_tree')
        self.assertEqual((source['state'], source['current']), ('failed', 'ramo'))
        self.assertEqual([(o['label'], o['role']) for o in source['observations']],
                         [('ramo', 'current'), ('arvore', 'earlier')])

    def test_invalid_instants_are_refused(self):
        directory = self.collection('c', instant(1))
        with open(os.path.join(directory, 'coleta.json'), encoding='utf-8') as handle:
            document = json.load(handle)
        for bad in ({'started_at': '2026-11-03T01:00:00'}, {'started_at': '2026-11-03T01:00:00+01:00'},
                    {'finished_at': 'ontem'}, {'started_at': iso(instant(2)), 'finished_at': iso(instant(1))},
                    {'started_at': None}):
            with self.subTest(bad):
                edited = json.loads(json.dumps(document))
                edited['records'][0].update(bad)
                with open(os.path.join(directory, 'coleta.json'), 'w', encoding='utf-8') as handle:
                    json.dump(edited, handle)
                with self.assertRaises(report.InputError):
                    self.verify([directory])


class BranchFailureOrderTest(OrderCase):
    """#30/6972522706: a failed GET of branches/main after a valid tree must not leave the old tree current.

    The collector asks for the tree only after the branch read gives its commit, so a failed branch GET
    leaves no tree record in that collection. It is the failed read of the tree in that window.
    """
    BRANCH_FAILED = 'árvore de receitas não lida (leitura mais recente: {}, no GET do ramo main)'

    def branch_failure(self, name, start, end=None, outcome='http_5xx'):
        return self.collection(name, start, end, only={'ramo'}, failed={'ramo': outcome})

    def test_valid_tree_then_branch_failure_is_inconclusive_in_any_order(self):
        old = self.collection('antiga', instant(1))
        late = self.branch_failure('falha-ramo', instant(2))
        result = self.verdicts_in_every_order([old, late])
        self.assertEqual(result['verdict'], {'overall': 'INCONCLUSIVO', 'withdrawal': 'SEM_ACHADO',
                                             'mapping': 'INCONCLUSIVO'})
        self.assertEqual(result['mapping']['reasons'], [self.BRANCH_FAILED.format('http_5xx')])
        tree = result['mapping']['tree']
        self.assertEqual((tree['state'], tree['label'], tree['outcome']), ('failed', 'ramo', 'http_5xx'))
        self.assertEqual(result['mapping']['recipe_states'], {'tree_unavailable': 4})

    def test_every_failure_outcome_of_the_branch_counts(self):
        old = self.collection('antiga', instant(1))
        # every name fetch.classify gives, plus a non-200 status that raised nothing
        for outcome in ('http_404', 'http_429', 'http_5xx', 'http_403', 'http_204', 'dns', 'tls', 'timeout',
                        'connection', 'protocol', 'too_large', 'host_not_allowed', 'error'):
            with self.subTest(outcome):
                late = self.branch_failure(f'falha-{outcome}', instant(2), outcome=outcome)
                result = self.verdicts_in_every_order([old, late])
                self.assertEqual(result['mapping']['reasons'], [self.BRANCH_FAILED.format(outcome)])

    def test_branch_failure_then_complete_collection_recovers_in_any_order(self):
        early = self.branch_failure('falha-ramo', instant(1))
        later = self.collection('depois', instant(2))
        result = self.verdicts_in_every_order([early, later])
        self.assertEqual(result['verdict']['overall'], 'SEM_ACHADO')
        source = next(o for o in result['observations'] if o['kind'] == 'recipe_tree')
        self.assertEqual({o['label']: o['role'] for o in source['observations']},
                         {'arvore': 'current', 'ramo': 'superseded'})

    def test_failure_and_recovery_among_three_and_four_collections(self):
        old = self.collection('c1', instant(1))
        failure = self.branch_failure('c2', instant(2))
        recovery = self.collection('c3', instant(3))
        self.assertEqual(self.verdicts_in_every_order([old, failure, recovery])['verdict']['overall'], 'SEM_ACHADO')
        again = self.branch_failure('c4', instant(4), outcome='timeout')
        result = self.verdicts_in_every_order([old, failure, recovery, again])
        self.assertEqual(result['mapping']['reasons'], [self.BRANCH_FAILED.format('timeout')])

    def test_cli_exit_status_in_both_argument_orders(self):
        # the reproduction ran the real CLI: exit 0 in both orders on the base, 11 by the contract
        old = self.collection('antiga', instant(1))
        late = self.branch_failure('falha-ramo', instant(2))
        recovery = self.collection('recuperada', instant(3))
        for collections, expected in (([old], 0), ([old, late], 11), ([late, old], 11),
                                      ([old, late, recovery], 0), ([recovery, late, old], 0)):
            with self.subTest([os.path.basename(c) for c in collections]):
                argv = ['verificar', '--locks', self.manifest, '--saida', tempfile.mkdtemp(dir=self.root),
                        '--chave', fixture('chave-teste.rsa.pub'), '--chave-sha256', TEST_KEY_SHA]
                for directory in collections:
                    argv += ['--coleta', directory]
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(cli.main(argv), expected)

    def test_a_later_collection_that_did_not_ask_for_the_tree_changes_nothing(self):
        # without --arvore there is no branch record: no attempt, so no failure and no recovery
        lists_only = {'lista', 'aviso', 'pagina'}
        old = self.collection('antiga', instant(1))
        later = self.collection('so-listas', instant(3), only=lists_only)
        self.assertEqual(self.verdicts_in_every_order([old, later])['verdict']['overall'], 'SEM_ACHADO')
        failure = self.branch_failure('falha-ramo', instant(2))
        result = self.verdicts_in_every_order([old, failure, later])
        self.assertEqual(result['mapping']['reasons'], [self.BRANCH_FAILED.format('http_5xx')])

    def test_a_successful_branch_read_is_not_a_read_of_the_tree(self):
        old = self.collection('antiga', instant(1))
        branch_only = self.collection('so-ramo', instant(2), only={'ramo'})
        result = self.verdicts_in_every_order([old, branch_only])
        self.assertEqual(result['verdict']['overall'], 'SEM_ACHADO')
        source = next(o for o in result['observations'] if o['kind'] == 'recipe_tree')
        self.assertEqual([o['label'] for o in source['observations']], ['arvore'])

    def test_branch_failure_without_any_tree(self):
        result = self.verdicts_in_every_order([self.branch_failure('falha-ramo', instant(1))])
        self.assertIn(self.BRANCH_FAILED.format('http_5xx'), result['mapping']['reasons'])

    def test_branch_failure_overlapping_or_touching_the_tree_read_is_unordered(self):
        unordered = ('árvore de receitas não lida (ordem das leituras não demonstrada: janelas de leitura '
                     'sobrepostas)')
        for name, (start, end) in {'sobreposta': (instant(1, 30), instant(1, 40)),
                                   'encostada': (instant(2), instant(2, 10))}.items():
            with self.subTest(name):
                read = self.collection(f'lida-{name}', instant(1), instant(2))
                failure = self.branch_failure(f'falha-{name}', start, end)
                result = self.verdicts_in_every_order([read, failure])
                self.assertEqual(result['mapping']['reasons'], [unordered])

    def test_declared_tree_and_a_branch_failure(self):
        sealed = self.collection('selada', instant(1), declared=set(SOURCES))
        self.assertEqual(self.verify([sealed])['verdict']['overall'], 'SEM_ACHADO')
        failure = self.branch_failure('falha-ramo', instant(2))
        result = self.verdicts_in_every_order([sealed, failure])
        self.assertEqual(result['mapping']['reasons'], [
            'árvore de receitas não lida (ordem das leituras não demonstrada: cópia declarada entre leituras que '
            'divergem: o instante declarado não é observado)'])


class ResolveTest(unittest.TestCase):
    """The rule itself, on bare records."""

    def get(self, label, outcome, start, end, sha=None):
        record = {'label': label, 'method': 'GET', 'outcome': outcome, 'started_at': iso(start),
                  'finished_at': iso(end)}
        if sha:
            record['sha256'] = sha
        return ('base', 0, record)

    def declared(self, label, sha):
        return ('base', 0, {'label': label, 'method': 'declared', 'outcome': 'declared', 'sha256': sha,
                            'obtained_at_declared': '2026-10-28T17:50:52Z'})

    def test_cases(self):
        a = self.get('a', 'ok', instant(1), instant(1, 1), 'x')
        b = self.get('b', 'http_5xx', instant(2), instant(2, 1))
        c = self.get('c', 'ok', instant(3), instant(3, 1), 'y')
        d = self.get('d', 'ok', instant(2, 0, 30), instant(2, 2), 'z')
        cases = [
            ([a], 'read', 'a'),
            ([b], 'failed', 'b'),
            ([a, b], 'failed', 'b'),
            ([b, c], 'read', 'c'),
            ([a, b, c], 'read', 'c'),
            ([a, c], 'read', 'c'),
            ([b, d], 'unordered', None),
            ([a, self.get('a2', 'ok', instant(4), instant(4), 'x')], 'read', 'a2'),
            ([a, self.declared('s', 'x')], 'read', 'a'),
            ([a, self.declared('s', 'y')], 'unordered', None),
            ([b, self.declared('s', 'x')], 'unordered', None),
            ([self.declared('s', 'x'), self.declared('t', 'y')], 'unordered', None),
        ]
        for items, state, current in cases:
            for order in itertools.permutations(items):
                with self.subTest([i[2]['label'] for i in order]):
                    result = observations.resolve(list(order))
                    self.assertEqual(result['state'], state)
                    self.assertEqual(result['current'][2]['label'] if result['current'] else None, current)

    def test_roles(self):
        a = self.get('a', 'ok', instant(1), instant(1), 'x')
        b = self.get('b', 'http_5xx', instant(2), instant(2))
        c = self.get('c', 'ok', instant(3), instant(3), 'x')
        roles = {o['label']: o['role'] for o in observations.resolve([c, a, b])['observations']}
        self.assertEqual(roles, {'c': 'current', 'b': 'superseded', 'a': 'earlier'})
        roles = {o['label']: o['role'] for o in observations.resolve([a, b])['observations']}
        self.assertEqual(roles, {'b': 'current', 'a': 'earlier'})

    def test_shuffled_inputs(self):
        items = [self.get(f'r{n}', 'ok' if n % 3 else 'timeout', instant(1, n), instant(1, n, 30), 'x')
                 for n in range(12)]
        expected = observations.resolve(items)
        shuffler = random.Random(17)
        for _ in range(50):
            shuffled = items[:]
            shuffler.shuffle(shuffled)
            self.assertEqual(observations.resolve(shuffled), expected)

    def test_parse_instant(self):
        self.assertEqual(observations.parse_instant('2026-11-03T01:58:16.123456Z'), instant(1, 58, 16).replace(
            microsecond=123456))
        self.assertEqual(observations.parse_instant('2026-11-03T01:00:00+00:00'), instant(1))
        for bad in ('2026-11-03T01:00:00', '2026-11-03T01:00:00-03:00', 'x', '', None, 3):
            with self.subTest(bad):
                self.assertIsNone(observations.parse_instant(bad))


if __name__ == '__main__':
    unittest.main()
