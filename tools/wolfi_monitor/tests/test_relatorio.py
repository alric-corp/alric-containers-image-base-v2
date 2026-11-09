"""End to end, offline: collections on disk + lock manifest -> report, verdict and exit status."""
import contextlib
import datetime
import email.message
import hashlib
import io
import json
import os
import tempfile
import unittest
import urllib.error
import zipfile

from tools.wolfi_monitor import __main__ as cli
from tools.wolfi_monitor import fetch, locks, report
from tools.wolfi_monitor.tests import fixture, read_fixture

LIST_URL = 'https://github.com/user-attachments/files/34030887/wolfi-withdrawn-packages-20261111.txt'
INDEX_URL = 'https://packages.wolfi.dev/os/x86_64/APKINDEX.tar.gz'
TEST_KEY_SHA = hashlib.sha256(read_fixture('chave-teste.rsa.pub')).hexdigest()


def at(minute):
    return lambda: datetime.datetime(2026, 11, 3, 2, minute, tzinfo=datetime.timezone.utc)


class Failing:
    def __init__(self, exc):
        self.exc = exc

    def factory(self, redirects):
        return self

    def open(self, request, timeout=None):
        raise self.exc


def http_error(code):
    return urllib.error.HTTPError(INDEX_URL, code, 'x', email.message.Message(), None)


class Serving:
    """An opener that answers every GET with 200 and the same body."""

    def __init__(self, body):
        self.body = body

    def factory(self, redirects):
        return self

    def open(self, request, timeout=None):
        return Response(request.full_url, self.body)


class Response(io.BytesIO):
    def __init__(self, url, body):
        super().__init__(body)
        self.url, self.status, self.headers = url, 200, email.message.Message()

    def geturl(self):
        return self.url


class Case(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = self.tmp.name

    def path(self, *parts):
        return os.path.join(self.root, *parts)

    def collection(self, name='coleta', skip=(), extra=None, failing=None, tree=None, list_body=None):
        """A collection made of the fixtures, registered as declared copies."""
        directory = self.path(name)
        collector = fetch.Collector(directory, clock=at(0),
                                    opener_factory=Failing(failing[1]).factory if failing else None)
        sources = {
            'lista': ('withdrawal_list', 'lista-amostra.txt', LIST_URL, {'discussions': [78775]}),
            'discussao': ('discussion', 'discussao-78775-amostra.html',
                          'https://github.com/orgs/wolfi-dev/discussions/78775', {'number': 78775}),
            'indice': ('apkindex', 'APKINDEX-amostra.tar.gz', INDEX_URL, {'arch': 'x86_64'}),
            'chave': ('signing_key', 'chave-teste.rsa.pub', 'https://packages.wolfi.dev/os/wolfi-signing.rsa.pub', {}),
            'ramo': ('recipe_branch', 'ramo-amostra.json', 'https://api.github.com/repos/wolfi-dev/os/branches/main', {}),
            'arvore': ('recipe_tree', 'arvore-amostra.json', 'https://api.github.com/repos/wolfi-dev/os/git/trees/t', {}),
        }
        for label, (kind, name_, url, meta) in sources.items():
            if label in skip:
                continue
            source = fixture(name_)
            if label == 'arvore' and tree is not None:
                source = self.write(f'{name}-arvore.json', json.dumps(tree).encode())
            if label == 'lista' and list_body is not None:
                source = self.write(f'{name}-lista.txt', list_body)
            with open(source, 'rb') as handle:
                digest = hashlib.sha256(handle.read()).hexdigest()
            collector.add_declared(label, kind, source, url, '2026-11-03T01:58:00Z', digest, meta)
        if failing:
            collector.get(failing[0][0], failing[0][1], failing[0][2])
        for label, kind, source, url, meta in extra or ():
            with open(source, 'rb') as handle:
                digest = hashlib.sha256(handle.read()).hexdigest()
            collector.add_declared(label, kind, source, url, '2026-11-03T01:58:00Z', digest, meta)
        collector.save()
        return directory

    def write(self, name, data):
        target = self.path(name)
        with open(target, 'wb') as handle:
            handle.write(data)
        return target

    def lock_manifest(self, arches=('x86_64',), edit=None, name='locks.json', extra_entries=()):
        lock = json.loads(read_fixture('lock-amostra.json'))
        lock['contents']['packages'] = [p for p in lock['contents']['packages'] if p['architecture'] in arches]
        if edit:
            edit(lock)
        data = json.dumps(lock).encode()
        self.write('lock.json', data)
        manifest = {'schema': 1, 'locks': [
            {'image': 'java21', 'variant': 'prod', 'build': {'artifact_id': 1, 'commit': 'c1a845f7'},
             'path': 'lock.json', 'expected_sha256': hashlib.sha256(data).hexdigest()}, *extra_entries]}
        return self.write(name, json.dumps(manifest).encode())

    def verify(self, collections, manifest, minute=1, **kw):
        kw.setdefault('key_path', fixture('chave-teste.rsa.pub'))
        kw.setdefault('key_sha', TEST_KEY_SHA)
        return report.verify(collections, manifest, self.path(f'saida-{minute}'), clock=at(minute), **kw)

    def run_cli(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = cli.main(list(argv))
        return code, out.getvalue()


class VerdictTest(Case):
    def test_clear(self):
        result = self.verify([self.collection()], self.lock_manifest())
        self.assertEqual(result['verdict'], {'overall': 'SEM_ACHADO', 'withdrawal': 'SEM_ACHADO',
                                             'mapping': 'SEM_ACHADO'})
        self.assertEqual(result['withdrawal']['totals'], {'entries': 5, 'local': 1, 'miss': 4})
        mapping = result['mapping']
        self.assertTrue(mapping['indexes']['x86_64']['verification']['verified'])
        self.assertEqual(mapping['recipe_states'], {'direct': 2, 'subpackage': 2})
        self.assertIn(['openjdk-21-jre', 'openjdk-21.yaml'], [list(x) for x in mapping['naive_404_without_alarm']])
        self.assertEqual(result['source_window']['declared'], ['2026-11-03T01:58:00Z'])
        self.assertEqual(result['binding']['factory_environments'].split(':')[0], 'nenhum')

    def test_announced_withdrawal_reaching_a_lock_is_a_finding(self):
        def edit(lock):
            for p in lock['contents']['packages']:
                if p['name'] == 'openjdk-21-jre':
                    p['version'] = '21.0.10-r7'
        result = self.verify([self.collection()], self.lock_manifest(edit=edit))
        self.assertEqual(result['verdict']['overall'], 'ACHADO')
        self.assertEqual(result['withdrawal']['affected_apks'], ['openjdk-21-jre-21.0.10-r7.apk'])
        hit = result['withdrawal']['hits'][0]
        self.assertEqual((hit['image'], hit['variant'], hit['architecture'], hit['build_commit']),
                         ('java21', 'prod', 'x86_64', 'c1a845f7'))

    def test_architecture_without_index_is_inconclusive(self):
        result = self.verify([self.collection()], self.lock_manifest(arches=('x86_64', 'aarch64')))
        self.assertEqual(result['verdict'], {'overall': 'INCONCLUSIVO', 'withdrawal': 'SEM_ACHADO',
                                             'mapping': 'INCONCLUSIVO'})
        self.assertEqual(result['mapping']['recipe_states']['index_unavailable'], 4)

    def test_transient_failure_of_a_list_is_never_no_risk(self):
        failing = (('lista-2', 'withdrawal_list', 'https://github.com/user-attachments/files/9/x.txt'), http_error(503))
        result = self.verify([self.collection(failing=failing)], self.lock_manifest())
        self.assertEqual(result['verdict']['withdrawal'], 'INCONCLUSIVO')
        self.assertEqual(result['list_failures'][0]['outcome'], 'http_5xx')

    def test_failure_superseded_by_a_later_read_of_the_same_source(self):
        # the failure (GET at 02:00) and a later observed read (GET at 02:05) of the same list
        failing = (('lista-0', 'withdrawal_list', LIST_URL), http_error(503))
        first = self.collection(name='falhou', skip=('lista', 'indice'), failing=failing)
        later = fetch.Collector(self.path('depois'), clock=at(5), opener_factory=Serving(read_fixture('lista-amostra.txt')).factory)
        later.get('lista', 'withdrawal_list', LIST_URL, meta={'discussions': [78775]})
        later.save()
        result = self.verify([first, self.collection(name='resto', skip=('lista',)), self.path('depois')],
                             self.lock_manifest())
        self.assertEqual(result['verdict']['overall'], 'SEM_ACHADO')
        self.assertEqual(result['list_failures'], [{'label': 'lista-0', 'url': LIST_URL, 'outcome': 'http_5xx',
                                                    'collection': 0, 'superseded': True, 'superseded_by': 'lista'}])

    def test_failure_with_only_a_declared_copy_is_not_superseded(self):
        failing = (('lista-0', 'withdrawal_list', LIST_URL), http_error(503))
        first = self.collection(name='falhou', skip=('lista', 'indice'), failing=failing)
        result = self.verify([first, self.collection(name='depois')], self.lock_manifest())
        self.assertEqual(result['verdict']['withdrawal'], 'INCONCLUSIVO')
        self.assertFalse(result['list_failures'][0]['superseded'])

    def test_index_of_the_wrong_architecture_is_not_used(self):
        extra = [('indice-arm', 'apkindex', fixture('APKINDEX-amostra.tar.gz'),
                  'https://packages.wolfi.dev/os/aarch64/APKINDEX.tar.gz', {'arch': 'aarch64'})]
        result = self.verify([self.collection(extra=extra)], self.lock_manifest(arches=('x86_64', 'aarch64')))
        arm = result['mapping']['indexes']['aarch64']
        self.assertEqual(arm['attempts'][0]['records_of_other_architecture'], 9)
        self.assertEqual(arm['attempts'][0]['verification']['binding'], 'falhou')
        self.assertEqual(result['mapping']['recipe_states']['index_unavailable'], 4)
        self.assertTrue(result['mapping']['indexes']['x86_64']['verification']['verified'])

    def test_newest_verified_index_is_used(self):
        older, newer = self.collection(name='antiga'), self.collection(name='nova')
        result = self.verify([older, newer], self.lock_manifest())
        attempts = result['mapping']['indexes']['x86_64']['attempts']
        self.assertEqual(len(attempts), 2)
        self.assertIn('verification', attempts[0])
        self.assertNotIn('verification', attempts[1])

    def test_recipe_tree_404_is_inconclusive_not_a_finding(self):
        failing = (('arvore-2', 'recipe_tree', 'https://api.github.com/repos/wolfi-dev/os/git/trees/t'), http_error(404))
        result = self.verify([self.collection(skip=('arvore',), failing=failing)], self.lock_manifest())
        self.assertEqual(result['verdict'], {'overall': 'INCONCLUSIVO', 'withdrawal': 'SEM_ACHADO',
                                             'mapping': 'INCONCLUSIVO'})
        self.assertEqual(result['mapping']['tree']['outcome'], 'http_404')
        self.assertEqual(set(result['mapping']['recipe_states']), {'tree_unavailable'})

    def test_index_signed_by_another_key_is_not_used(self):
        result = self.verify([self.collection()], self.lock_manifest(), key_path=None, key_sha=None)
        mapping = result['mapping']
        self.assertEqual(mapping['trust_anchor']['source'], 'keyring dos locks (chave usada nos builds)')
        self.assertFalse(mapping['indexes']['x86_64']['verification']['verified'])
        self.assertEqual(result['verdict']['mapping'], 'INCONCLUSIVO')
        self.assertIn('a chave publicada hoje difere da chave fixada', mapping['reasons'])

    def test_notice_without_list_and_operator_acknowledgment(self):
        extra = [('discussao-78713', 'discussion', fixture('discussoes-amostra.html'),
                  'https://github.com/orgs/wolfi-dev/discussions/78713', {'number': 78713})]
        directory = self.collection(extra=extra)
        result = self.verify([directory], self.lock_manifest())
        self.assertIn('aviso 78713 sem lista anexada reconhecida', result['withdrawal']['reasons'])
        result = self.verify([directory], self.lock_manifest(), minute=2, acknowledged_notices=[78713])
        self.assertEqual(result['verdict']['overall'], 'SEM_ACHADO')
        self.assertEqual(result['acknowledged_notices'][0]['discussion'], 78713)

    def test_entry_without_version_in_the_list(self):
        directory = self.collection(list_body=b'tzdata.apk\n')
        result = self.verify([directory], self.lock_manifest())
        self.assertEqual(result['verdict']['withdrawal'], 'INCONCLUSIVO')
        self.assertEqual([r['apk_filename'] for r in result['withdrawal']['inconclusive']], ['tzdata-2026e-r0.apk'])

    def test_empty_and_partial_lists(self):
        cases = ((b'', 'lista sem nenhuma entrada'), (b'tzdata 2026e\n', 'lista parcialmente interpretada'))
        for number, (body, reason) in enumerate(cases):
            with self.subTest(reason):
                result = self.verify([self.collection(name=f'c{number}', list_body=body)], self.lock_manifest(),
                                     minute=number + 1)
                self.assertEqual(result['verdict']['withdrawal'], 'INCONCLUSIVO')
                self.assertTrue(any(r.startswith(reason) for r in result['withdrawal']['reasons']))

    def test_same_url_read_twice_with_different_content(self):
        # two declared copies of one URL that differ: their order is not shown, so neither is current
        sealed = self.collection(name='selada')
        updated = self.collection(name='hoje', list_body=read_fixture('lista-amostra.txt') + b'zlib-9-r9.apk\n')
        result = self.verify([sealed, updated], self.lock_manifest())
        self.assertEqual(len(result['lists']), 2)
        self.assertEqual([item['current'] for item in result['lists']], [False, False])
        divergence = result['list_divergences'][0]
        self.assertEqual(divergence['state'], 'unordered')
        self.assertEqual(sorted(c['exact_only_here'] for c in divergence['contents']), [0, 1])
        self.assertEqual(result['verdict']['withdrawal'], 'INCONCLUSIVO')
        self.assertTrue(any(r.startswith(f'lista não lida: {LIST_URL} (ordem das leituras não demonstrada')
                            for r in result['withdrawal']['reasons']))

    def test_same_content_read_twice_is_one_list(self):
        result = self.verify([self.collection(name='a'), self.collection(name='b')], self.lock_manifest())
        self.assertEqual(len(result['lists']), 1)
        self.assertEqual(result['lists'][0]['records'], ['lista', 'lista'])

    def test_list_filter(self):
        result = self.verify([self.collection()], self.lock_manifest(), only_lists=[LIST_URL])
        self.assertEqual(result['list_filter'], [LIST_URL])
        with self.assertRaises(report.InputError):
            self.verify([self.collection(name='c2')], self.lock_manifest(), minute=2,
                        only_lists=['https://github.com/user-attachments/files/1/none.txt'])

    def test_missing_lock_and_other_channel(self):
        def edit(lock):
            lock['contents']['packages'][0]['url'] = 'https://packages.example.org/os/x86_64/a.apk'
        missing = {'image': 'go1-26', 'variant': 'dev', 'build': {}, 'missing': True, 'reason': 'sem apko.lock.json'}
        result = self.verify([self.collection()], self.lock_manifest(edit=edit, extra_entries=[missing]))
        self.assertEqual(result['withdrawal']['totals'].get('other'), 1)
        self.assertIn('lock ausente: go1-26/dev (sem apko.lock.json)', result['withdrawal']['reasons'])
        self.assertEqual(result['verdict']['withdrawal'], 'INCONCLUSIVO')

    def test_no_list_at_all(self):
        result = self.verify([self.collection(skip=('lista',))], self.lock_manifest())
        self.assertIn('nenhuma lista de retirada lida', result['withdrawal']['reasons'])

    def test_mapping_not_requested(self):
        result = self.verify([self.collection()], self.lock_manifest(), mapping=False)
        self.assertEqual(result['verdict'], {'overall': 'SEM_ACHADO', 'withdrawal': 'SEM_ACHADO',
                                             'mapping': 'NAO_SOLICITADO'})


class IntegrityTest(Case):
    def test_body_changed_after_collection(self):
        directory = self.collection()
        with open(os.path.join(directory, 'files', 'lista'), 'ab') as handle:
            handle.write(b'x')
        with self.assertRaises(report.InputError):
            self.verify([directory], self.lock_manifest())

    def test_lock_changed_after_manifest(self):
        manifest = self.lock_manifest()
        with open(self.path('lock.json'), 'ab') as handle:
            handle.write(b' ')
        with self.assertRaises(report.InputError):
            self.verify([self.collection()], manifest)

    def test_pinned_key_hash(self):
        with self.assertRaises(report.InputError):
            self.verify([self.collection()], self.lock_manifest(), key_sha='0' * 64)

    def with_page(self, name='coleta'):
        extra = [('pagina', 'discussions_page', fixture('discussoes-amostra.html'),
                  'https://github.com/orgs/wolfi-dev/discussions/categories/announcements', {})]
        return self.collection(name=name, extra=extra)

    def test_changed_or_missing_body_of_a_notice_or_the_page(self):
        # F3: these bodies sustain the coverage of the notices; altered or missing, the input is refused
        for label, change in (('discussao', 'alterar'), ('discussao', 'remover'), ('pagina', 'alterar'),
                              ('pagina', 'remover')):
            with self.subTest(label=label, change=change):
                directory = self.with_page(name=f'{label}-{change}')
                body = os.path.join(directory, 'files', label)
                if change == 'remover':
                    os.remove(body)
                else:
                    with open(body, 'ab') as handle:
                        handle.write(b'<!-- alterado depois da coleta -->')
                with self.assertRaises(report.InputError):
                    self.verify([directory], self.lock_manifest())
                code, _ = self.run_cli('verificar', '--coleta', directory, '--locks', self.lock_manifest(),
                                       '--saida', self.path(f'o-{label}-{change}'), '--chave',
                                       fixture('chave-teste.rsa.pub'), '--chave-sha256', TEST_KEY_SHA)
                self.assertEqual(code, 3)
                self.assertFalse(os.path.exists(self.path(f'o-{label}-{change}', 'relatorio.json')))

    def test_unchanged_page_and_notice_are_accepted(self):
        result = self.verify([self.with_page()], self.lock_manifest())
        self.assertEqual(result['verdict']['overall'], 'SEM_ACHADO')

    def edit_record(self, directory, which, **changes):
        with open(os.path.join(directory, 'coleta.json'), encoding='utf-8') as handle:
            document = json.load(handle)
        for record in document['records']:
            if record['label'] == which:
                for key, value in changes.items():
                    if value is None:
                        record.pop(key, None)
                    else:
                        record[key] = value
        with open(os.path.join(directory, 'coleta.json'), 'w', encoding='utf-8') as handle:
            json.dump(document, handle)

    def test_body_outside_the_collection_or_without_a_valid_hash(self):
        outside = self.write('fora.txt', read_fixture('lista-amostra.txt'))
        cases = {
            'travessia': {'file': '../fora.txt'},
            'absoluto': {'file': outside},
            'sem sha256': {'sha256': None},
            'sha256 vazio': {'sha256': ''},
            'sha256 inválido': {'sha256': 'A' * 64},
            'sem file': {'file': None},
        }
        for name, changes in cases.items():
            with self.subTest(name):
                directory = self.collection(name=f'c-{name.replace(" ", "-")}')
                self.edit_record(directory, 'lista', **changes)
                with self.assertRaises(report.InputError):
                    self.verify([directory], self.lock_manifest())

    def test_body_that_is_a_link_to_outside_the_collection(self):
        directory = self.collection()
        target = self.write('fora.txt', read_fixture('lista-amostra.txt'))
        os.remove(os.path.join(directory, 'files', 'lista'))
        os.symlink(target, os.path.join(directory, 'files', 'lista'))
        with self.assertRaises(report.InputError):
            self.verify([directory], self.lock_manifest())

    def test_malformed_records(self):
        cases = {'tipo desconhecido': {'kind': 'outro'}, 'método desconhecido': {'method': 'POST'},
                 'sem url': {'url': None}, 'declarada sem instante': {'obtained_at_declared': None}}
        for name, changes in cases.items():
            with self.subTest(name):
                directory = self.collection(name=f'm-{name.replace(" ", "-")}')
                self.edit_record(directory, 'lista', **changes)
                with self.assertRaises(report.InputError):
                    self.verify([directory], self.lock_manifest())
        directory = self.collection(name='repetido')
        self.edit_record(directory, 'discussao', label='lista')
        with self.assertRaises(report.InputError):
            self.verify([directory], self.lock_manifest())

    def test_lock_without_a_valid_expected_hash(self):
        # F3: every lock that is not declared missing needs expected_sha256, 64 lowercase hex digits
        manifest_path = self.lock_manifest()
        with open(manifest_path, encoding='utf-8') as handle:
            manifest = json.load(handle)
        good = manifest['locks'][0]['expected_sha256']
        cases = (('ausente', None), ('vazio', ''), ('curto', good[:63]), ('maiúsculo', good.upper()),
                 ('não hexadecimal', 'g' * 64), ('número', 7), ('outro lock', '0' * 64))
        for number, (name, value) in enumerate(cases):
            with self.subTest(name):
                entry = dict(manifest['locks'][0])
                if value is None:
                    entry.pop('expected_sha256')
                else:
                    entry['expected_sha256'] = value
                target = self.write(f'locks-{number}.json', json.dumps({'schema': 1, 'locks': [entry]}).encode())
                directory = self.collection(name=f'l-{number}')
                with self.assertRaises(report.InputError):
                    self.verify([directory], target)
                code, _ = self.run_cli('verificar', '--coleta', directory, '--locks', target, '--saida',
                                       self.path(f'ol-{number}'), '--sem-mapeamento')
                self.assertEqual(code, 3)

    def test_same_collection_twice_is_refused(self):
        directory = self.collection()
        with self.assertRaises(report.InputError):
            self.verify([directory, directory + os.sep], self.lock_manifest())

    def test_declared_missing_lock_needs_no_hash(self):
        missing = {'image': 'go1-26', 'variant': 'dev', 'build': {}, 'missing': True, 'reason': 'sem apko.lock.json'}
        result = self.verify([self.collection()], self.lock_manifest(extra_entries=[missing]))
        self.assertEqual(result['verdict']['withdrawal'], 'INCONCLUSIVO')
        self.assertEqual(result['withdrawal']['per_lock'][0]['pinned'], True)


class ChangesTest(Case):
    def test_recipe_and_list_changes_and_first_seen(self):
        manifest = self.lock_manifest()
        first = self.verify([self.collection(name='c1')], manifest, minute=1)
        self.write('r1.json', json.dumps(first, default=list).encode())
        tree = json.loads(read_fixture('arvore-amostra.json'))
        tree['tree'] = [e for e in tree['tree'] if e['path'] != 'openjdk-21.yaml']
        second = self.verify([self.collection(name='c2', tree=tree, list_body=b'zlib-9-r9.apk\n')], manifest,
                             minute=2, previous_path=self.path('r1.json'))
        changes = second['changes']
        self.assertEqual(changes['lists_changed'], [LIST_URL])
        self.assertEqual([c['name'] for c in changes['recipe_changes']], ['openjdk-21-jre'])
        self.assertEqual(changes['recipe_changes'][0]['before'], [['openjdk-21', 'subpackage', 'openjdk-21.yaml']])
        row = next(r for r in second['mapping']['inconclusive'] if r['name'] == 'openjdk-21-jre')
        self.assertEqual((row['first_seen'], row['repeated']), ('2026-11-03T02:02:00.000000Z', False))
        self.write('r2.json', json.dumps(second, default=list).encode())
        third = self.verify([self.collection(name='c3', tree=tree)], manifest, minute=3,
                            previous_path=self.path('r2.json'))
        row = next(r for r in third['mapping']['inconclusive'] if r['name'] == 'openjdk-21-jre')
        self.assertEqual((row['first_seen'], row['repeated']), ('2026-11-03T02:02:00.000000Z', True))


class LockManifestTest(Case):
    def test_dirs_and_zips_layouts(self):
        data = read_fixture('lock-amostra.json')
        os.makedirs(self.path('arts', 'sbom-java21-1'))
        self.write(os.path.join('arts', 'sbom-java21-1', 'apko.lock.json'), data)
        with zipfile.ZipFile(self.path('arts', '7.zip'), 'w') as archive:
            archive.writestr('apko.lock.json', data)
        with zipfile.ZipFile(self.path('arts', '8.zip'), 'w') as archive:
            archive.writestr('outro.json', b'{}')
        selection = [
            {'kind': 'sbom', 'family': 'java21', 'variant': 'prod', 'id': 7, 'name': 'sbom-java21-1',
             'run_id': 70, 'head_sha': 'c1a845f7', 'head_branch': 'develop', 'created_at': '2026-10-04T22:17:04Z'},
            {'kind': 'build-scans', 'family': 'java21', 'variant': 'prod', 'id': 9, 'name': 'build-scans-java21-1'},
            {'kind': 'sbom', 'family': 'go1-26', 'variant': 'dev', 'id': 8, 'name': 'sbom-go1-26-dev-1'},
        ]
        self.write('sel.json', json.dumps(selection).encode())
        for layout in ('dirs', 'zips'):
            with self.subTest(layout):
                target = self.path(f'locks-{layout}.json')
                code, _ = self.run_cli('montar-locks', '--selecao', self.path('sel.json'), '--artefatos',
                                       self.path('arts'), '--layout', layout, '--saida', target)
                self.assertEqual(code, 0)
                with open(target, encoding='utf-8') as handle:
                    manifest = json.load(handle)
                self.assertEqual(len(manifest['locks']), 2)
                self.assertEqual(manifest['locks'][0]['expected_sha256'], hashlib.sha256(data).hexdigest())
                self.assertTrue(manifest['locks'][1]['missing'])
                _, loaded = locks.load(target)
                self.assertEqual(loaded[0]['build']['commit'], 'c1a845f7')
                self.assertEqual(len(loaded[0]['packages']), 10)

    def test_channels(self):
        self.assertEqual(locks.channel('https://packages.wolfi.dev/os/x86_64/a-1-r0.apk'), 'wolfi')
        self.assertEqual(locks.channel('melange-repo/packages/x86_64/a-1-r0.apk'), 'local')
        self.assertEqual(locks.channel('https://packages.wolfi.dev/other/x86_64/a.apk'), 'other')
        self.assertEqual(locks.channel('http://packages.wolfi.dev/os/x86_64/a.apk'), 'other')
        self.assertEqual(locks.channel('https://apk.cgr.dev/chainguard/x86_64/a.apk'), 'other')

    def test_malformed_lock(self):
        for document in ({}, {'contents': {'packages': {}}}, {'contents': {'packages': [{'name': 'a'}]}}):
            with self.subTest(document), self.assertRaises(locks.LockError):
                locks.packages(document)


class CommandLineTest(Case):
    def test_exit_status_and_outputs(self):
        directory, manifest = self.collection(), self.lock_manifest()
        out = self.path('saida-cli')
        code, text = self.run_cli('verificar', '--coleta', directory, '--locks', manifest, '--saida', out,
                                  '--chave', fixture('chave-teste.rsa.pub'), '--chave-sha256', TEST_KEY_SHA)
        self.assertEqual(code, 0, text)
        self.assertIn('veredito=SEM_ACHADO', text)
        with open(os.path.join(out, 'relatorio.json'), encoding='utf-8') as handle:
            saved = json.load(handle)
        with open(os.path.join(out, 'entradas.jsonl'), 'rb') as handle:
            self.assertEqual(hashlib.sha256(handle.read()).hexdigest(), saved['entries_file']['sha256'])
        with open(os.path.join(out, 'relatorio.md'), encoding='utf-8') as handle:
            markdown = handle.read()
        for needle in ('Veredito: **SEM_ACHADO**', 'openjdk-21-jre → openjdk-21.yaml', 'Vínculo de ambiente',
                       'Fora da cobertura'):
            self.assertIn(needle, markdown)

    def test_finding_and_inconclusive_status(self):
        directory = self.collection()
        code, _ = self.run_cli('verificar', '--coleta', directory, '--locks',
                               self.lock_manifest(arches=('x86_64', 'aarch64')), '--saida', self.path('o1'),
                               '--chave', fixture('chave-teste.rsa.pub'), '--chave-sha256', TEST_KEY_SHA)
        self.assertEqual(code, 11)

        def edit(lock):
            lock['contents']['packages'][0].update(name='busybox', version='1.37.0-r49')
        code, _ = self.run_cli('verificar', '--coleta', directory, '--locks', self.lock_manifest(edit=edit),
                               '--saida', self.path('o2'), '--sem-mapeamento')
        self.assertEqual(code, 10)

    def test_input_errors(self):
        directory, manifest = self.collection(), self.lock_manifest()
        code, text = self.run_cli('verificar', '--coleta', directory, '--locks', manifest, '--saida',
                                  self.path('o'), '--chave', fixture('chave-teste.rsa.pub'))
        self.assertEqual(code, 3)
        code, _ = self.run_cli('verificar', '--coleta', self.path('nada'), '--locks', manifest, '--saida', self.path('o'))
        self.assertEqual(code, 3)
        with self.assertRaises(SystemExit) as raised, contextlib.redirect_stderr(io.StringIO()):
            cli.main(['verificar'])
        self.assertEqual(raised.exception.code, 2)

    def test_registrar_and_collect_refuses_existing_collection(self):
        source = fixture('lista-amostra.txt')
        digest = hashlib.sha256(read_fixture('lista-amostra.txt')).hexdigest()
        directory = self.path('selada')
        code, _ = self.run_cli('registrar', '--saida', directory, '--rotulo', 'lista', '--tipo', 'withdrawal_list',
                               '--arquivo', source, '--url', LIST_URL, '--obtido-em', '2026-10-28T17:50:52Z',
                               '--sha256', digest, '--discussao', '78775')
        self.assertEqual(code, 0)
        code, _ = self.run_cli('registrar', '--saida', directory, '--rotulo', 'outra', '--tipo', 'withdrawal_list',
                               '--arquivo', source, '--url', LIST_URL, '--obtido-em', 'x', '--sha256', '0' * 64)
        self.assertEqual(code, 3)
        with open(os.path.join(directory, 'coleta.json'), encoding='utf-8') as handle:
            self.assertEqual([r['label'] for r in json.load(handle)['records']], ['lista'])
        code, _ = self.run_cli('coletar', '--saida', directory)
        self.assertEqual(code, 3)


if __name__ == '__main__':
    unittest.main()
