"""Collector: GET only, allowed hosts, redirects, and the forms of failure kept apart."""
import datetime
import email.message
import hashlib
import json
import os
import socket
import ssl
import tempfile
import unittest
import urllib.error
import urllib.request

from tools.wolfi_monitor import fetch

LIST_URL = 'https://github.com/user-attachments/files/34030887/wolfi-withdrawn-packages-20261111.txt'


class FakeResponse:
    def __init__(self, url, status, body, headers):
        self._url, self.status, self._body = url, status, body
        self.headers = email.message.Message()
        for key, value in headers.items():
            self.headers[key] = value

    def read(self, limit=-1):
        return self._body if limit < 0 else self._body[:limit]

    def geturl(self):
        return self._url

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeOpener:
    """Stands in for the real opener; records each request it receives."""

    def __init__(self, outcome, final_url=None, headers=None):
        self.outcome, self.final_url, self.headers, self.requests = outcome, final_url, headers or {}, []

    def factory(self, redirects):
        self.redirects = redirects
        return self

    def open(self, request, timeout=None):
        self.requests.append(request)
        if isinstance(self.outcome, BaseException):
            raise self.outcome
        status, body = self.outcome
        return FakeResponse(self.final_url or request.full_url, status, body, self.headers)


def clock():
    return datetime.datetime(2026, 11, 3, 2, 0, tzinfo=datetime.timezone.utc)


class CollectorTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def collector(self, opener, **kw):
        return fetch.Collector(self.tmp.name, opener_factory=opener.factory, clock=clock, **kw)

    def test_success_records_hash_dates_and_no_query(self):
        opener = FakeOpener((200, b'zlib-1.3.1-r0.apk\n'),
                            final_url='https://objects.githubusercontent.com/x/34030887?X-Amz-Signature=s',
                            headers={'Last-Modified': 'Mon, 27 Oct 2026 16:31:55 GMT', 'Set-Cookie': 'a=b'})
        record, body = self.collector(opener).get('lista-1', 'withdrawal_list', LIST_URL + '?x=1')
        self.assertEqual(body, b'zlib-1.3.1-r0.apk\n')
        self.assertEqual(record['outcome'], 'ok')
        self.assertEqual(record['sha256'], hashlib.sha256(body).hexdigest())
        self.assertEqual(record['url'], LIST_URL)
        self.assertEqual(record['final_url'], 'https://objects.githubusercontent.com/x/34030887')
        self.assertEqual(record['headers'], {'last-modified': 'Mon, 27 Oct 2026 16:31:55 GMT'})
        self.assertEqual((record['started_at'], record['finished_at']),
                         ('2026-11-03T02:00:00.000000Z', '2026-11-03T02:00:00.000000Z'))
        with open(os.path.join(self.tmp.name, record['file']), 'rb') as handle:
            self.assertEqual(handle.read(), body)

    def test_request_is_get_without_credentials(self):
        opener = FakeOpener((200, b'x'))
        self.collector(opener).get('k', 'signing_key', 'https://packages.wolfi.dev/os/wolfi-signing.rsa.pub')
        request = opener.requests[0]
        self.assertEqual(request.get_method(), 'GET')
        self.assertIsNone(request.data)
        self.assertEqual({k.lower() for k, _ in request.header_items()}, {'user-agent'})

    def test_forms_of_failure(self):
        cases = {
            'http_404': urllib.error.HTTPError(LIST_URL, 404, 'Not Found', email.message.Message(), None),
            'http_429': urllib.error.HTTPError(LIST_URL, 429, 'Too Many', email.message.Message(), None),
            'http_5xx': urllib.error.HTTPError(LIST_URL, 503, 'Unavailable', email.message.Message(), None),
            'http_403': urllib.error.HTTPError(LIST_URL, 403, 'Forbidden', email.message.Message(), None),
            'dns': urllib.error.URLError(socket.gaierror(8, 'nodename nor servname provided')),
            'tls': urllib.error.URLError(ssl.SSLCertVerificationError('certificate verify failed')),
            'timeout': TimeoutError('timed out'),
            'connection': urllib.error.URLError(ConnectionResetError(54, 'reset')),
        }
        for expected, exc in cases.items():
            with self.subTest(expected):
                opener = FakeOpener(exc)
                record, body = self.collector(opener).get(f'r-{expected.replace("_", "-")}', 'apkindex',
                                                          'https://packages.wolfi.dev/os/x86_64/APKINDEX.tar.gz')
                self.assertIsNone(body)
                self.assertEqual(record['outcome'], expected)
                self.assertNotIn('sha256', record)

    def test_non_200_success_status_is_not_ok(self):
        record, body = self.collector(FakeOpener((203, b'x'))).get('r', 'apkindex', 'https://packages.wolfi.dev/a')
        self.assertEqual((record['outcome'], body), ('http_203', None))

    def test_hosts_and_schemes_outside_the_list_are_not_requested(self):
        for url in ('https://example.org/a.txt', 'http://packages.wolfi.dev/os/x86_64/APKINDEX.tar.gz',
                    'https://user:pw@github.com/a', 'https://packages.wolfi.dev:8443/a',
                    'https://raw.githubusercontent.com/wolfi-dev/os/main/npm.yaml'):
            with self.subTest(url):
                opener = FakeOpener((200, b'x'))
                record, _ = fetch.Collector(tempfile.mkdtemp(dir=self.tmp.name), opener_factory=opener.factory,
                                            clock=clock).get('r', 'x', url)
                self.assertEqual(record['outcome'], 'host_not_allowed')
                self.assertEqual(opener.requests, [])
                self.assertNotIn('pw', json.dumps(record))

    def test_redirects_are_checked_and_recorded_without_query(self):
        handler = fetch._CheckedRedirects()
        request = urllib.request.Request(LIST_URL, method='GET')
        new = handler.redirect_request(request, None, 302, 'Found', email.message.Message(),
                                       'https://objects.githubusercontent.com/f/1?X-Amz-Credential=secret')
        self.assertEqual(new.get_method(), 'GET')
        self.assertEqual(handler.chain, [{'status': 302, 'to': 'https://objects.githubusercontent.com/f/1'}])
        with self.assertRaises(fetch.HostNotAllowed):
            handler.redirect_request(request, None, 302, 'Found', email.message.Message(), 'https://evil.example/x')

    def test_redirect_to_a_forbidden_host_becomes_a_record(self):
        opener = FakeOpener(fetch.HostNotAllowed('URL fora da lista: https://evil.example/x'))
        record, body = self.collector(opener).get('r', 'withdrawal_list', LIST_URL)
        self.assertEqual((record['outcome'], body), ('host_not_allowed', None))

    def test_size_limit(self):
        record, body = self.collector(FakeOpener((200, b'x' * 11)), max_bytes=10).get('r', 'x', LIST_URL)
        self.assertEqual((record['outcome'], body), ('too_large', None))

    def test_labels(self):
        collector = self.collector(FakeOpener((200, b'x')))
        collector.get('a', 'x', LIST_URL)
        for label in ('a', '../a', 'A', '', '.', '..', 'a/b', '/a', 'a\n'):
            with self.subTest(label), self.assertRaises(ValueError):
                collector.get(label, 'x', LIST_URL)

    def test_declared_copy_must_match_its_hash(self):
        path = os.path.join(self.tmp.name, 'copia.txt')
        with open(path, 'wb') as handle:
            handle.write(b'zlib-1.3.1-r0.apk\n')
        collector = self.collector(FakeOpener((200, b'')))
        with self.assertRaises(ValueError):
            collector.add_declared('d', 'withdrawal_list', path, LIST_URL, '2026-10-28T17:50:52Z', '0' * 64)
        record = collector.add_declared('d', 'withdrawal_list', path, LIST_URL, '2026-10-28T17:50:52Z',
                                        hashlib.sha256(b'zlib-1.3.1-r0.apk\n').hexdigest())
        self.assertEqual((record['method'], record['outcome'], record['obtained_at_declared']),
                         ('declared', 'declared', '2026-10-28T17:50:52Z'))
        saved = collector.save()
        self.assertEqual(saved['allowed_hosts'], sorted(fetch.ALLOWED_HOSTS))


class LabelContainmentTest(unittest.TestCase):
    """F4: the label never writes outside ``<coleta>/files``.

    Every case runs in a directory this test creates and removes. A sentinel file
    sits outside the destination, in the parent of ``--saida`` as in the review
    reproduction, and another one at the root; after each case every file outside
    the destination is byte-for-byte what it was.
    """
    SENTINEL = b'sentinela: nao pode mudar\n'

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = os.path.realpath(self.tmp.name)
        self.parent = os.path.join(self.root, 'pai')
        self.dest = os.path.join(self.parent, 'coleta')
        os.makedirs(self.parent)
        self.sentinel = os.path.join(self.parent, 'sentinela.txt')
        for target in (self.sentinel, os.path.join(self.root, 'sentinela-raiz.txt')):
            with open(target, 'wb') as handle:
                handle.write(self.SENTINEL)
        self.source = os.path.join(self.root, 'copia.txt')
        with open(self.source, 'wb') as handle:
            handle.write(b'zlib-1.3.1-r0.apk\n')
        self.digest = hashlib.sha256(b'zlib-1.3.1-r0.apk\n').hexdigest()

    def outside(self):
        """Every file and link outside the destination, with its bytes (or its link target)."""
        seen = {}
        for directory, dirs, files in os.walk(self.root):
            if os.path.realpath(directory).startswith(os.path.realpath(self.dest)):
                dirs[:] = []
                continue
            for name in files + [d for d in dirs if os.path.islink(os.path.join(directory, d))]:
                full = os.path.join(directory, name)
                if full.startswith(self.dest + os.sep):
                    continue
                if os.path.islink(full):
                    seen[full] = ('link', os.readlink(full))
                else:
                    with open(full, 'rb') as handle:
                        seen[full] = handle.read()
        return seen

    def register(self, label, dest=None):
        from tools.wolfi_monitor import __main__ as cli
        import contextlib
        import io
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return cli.main(['registrar', '--saida', dest or self.dest, '--rotulo', label, '--tipo', 'withdrawal_list',
                             '--arquivo', self.source, '--url', LIST_URL, '--obtido-em', '2026-10-28T17:50:52Z',
                             '--sha256', self.digest])

    def assertRefused(self, label, dest=None):
        before = self.outside()
        self.assertEqual(self.register(label, dest), 3)
        self.assertEqual(self.outside(), before)
        with open(self.sentinel, 'rb') as handle:
            self.assertEqual(handle.read(), self.SENTINEL)

    def test_invalid_labels_are_refused_before_any_write(self):
        for label in ('../../sentinela.txt', '../sentinela.txt', 'x/../../../sentinela.txt', '../../../pai/sentinela.txt',
                      '../../novo-fora.txt', os.path.join(self.root, 'novo-absoluto.txt'),
                      self.sentinel, os.path.join(self.root, 'sentinela-raiz.txt'), '', '.', '..', 'a/b', 'a\\b',
                      'files/x', 'lista\n', 'Lista'):
            with self.subTest(label=label):
                self.assertRefused(label)

    def test_duplicate_label(self):
        self.assertEqual(self.register('lista'), 0)
        with open(os.path.join(self.dest, 'files', 'lista'), 'rb') as handle:
            first = handle.read()
        self.assertRefused('lista')
        with open(os.path.join(self.dest, 'files', 'lista'), 'rb') as handle:
            self.assertEqual(handle.read(), first)
        with open(os.path.join(self.dest, 'coleta.json'), encoding='utf-8') as handle:
            self.assertEqual([r['label'] for r in json.load(handle)['records']], ['lista'])

    def test_link_already_in_the_destination(self):
        os.makedirs(os.path.join(self.dest, 'files'))
        os.symlink(self.sentinel, os.path.join(self.dest, 'files', 'ligada'))
        self.assertRefused('ligada')

    def test_files_directory_that_is_a_link_to_outside(self):
        elsewhere = os.path.join(self.root, 'fora')
        os.makedirs(elsewhere)
        os.makedirs(self.dest)
        os.symlink(elsewhere, os.path.join(self.dest, 'files'))
        self.assertRefused('lista')
        self.assertEqual(os.listdir(elsewhere), [])

    def test_collection_file_that_is_a_link_to_outside(self):
        os.makedirs(self.dest)
        os.symlink(self.sentinel, os.path.join(self.dest, 'coleta.json'))
        self.assertRefused('lista')

    def test_valid_label(self):
        before = self.outside()
        self.assertEqual(self.register('lista-34030887-selada'), 0)
        self.assertEqual(self.outside(), before)
        with open(os.path.join(self.dest, 'files', 'lista-34030887-selada'), 'rb') as handle:
            self.assertEqual(handle.read(), b'zlib-1.3.1-r0.apk\n')
        with open(os.path.join(self.dest, 'coleta.json'), encoding='utf-8') as handle:
            record = json.load(handle)['records'][0]
        self.assertEqual((record['file'], record['outcome']), ('files/lista-34030887-selada', 'declared'))

    def test_get_does_not_follow_a_link_in_the_destination(self):
        os.makedirs(os.path.join(self.dest, 'files'))
        os.symlink(self.sentinel, os.path.join(self.dest, 'files', 'lista'))
        collector = fetch.Collector(self.dest, opener_factory=FakeOpener((200, b'novo')).factory, clock=clock)
        before = self.outside()
        with self.assertRaises(ValueError):
            collector.get('lista', 'withdrawal_list', LIST_URL)
        self.assertEqual(self.outside(), before)

    def test_save_replaces_a_link_instead_of_following_it(self):
        os.makedirs(self.dest)
        os.symlink(self.sentinel, os.path.join(self.dest, 'coleta.json'))
        before = self.outside()
        fetch.Collector(self.dest, clock=clock).save()
        self.assertEqual(self.outside(), before)
        self.assertFalse(os.path.islink(os.path.join(self.dest, 'coleta.json')))


if __name__ == '__main__':
    unittest.main()
