"""APKINDEX: layout, signature check against a pinned key, and records."""
import gzip
import io
import json
import tarfile
import unittest

from tools.wolfi_monitor import apkindex
from tools.wolfi_monitor.tests import read_fixture


def tar_gz(files):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode='w') as archive:
        for name, data in files:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return gzip.compress(buffer.getvalue(), mtime=0)


class ReadTest(unittest.TestCase):
    def setUp(self):
        self.raw = read_fixture('APKINDEX-amostra.tar.gz')
        self.parsed = apkindex.read(self.raw)

    def test_layout(self):
        sig = self.parsed['signature']
        self.assertEqual((sig['entry'], sig['kind'], sig['algorithm']),
                         ('.SIGN.RSA256.chave-teste.rsa.pub', 'RSA256', 'sha256'))
        self.assertEqual(self.parsed['description'], 'amostra de teste')
        self.assertEqual(self.parsed['apkindex'], read_fixture('APKINDEX-amostra.txt').decode())

    def test_verified_with_the_pinned_key(self):
        result = apkindex.verify(self.raw, self.parsed, read_fixture('chave-teste.rsa.pub').decode())
        self.assertTrue(result['verified'])
        self.assertEqual(result['algorithm'], 'RSA PKCS#1 v1.5 + SHA256')

    def test_other_key_is_not_verified(self):
        key = json.loads(read_fixture('lock-amostra.json'))['contents']['keyring'][0]['content']
        result = apkindex.verify(self.raw, self.parsed, key)
        self.assertFalse(result['verified'])

    def test_unreadable_key_is_not_verified(self):
        self.assertFalse(apkindex.verify(self.raw, self.parsed, 'não é chave')['verified'])

    def test_unsigned_index(self):
        raw = tar_gz([('APKINDEX', b'P:a\nV:1-r0\no:a\n\n')])
        parsed = apkindex.read(raw)
        self.assertIsNone(parsed['signature'])
        self.assertEqual(apkindex.verify(raw, parsed, 'x'), {'verified': False, 'reason': 'índice sem assinatura'})

    def test_broken_inputs(self):
        cases = {'vazio': b'', 'truncado': self.raw[:100], 'lixo': b'not gzip at all',
                 'sem APKINDEX': tar_gz([('.SIGN.RSA256.k', b'x')]) + tar_gz([('DESCRIPTION', b'')]),
                 'assinatura sozinha': tar_gz([('.SIGN.RSA256.k', b'x')])}
        for label, raw in cases.items():
            with self.subTest(label), self.assertRaises(apkindex.IndexFormatError):
                apkindex.read(raw)


class RecordsTest(unittest.TestCase):
    def setUp(self):
        self.index = apkindex.Index(apkindex.parse_records(read_fixture('APKINDEX-amostra.txt').decode()), 'x86_64')

    def test_real_records(self):
        self.assertEqual(self.index.records, 9)
        self.assertEqual(self.index.exact('openjdk-21-jre', '21.0.12.1-r2')['o'], 'openjdk-21')
        self.assertEqual(self.index.exact('npm', '12.0.2-r0')['o'], 'npm')
        self.assertIsNone(self.index.exact('npm', '12.0.2-r1'))
        self.assertEqual(self.index.origins_of('ca-certificates-bundle'), ['ca-certificates'])

    def test_provides_only_plain_names_with_their_versions(self):
        # (package, package version, package origin, provided version), from the real index excerpt
        self.assertEqual(self.index.providers['npm'], {('npm-12', '12.2.1-r1', 'npm-12', '12.2.1-r1')})
        self.assertEqual({p[0] for p in self.index.providers['nodejs']}, {'nodejs-22'})
        self.assertNotIn('cmd:node', self.index.providers)
        self.assertNotIn('node', self.index.providers)

    def test_provided_keeps_the_version_and_marks_virtual_names(self):
        self.assertEqual(apkindex.provided('npm=12.2.1-r1'), ('npm', '12.2.1-r1'))
        self.assertEqual(apkindex.provided('merged-bin'), ('merged-bin', None))  # virtual: no version
        for item in ('so:libc.so.6=6', 'cmd:node=22', 'pc:zlib=1.3', '=1', 'a>1', 'a=', 'a=1=2', ''):
            with self.subTest(item):
                self.assertIsNone(apkindex.provided(item))

    def test_versioned_and_virtual_provides_of_the_same_name_stay_apart(self):
        index = apkindex.Index(apkindex.parse_records('P:a\nV:1-r0\no:a\np:x=1-r0\n\nP:b\nV:2-r0\no:b\np:x\n\n'), 'x86_64')
        self.assertEqual(index.providers['x'], {('a', '1-r0', 'a', '1-r0'), ('b', '2-r0', 'b', None)})

    def test_block_without_name_or_version_is_skipped(self):
        records = apkindex.parse_records('P:a\nV:1-r0\n\nV:2-r0\n\nP:b\n\n')
        self.assertEqual([r['P'] for r in records], ['a'])


if __name__ == '__main__':
    unittest.main()
