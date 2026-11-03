"""RSA PKCS#1 v1.5 verification against signatures made by openssl."""
import base64
import hashlib
import json
import unittest

from tools.wolfi_monitor import apkindex, signature
from tools.wolfi_monitor.tests import read_fixture


def signed_part():
    raw = read_fixture('APKINDEX-amostra.tar.gz')
    return raw, apkindex.read(raw)


class PublicKeyTest(unittest.TestCase):
    def test_real_wolfi_key_from_the_lock_keyring(self):
        lock = json.loads(read_fixture('lock-amostra.json'))
        n, e = signature.parse_public_key(lock['contents']['keyring'][0]['content'])
        self.assertEqual((n.bit_length(), e), (4096, 65537))

    def test_test_key(self):
        n, e = signature.parse_public_key(read_fixture('chave-teste.rsa.pub').decode())
        self.assertEqual((n.bit_length(), e), (2048, 65537))

    def test_pkcs1_rsa_public_key_label(self):
        text = read_fixture('chave-teste.rsa.pub').decode()
        der = base64.b64decode(''.join(text.strip().splitlines()[1:-1]))
        _, start, end = signature._tlv(der, 0)
        _, a_start, a_end = signature._tlv(der, start)
        _, b_start, b_end = signature._tlv(der, a_end)
        inner = der[b_start + 1:b_end]  # RSAPublicKey inside the BIT STRING
        pem = '-----BEGIN RSA PUBLIC KEY-----\n' + base64.b64encode(inner).decode() + '\n-----END RSA PUBLIC KEY-----'
        self.assertEqual(signature.parse_public_key(pem), signature.parse_public_key(text))

    def test_malformed_keys(self):
        for text in ('', '-----BEGIN PUBLIC KEY-----\n!!!\n-----END PUBLIC KEY-----',
                     '-----BEGIN PUBLIC KEY-----\nMAA=\n-----END PUBLIC KEY-----',
                     '-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----'):
            with self.subTest(text=text[:30]), self.assertRaises(signature.PublicKeyError):
                signature.parse_public_key(text)

    def test_non_rsa_algorithm_is_refused(self):
        # SPKI of an EC P-256 key (id-ecPublicKey OID), truncated point: refused at the OID
        der = bytes.fromhex('3019301306072a8648ce3d020106082a8648ce3d030107030200aa')
        pem = '-----BEGIN PUBLIC KEY-----\n' + base64.b64encode(der).decode() + '\n-----END PUBLIC KEY-----'
        with self.assertRaises(signature.PublicKeyError):
            signature.parse_public_key(pem)


class VerifyTest(unittest.TestCase):
    def setUp(self):
        self.n, self.e = signature.parse_public_key(read_fixture('chave-teste.rsa.pub').decode())
        self.raw, self.parsed = signed_part()
        self.data = self.raw[self.parsed['signed_offset']:]
        self.sig = self.parsed['signature']['bytes']

    def test_openssl_sha256_signature_verifies(self):
        self.assertTrue(signature.verify_pkcs1_v15(self.n, self.e, self.sig, 'sha256', self.data))

    def test_openssl_sha1_signature_verifies(self):
        sig1 = read_fixture('assinatura-sha1.bin')
        self.assertTrue(signature.verify_pkcs1_v15(self.n, self.e, sig1, 'sha1', self.data))
        self.assertFalse(signature.verify_pkcs1_v15(self.n, self.e, sig1, 'sha256', self.data))

    def test_tampered_data_fails(self):
        tampered = bytearray(self.data)
        tampered[len(tampered) // 2] ^= 1
        self.assertFalse(signature.verify_pkcs1_v15(self.n, self.e, self.sig, 'sha256', bytes(tampered)))

    def test_tampered_signature_fails(self):
        bad = bytearray(self.sig)
        bad[-1] ^= 1
        self.assertFalse(signature.verify_pkcs1_v15(self.n, self.e, bytes(bad), 'sha256', self.data))

    def test_wrong_key_fails(self):
        lock = json.loads(read_fixture('lock-amostra.json'))
        n, e = signature.parse_public_key(lock['contents']['keyring'][0]['content'])
        self.assertFalse(signature.verify_pkcs1_v15(n, e, self.sig, 'sha256', self.data))

    def test_signature_size_and_range(self):
        self.assertFalse(signature.verify_pkcs1_v15(self.n, self.e, self.sig[:-1], 'sha256', self.data))
        too_big = (self.n + 1).to_bytes(len(self.sig), 'big')
        self.assertFalse(signature.verify_pkcs1_v15(self.n, self.e, too_big, 'sha256', self.data))


class ForgedPaddingTest(unittest.TestCase):
    """A 1024-bit test key with known factors (``openssl prime -generate -bits 512``),
    used to sign encoded messages whose padding is wrong while the digest is right."""

    P = 13294110461075533125450773834716148825163438104678049999831728934306773251692077773445600753347301542745166660630711281205001523944507490450228592993467683
    Q = 13191883960950850115161798896034161345979608706711431990770847234216153496341870533862348140013021217648516654285549077272755216609921756111929484107464401
    E = 65537
    DATA = b'APKINDEX de teste'

    def setUp(self):
        self.n = self.P * self.Q
        self.d = pow(self.E, -1, (self.P - 1) * (self.Q - 1))
        self.size = (self.n.bit_length() + 7) // 8
        self.digest = signature.DIGEST_INFO['sha256'] + hashlib.sha256(self.DATA).digest()

    def sign_raw(self, encoded):
        self.assertEqual(len(encoded), self.size)
        return pow(int.from_bytes(encoded, 'big'), self.d, self.n).to_bytes(self.size, 'big')

    def encoded(self, block=b'\x01', fill=b'\xff', separator=b'\x00', digest=None):
        digest = self.digest if digest is None else digest
        return b'\x00' + block + fill * (self.size - len(digest) - 3) + separator + digest

    def test_correct_encoding_verifies(self):
        sig = self.sign_raw(self.encoded())
        self.assertTrue(signature.verify_pkcs1_v15(self.n, self.E, sig, 'sha256', self.DATA))

    def test_wrong_padding_with_the_right_digest_fails(self):
        right_tail = self.digest
        cases = {
            'block type 2': self.encoded(block=b'\x02'),
            'fill 0xfe': self.encoded(fill=b'\xfe'),
            'separator 0x01': self.encoded(separator=b'\x01'),
            'garbage before the digest': self.encoded()[:-len(right_tail) - 9] + b'\x00' * 8 + b'\x00' + right_tail,
            'digest without DigestInfo': self.encoded(digest=b'\x00' * 19 + right_tail[19:]),
            'sha1 DigestInfo with sha256 digest': self.encoded(
                digest=signature.DIGEST_INFO['sha1'] + b'\x00' * 4 + right_tail[19:]),
        }
        for label, encoded in cases.items():
            with self.subTest(label):
                sig = self.sign_raw(encoded)
                self.assertTrue(pow(int.from_bytes(sig, 'big'), self.E, self.n).to_bytes(self.size, 'big')
                                .endswith(right_tail[19:]))
                self.assertFalse(signature.verify_pkcs1_v15(self.n, self.E, sig, 'sha256', self.DATA))


if __name__ == '__main__':
    unittest.main()
