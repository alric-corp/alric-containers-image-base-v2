"""RSA PKCS#1 v1.5 signature verification with the standard library only.

The Wolfi APKINDEX carries a ``.SIGN.RSA256.<key>`` entry: an RSA PKCS#1 v1.5
signature, with SHA-256, over the bytes that follow the first gzip member of
``APKINDEX.tar.gz``. That layout was reproduced on a real index with
``openssl dgst -sha256 -verify``; the legacy ``.SIGN.RSA.<key>`` form uses SHA-1.

Verification rebuilds the whole expected encoded message and compares it byte
for byte, so no padding is parsed. What it does not cover: whether the key
itself is the right one (the caller pins it) and whether the signed index is
the newest one (a signature carries no time).
"""
import base64
import binascii
import hashlib
import hmac
import re

_RSA_OID = bytes.fromhex('2a864886f70d010101')  # 1.2.840.113549.1.1.1 rsaEncryption
DIGEST_INFO = {
    'sha256': bytes.fromhex('3031300d060960864801650304020105000420'),
    'sha1': bytes.fromhex('3021300906052b0e03021a05000414'),
}
_PEM = re.compile(r'-----BEGIN (?P<label>[A-Z ]+)-----(?P<body>[A-Za-z0-9+/=\s]+)-----END (?P=label)-----')


class PublicKeyError(ValueError):
    """The public key cannot be read as an RSA key."""


def _tlv(data, pos):
    """Return (tag, start, end) of the DER element at ``pos``."""
    if pos + 2 > len(data):
        raise PublicKeyError('DER truncado')
    tag, first = data[pos], data[pos + 1]
    pos += 2
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if count == 0 or count > 4 or pos + count > len(data):
            raise PublicKeyError('comprimento DER inválido')
        length = int.from_bytes(data[pos:pos + count], 'big')
        pos += count
    if pos + length > len(data):
        raise PublicKeyError('DER truncado')
    return tag, pos, pos + length


def _integer(data, pos):
    tag, start, end = _tlv(data, pos)
    if tag != 0x02 or start == end:
        raise PublicKeyError('INTEGER esperado')
    if data[start] & 0x80:
        raise PublicKeyError('INTEGER negativo')
    return int.from_bytes(data[start:end], 'big'), end


def _rsa_sequence(der):
    tag, start, end = _tlv(der, 0)
    if tag != 0x30 or end != len(der):
        raise PublicKeyError('SEQUENCE RSAPublicKey esperada')
    n, pos = _integer(der, start)
    e, pos = _integer(der, pos)
    if pos != end:
        raise PublicKeyError('RSAPublicKey com campos extras')
    return n, e


def _spki(der):
    tag, start, end = _tlv(der, 0)
    if tag != 0x30 or end != len(der):
        raise PublicKeyError('SEQUENCE SubjectPublicKeyInfo esperada')
    tag, a_start, a_end = _tlv(der, start)
    if tag != 0x30:
        raise PublicKeyError('AlgorithmIdentifier esperado')
    tag, o_start, o_end = _tlv(der, a_start)
    if tag != 0x06 or der[o_start:o_end] != _RSA_OID:
        raise PublicKeyError('a chave não é rsaEncryption')
    tag, b_start, b_end = _tlv(der, a_end)
    if tag != 0x03 or b_end != end or b_start == b_end or der[b_start] != 0:
        raise PublicKeyError('BIT STRING da chave inválida')
    return _rsa_sequence(der[b_start + 1:b_end])


def parse_public_key(text):
    """Return ``(n, e)`` from a PEM ``PUBLIC KEY`` or ``RSA PUBLIC KEY``."""
    match = _PEM.search(text)
    if not match:
        raise PublicKeyError('PEM não encontrado')
    try:
        der = base64.b64decode(''.join(match.group('body').split()), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise PublicKeyError(f'base64 inválido: {exc}') from None
    label = match.group('label')
    if label == 'PUBLIC KEY':
        n, e = _spki(der)
    elif label == 'RSA PUBLIC KEY':
        n, e = _rsa_sequence(der)
    else:
        raise PublicKeyError(f'rótulo PEM não suportado: {label}')
    if n.bit_length() < 512 or e < 3 or e % 2 == 0:
        raise PublicKeyError('parâmetros RSA implausíveis')
    return n, e


def verify_pkcs1_v15(n, e, signature, algorithm, data):
    """True when ``signature`` is a PKCS#1 v1.5 signature of ``data``."""
    prefix = DIGEST_INFO[algorithm]
    size = (n.bit_length() + 7) // 8
    if len(signature) != size:
        return False
    value = int.from_bytes(signature, 'big')
    if value >= n:
        return False
    encoded = pow(value, e, n).to_bytes(size, 'big')
    digest = prefix + hashlib.new(algorithm, data).digest()
    if size < len(digest) + 11:
        return False
    expected = b'\x00\x01' + b'\xff' * (size - len(digest) - 3) + b'\x00' + digest
    return hmac.compare_digest(encoded, expected)
