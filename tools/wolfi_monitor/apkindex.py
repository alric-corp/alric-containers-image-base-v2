"""Read and verify a signed ``APKINDEX.tar.gz`` of the Wolfi public channel.

Layout (reproduced on the real x86_64 index, and in the apk-tools format): a
first gzip member holds a tar with one ``.SIGN.RSA256.<key>`` (or legacy
``.SIGN.RSA.<key>``) entry; the bytes after it are the signed part, a gzip tar
with ``DESCRIPTION`` and ``APKINDEX``. ``APKINDEX`` is a text of blocks
separated by blank lines, one ``X:value`` field per line. The fields used here
follow the apk-tools index format: ``P`` name, ``V`` version, ``A``
architecture, ``o`` origin (the recipe's main package) and ``p`` provides.
"""
import io
import re
import tarfile
import zlib

from . import signature

MAX_DECOMPRESSED = 512 * 1024 * 1024
_SIGN = re.compile(r'^\.SIGN\.(?P<kind>RSA|RSA256)\.(?P<key>.+)$')
_ALGORITHM = {'RSA': 'sha1', 'RSA256': 'sha256'}


class IndexFormatError(ValueError):
    """The bytes are not a readable APKINDEX.tar.gz."""


def _gunzip_member(raw):
    """Decompress the first gzip member of ``raw``; return (data, consumed)."""
    stream = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        data = stream.decompress(raw, MAX_DECOMPRESSED + 1)
    except zlib.error as exc:
        raise IndexFormatError(f'gzip inválido: {exc}') from None
    if len(data) > MAX_DECOMPRESSED or stream.unconsumed_tail:
        raise IndexFormatError('índice descomprimido excede o limite')
    if not stream.eof:
        raise IndexFormatError('membro gzip truncado')
    return data, len(raw) - len(stream.unused_data)


def _members(raw):
    out, pos = [], 0
    while pos < len(raw):
        data, used = _gunzip_member(raw[pos:])
        out.append((pos, data))
        pos += used
    return out


def _tar_files(data):
    files = {}
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode='r:') as archive:
            for member in archive:
                if member.isfile():
                    files[member.name] = archive.extractfile(member).read()
    except tarfile.TarError as exc:
        raise IndexFormatError(f'tar inválido: {exc}') from None
    return files


def read(raw):
    """Split the index into its signature and its signed content."""
    members = _members(raw)
    if not members:
        raise IndexFormatError('arquivo vazio')
    first = _tar_files(members[0][1])
    sig = None
    for name, content in first.items():
        match = _SIGN.match(name)
        if match:
            sig = {'entry': name, 'kind': match.group('kind'), 'key_name': match.group('key'),
                   'algorithm': _ALGORITHM[match.group('kind')], 'bytes': content}
            break
    if sig is None:
        signed_offset, content_members = 0, members
    else:
        if len(members) < 2:
            raise IndexFormatError('assinatura sem conteúdo assinado')
        signed_offset, content_members = members[1][0], members[1:]
    files = {}
    for _, data in content_members:
        files.update(_tar_files(data))
    if 'APKINDEX' not in files:
        raise IndexFormatError('entrada APKINDEX ausente')
    return {'signature': sig, 'signed_offset': signed_offset,
            'apkindex': files['APKINDEX'].decode('utf-8'),
            'description': files.get('DESCRIPTION', b'').decode('utf-8', 'replace').strip()}


def verify(raw, parsed, key_text):
    """Return the verification record of the index signature against a pinned key."""
    sig = parsed['signature']
    if sig is None:
        return {'verified': False, 'reason': 'índice sem assinatura'}
    try:
        n, e = signature.parse_public_key(key_text)
    except signature.PublicKeyError as exc:
        return {'verified': False, 'reason': f'chave ilegível: {exc}', 'entry': sig['entry']}
    ok = signature.verify_pkcs1_v15(n, e, sig['bytes'], sig['algorithm'], raw[parsed['signed_offset']:])
    return {'verified': ok, 'entry': sig['entry'], 'key_name': sig['key_name'],
            'algorithm': f'RSA PKCS#1 v1.5 + {sig["algorithm"].upper()}',
            'signed_bytes': len(raw) - parsed['signed_offset'],
            'reason': None if ok else 'assinatura não confere com a chave fixada'}


def parse_records(text):
    """Return one dict per package block, with ``p`` as a list."""
    records = []
    for block in re.split(r'\n\s*\n', text):
        record = {}
        for line in block.splitlines():
            if len(line) >= 2 and line[1] == ':':
                record.setdefault(line[0], line[2:])
        if 'P' in record and 'V' in record:
            record['p'] = record.get('p', '').split()
            records.append(record)
    return records


def provided_name(item):
    """Plain package name of a ``p:`` item, or None for ``cmd:``/``so:``/``pc:`` items."""
    name = re.split(r'[=<>~]', item, maxsplit=1)[0]
    return None if ':' in name or not name else name


class Index:
    """Lookup over the records of one architecture."""

    def __init__(self, records, arch):
        self.arch = arch
        self.versions = {}
        self.providers = {}
        for record in records:
            self.versions.setdefault(record['P'], {})[record['V']] = record
            for item in record['p']:
                name = provided_name(item)
                if name and name != record['P']:
                    self.providers.setdefault(name, set()).add((record['P'], record.get('o')))
        self.records = len(records)

    def exact(self, name, version):
        return self.versions.get(name, {}).get(version)

    def has_name(self, name):
        return name in self.versions

    def origins_of(self, name):
        return sorted({r.get('o') for r in self.versions.get(name, {}).values() if r.get('o')})
