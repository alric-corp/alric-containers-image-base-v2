"""A signed APKINDEX.tar.gz for the tests of the second source (#239): the layout of the Wolfi index, signed with a throwaway key.

The key below signs nothing but these fixtures: it was generated for the tests, it is not a key of the Wolfi project or of
the Factory, and no file outside ``build_tests`` trusts it. The signature is RSA PKCS#1 v1.5 with SHA-256 over the bytes after
the first gzip member (the layout ``tools/wolfi_monitor/apkindex.py`` reads and ``signature.py`` verifies). The public half
is written as a PEM ``RSA PUBLIC KEY`` by ``public_key_pem``.
"""
import base64
import gzip
import hashlib
import io
import tarfile

N = int(''.join([
    'af578f1e4a71e632e4a6778ef389ea301e0cfa727ab4b29ceee383b3ad3b9bbd'
    'e3a930c0dd77bb82e1f24fdc380d9ebd42f30961537b7142867a948f06d4e2d2'
    'e649c83b8379e3b05e3e64f65914960cfc8b8b471eb389fb5a2e4100c39c8f7f'
    '972f7921de0dedf38cad14f54cec7e60f8edc4b0657b0f2613ed3c586856b81e'
    'aa1b4b6343fb52d1a76a7ad37ad6ff4a65680477dc066a93bed98981fcdef308'
    'f2b6303d4bfc38886b46cad718a68fa88a17aa21bed947583dfed764518f2721'
    'c7f718092fb3cc79ff8d2bc604d8d7e5055e136332413a63d14e663a847184db'
    '96c35e69210da87f4f140acfc92012d43bbb31424f85b6fd5646efeffd74c82d'
]), 16)
D = int(''.join([
    '3bac70e8be2d454accc65aaa2bf823db7c5eae5d87a537a47128bd09c94b2015'
    'e00514b28eacd1041a217d4c55474d5edc0a1a8725023de9861af1b43b7ef833'
    '0e6ccdd873466856fdbbfe6058b0c8e062929b33f91ee136c9da34052e8d79c8'
    'd28b358e71240c7776c8f0f90ad4f1adcf0a1c866c031584c0035d26395c4a0c'
    '94b13c5829a868dfa92b164047f53e28db4cca6938afe84b1d9a70877c57815f'
    '4875efa128a5bac44bb99535f0eeca31d2498d9eaeb0abc79a687398c56a3086'
    'da823dae73bdbf786e1269c3ddc0777b9f6dd9f4608a3fbc8e32455f03a3faae'
    'ae35902c6e11db92da8b4359fbf8ba586d362f73d98d499f6c44c564e9babc1'
]), 16)
E = 65537
DIGEST_INFO_SHA256 = bytes.fromhex('3031300d060960864801650304020105000420')


def _der(tag, body):
    size = len(body)
    head = bytes([tag, size]) if size < 128 else bytes([tag, 0x80 | (size.bit_length() + 7) // 8]) + size.to_bytes((size.bit_length() + 7) // 8, 'big')
    return head + body


def _integer(value):
    raw = value.to_bytes((value.bit_length() + 8) // 8, 'big')
    return _der(0x02, raw)


def public_key_pem(n=N, e=E):
    der = _der(0x30, _integer(n) + _integer(e))
    body = base64.b64encode(der).decode()
    lines = '\n'.join(body[at:at + 64] for at in range(0, len(body), 64))
    return f'-----BEGIN RSA PUBLIC KEY-----\n{lines}\n-----END RSA PUBLIC KEY-----\n'


def sign(data):
    size = (N.bit_length() + 7) // 8
    digest = DIGEST_INFO_SHA256 + hashlib.sha256(data).digest()
    encoded = b'\x00\x01' + b'\xff' * (size - len(digest) - 3) + b'\x00' + digest
    return pow(int.from_bytes(encoded, 'big'), D, N).to_bytes(size, 'big')


def _tar_gz(files):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode='w') as archive:
        for name, data in files:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return gzip.compress(buffer.getvalue(), mtime=0)


def record(name, version, arch='x86_64', built=None):
    lines = [f'P:{name}', f'V:{version}', f'A:{arch}', f'o:{name}']
    if built is not None:
        lines.append(f't:{built}')
    return '\n'.join(lines) + '\n'


def signed_index(records, key_name='wolfi-signing.rsa.pub', sign_data=sign, tamper=False):
    """The bytes of an APKINDEX.tar.gz of ``records`` (see ``record``) signed by the throwaway key."""
    text = '\n'.join(records).encode('utf-8')
    signed_part = _tar_gz([('DESCRIPTION', b'a fixture of the tests'), ('APKINDEX', text)])
    first = _tar_gz([(f'.SIGN.RSA256.{key_name}', sign_data(signed_part))])
    if tamper:   # one byte of the signed part changes after the signature was made
        signed_part = _tar_gz([('DESCRIPTION', b'a fixture of the tests'), ('APKINDEX', text.replace(b'V:', b'V: ', 1))])
    return first + signed_part


# ---- shared by the tests of the second source ------------------------------------------------------------
import json
import zipfile

ARCHES = ('x86_64', 'aarch64')
BUILT = 1795500000                      # a build time of the fixtures (2026-11-24T06:00:00Z)
NOW = BUILT + 3600
KEY = public_key_pem()
# Real histories of the Wolfi index of 2026-11-24 (x86_64), in the order the index lists them: the order of the builds.
REAL_PYTHON = ['3.13.15-r7', '3.13.15-r8', '3.13.15_git20260912-r0', '3.13.15_git20260917-r0', '3.13.15_git20260918-r0',
               '3.13.15_git20260918-r1', '3.13.15_git20260925-r0', '3.13.16_git20261002-r0', '3.13.16_git20261002-r3',
               '3.13.16_git20261016-r2', '3.13.17_git20261023-r1', '3.13.18_git20261030-r0', '3.13.18_git20261115-r1',
               '3.13.18_git20261122-r0']
REAL_GLIBC = ['2.41-r9', '2.41-r56', '2.42-r0', '2.42-r8', '2.43-r0', '2.43-r1', '2.43-r9', '2.43-r10', '2.43-r13']
# The packages and versions of the SBOM (x86_64, the runtime image) of the baseline build of python3-13, run 45294038230, as the real
# artifact has them; the tests give the same set to both architectures and to the -dev member.
REAL_RUNTIME = {
    'ca-certificates-bundle': '20261020-r1', 'gdbm': '1.26-r10',
    'glibc-2.44': '2.44-r24', 'glibc-2.44-locale-posix': '2.44-r24',
    'ld-linux-2.44': '2.44-r24', 'libbrotlicommon1': '1.2.1-r4',
    'libbrotlidec1': '1.2.1-r4', 'libbrotlienc1': '1.2.1-r4',
    'libbz2-1': '1.0.8-r31', 'libexpat1': '2.10.0-r1',
    'libffi': '3.8.1-r0', 'libgcc': '16.2.0-r5',
    'libstdc++': '16.2.0-r5', 'libuuid': '2.42.4-r3',
    'mpdecimal': '4.0.1-r7', 'ncurses': '6.6.20261121-r0',
    'ncurses-terminfo-base': '6.6.20261121-r0', 'openssl-4.0-libcrypto': '4.0.3-r8',
    'openssl-4.0-libssl': '4.0.3-r8', 'openssl-provider-legacy-allowed': '4.1.0-r1',
    'py3-pip-wheel': '26.2.2-r3', 'python-3.13': '3.13.18_git20261122-r0',
    'python-3.13-base': '3.13.18_git20261122-r0', 'readline': '8.3-r4',
    'sqlite-libs': '3.54.1-r1', 'tzdata': '2026f-r1',
    'wolfi-baselayout': '20230201-r31', 'xz': '5.8.4-r2',
    'zlib': '1.4-r0'}
MEMBERS = ('python3-13', 'python3-13-dev')


def spdx(packages, arch):
    """An SPDX 2.3 document with the shape of the SBOMs apko writes: a container, and one package per APK with its purl."""
    items = [{'SPDXID': 'SPDXRef-Package-Image-sha256-0', 'name': 'sha256:0', 'versionInfo': 'sha256:0', 'description': 'apko container image'}]
    for name, version in sorted(packages.items()):
        encoded = name.replace('+', '%2B')
        items.append({'SPDXID': f'SPDXRef-Package-apk-{name}', 'name': name, 'versionInfo': version,
                      'externalRefs': [{'referenceCategory': 'PACKAGE-MANAGER', 'referenceType': 'purl',
                                        'referenceLocator': f'pkg:apk/wolfi/{encoded}@{version}?arch={arch}&distro=wolfi'}]})
    return {'spdxVersion': 'SPDX-2.3', 'name': 'sbom', 'packages': items}


def _entry(name):
    """A zip entry with a fixed date, so the bytes (and their digest) do not depend on the second the test runs in."""
    return zipfile.ZipInfo(name, date_time=(2026, 11, 24, 0, 0, 0))


def sbom_zip(packages=None, members=MEMBERS, arches=ARCHES, extra=(), skip=()):
    packages = REAL_RUNTIME if packages is None else packages
    out = io.BytesIO()
    with zipfile.ZipFile(out, 'w') as archive:
        for member in members:
            archive.writestr(_entry(f'{member}.oci/validated-index.json'), '{}')
            archive.writestr(_entry(f'{member}.oci/sbom/sbom-index.spdx.json'), '{}')
            for arch in arches:
                if (member, arch) in skip:
                    continue
                name = f'{member}.oci/sbom/sbom-{arch}.spdx.json'
                archive.writestr(_entry(name), json.dumps(spdx(packages, arch)))
        for name, data in extra:
            archive.writestr(_entry(name), data)
    return out.getvalue()


def digest(data):
    return 'sha256:' + hashlib.sha256(data).hexdigest()


def index_of(versions, arch='x86_64', built=BUILT):
    """The verified index (as ``read_index`` returns it) of ``{package: [versions]}``."""
    return signed_index([record(name, version, arch, built) for name, items in versions.items() for version in items])


