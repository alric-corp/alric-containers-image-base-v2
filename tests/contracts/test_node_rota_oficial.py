"""Static checks of the Node.js alternative route (#217, D21): the Factory recipe that packages the official
nodejs.org binary for nodejs24, its pins, the signed manifest, the pinned release keys, and that no image uses
the route yet.

Nothing is built or downloaded here. bash runs release/<unit>/check-recipe-pins.sh, which reads text files,
and `bash -n` over the release scripts. The OpenPGP signature of SHASUMS256.txt is checked in this file with
the standard library (RSA with PKCS#1 v1.5, and Ed25519 by RFC 8032) against the key files pinned in
release/<unit>/keys. No network, no GnuPG, no AWS.

Versions and hashes are not written here: the recipe is compared with its PINS, PINS with the signed manifest
and the manifest with the pinned keys, so a mechanical update (D19) changes only the recipe and the release
directory. What this does not prove: that a pinned key is still valid upstream (verify-release.sh checks
expiry and revocation with GnuPG; this file does not), that the tarballs hold the pinned bin/node
(derive-binary-hash.sh, and the recipe again at build time), that melange builds the recipe (CI), and that
an image keeps its paths and variables after the unit switches route (the consumer smoke, #210).
"""
import base64
import hashlib
import os
import re
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PIPELINE = ROOT / 'pipeline'
MELANGE = PIPELINE / 'melange'
RELEASE = PIPELINE / 'release'
# The unit, the Wolfi package its images use today and the runtime dependencies of that package that are not
# shared libraries (.PKGINFO of nodejs-24 24.22.3-r2, read on 2026-11-19).
UNITS = {'nodejs24': ('nodejs-24', ['ca-certificates-bundle']), 'nodejs26': ('nodejs-26', ['ca-certificates-bundle'])}
PLATFORMS = (('x86_64', 'x64'), ('aarch64', 'arm64'))
SCRIPTS = ('check-recipe-pins.sh', 'verify-release.sh', 'derive-binary-hash.sh')
SOURCE_COMMIT = '481637f813e912c4aa3622d7964ab426c97b8e8d'
# The units whose release folder, key anchor and coverage evidence do not depend on the version a mechanical update
# (D19) moves to: nodejs22 has its route active, nodejs24 is ready. UNITS keeps the unit-specific route checks.
VERSION_AGNOSTIC_UNITS = ('nodejs22', 'nodejs24', 'nodejs26')
BASH = shutil.which('bash')


def package(unit):
    return 'image-base-nodejs-' + unit.removeprefix('nodejs')


def recipe_path(unit):
    return MELANGE / f'{package(unit)}.yaml'


def recipe(unit):
    return recipe_path(unit).read_text(encoding='utf-8')


def field(text, name):
    """The value of a top-level field of `package:`, at two spaces of indentation."""
    values = [m.group(1) for m in re.finditer(rf'^  {name}: (.*)$', text, re.M)]
    if len(values) != 1:
        raise AssertionError(f'{name}: {values}')
    return values[0].strip('"')


def block(text, header):
    """The items of a list under `header` (a line ending in a colon), at the next level of indentation."""
    lines = text.splitlines()
    start = lines.index(header)
    indent = len(header) - len(header.lstrip()) + 2
    items = []
    for line in lines[start + 1:]:
        if not line.strip() or line.strip().startswith('#'):
            continue
        if len(line) - len(line.lstrip()) < indent:
            break
        if line.startswith(' ' * indent + '- '):
            items.append(line.strip()[2:])
    return items


def release(unit):
    """The release directory the recipe names: release/<unit>/v<version>."""
    return RELEASE / unit / ('v' + field(recipe(unit), 'version'))


def releases(unit):
    return sorted(path for path in (RELEASE / unit).iterdir() if path.is_dir() and path.name not in ('keys', 'coverage'))


def pins(directory):
    found = {'version': [], 'signer': [], 'tarball': {}, 'binary': {}}
    for line in (directory / 'PINS').read_text(encoding='utf-8').splitlines():
        fields = line.split()
        if not fields or fields[0].startswith('#'):
            continue
        if fields[0] in ('version', 'signer'):
            found[fields[0]].append(fields[1])
        elif fields[0] in ('tarball', 'binary'):
            found[fields[0]][fields[1]] = fields[2]
    return found


def pinned_keys(unit):
    """keys/PINNED as rows of (fingerprint, SHA-256 of the file, file name, extra fields)."""
    rows = []
    for line in (RELEASE / unit / 'keys' / 'PINNED').read_text(encoding='utf-8').splitlines():
        if line.strip() and not line.startswith('#'):
            fields = line.split() + ['', '']
            rows.append((fields[0], fields[1], fields[2], [item for item in fields[3:] if item]))
    return rows


def key_text(unit, fingerprint):
    return (RELEASE / unit / 'keys' / f'{fingerprint}.asc').read_text(encoding='utf-8')


def check(recipe_file, release_dir, unit='nodejs24'):
    assert BASH, 'bash is required: the checker is a bash script'
    done = subprocess.run([BASH, str(RELEASE / unit / 'check-recipe-pins.sh'), str(recipe_file), str(release_dir)],
                          capture_output=True, text=True, timeout=600, check=False)
    return done.returncode, done.stdout


def flip(value):
    return value[:-1] + ('0' if value[-1] != '0' else '1')


# OpenPGP: only what checking a v4 signature by a primary key needs (RFC 4880 and RFC 9580). Other packet
# forms raise. Any other difference (version, type, subkey, algorithm, hash) leaves the signature unverified,
# because it changes the signed bytes or the key that checks them; the key files are pinned by SHA-256.
DIGEST_INFO = {8: bytes.fromhex('3031300d060960864801650304020105000420'),
               10: bytes.fromhex('3051300d060960864801650304020305000440')}
HASHES = {8: hashlib.sha256, 10: hashlib.sha512}
ED25519_OID = bytes.fromhex('2b06010401da470f01')


def dearmor(text):
    """The bytes of an ASCII-armored block: the base64 lines after the blank line, without the checksum."""
    lines = text.strip().splitlines()
    return base64.b64decode(''.join(line for line in lines[lines.index('') + 1:-1] if not line.startswith('=')))


def packets(data):
    """(tag, body) of each packet, for the length forms that keys and signatures use."""
    i = 0
    while i < len(data):
        tag, i = data[i], i + 1
        if tag & 0xC0 == 0xC0 and data[i] < 192:
            kind, length, i = tag & 0x3F, data[i], i + 1
        elif tag & 0xC0 == 0xC0 and data[i] < 224:
            kind, length, i = tag & 0x3F, ((data[i] - 192) << 8) + data[i + 1] + 192, i + 2
        elif tag & 0xC0 == 0xC0 and data[i] == 255:
            kind, length, i = tag & 0x3F, struct.unpack('>I', data[i + 1:i + 5])[0], i + 5
        elif tag & 0xC0 == 0x80 and tag & 3 < 3:
            width = 1 << (tag & 3)
            kind, length, i = (tag >> 2) & 0x0F, int.from_bytes(data[i:i + width], 'big'), i + width
        else:
            raise ValueError(f'packet form {tag:#x} not accepted')
        yield kind, data[i:i + length]
        i += length


def mpi(blob, offset):
    size = (struct.unpack('>H', blob[offset:offset + 2])[0] + 7) // 8
    return int.from_bytes(blob[offset + 2:offset + 2 + size], 'big'), offset + 2 + size


def primary_key(armored):
    """(v4 fingerprint, algorithm, public material) of the first packet of a key file; material None if unknown."""
    kind, body = next(packets(dearmor(armored)))
    fingerprint = hashlib.sha1(b'\x99' + struct.pack('>H', len(body)) + body).hexdigest().upper()
    if kind == 6 and body[5] == 1:
        n, offset = mpi(body, 6)
        return fingerprint, 1, (n, mpi(body, offset)[0])
    if kind == 6 and body[5] == 22 and body[7:7 + body[6]] == ED25519_OID:
        return fingerprint, 22, mpi(body, 7 + body[6])[0].to_bytes(33, 'big')[1:]
    return fingerprint, body[5], None


def parse_signature(body):
    """Algorithm, hash, hashed part and the signature values of a v4 signature packet."""
    hashed_end = 6 + struct.unpack('>H', body[4:6])[0]
    offset = hashed_end + 2 + struct.unpack('>H', body[hashed_end:hashed_end + 2])[0] + 2
    values = []
    while offset < len(body):
        value, offset = mpi(body, offset)
        values.append(value)
    material = values[0] if body[2] == 1 else b''.join(value.to_bytes(32, 'big') for value in values)
    return {'algorithm': body[2], 'hash': body[3], 'hashed_part': body[:hashed_end], 'material': material}


def signed_digest(data, sig):
    """What a v4 signature signs: the data, then its own hashed part and trailer."""
    part = sig['hashed_part']
    return HASHES[sig['hash']](data + part + b'\x04\xff' + struct.pack('>I', len(part))).digest()


# Ed25519 verification, the reference code of RFC 8032, section 6.
P = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)


def _add(a, b):
    A, B = (a[1] - a[0]) * (b[1] - b[0]) % P, (a[1] + a[0]) * (b[1] + b[0]) % P
    C, E = 2 * a[3] * b[3] * D % P, 2 * a[2] * b[2] % P
    return ((B - A) * (E - C) % P, (E + C) * (B + A) % P, (E - C) * (E + C) % P, (B - A) * (B + A) % P)


def _mul(scalar, point):
    result = (0, 1, 1, 0)
    while scalar > 0:
        if scalar & 1:
            result = _add(result, point)
        point, scalar = _add(point, point), scalar >> 1
    return result


def _recover_x(y, sign):
    if y >= P:
        return None
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P)
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = x * SQRT_M1 % P
    if (x * x - x2) % P != 0:
        return None
    return P - x if (x & 1) != sign else x


def _decompress(data):
    y = int.from_bytes(data, 'little')
    sign, y = y >> 255, y & ((1 << 255) - 1)
    x = _recover_x(y, sign)
    return None if x is None else (x, y, 1, x * y % P)


_GY = 4 * pow(5, P - 2, P) % P
_G = (_recover_x(_GY, 0), _GY, 1, _recover_x(_GY, 0) * _GY % P)


def ed25519_verify(public, message, sig):
    A, R = _decompress(public), _decompress(sig[:32])
    s = int.from_bytes(sig[32:], 'little')
    if A is None or R is None or s >= L:
        return False
    h = int.from_bytes(hashlib.sha512(sig[:32] + public + message).digest(), 'little') % L
    left, right = _mul(s, _G), _add(R, _mul(h, A))
    return (left[0] * right[2] - right[0] * left[2]) % P == 0 and (left[1] * right[2] - right[1] * left[2]) % P == 0


def signs(algorithm, key, hash_id, digest, material):
    """The public-key step alone: does `material` sign `digest` with `key`? Ed25519, or RSA with PKCS#1 v1.5."""
    if algorithm == 22:
        return ed25519_verify(key, digest, material)
    n, e = key
    size = (n.bit_length() + 7) // 8
    prefix = DIGEST_INFO[hash_id]
    expected = b'\x00\x01' + b'\xff' * (size - 3 - len(prefix) - len(digest)) + b'\x00' + prefix + digest
    return material < n and pow(material, e, n).to_bytes(size, 'big') == expected


def malleable(algorithm, key, material):
    """The same signature plus the group order (L for Ed25519, n for RSA): another encoding a check must refuse."""
    if algorithm == 22:
        return material[:32] + (int.from_bytes(material[32:], 'little') + L).to_bytes(32, 'little')
    return material + key[0]


def verify(document, detached, armored_key):
    """True only when the signature packet of `detached` signs `document` with the primary key of `armored_key`."""
    (_, body), = [packet for packet in packets(detached) if packet[0] == 2]
    sig = parse_signature(body)
    _, algorithm, key = primary_key(armored_key)
    return sig['algorithm'] == algorithm and signs(algorithm, key, sig['hash'], signed_digest(document, sig),
                                                   sig['material'])


def self_certifications(armored_key, change=b''):
    """(user ID, signature, digest) of each SHA-256 or SHA-512 self-certification of a key file that checks
    against its primary key. `change` is appended to each user ID first: a negative control, none may check."""
    found = list(packets(dearmor(armored_key)))
    key = found[0][1]
    _, algorithm, material = primary_key(armored_key)
    certified, uid = [], None
    for kind, body in found[1:]:
        if kind in (13, 14, 17):
            uid = body + change if kind == 13 else None
        elif kind == 2 and uid is not None and 0x10 <= body[1] <= 0x13 and body[3] in HASHES:
            sig = parse_signature(body)
            digest = signed_digest(b'\x99' + struct.pack('>H', len(key)) + key + b'\xb4' + struct.pack('>I', len(uid))
                                   + uid, sig)
            if sig['algorithm'] == algorithm and signs(algorithm, material, sig['hash'], digest, sig['material']):
                certified.append((uid, sig, digest))
    return certified


class CheckerTests(unittest.TestCase):
    def test_each_recipe_matches_its_pins(self):
        for unit in UNITS:
            with self.subTest(unit=unit):
                code, out = check(recipe_path(unit), release(unit), unit)
                self.assertEqual(code, 0, out)
                self.assertEqual(out.splitlines()[-2:], [f'version {pins(release(unit))["version"][0]}', 'RESULT PASS'])

    def test_the_release_scripts_are_executable_bash(self):
        for unit in UNITS:
            for name in SCRIPTS:
                with self.subTest(unit=unit, script=name):
                    script = RELEASE / unit / name
                    self.assertTrue(os.access(script, os.X_OK))
                    done = subprocess.run([BASH, '-n', str(script)], capture_output=True, text=True, timeout=600)
                    self.assertEqual((done.returncode, done.stderr), (0, ''))

    def test_the_scripts_are_one_file_in_every_unit(self):
        for name in SCRIPTS:
            with self.subTest(script=name):
                self.assertEqual(len({(RELEASE / unit / name).read_bytes() for unit in UNITS}), 1)

    def test_a_recipe_never_passes_with_the_pins_of_another_version(self):
        for unit in UNITS:
            with self.subTest(unit=unit), tempfile.TemporaryDirectory() as work:
                version = pins(release(unit))['version'][0]
                text = (release(unit) / 'PINS').read_text(encoding='utf-8')
                self.assertEqual(text.count(f'version {version}\n'), 1)
                (Path(work) / 'PINS').write_text(text.replace(f'version {version}\n', 'version 26.13.1\n'),
                                                 encoding='utf-8')
                code, out = check(recipe_path(unit), Path(work), unit)
                self.assertEqual((code, out.splitlines()[-1]), (1, f'RESULT FAIL version: recipe {version}, PINS 26.13.1'))


class CheckerNegativeControlTests(unittest.TestCase):
    """Each control changes one thing in a copy and expects the code of the rule that must catch it."""

    def mutated(self, unit, recipe_edit=None, pins_edit=None):
        text, pinned = recipe(unit), (release(unit) / 'PINS').read_text(encoding='utf-8')
        for edit, name in ((recipe_edit, 'recipe'), (pins_edit, 'PINS')):
            if edit is None:
                continue
            old, new = edit
            self.assertEqual((text if name == 'recipe' else pinned).count(old), 1, (name, old))
            if name == 'recipe':
                text = text.replace(old, new)
            else:
                pinned = pinned.replace(old, new)
        with tempfile.TemporaryDirectory() as work:
            (Path(work) / 'release').mkdir()
            (Path(work) / 'release' / 'PINS').write_text(pinned, encoding='utf-8')
            (Path(work) / 'recipe.yaml').write_text(text, encoding='utf-8')
            return check(Path(work) / 'recipe.yaml', Path(work) / 'release', unit)

    def assertFails(self, result, code, reason):
        """The checker stops at the rule expected: its code and the reason that rule prints."""
        returned, out = result
        self.assertEqual(returned, 1, out)
        last = out.splitlines()[-1]
        self.assertTrue(last.startswith(f'RESULT FAIL {code}: '), out)
        self.assertIn(reason, last)

    def test_every_rule_catches_its_change(self):
        for unit in UNITS:
            pinned = pins(release(unit))
            version, signer = pinned['version'][0], pinned['signer'][0]
            x64 = pinned['tarball'][f'node-v{version}-linux-x64.tar.xz']
            arm64 = pinned['tarball'][f'node-v{version}-linux-arm64.tar.xz']
            amd64_node, arm64_node = pinned['binary']['x86_64'], pinned['binary']['aarch64']
            uri = 'uri: https://nodejs.org/dist/v${{package.version}}/node-v${{package.version}}-linux-'
            arm64_block = (f"  - if: ${{{{build.arch}}}} == 'aarch64'\n    uses: fetch\n    with:\n      {uri}arm64.tar.xz\n"
                           f"      expected-sha256: {arm64}\n      purl-name: node\n"
                           "      purl-version: ${{package.version}}\n\n")
            arm64_line = f'tarball node-v{version}-linux-arm64.tar.xz {arm64}\n'
            given_twice = 'a line out of form or a pin given twice'
            per_arch = 'expected one fetch per architecture and no other'
            cases = {
                'tarball hash of the recipe': ('tarball', 'x86_64: recipe ',
                                               (f'expected-sha256: {x64}', f'expected-sha256: {flip(x64)}'), None),
                'tarball hash of PINS': ('tarball', 'aarch64: recipe ', None,
                                         (f'linux-arm64.tar.xz {arm64}', f'linux-arm64.tar.xz {flip(arm64)}')),
                'bin/node of the recipe': ('binary', 'x86_64: the recipe does not pin',
                                           (f'x86_64) expected={amd64_node} ;;', f'x86_64) expected={flip(amd64_node)} ;;'),
                                           None),
                'bin/node of PINS': ('binary', 'aarch64: the recipe does not pin', None,
                                     (f'binary aarch64 {arm64_node}', f'binary aarch64 {flip(arm64_node)}')),
                'second case line': ('binary', 'x86_64: expected one case line',
                                     ('        *) echo', f'        x86_64) expected={amd64_node} ;;\n        *) echo'), None),
                'arm64 fetch removed': ('fetch', per_arch, (arm64_block, ''), None),
                'arm64 fetch given twice': ('fetch', per_arch, (arm64_block, arm64_block + arm64_block), None),
                'fetch of a third architecture': ('fetch', per_arch,
                                                  (arm64_block, arm64_block + arm64_block.replace("'aarch64'", "'riscv64'")),
                                                  None),
                'two blocks of one architecture': ('fetch', 'x86_64: 2 blocks for this architecture',
                                                   (arm64_block, arm64_block.replace("'aarch64'", "'x86_64'")), None),
                'arm64 block that is not a fetch': ('fetch', 'aarch64: the block is not a fetch',
                                                    (arm64_block, arm64_block.replace('    uses: fetch\n', '    uses: patch\n')
                                                     + '  - name: a fetch outside the blocks\n    uses: fetch\n\n'), None),
                'musl build': ('uri', 'aarch64: https://nodejs.org/dist/',
                               (uri + 'arm64.tar.xz', uri + 'arm64-musl.tar.xz'), None),
                'unofficial builds host': ('uri', 'x86_64: https://unofficial-builds.nodejs.org/',
                                           (uri + 'x64', uri.replace('nodejs.org', 'unofficial-builds.nodejs.org') + 'x64'),
                                           None),
                'uri over http': ('uri', 'aarch64: http://nodejs.org/', (uri + 'arm64', uri.replace('https://', 'http://') + 'arm64'),
                                  None),
                'gzip tarball': ('uri', 'x86_64: https://nodejs.org/dist/', (uri + 'x64.tar.xz', uri + 'x64.tar.gz'), None),
                'version of the recipe': ('version', f'recipe 24.0.0, PINS {version}',
                                          (f'version: "{version}"', 'version: "24.0.0"'), None),
                'page of the package': ('url', f'the url of the recipe is not the v{version} directory',
                                        (f'  url: https://nodejs.org/dist/v{version}/', '  url: https://example.invalid/'),
                                        None),
                'tarball given twice': ('pins', given_twice, None, (arm64_line, arm64_line + arm64_line)),
                'version given twice': ('pins', given_twice, None, (f'version {version}\n', f'version {version}\nversion {version}\n')),
                'signer given twice': ('pins', given_twice, None, (f'signer {signer}\n', f'signer {signer}\nsigner {signer}\n')),
                'unknown line': ('pins', given_twice, None, (f'version {version}\n', f'version {version}\nkey {signer}\n')),
                'version out of form': ('pins', 'is not a Node.js release', None, (f'version {version}\n', 'version 24.22\n')),
                'signer out of form': ('pins', 'is not a primary fingerprint', None,
                                       (f'signer {signer}\n', f'signer {signer.lower()}\n')),
                'hash out of form': ('pins', 'is not a SHA-256', None,
                                     (f'binary x86_64 {amd64_node}', f'binary x86_64 {amd64_node[:-1]}')),
                'arm64 tarball absent': ('pins', 'expected two tarballs', None, (arm64_line, '')),
                'third tarball': ('pins', 'expected two tarballs', None,
                                  (arm64_line, arm64_line + arm64_line.replace('linux-arm64', 'headers'))),
                'binary absent': ('pins', 'expected two binaries', None, (f'binary aarch64 {arm64_node}\n', '')),
                'tarball of another platform': ('pins', f'PINS has no node-v{version}-linux-arm64.tar.xz', None,
                                                (arm64_line, arm64_line.replace('linux-arm64', 'linux-ppc64le'))),
                'binary of another architecture': ('pins', 'PINS has no aarch64 binary', None,
                                                   (f'binary aarch64 {arm64_node}', f'binary riscv64 {arm64_node}')),
            }
            for name, (code, reason, recipe_edit, pins_edit) in cases.items():
                with self.subTest(unit=unit, change=name):
                    self.assertFails(self.mutated(unit, recipe_edit, pins_edit), code, reason)


class SignedManifestTests(unittest.TestCase):
    def test_the_unit_folder_holds_only_the_route_files(self):
        for unit in UNITS:
            with self.subTest(unit=unit):
                found = sorted(p.name for p in (RELEASE / unit).iterdir())
                declared = ['API_DIFF', 'IMAGE_ENV'] if unit in ('nodejs24', 'nodejs26') else []      # the image variables and the API the unit declares when it switches (#217/7443734811, #217/7442635758)
                self.assertEqual(found, sorted(['README.md', 'coverage', 'keys', *SCRIPTS, *declared] + [p.name for p in releases(unit)]))

    def test_each_release_holds_its_pins_and_the_signed_manifest_only(self):
        for unit in UNITS:
            with self.subTest(unit=unit):
                self.assertIn(release(unit), releases(unit))
                for directory in releases(unit):
                    self.assertRegex(directory.name, r'\Av(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)\Z')
                    self.assertEqual(sorted(p.name for p in directory.iterdir()), ['PINS', 'SHASUMS256.txt', 'SHASUMS256.txt.sig'])
                    self.assertEqual(pins(directory)['version'], [directory.name[1:]])

    def test_the_pinned_tarballs_are_lines_of_the_manifest(self):
        for unit in UNITS:
            for directory in releases(unit):
                with self.subTest(unit=unit, release=directory.name):
                    version, pinned = directory.name[1:], pins(directory)
                    self.assertEqual(sorted(pinned['tarball']), sorted(f'node-v{version}-linux-{p}.tar.xz' for _, p in PLATFORMS))
                    self.assertEqual(sorted(pinned['binary']), sorted(arch for arch, _ in PLATFORMS))
                    manifest = [line.split() for line in (directory / 'SHASUMS256.txt').read_text(encoding='utf-8').splitlines()]
                    for name, sha in pinned['tarball'].items():
                        self.assertEqual([row for row in manifest if row[1:] == [name]], [[sha, name]])

    def test_the_manifest_is_signed_by_the_pinned_signer(self):
        for unit in UNITS:
            for directory in releases(unit):
                with self.subTest(unit=unit, release=directory.name):
                    signer, = pins(directory)['signer']
                    self.assertIn(signer, [row[0] for row in pinned_keys(unit)])
                    self.assertTrue(verify((directory / 'SHASUMS256.txt').read_bytes(),
                                           (directory / 'SHASUMS256.txt.sig').read_bytes(), key_text(unit, signer)))

    def test_the_signature_check_refuses_any_change(self):
        """Negative controls of the check itself: each must fail on its own, in the public-key step."""
        for unit in UNITS:
            directory = release(unit)
            signer, = pins(directory)['signer']
            document = (directory / 'SHASUMS256.txt').read_bytes()
            detached = (directory / 'SHASUMS256.txt.sig').read_bytes()
            algorithm = primary_key(key_text(unit, signer))[1]
            same = next(row[0] for row in pinned_keys(unit) if row[0] != signer
                        and primary_key(key_text(unit, row[0]))[1] == algorithm)
            other = next(row[0] for row in pinned_keys(unit) if primary_key(key_text(unit, row[0]))[1] != algorithm)
            cases = {'a changed manifest': (document.replace(b'linux-arm64.tar.xz', b'linux-arm64.tar.gz', 1), detached, signer),
                     'a changed signature': (document, detached[:-3] + bytes([detached[-3] ^ 1]) + detached[-2:], signer),
                     'another releaser, same algorithm': (document, detached, same),
                     'another releaser, other algorithm': (document, detached, other)}
            for name, (doc, sig, fingerprint) in cases.items():
                with self.subTest(unit=unit, change=name):
                    self.assertNotEqual((doc, sig, fingerprint), (document, detached, signer))
                    self.assertFalse(verify(doc, sig, key_text(unit, fingerprint)))
            with self.subTest(unit=unit, change='another digest, or the signature plus the group order'):
                (_, body), = [packet for packet in packets(detached) if packet[0] == 2]
                sig = parse_signature(body)
                key = primary_key(key_text(unit, signer))[2]
                digest = signed_digest(document, sig)
                self.assertTrue(signs(algorithm, key, sig['hash'], digest, sig['material']))
                for wrong in (bytes([digest[0] ^ 1]) + digest[1:], bytes(len(digest))):
                    self.assertFalse(signs(algorithm, key, sig['hash'], wrong, sig['material']))
                self.assertFalse(signs(algorithm, key, sig['hash'], digest, malleable(algorithm, key, sig['material'])))


class KeyTests(unittest.TestCase):
    def test_pinned_has_one_form(self):
        for unit in UNITS:
            with self.subTest(unit=unit):
                rows = pinned_keys(unit)
                self.assertGreater(len(rows), 0)
                self.assertEqual(len({row[0] for row in rows}), len(rows))
                for fingerprint, sha, name, extra in rows:
                    self.assertRegex(fingerprint, r'\A[0-9A-F]{40}\Z')
                    self.assertRegex(sha, r'\A[0-9a-f]{64}\Z')
                    self.assertEqual((name, extra), (f'{fingerprint}.asc', []))

    def test_each_key_file_has_its_hash_and_one_primary_key_of_its_fingerprint(self):
        for unit in UNITS:
            for fingerprint, sha, name, _ in pinned_keys(unit):
                with self.subTest(unit=unit, key=fingerprint):
                    path = RELEASE / unit / 'keys' / name
                    self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), sha)
                    text = path.read_text(encoding='utf-8')
                    self.assertEqual([kind for kind, _ in packets(dearmor(text))].count(6), 1)
                    found, algorithm, material = primary_key(text)
                    self.assertEqual(found, fingerprint)
                    self.assertIn(algorithm, (1, 22))
                    self.assertIsNotNone(material)

    def test_each_key_certifies_its_user_ids_with_its_primary_key(self):
        """The verifier on every pinned key, RSA and Ed25519, with the self-signatures of the key files."""
        algorithms = set()
        for unit in UNITS:
            for fingerprint, _, _, _ in pinned_keys(unit):
                with self.subTest(unit=unit, key=fingerprint):
                    text = key_text(unit, fingerprint)
                    _, algorithm, key = primary_key(text)
                    found = self_certifications(text)
                    self.assertNotEqual(found, [])
                    self.assertEqual(self_certifications(text, change=b' '), [])
                    for _, sig, digest in found:
                        self.assertFalse(signs(algorithm, key, sig['hash'], digest,
                                               malleable(algorithm, key, sig['material'])))
                    algorithms.add(algorithm)
        self.assertEqual(algorithms, {1, 22})

    def test_the_folder_holds_only_the_pinned_keys(self):
        for unit in UNITS:
            with self.subTest(unit=unit):
                files = sorted(p.name for p in (RELEASE / unit / 'keys').iterdir())
                self.assertEqual(files, sorted(['PINNED'] + [row[2] for row in pinned_keys(unit)]))

    def test_pinned_names_where_the_keys_come_from(self):
        """The tag names when the keys were pinned, not the version the PINS has now: a mechanical update does not edit PINNED.

        The identity of the keys stays checked where it matters: the fingerprints of keys/PINNED against the files,
        and the signature of every manifest against them (SignedManifestTests), neither of which this relaxes.
        """
        for unit in VERSION_AGNOSTIC_UNITS:
            with self.subTest(unit=unit):
                text = (RELEASE / unit / 'keys' / 'PINNED').read_text(encoding='utf-8')
                self.assertIn(SOURCE_COMMIT, text)
                self.assertIn('nodejs/release-keys', text)
                self.assertRegex(text, r'(?m)\btag v[0-9]+\.[0-9]+\.[0-9]+\b')


class CoverageTests(unittest.TestCase):
    """coverage/assessment.json of the pinned version (D41), in the schema of the nodejs22 assessment."""
    PRIMARY = ('nodejs/node', 'madler/zlib', 'openssl/openssl', 'CVEProject/cvelistV5')
    PROOFS = ('unresolved_v1', 'primary_json_version_ranges_v1', 'zlib_negative_length_signed_shift_v1')

    def document(self, unit):
        import json
        return json.loads((RELEASE / unit / 'coverage' / 'assessment.json').read_text(encoding='utf-8'))

    def test_the_document_has_the_schema_of_the_nodejs22_assessment(self):
        for unit in VERSION_AGNOSTIC_UNITS:
            with self.subTest(unit=unit):
                document = self.document(unit)
                self.assertEqual(sorted(document), ['review_basis', 'schema_version', 'scope', 'sources', 'subjects'])
                self.assertEqual((document['schema_version'], document['scope']), (1, 'official-node-embedded'))
                if unit in UNITS:  # the nodejs22 folder also keeps the inputs of its assessment (control, advisories)
                    self.assertEqual(sorted(p.name for p in (RELEASE / unit / 'coverage').iterdir()),
                                     ['assessment.json', 'd46-sources', 'non-regression.json'] if unit == 'nodejs24' else ['assessment.json'])
                for reference in document['review_basis']:
                    self.assertEqual(sorted(reference), ['bytes', 'id', 'scope_note', 'sha256', 'url'])
                    self.assertTrue(reference['url'].startswith('https://'))
                    self.assertRegex(reference['sha256'], r'\A[0-9a-f]{64}\Z')
                    self.assertIs(type(reference['bytes']), int)

    def test_each_subject_is_the_exact_executable_of_its_architecture_and_the_recipe_release_has_one(self):
        """D41 evidence may name a candidate version before its PINS exists (the generator contract orders the evidence
        first), so the assessment may carry more subjects than the PINS of the recipe. It never carries one without an
        exact hash: the release the recipe names has an exact subject per architecture, no hash repeats, and a subject
        that names a version with a PINS in the repository agrees with that PINS. The build gate then uses only the
        subject whose hash is the executable it measures (build_tests/test_node_gate.py)."""
        machines = {'amd64': 62, 'arm64': 183}
        for unit in VERSION_AGNOSTIC_UNITS:
            with self.subTest(unit=unit):
                subjects = self.document(unit)['subjects']
                self.assertEqual({s['architecture'] for s in subjects}, set(machines))
                for subject in subjects:
                    self.assertEqual(subject['elf_machine'], machines[subject['architecture']])
                    self.assertRegex(subject['node_sha256'], r'\A[0-9a-f]{64}\Z')
                keys = [(s['architecture'], s['node_sha256']) for s in subjects]
                self.assertEqual(len(keys), len(set(keys)))
                pinned = pins(release(unit))['binary']
                self.assertIn(('amd64', pinned['x86_64']), keys)
                self.assertIn(('arm64', pinned['aarch64']), keys)
                for subject in subjects:
                    version = subject.get('version')
                    if version is None:
                        continue
                    self.assertRegex(version, r'\A[0-9]+\.[0-9]+\.[0-9]+\Z')
                    directory = RELEASE / unit / ('v' + version)
                    if directory.is_dir():
                        wanted = pins(directory)['binary']['x86_64' if subject['architecture'] == 'amd64' else 'aarch64']
                        self.assertEqual(subject['node_sha256'], wanted)

    def test_every_measured_component_is_assessed_once_and_nothing_else(self):
        for unit in UNITS:
            for subject in self.document(unit)['subjects']:
                with self.subTest(unit=unit, architecture=subject['architecture']):
                    inventory = subject['inventory']
                    self.assertTrue(inventory)
                    for name, version in inventory.items():
                        self.assertRegex(name, r'\A[a-z][a-z0-9_]{0,63}\Z')
                        self.assertNotIn(name, ('node', 'modules', 'napi', 'cldr', 'unicode', 'tz'))
                        self.assertTrue(1 <= len(version) <= 128, name)
                    self.assertEqual([(c['name'], c['version']) for c in subject['components']], sorted(inventory.items()))

    def test_every_proof_is_known_and_names_existing_sources(self):
        for unit in UNITS:
            document = self.document(unit)
            ids = [source['id'] for source in document['sources']]
            self.assertEqual(len(ids), len(set(ids)))
            for subject in document['subjects']:
                for component in subject['components']:
                    with self.subTest(unit=unit, architecture=subject['architecture'], component=component['name']):
                        self.assertEqual(sorted(component), ['advisories', 'name', 'proof', 'unresolved_source_ids', 'version'])
                        proofs = [component['proof']] + [advisory['proof'] for advisory in component['advisories']]
                        for proof in proofs:
                            self.assertIn(proof['kind'], self.PROOFS)
                            if proof['kind'] == 'unresolved_v1':
                                self.assertTrue(proof['reason'])
                                self.assertTrue(set(proof['source_ids']) <= set(ids))
                        self.assertTrue(set(component['unresolved_source_ids']) <= set(ids))
                        advisories = [advisory['id'] for advisory in component['advisories']]
                        self.assertEqual(len(advisories), len(set(advisories)))
                        for advisory in advisories:
                            self.assertRegex(advisory, r'\ACVE-[0-9]{4}-[0-9]{4,}\Z')

    def test_embedded_sources_are_the_bytes_of_an_immutable_primary_blob(self):
        for unit in UNITS:
            for source in self.document(unit)['sources']:
                with self.subTest(unit=unit, source=source['id']):
                    self.assertEqual(sorted(source), ['bytes', 'content_b64', 'git_blob_sha', 'id', 'sha256', 'url'])
                    self.assertTrue(source['url'].startswith('https://'))
                    self.assertRegex(source['sha256'], r'\A[0-9a-f]{64}\Z')
                    if source['content_b64'] is None:
                        continue
                    body = base64.b64decode(source['content_b64'], validate=True)
                    self.assertEqual((len(body), hashlib.sha256(body).hexdigest()), (source['bytes'], source['sha256']))
                    self.assertEqual(hashlib.sha1(b'blob %d\0' % len(body) + body).hexdigest(), source['git_blob_sha'])
                    match = re.fullmatch(r'https://raw\.githubusercontent\.com/([^/]+/[^/]+)/([0-9a-f]{40})/[A-Za-z0-9_./-]+',
                                         source['url'])
                    self.assertIsNotNone(match)
                    self.assertIn(match[1], self.PRIMARY)


class RecipeTests(unittest.TestCase):
    def test_the_name_is_the_file_and_the_version_is_of_the_unit(self):
        for unit in UNITS:
            with self.subTest(unit=unit):
                text = recipe(unit)
                self.assertEqual(field(text, 'name'), package(unit))
                self.assertTrue(field(text, 'version').startswith(unit.removeprefix('nodejs') + '.'), field(text, 'version'))
                self.assertEqual(pins(release(unit))['version'], [field(text, 'version')])
                self.assertEqual(field(text, 'epoch'), '0')

    def test_it_provides_nodejs_and_declares_the_runtime_of_the_wolfi_package(self):
        for unit, (_, runtime) in UNITS.items():
            with self.subTest(unit=unit):
                text = recipe(unit)
                self.assertEqual(block(text, '    provides:'), ['nodejs=${{package.full-version}}'])
                self.assertEqual(block(text, '    runtime:') if '    runtime:' in text.splitlines() else [], runtime)

    def test_only_the_official_tarballs_are_fetched(self):
        for unit in UNITS:
            with self.subTest(unit=unit):
                uris = re.findall(r'^ +uri: (.*)$', recipe(unit), re.M)
                self.assertEqual(uris, ['https://nodejs.org/dist/v${{package.version}}/node-v${{package.version}}'
                                        f'-linux-{p}.tar.xz' for _, p in PLATFORMS])

    def test_no_step_changes_or_rebuilds_the_executable(self):
        for unit in UNITS:
            with self.subTest(unit=unit):
                steps = re.findall(r'^ +uses: (\S+)', recipe(unit), re.M)
                self.assertEqual(steps, ['fetch', 'fetch'])
                code = re.sub(r'^\s*#.*$', '', recipe(unit), flags=re.M)
                for forbidden in ('strip', 'patch', 'git-checkout', 'make', 'objcopy', 'configure'):
                    self.assertNotIn(forbidden, code)

    def test_the_executable_is_checked_before_install(self):
        for unit in UNITS:
            with self.subTest(unit=unit):
                text = recipe(unit)
                self.assertEqual(text.count('      found="$(sha256sum bin/node | awk \'{print $1}\')"\n'), 1)
                checked = text.index('      [ "$found" = "$expected" ] || {')
                self.assertLess(text.index('      found="$(sha256sum bin/node'), checked)
                self.assertLess(checked, text.index('install -D -m 0755 bin/node'))

    def test_only_the_executable_and_the_license_are_installed(self):
        for unit in UNITS:
            with self.subTest(unit=unit):
                code = re.sub(r'^\s*#.*$', '', recipe(unit), flags=re.M)
                installs = re.findall(r'^ +install .*$', code, re.M)
                self.assertEqual([line.strip() for line in installs], [
                    'install -D -m 0755 bin/node "${{targets.destdir}}/usr/bin/node"',
                    'install -D -m 0644 LICENSE "${{targets.destdir}}/usr/share/licenses/${{package.name}}/LICENSE"'])
                self.assertNotRegex(code, r'(?m)^\s+(cp|ln|mv|tar|rm)\s')
                self.assertEqual(block(recipe(unit), '  copyright:'), ['license: MIT'])

    def test_the_cpe_and_the_build_environment_of_the_node22_route(self):
        for unit in UNITS:
            with self.subTest(unit=unit):
                text = recipe(unit)
                self.assertIn('  cpe:\n    vendor: nodejs\n    product: node.js\n', text)
                self.assertEqual(block(text, '    repositories:'), ['https://packages.wolfi.dev/os'])
                self.assertEqual(block(text, '    keyring:'), ['keys/wolfi-signing.rsa.pub'])
                self.assertTrue((MELANGE / 'keys/wolfi-signing.rsa.pub').is_file())
                self.assertEqual(block(text, '    packages:'), ['busybox'])


class AnchorTests(unittest.TestCase):
    def test_the_readme_fixes_where_and_how_to_check(self):
        for unit in UNITS:
            with self.subTest(unit=unit):
                text = (RELEASE / unit / 'README.md').read_text(encoding='utf-8')
                for anchor in ('https://nodejs.org/dist/v<versão>/SHASUMS256.txt',
                               'https://nodejs.org/dist/v<versão>/SHASUMS256.txt.sig', 'nodejs/release-keys',
                               SOURCE_COMMIT, 'Muda só por PR revisado.',
                               'v=',
                               'bash verify-release.sh "v$v" keys',
                               f'bash check-recipe-pins.sh ../../melange/{package(unit)}.yaml "v$v"\n'):
                    self.assertIn(anchor, text)
                # the version of the example is a version, not necessarily the one the PINS has now
                self.assertRegex(text, r'(?m)^v=[0-9]+\.[0-9]+\.[0-9]+$')

    def test_the_readme_says_what_the_anchor_does_not_cover_and_what_differs(self):
        for unit, (wolfi, _) in UNITS.items():
            with self.subTest(unit=unit):
                text = (RELEASE / unit / 'README.md').read_text(encoding='utf-8')
                for heading in ('## Cobertura (`coverage/assessment.json`)', '## O que a âncora não cobre',
                                f'## Diferenças em relação ao `{wolfi}` do Wolfi',
                                '## O que muda na imagem, se a unidade trocar'):
                    self.assertEqual(text.count(heading + '\n'), 1, heading)
                self.assertIn('Não são reproduzidos', text)
                self.assertIn('NODE_OPTIONS=--use-openssl-ca', text)


class Nodejs24ImageEnvTests(unittest.TestCase):
    """The image variables the nodejs24 route needs when the unit switches are data in the release folder, not only prose (#217/7443734811)."""

    def test_the_declaration_has_the_variable_the_official_binary_needs_and_the_readme_points_at_it(self):
        rows = [line.split(' ', 1) for line in (RELEASE / 'nodejs24' / 'IMAGE_ENV').read_text(encoding='utf-8').splitlines()
                if line.strip() and not line.startswith('#')]
        self.assertEqual(rows, [['NODE_OPTIONS', '--use-openssl-ca']])
        readme = (RELEASE / 'nodejs24' / 'README.md').read_text(encoding='utf-8')
        self.assertIn('`IMAGE_ENV`', readme)
        self.assertIn('NODE_OPTIONS=--use-openssl-ca', readme)

    HASHES = ('RSA-MD4', 'cshake-128', 'cshake-256', 'cshake-keccak-128', 'cshake-keccak-256', 'cshake128', 'cshake256', 'md4', 'md4WithRSAEncryption')

    def test_the_api_diff_is_the_nine_hashes_wolfi_has_and_the_route_has_not_and_the_readme_points_at_it(self):
        rows = [line.split() for line in (RELEASE / 'nodejs24' / 'API_DIFF').read_text(encoding='utf-8').splitlines()
                if line.strip() and not line.startswith('#')]
        self.assertEqual(rows, [[f'crypto.getHashes:{name}', 'absent', 'present'] for name in self.HASHES])
        self.assertEqual(len(rows), 9)
        readme = (RELEASE / 'nodejs24' / 'README.md').read_text(encoding='utf-8')
        self.assertIn('`API_DIFF`', readme)
        for name in ('md4', 'RSA-MD4', 'cshake'):
            self.assertIn(name, readme)

    def test_the_api_diff_holds_only_while_the_official_binary_embeds_openssl_3(self):
        import json
        inventory = json.loads((RELEASE / 'nodejs24' / 'coverage' / 'assessment.json').read_text(encoding='utf-8'))['subjects'][0]['inventory']
        self.assertRegex(inventory['openssl'], r'\A3\.')       # another OpenSSL line in the binary is a new measurement, not a silent pass

    def test_no_framework_applies_the_declaration_yet(self):
        for name in ('nodejs24.yaml', 'nodejs24-dev.yaml'):
            self.assertNotIn('NODE_OPTIONS', (PIPELINE / 'frameworks' / name).read_text(encoding='utf-8'))


class UnitNotSwitchedTests(unittest.TestCase):
    def test_the_images_still_use_the_wolfi_package(self):
        for unit, (wolfi, _) in UNITS.items():
            with self.subTest(unit=unit):
                runtime = (PIPELINE / 'frameworks' / f'{unit}.yaml').read_text(encoding='utf-8')
                dev = (PIPELINE / 'frameworks' / f'{unit}-dev.yaml').read_text(encoding='utf-8')
                self.assertEqual(block(runtime, '  packages:'), [wolfi])
                self.assertEqual(block(dev, '  packages:'), [wolfi, 'npm', 'busybox'])
                self.assertNotIn('NODE_OPTIONS', runtime + dev)

    def test_nothing_that_builds_an_image_names_the_route_packages(self):
        names = [package(unit) for unit in UNITS]
        route = {recipe_path(unit) for unit in UNITS}
        # The gate tables are not files that build an image: since step 1 of the nodejs24 switch (#31, the gate cut
        # #31/7608358918) the node gate entry of route_select GATES and the NODE_PACKAGES line of cycle_necessity name
        # image-base-nodejs-24, so the switch finds its gate. Only these two exact lines are exempt; the name anywhere else,
        # in these two files or in any other, still fails.
        tables = {PIPELINE / 'scripts/route_select.py':
                  "    ('node', 'node_gate.py', frozenset({'image-base-nodejs-22', 'image-base-nodejs-24'})),",
                  PIPELINE / 'scripts/cycle_necessity.py':
                  "NODE_PACKAGES = {'image-base-nodejs-22': (22, 'pipeline/release/nodejs22'), "
                  "'image-base-nodejs-24': (24, 'pipeline/release/nodejs24')}"}
        found = []
        for folder in (PIPELINE, ROOT / '.github', ROOT / 'src'):
            for path in folder.rglob('*'):
                # .github/CODEOWNERS is a map of owners (the mechanical recipes have an ownerless line there), not a file that builds an image
                if not path.is_file() or path in route or RELEASE in path.parents or path == ROOT / '.github' / 'CODEOWNERS':
                    continue
                try:
                    text = path.read_text(encoding='utf-8')
                except UnicodeDecodeError:
                    continue
                if any(name in line for line in text.splitlines() if line != tables.get(path) for name in names):
                    found.append(str(path.relative_to(ROOT)))
        self.assertEqual(found, [])


if __name__ == '__main__':
    unittest.main()
