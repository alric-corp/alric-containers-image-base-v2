"""Static checks of the Python route (#217, D35, D37 and D41): the Factory recipes that compile CPython 3.13 and 3.14
from the official python.org source, their pins, the Sigstore anchor of each series, the coverage evaluation of the
embedded components, and that no image uses the route yet.

Nothing is built, verified online or downloaded here. The processes started are release/<unit>/check-recipe-pins.sh
and release/<unit>/verify-release.sh with a stub in place of cosign; both read text files. No network, no AWS.

Versions and hashes are not written here: each recipe is compared with its PINS and each PINS with the bundle kept
next to it, so a version change (D19) touches only the recipe, the release directory and the coverage. The release
manager identities are written here on purpose: they are the trust anchor of each series, read from
https://www.python.org/downloads/metadata/sigstore/ on 2026-11-19, so changing one takes a reviewed change of SIGNER
and of this file. What this does not prove: the Sigstore signature itself (verify-release.sh with the pinned cosign
does, online or with a trusted root), that melange builds the recipes (local builds in the evidence package; CI in
D36), and that an image keeps its paths and variables after a unit switches route (the consumer smoke, #210).
"""
import base64
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PIPELINE = ROOT / 'pipeline'
MELANGE = PIPELINE / 'melange'
RELEASE = PIPELINE / 'release'
UNITS = ('python3-13', 'python3-14')     # the units whose recipe applies Wolfi patches (PINS: patches-commit and patch)
ALL_UNITS = UNITS + ('python3-15',)     # every route; python3-15 applies none (PINS: no-patches)
# The release manager of each series and the OIDC issuer of their certificates (the anchor, see the docstring).
SIGNERS = {'3.13': ('thomas@python.org', 'https://accounts.google.com'),
           '3.14': ('hugo@python.org', 'https://github.com/login/oauth'),
           '3.15': ('hugo@python.org', 'https://github.com/login/oauth')}
# The configure options of Wolfi's recipes that decide what CPython embeds and what it takes from Wolfi (D41).
DECISIVE = ('--with-system-expat', '--with-system-libmpdec', '--without-ensurepip',
            '--with-builtin-hashlib-hashes=blake2', '--with-wheel-pkg-dir=/usr/share/python-wheels')
SAN, ISSUER_V1, ISSUER_V2 = '2.5.29.17', '1.3.6.1.4.1.57264.1.1', '1.3.6.1.4.1.57264.1.8'
STATES = {'ROUTE_PACKAGE', 'EMBEDDED', 'NOT_BUILT', 'REPLACED_BY_WOLFI', 'REMOVED'}
SCANNER = {'ENUMERATED_WITHOUT_ADVISORIES', 'NOT_ENUMERATED', 'WOLFI_PACKAGE', 'NOT_APPLICABLE'}
ARCHES = ('x86_64', 'aarch64')
# The prefix of the route packages. The ECR repositories of the units are image-base-python3-NN, without this dash.
ROUTE = 'image-base-python-3-'
SH = shutil.which('sh')


def series(unit):
    return '3.' + unit.removeprefix('python3-')


def recipe_path(unit):
    return MELANGE / f'image-base-python-3-{unit.removeprefix("python3-")}.yaml'


def lines(path):
    """The non-comment lines of a "key value..." file, split in fields."""
    return [line.split() for line in path.read_text(encoding='utf-8').splitlines()
            if line.strip() and not line.startswith('#')]


def release_dir(unit):
    dirs = sorted(p for p in (RELEASE / unit).iterdir() if p.is_dir() and p.name.startswith('v'))
    if len(dirs) != 1:
        raise AssertionError(f'{unit}: one release directory expected, found {[p.name for p in dirs]}')
    return dirs[0]


def pins(unit):
    found = {'patch': {}}
    for fields in lines(release_dir(unit) / 'PINS'):
        if fields[0] == 'patch':
            found['patch'][fields[1]] = fields[2]
        else:
            found.setdefault(fields[0], []).append(fields[1:])
    return found


def has_option(text, option):
    """Whether a configure option appears in a recipe as a whole word (alone, or inside $(...))."""
    return re.search(rf'(?<![\w-]){re.escape(option)}(?![\w=-])', text) is not None


def run(script, *args):
    result = subprocess.run([SH, str(script), *map(str, args)], capture_output=True, text=True, timeout=60)
    return result.returncode, result.stdout + result.stderr


def der(data, offset=0, end=None):
    """The TLV items of a DER buffer, as (tag, value bytes), recursing into constructed items."""
    end = len(data) if end is None else end
    while offset < end:
        tag = data[offset]
        length = data[offset + 1]
        offset += 2
        if length & 0x80:
            size = length & 0x7F
            length = int.from_bytes(data[offset:offset + size], 'big')
            offset += size
        value = data[offset:offset + length]
        yield tag, value
        if tag & 0x20:
            yield from der(value)
        offset += length


def oid(value):
    first, rest = divmod(value[0], 40)
    parts, number = [first, rest], 0
    for byte in value[1:]:
        number = (number << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(number)
            number = 0
    return '.'.join(map(str, parts))


def extensions(certificate):
    """The extensions of an X.509 certificate: {oid: extnValue bytes}."""
    found = {}
    for tag, value in der(certificate):
        if tag != 0x30:
            continue
        top = list(_top(value))
        if len(top) in (2, 3) and top[0][0] == 0x06 and top[-1][0] == 0x04:
            found[oid(top[0][1])] = top[-1][1]
    return found


def _top(data):
    """The TLV items at the top level of a buffer (no recursion)."""
    offset = 0
    while offset < len(data):
        tag, length = data[offset], data[offset + 1]
        offset += 2
        if length & 0x80:
            size = length & 0x7F
            length = int.from_bytes(data[offset:offset + size], 'big')
            offset += size
        yield tag, data[offset:offset + length]
        offset += length


def signer_of(bundle):
    """(SAN e-mails, issuer) of the certificate of a Sigstore bundle."""
    certificate = base64.b64decode(bundle['verificationMaterial']['certificate']['rawBytes'])
    ext = extensions(certificate)
    emails = [v.decode() for t, v in _top(next(v for t, v in _top(ext[SAN]))) if t == 0x81]
    if ISSUER_V2 in ext:
        tag, value = next(_top(ext[ISSUER_V2]))
        issuer = value.decode() if tag == 0x0C else None
    else:
        issuer = ext[ISSUER_V1].decode()
    return emails, issuer


class RecipePinsTests(unittest.TestCase):
    """check-recipe-pins.sh on each recipe, and the negative controls of each rule (code and reason)."""

    def test_each_recipe_passes_with_its_pins(self):
        for unit in ALL_UNITS:
            with self.subTest(unit=unit):
                code, out = run(RELEASE / unit / 'check-recipe-pins.sh', recipe_path(unit), release_dir(unit))
                self.assertEqual((code, out.splitlines()[-1]), (0, 'RESULT PASS'), out)
                self.assertIn(f'version {pins(unit)["version"][0][0]}', out)

    def test_the_checker_and_the_verifier_are_the_same_in_every_unit(self):
        for name in ('check-recipe-pins.sh', 'verify-release.sh', 'TOOL'):
            with self.subTest(name=name):
                first, *others = ((RELEASE / unit / name).read_bytes() for unit in ALL_UNITS)
                for other in others:
                    self.assertEqual(first, other)
        for unit in ALL_UNITS:
            for name in ('check-recipe-pins.sh', 'verify-release.sh'):
                mode = (RELEASE / unit / name).stat().st_mode
                self.assertTrue(mode & stat.S_IXUSR, f'{unit}/{name} is not executable')
                self.assertTrue((RELEASE / unit / name).read_text().startswith('#!/bin/sh\n'))

    def control(self, unit, change_recipe=None, change_pins=None):
        with tempfile.TemporaryDirectory() as temporary:
            temporary = Path(temporary)
            recipe = temporary / recipe_path(unit).name
            recipe.write_text(recipe_path(unit).read_text(encoding='utf-8'), encoding='utf-8')
            folder = temporary / release_dir(unit).name
            folder.mkdir()
            (folder / 'PINS').write_text((release_dir(unit) / 'PINS').read_text(encoding='utf-8'), encoding='utf-8')
            for path, change in ((recipe, change_recipe), (folder / 'PINS', change_pins)):
                if change:
                    before = path.read_text(encoding='utf-8')
                    after = change(before)
                    self.assertNotEqual(before, after, 'the control changed nothing')
                    path.write_text(after, encoding='utf-8')
            return run(RELEASE / unit / 'check-recipe-pins.sh', recipe, folder)

    def assertFails(self, result, code):
        status, out = result
        self.assertEqual(status, 1, out)
        self.assertRegex(out.splitlines()[-1], rf'^RESULT FAIL {re.escape(code)}: ', out)

    def test_negative_controls(self):
        def flip(text, pattern):
            match = re.search(pattern, text, re.M)
            self.assertIsNotNone(match, pattern)
            value = match.group(1)
            return text[:match.start(1)] + value[:-1] + ('0' if value[-1] != '0' else '1') + text[match.end(1):]

        def first_patch_fetch(text):
            start = text.index('  - uses: fetch\n', text.index('raw.githubusercontent.com') - 200)
            return text[:start] + text[text.index('\n\n', start) + 2:]

        source = r'Python-\$\{\{package.version\}\}\.tar\.xz\n      expected-sha256: ([0-9a-f]{64})'
        controls = {
            'tarball hash in the recipe': ('tarball', lambda t: flip(t, source), None),
            'tarball hash in PINS': ('tarball', None, lambda t: flip(t, r'^tarball \S+ ([0-9a-f]{64})$')),
            'version of the recipe': ('version', lambda t: t.replace('  version: "3.', '  version: "9.', 1), None),
            'url of another release': ('url', lambda t: re.sub(r'(  url: https://www.python.org/ftp/python/3\.\d+\.)(\d+)/',
                                                              lambda m: m.group(1) + str(int(m.group(2)) + 1) + '/', t), None),
            'package of another series': ('name', lambda t: re.sub(r'^  name: image-base-python-3-1(\d)$',
                                                                   r'  name: image-base-python-3-2\1', t, flags=re.M), None),
            'fetch only on x86_64': ('arch', lambda t: t.replace('  - uses: fetch\n    with:\n      uri: https://www.python.org',
                                                                 "  - if: ${{build.arch}} == 'x86_64'\n    uses: fetch\n"
                                                                 '    with:\n      uri: https://www.python.org', 1), None),
            'one architecture only': ('arch', lambda t: t.replace('  epoch: 0\n', '  epoch: 0\n  target-architecture:\n'
                                                                  '    - x86_64\n', 1), None),
            'patch hash in the recipe': ('patch', lambda t: flip(t, r'\.patch\n      expected-sha256: ([0-9a-f]{64})'), None),
            'patch hash in PINS': ('patch', None, lambda t: flip(t, r'^patch \S+ ([0-9a-f]{64})$')),
            'a pinned patch not fetched': ('patch', first_patch_fetch, None),
            'patch from another commit': ('fetch', lambda t: re.sub(r'(wolfi-dev/os/)[0-9a-f]{40}/', r'\g<1>' + '0' * 40 + '/',
                                                                     t, count=1), None),
            'fetch from another host': ('fetch', lambda t: t.replace('  - name: Support OpenSSL 4 ABI\n',
                                                                     '  - uses: fetch\n    with:\n      uri: https://example.org/x.patch\n'
                                                                     '      expected-sha256: ' + 'a' * 64 + '\n      extract: false\n\n'
                                                                     '  - name: Support OpenSSL 4 ABI\n', 1), None),
            'fetch without a checksum': ('fetch', lambda t: t.replace('      extract: false\n', '      extract: false\n'
                                                                      '      expected-none: true\n', 1), None),
            'patches applied out of order': ('patch', lambda t: re.sub(r'(        0001-\S+\n)(        0002-\S+\n)', r'\2\1', t), None),
            'a patch not applied': ('patch', lambda t: re.sub(r'        0007-\S+\n', '', t), None),
            'unknown line in PINS': ('pins', None, lambda t: t + 'binary x86_64 ' + 'b' * 64 + '\n'),
            'two versions in PINS': ('pins', None, lambda t: t + 'version 3.99.0\n'),
            'bundle of another file': ('pins', None, lambda t: re.sub(r'^bundle Python-\S+', 'bundle Python-other.tar.xz.sigstore',
                                                                      t, flags=re.M)),
            'malformed patches-commit': ('pins', None, lambda t: re.sub(r'^patches-commit [0-9a-f]{40}$', 'patches-commit main',
                                                                        t, flags=re.M)),
            'no patches-commit': ('pins', None, lambda t: re.sub(r'^patches-commit [0-9a-f]{40}\n', '', t, flags=re.M)),
            'one pinned patch line removed': ('patch', None, lambda t: re.sub(r'^patch \S+ [0-9a-f]{64}\n', '', t, count=1, flags=re.M)),
            'patches without any patch line and without the declaration': ('pins', None, lambda t: re.sub(r'^patch \S+ [0-9a-f]{64}\n', '', t, flags=re.M)),
        }
        patch_controls = {'patch hash in the recipe', 'patch hash in PINS', 'a pinned patch not fetched', 'patch from another commit',
                          'fetch from another host', 'fetch without a checksum', 'patches applied out of order', 'a patch not applied',
                          'malformed patches-commit', 'no patches-commit', 'one pinned patch line removed',
                          'patches without any patch line and without the declaration'}
        for unit in UNITS:
            for name, (code, recipe_change, pins_change) in controls.items():
                with self.subTest(unit=unit, control=name):
                    self.assertFails(self.control(unit, recipe_change, pins_change), code)
        # python3-15 applies no patch: the controls that need one do not exist, and the ones of the declaration take their place.
        for name, (code, recipe_change, pins_change) in controls.items():
            if name in patch_controls:
                continue
            with self.subTest(unit='python3-15', control=name):
                self.assertFails(self.control('python3-15', recipe_change, pins_change), code)
        declaration = 'no-patches 0007-Always-provide-PROTOCOL_TLSv1-and-fix-HAS_TLSv1_2-wi.patch hunk-failed\n'
        fetch = ('  - uses: fetch\n    with:\n      uri: https://raw.githubusercontent.com/wolfi-dev/os/' + 'a' * 40 +
                 '/python-3.15/0007-x.patch\n      expected-sha256: ' + 'b' * 64 + '\n      extract: false\n\n')
        declared = {
            'PINS without patches and without the declaration': ('pins', None, lambda t: t.replace(declaration, '')),
            'patches-commit with the declaration': ('pins', None, lambda t: t + 'patches-commit ' + 'a' * 40 + '\n'),
            'a patch line with the declaration': ('pins', None, lambda t: t + 'patch 0007-x.patch ' + 'b' * 64 + '\n'),
            'patches-commit without a patch line and without the declaration': ('pins', None, lambda t: t.replace(declaration, 'patches-commit ' + 'a' * 40 + '\n')),
            'the declaration twice': ('pins', None, lambda t: t + declaration),
            'the declaration with another reason': ('pins', None, lambda t: t.replace('hunk-failed', 'optional')),
            'the declaration names no patch file': ('pins', None, lambda t: t.replace('0007-Always-provide-PROTOCOL_TLSv1-and-fix-HAS_TLSv1_2-wi.patch', '0007')),
            'a patch fetched while PINS declares none': ('patch', lambda t: t.replace('  - name: Force use of system libraries\n', fetch + '  - name: Force use of system libraries\n', 1), None),
            'a patch step while PINS declares none': ('patch', lambda t: t.replace('  - name: Force use of system libraries\n', '  - name: Patch\n    uses: patch\n    with:\n      patches: |\n        0007-x.patch\n\n  - name: Force use of system libraries\n', 1), None),
        }
        for name, (code, recipe_change, pins_change) in declared.items():
            with self.subTest(unit='python3-15', control=name):
                self.assertFails(self.control('python3-15', recipe_change, pins_change), code)

    def test_the_older_units_must_have_patches_and_python3_15_must_declare_that_it_has_none(self):
        for unit in UNITS:
            with self.subTest(unit=unit):
                found = pins(unit)
                self.assertTrue(found['patch'])
                self.assertEqual(len(found['patches-commit']), 1)
                self.assertNotIn('no-patches', found)
        found = pins('python3-15')
        self.assertEqual(found['patch'], {})
        self.assertNotIn('patches-commit', found)
        self.assertEqual(found['no-patches'], [['0007-Always-provide-PROTOCOL_TLSv1-and-fix-HAS_TLSv1_2-wi.patch', 'hunk-failed']])
        text = recipe_path('python3-15').read_text(encoding='utf-8')
        self.assertNotIn('wolfi-dev/os', text.replace('Wolfi\'s python-3.15 recipe at wolfi-dev/os', ''))
        self.assertNotIn('uses: patch', text)
        # a recipe of the older units never passes with the PINS of 3.15 and the other way round
        code, out = run(RELEASE / 'python3-15' / 'check-recipe-pins.sh', recipe_path('python3-14'), release_dir('python3-15'))
        self.assertEqual(code, 1, out)

    def test_the_pins_of_one_unit_do_not_pass_the_recipe_of_the_other(self):
        code, out = run(RELEASE / UNITS[0] / 'check-recipe-pins.sh', recipe_path(UNITS[1]), release_dir(UNITS[0]))
        self.assertEqual(code, 1, out)
        self.assertRegex(out.splitlines()[-1], r'^RESULT FAIL name: ')


class AnchorTests(unittest.TestCase):
    """The Sigstore anchor of each series: SIGNER, the bundle kept byte for byte, and the pinned verifier."""

    def test_signer_is_the_release_manager_of_the_series(self):
        for unit in ALL_UNITS:
            with self.subTest(unit=unit):
                fields = lines(RELEASE / unit / 'SIGNER')
                self.assertEqual([f[0] for f in fields], ['series', 'identity', 'issuer'])
                self.assertTrue(all(len(f) == 2 for f in fields))
                found = {f[0]: f[1] for f in fields}
                self.assertEqual(found['series'], series(unit))
                self.assertEqual((found['identity'], found['issuer']), SIGNERS[series(unit)])
                self.assertEqual(pins(unit)['version'][0][0].rsplit('.', 1)[0], series(unit))

    def test_the_bundle_is_the_pinned_file_signed_by_the_pinned_identity_over_the_pinned_tarball(self):
        for unit in ALL_UNITS:
            with self.subTest(unit=unit):
                found = pins(unit)
                ((version,),), ((tarball, tarball_sha),), ((name, bundle_sha),) = found['version'], found['tarball'], found['bundle']
                self.assertEqual((tarball, name), (f'Python-{version}.tar.xz', f'Python-{version}.tar.xz.sigstore'))
                raw = (release_dir(unit) / name).read_bytes()
                self.assertEqual(hashlib.sha256(raw).hexdigest(), bundle_sha)
                bundle = json.loads(raw)
                self.assertTrue(bundle['mediaType'].startswith('application/vnd.dev.sigstore.bundle'))
                digest = bundle['messageSignature']['messageDigest']
                self.assertEqual(digest['algorithm'], 'SHA2_256')
                self.assertEqual(base64.b64decode(digest['digest']).hex(), tarball_sha)
                self.assertTrue(bundle['verificationMaterial']['tlogEntries'], 'a bundle without a transparency log entry')
                emails, issuer = signer_of(bundle)
                identity = {f[0]: f[1] for f in lines(RELEASE / unit / 'SIGNER')}
                self.assertEqual((emails, issuer), ([identity['identity']], identity['issuer']))

    def test_the_verifier_is_pinned_by_version_and_hash(self):
        fields = lines(RELEASE / UNITS[0] / 'TOOL')
        self.assertEqual([f[0] for f in fields], ['tool', 'binary', 'binary'])
        self.assertEqual(fields[0][1], 'cosign')
        self.assertRegex(fields[0][2], r'^v\d+\.\d+\.\d+$')
        self.assertEqual(sorted(f[1] for f in fields[1:]), ['linux-amd64', 'linux-arm64'])
        for _, platform, name, sha in fields[1:]:
            self.assertEqual(name, f'cosign-{platform}')
            self.assertRegex(sha, r'^[0-9a-f]{64}$')
        self.assertNotEqual(fields[1][3], fields[2][3])


class VerifyReleaseTests(unittest.TestCase):
    """verify-release.sh with a stub in place of cosign: what it refuses before the verifier, and what it asks of it."""

    def tree(self, temporary, unit, stub_pinned=True, stub_exit=0):
        unit_dir = Path(temporary) / unit
        shutil.copytree(RELEASE / unit, unit_dir)
        stub = Path(temporary) / 'cosign'
        stub.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$0.args"\n'
                        f'[ {stub_exit} = 0 ] || {{ echo "Error: stub refused"; exit {stub_exit}; }}\necho "Verified OK"\n',
                        encoding='utf-8')
        stub.chmod(0o755)
        if stub_pinned:
            tool = unit_dir / 'TOOL'
            sha = hashlib.sha256(stub.read_bytes()).hexdigest()
            text = tool.read_text(encoding='utf-8')
            tool.write_text(re.sub(r'^(binary linux-arm64 cosign-linux-arm64 )[0-9a-f]{64}$', r'\g<1>' + sha, text, flags=re.M),
                            encoding='utf-8')
        return unit_dir / release_dir(unit).name, stub

    def test_the_verifier_gets_the_pinned_identity_issuer_bundle_and_digest(self):
        for unit in UNITS:
            for root in (None, 'trusted_root.json'):
                with self.subTest(unit=unit, root=root), tempfile.TemporaryDirectory() as temporary:
                    folder, stub = self.tree(temporary, unit)
                    extra = []
                    if root:
                        extra = [Path(temporary) / root]
                        extra[0].write_text('{}', encoding='utf-8')
                    code, out = run(folder.parent / 'verify-release.sh', folder, stub, *extra)
                    self.assertEqual((code, out.splitlines()[-1]), (0, 'RESULT PASS'), out)
                    identity = {f[0]: f[1] for f in lines(folder.parent / 'SIGNER')}
                    ((name, _),), ((_, sha),) = pins(unit)['bundle'], pins(unit)['tarball']
                    expected = ['verify-blob', '--bundle', str(folder / name), '--certificate-identity', identity['identity'],
                                '--certificate-oidc-issuer', identity['issuer']]
                    expected += ['--trusted-root', str(extra[0])] if root else []
                    self.assertEqual(Path(str(stub) + '.args').read_text().splitlines(), expected + [f'sha256:{sha}'])

    def test_refusals_before_and_by_the_verifier(self):
        unit = UNITS[0]

        def bundle_changed(folder):
            path = folder / pins(unit)['bundle'][0][0]
            path.write_bytes(path.read_bytes() + b' ')

        def signer_series(folder):
            path = folder.parent / 'SIGNER'
            path.write_text(re.sub(r'^series .*$', 'series 3.99', path.read_text(), flags=re.M))

        def signer_two_identities(folder):
            path = folder.parent / 'SIGNER'
            path.write_text(path.read_text() + 'identity someone@example.org\n')

        def tarball_name(folder):
            path = folder / 'PINS'
            path.write_text(re.sub(r'^tarball Python-', 'tarball Other-', path.read_text(), flags=re.M))

        cases = {'a verifier not pinned': ('tool', False, 0, None), 'a refusal of the verifier': ('signature', True, 1, None),
                 'a bundle that is not the pinned file': ('bundle-hash', True, 0, bundle_changed),
                 'a signer of another series': ('signer', True, 0, signer_series),
                 'two identities in SIGNER': ('signer', True, 0, signer_two_identities),
                 'a tarball of another name': ('pins', True, 0, tarball_name)}
        for name, (code, pinned, exit_code, change) in cases.items():
            with self.subTest(case=name), tempfile.TemporaryDirectory() as temporary:
                folder, stub = self.tree(temporary, unit, stub_pinned=pinned, stub_exit=exit_code)
                if change:
                    change(folder)
                status, out = run(folder.parent / 'verify-release.sh', folder, stub)
                self.assertEqual(status, 1, out)
                self.assertRegex(out.splitlines()[-1], rf'^RESULT FAIL {re.escape(code)}: ', out)
                if code in ('tool', 'bundle-hash', 'signer', 'pins'):
                    self.assertFalse(Path(str(stub) + '.args').exists(), 'the verifier ran after a refusal')


class RecipeTests(unittest.TestCase):
    """What D35 asks of the recipe beyond the pins: Wolfi's options, Wolfi's libraries, the layout of the image."""

    def test_wolfi_options_and_libraries(self):
        for unit in ALL_UNITS:
            with self.subTest(unit=unit):
                text = recipe_path(unit).read_text(encoding='utf-8')
                for option in DECISIVE + ('--enable-optimizations', '--with-lto', '--enable-shared',
                                          '--with-dbmliborder=gdbm:ndbm', '--enable-loadable-sqlite-extensions'):
                    self.assertTrue(has_option(text, option), option)
                self.assertIn('      rm -rf Modules/expat \\\n        Modules/_ctypes/darwin* \\\n'
                              '        Modules/_ctypes/libffi*\n', text)
                self.assertIn('    repositories:\n      - https://packages.wolfi.dev/os\n'
                              '    keyring:\n      - keys/wolfi-signing.rsa.pub\n', text)
                for package in ('openssl-hardened-4.0-dev', 'expat-dev', 'mpdecimal-dev', 'libffi-dev', 'sqlite-dev', 'zlib-dev'):
                    self.assertIn(f'      - {package}\n', text)
                self.assertIn('    runtime:\n', text)
                self.assertIn('      - py3-pip-wheel\n', text)
                self.assertIn(f'      - python-{series(unit)}-base=${{{{package.full-version}}}}\n', text)
                self.assertIn('  - uses: strip\n', text)

    def test_the_image_layout_of_wolfi(self):
        for unit in ALL_UNITS:
            with self.subTest(unit=unit):
                text = recipe_path(unit).read_text(encoding='utf-8')
                version = series(unit)
                for step in ('ln -s python3 ${{targets.destdir}}/usr/bin/python', f'rm -R ${{{{targets.destdir}}}}/usr/lib/'
                             f'python{version}/ensurepip/_bundled/', f'rm -R "$d"/usr/lib/python{version}/tkinter',
                             f'rm -R "$d"/usr/lib/python{version}/config-{version}-*', '--invalidation-mode=unchecked-hash'):
                    self.assertIn(step, text)


class ApiDiffTests(unittest.TestCase):
    """The API difference the no-patches PINS of python3-15 costs a consumer is data in the release folder (#217/7442864199)."""

    def test_the_declaration_is_the_measured_difference_and_the_readme_points_at_it(self):
        rows = lines(RELEASE / 'python3-15' / 'API_DIFF')
        # hashlib.io: the bridge of #217/7623502575, Wolfi's 3.15 branch snapshot with CPython 275c3ab7 (gh-155419) against the
        # official 3.15.2 of the route; the ssl rows are the cost of the no-patches PINS.
        self.assertEqual(rows, [['hashlib.io', 'absent', 'present'], ['ssl.HAS_TLSv1_2', 'False', 'True'],
                                ['ssl.PROTOCOL_TLSv1', 'absent', 'present'], ['ssl.PROTOCOL_TLSv1_1', 'absent', 'present'],
                                ['ssl.PROTOCOL_TLSv1_2', 'absent', 'present']])
        readme = (RELEASE / 'python3-15' / 'README.md').read_text(encoding='utf-8')
        self.assertIn('`API_DIFF`', readme)
        self.assertIn('entregue e não validada', readme)
        for fact in ('`hashlib.io`', '`275c3ab7`', 'gh-155419', '3.15.3_git20261211', 'A ponte sai'):
            self.assertIn(fact, readme)
        api_diff = (RELEASE / 'python3-15' / 'API_DIFF').read_text(encoding='utf-8')
        self.assertIn('275c3ab77787cf59a184a9ccb4badeb5338c975f', api_diff)

    def test_the_difference_exists_only_while_no_patch_is_applied(self):
        # with a patch line the 0007 may apply and the declaration would be false: the file and the PINS change together
        self.assertEqual(pins('python3-15')['patch'], {})
        self.assertIn('no-patches', pins('python3-15'))
        for unit in UNITS:
            self.assertFalse((RELEASE / unit / 'API_DIFF').exists())


class UnitDoesNotSwitchTests(unittest.TestCase):
    """A unidade não troca: the frameworks keep Wolfi's Python and nothing outside the route names its packages."""

    def test_the_frameworks_keep_wolfi_python(self):
        for unit in ALL_UNITS:
            for name in (f'{unit}.yaml', f'{unit}-dev.yaml'):
                with self.subTest(framework=name):
                    text = (PIPELINE / 'frameworks' / name).read_text(encoding='utf-8')
                    self.assertIn(f'    - python-{series(unit)}\n', text)
                    self.assertNotIn(ROUTE, text)

    def test_nothing_outside_the_route_names_its_packages(self):
        route = {recipe_path(u) for u in ALL_UNITS} | {Path(__file__).resolve()}
        found = []
        for folder in ('pipeline', 'src', 'infra', '.github', 'tools', 'tests', 'build_tests'):
            for path in (ROOT / folder).rglob('*'):
                if not path.is_file() or path in route or RELEASE in path.parents or '__pycache__' in path.parts:
                    continue
                try:
                    if ROUTE in path.read_text(encoding='utf-8'):
                        found.append(str(path.relative_to(ROOT)))
                except (UnicodeDecodeError, OSError):
                    continue
        self.assertEqual(found, [])


class CoverageTests(unittest.TestCase):
    """D41 (1): the coverage evaluation of what CPython embeds, for the pinned version, per architecture."""

    def assessment(self, unit):
        return json.loads((RELEASE / unit / 'coverage' / 'assessment.json').read_text(encoding='utf-8'))

    def test_the_assessment_is_for_the_pinned_release_and_recipe(self):
        for unit in ALL_UNITS:
            with self.subTest(unit=unit):
                found, document = pins(unit), self.assessment(unit)
                self.assertEqual(document['schema_version'], 1)
                self.assertEqual((document['unit'], document['package']), (unit, recipe_path(unit).stem))
                self.assertEqual(document['version'], found['version'][0][0])
                self.assertEqual(document['tarball'], {'name': found['tarball'][0][0], 'sha256': found['tarball'][0][1]})
                text = recipe_path(unit).read_text(encoding='utf-8')
                self.assertEqual(sorted(document['configure_decisive']), sorted(DECISIVE))
                for option in document['configure_decisive']:
                    self.assertTrue(has_option(text, option), option)
                self.assertEqual(sorted(s['architecture'] for s in document['subjects']), sorted(ARCHES))

    def test_every_component_of_the_inventory_is_assessed_on_every_architecture(self):
        for unit in ALL_UNITS:
            document = self.assessment(unit)
            inventory = document['inventory']
            self.assertIn('cpython', inventory)
            self.assertEqual(inventory['cpython'], document['version'])
            for subject in document['subjects']:
                with self.subTest(unit=unit, arch=subject['architecture']):
                    names = [c['name'] for c in subject['components']]
                    self.assertEqual(sorted(names), sorted(inventory))
                    for component in subject['components']:
                        self.assertEqual(component['version'], inventory[component['name']])
                        self.assertIn(component['state'], STATES)
                        self.assertIn(component['scanner'], SCANNER)
                        for key in ('evidence', 'coverage'):
                            self.assertTrue(component[key].strip(), f'{component["name"]}: {key}')
                        if component['state'] in ('EMBEDDED', 'ROUTE_PACKAGE'):
                            self.assertTrue(component['where'], f'{component["name"]}: where')
                        if component['state'] == 'REPLACED_BY_WOLFI':
                            self.assertEqual(component['scanner'], 'WOLFI_PACKAGE')
                    cpython = next(c for c in subject['components'] if c['name'] == 'cpython')
                    self.assertEqual((cpython['state'], cpython['scanner']), ('ROUTE_PACKAGE', 'ENUMERATED_WITHOUT_ADVISORIES'))

    def test_sources_are_pinned_by_hash(self):
        for unit in ALL_UNITS:
            for source in self.assessment(unit)['sources']:
                with self.subTest(unit=unit, source=source['id']):
                    self.assertRegex(source['url'], r'^https://')
                    self.assertRegex(source['sha256'], r'^[0-9a-f]{64}$')

    def test_the_table_is_the_assessment(self):
        for unit in ALL_UNITS:
            with self.subTest(unit=unit):
                rows = [line.split('\t') for line in (RELEASE / unit / 'coverage' / 'embedded-components.tsv')
                        .read_text(encoding='utf-8').splitlines() if line and not line.startswith('#')]
                header, rows = rows[0], rows[1:]
                self.assertEqual(header[:5], ['architecture', 'component', 'version', 'state', 'scanner'])
                expected = sorted([s['architecture'], c['name'], c['version'], c['state'], c['scanner']]
                                  for s in self.assessment(unit)['subjects'] for c in s['components'])
                self.assertEqual(sorted(row[:5] for row in rows), expected)


class ReadmeTests(unittest.TestCase):
    """The README: the anchor, what it does not cover, the differences from Wolfi and where the gate reads releases."""

    def test_sections_and_sources(self):
        for unit in UNITS:
            with self.subTest(unit=unit):
                text = (RELEASE / unit / 'README.md').read_text(encoding='utf-8')
                for heading in ('## Âncora de confiança', '## O que a âncora não cobre', '## Diferenças em relação ao Wolfi',
                                '## Cobertura dos componentes embutidos (D41)', '## De onde o gate lê a última release da série'):
                    self.assertIn(heading, text)
                for source in ('https://www.python.org/downloads/metadata/sigstore/',
                               'https://www.python.org/api/v2/downloads/release/?is_published=true',
                               'https://peps.python.org/api/release-cycle.json'):
                    self.assertIn(source, text)
                for patch in ('0004', '0006', '0008', '0009', 'gh-127301'):
                    self.assertIn(patch, text)
                for name in pins(unit)['patch']:
                    self.assertIn(name[:4], text)

    def test_the_readme_of_python3_15_says_why_no_patch_is_applied_and_what_it_costs(self):
        text = (RELEASE / 'python3-15' / 'README.md').read_text(encoding='utf-8')
        for fact in ('## Âncora de confiança', '## O que a âncora não cobre', '## Diferenças em relação ao Wolfi',
                     '## Cobertura dos componentes embutidos (D41)', '## De onde o gate lê a última release da série',
                     'https://www.python.org/downloads/metadata/sigstore/', 'https://www.python.org/api/v2/downloads/release/?is_published=true',
                     'https://peps.python.org/api/release-cycle.json', '0007', 'hunk', 'não prova a rota "operacionalmente validada"'):
            self.assertIn(fact, text)


if __name__ == '__main__':
    unittest.main()
