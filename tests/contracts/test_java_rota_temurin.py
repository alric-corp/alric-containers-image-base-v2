"""Static checks of the Java alternative route (#217, D21, D38, D39 and D41): the Factory recipes that package the
official Eclipse Temurin JDK for java21 and java25 and the JRE that jlink of that JDK generates, their pins, their trust
anchor, the coverage of the libraries the JDK bundles, and that no image uses them yet.

Nothing is built or downloaded here. The only process started is release/<unit>/check-recipe-pins.sh, which reads
text files. The recipes are read line by line, as in test_go_rota_alternativa.py. The pinned key and the detached
signatures are read as OpenPGP packets with the standard library: the fingerprint is computed from the key file and
the issuer is read from each signature. No network, no AWS, no GnuPG.

Versions and hashes are not written here: each recipe is compared with its PINS, so a mechanical update (D19)
changes only the recipe, the PINS and the signatures; the coverage must then be assessed again, and the test fails
until it is. What this does not prove: that PINS holds what Adoptium publishes and that each signature is valid for
its tarball (verify-release.sh does that with GnuPG and the tarballs; README.md says how), that melange builds the
recipe and that the build checks of the JRE hold (CI), and that an image keeps its paths and variables after a unit
switches route (the consumer smoke, #210).
"""
import base64
import hashlib
import json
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
SIGNER = '3B04D753C9050D9A5D343F39843C48A565F8F04B'
# The modules of Wolfi's openjdk-21-jre 21.0.13.0.3-r0 and openjdk-25-jre 25.0.5.0.3-r0: the MODULES line of their
# release file, the same on x86_64 and aarch64 (read on 2026-11-19 from the APKs of packages.wolfi.dev). D38: the JRE
# of the route holds exactly these.
WOLFI_JRE_21 = (
    'java.base java.compiler java.datatransfer java.desktop java.instrument java.logging java.management '
    'java.management.rmi java.naming java.net.http java.prefs java.rmi java.scripting java.se java.security.jgss '
    'java.security.sasl java.smartcardio java.sql java.sql.rowset java.transaction.xa java.xml java.xml.crypto '
    'jdk.accessibility jdk.charsets jdk.crypto.cryptoki jdk.crypto.ec jdk.dynalink jdk.httpserver jdk.incubator.vector '
    'jdk.internal.vm.ci jdk.internal.vm.compiler jdk.internal.vm.compiler.management jdk.jdwp.agent jdk.jfr jdk.jsobject '
    'jdk.localedata jdk.management jdk.management.agent jdk.management.jfr jdk.naming.dns jdk.naming.rmi jdk.net '
    'jdk.nio.mapmode jdk.random jdk.sctp jdk.security.auth jdk.security.jgss jdk.unsupported jdk.xml.dom jdk.zipfs').split()
WOLFI_JRE_25 = (
    'java.base java.compiler java.datatransfer java.desktop java.instrument java.logging java.management '
    'java.management.rmi java.naming java.net.http java.prefs java.rmi java.scripting java.se java.security.jgss '
    'java.security.sasl java.smartcardio java.sql java.sql.rowset java.transaction.xa java.xml java.xml.crypto '
    'jdk.accessibility jdk.charsets jdk.crypto.cryptoki jdk.crypto.ec jdk.dynalink jdk.graal.compiler '
    'jdk.graal.compiler.management jdk.httpserver jdk.incubator.vector jdk.internal.vm.ci jdk.jdwp.agent jdk.jfr '
    'jdk.jsobject jdk.localedata jdk.management jdk.management.agent jdk.management.jfr jdk.naming.dns jdk.naming.rmi '
    'jdk.net jdk.nio.mapmode jdk.sctp jdk.security.auth jdk.security.jgss jdk.unsupported jdk.xml.dom jdk.zipfs').split()
# The unit, the Wolfi packages of its images today (JRE for the unit, JDK for -dev), the runtime dependencies those
# packages declare in their recipes (openjdk-21 21.0.13.0.3-r0 and openjdk-25 25.0.5.0.3-r0, read on 2026-11-19) less
# lcms2, giflib and libjpeg-turbo, which leave the images (D39), what the JDK leaves out, the packages the images lose,
# and whether the release publishes the jmods apart (Temurin 25) or inside the JDK (Temurin 21).
D39_LEAVE = ('lcms2', 'giflib', 'libjpeg-turbo')
UNITS = {
    'java21': {'jre': 'openjdk-21-jre', 'jdk': 'openjdk-21', 'modules': WOLFI_JRE_21, 'jmods': False,
               'jdk_runtime': ['alsa-lib', 'freetype', 'java-cacerts', 'libfontconfig1', 'libx11', 'libxext', 'libxi',
                               'libxrender', 'libxtst', 'ttf-dejavu', 'zlib'],
               'jre_runtime': ['alsa-lib', 'freetype', 'java-cacerts', 'libfontconfig1', 'libx11', 'libxext', 'libxi',
                               'libxrender', 'libxtst', 'ttf-dejavu'],
               'left_out': ('lib/src.zip', 'man', 'jmods'), 'lost_packages': ('giflib', 'libjpeg-turbo', 'liblcms2-2')},
    'java25': {'jre': 'openjdk-25-jre', 'jdk': 'openjdk-25', 'modules': WOLFI_JRE_25, 'jmods': True,
               'jdk_runtime': ['java-cacerts', 'libfontconfig1', 'ttf-dejavu'],
               'jre_runtime': ['java-cacerts', 'libfontconfig1', 'ttf-dejavu'],
               'left_out': ('lib/src.zip', 'man'), 'lost_packages': ('giflib', 'libjpeg-turbo', 'liblcms2-2')},
}
ANCHORS = ('https://api.adoptium.net/v3/assets/feature_releases/{major}/ga', 'https://adoptium.net/installation/gpg-verification',
           'https://packages.adoptium.net/artifactory/api/gpg/key/public', '.sha256.txt', SIGNER)
GATE = ('https://api.adoptium.net/v3/assets/latest/{major}/hotspot?architecture=<x64|aarch64>&image_type=jdk&os=linux'
        '&vendor=eclipse')
FILES = ('bin/java', 'bin/javac', 'lib/server/libjvm.so', 'lib/modules')
GENERATED = ('./lib/modules', './release')
BUNDLED = ('freetype', 'zlib', 'libjpeg', 'giflib', 'libpng', 'lcms')
ARCHES = (('x86_64', 'x64'), ('aarch64', 'aarch64'))
BASH = shutil.which('bash')


def major(unit):
    return unit.removeprefix('java')


def package(unit):
    return 'image-base-java-' + major(unit)


def recipe_path(unit):
    return MELANGE / f'{package(unit)}.yaml'


def recipe(unit):
    return recipe_path(unit).read_text(encoding='utf-8')


def pins(unit):
    found = {'version': [], 'signer': [], 'tarball': {}, 'signature': {}, 'file': {}}
    for line in (RELEASE / unit / 'PINS').read_text(encoding='utf-8').splitlines():
        fields = line.split()
        if not fields or fields[0].startswith('#'):
            continue
        if fields[0] in ('version', 'signer'):
            found[fields[0]].append(fields[1])
        elif fields[0] in ('tarball', 'signature'):
            found[fields[0]][fields[1]] = fields[2]
        elif fields[0] == 'file':
            found['file'][(fields[1], fields[2], fields[3])] = fields[4]
    return found


def tarball_names(unit):
    version = pins(unit)['version'][0].replace('+', '_')
    trees = ('jdk', 'jmods') if UNITS[unit]['jmods'] else ('jdk',)
    return [f'OpenJDK{major(unit)}U-{tree}_{platform}_linux_hotspot_{version}.tar.gz' for tree in trees for _, platform in ARCHES]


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


def split(text):
    """The main part of the recipe and the part from `subpackages:` on."""
    main, sub = text.split('\nsubpackages:\n')
    return main, sub


def step(text, name):
    """The step called `name`, until the next item of the list it belongs to."""
    start = text.index(f'  - name: {name}\n')
    end = text.find('\n  - ', start + 1)
    return text[start:end if end != -1 else len(text)]


def packets(data):
    """OpenPGP packets (RFC 4880 section 4.2): (tag, body)."""
    at = 0
    while at < len(data):
        head = data[at]
        at += 1
        if not head & 0x80:
            raise ValueError('not an OpenPGP packet')
        if head & 0x40:
            tag, first = head & 0x3F, data[at]
            at += 1
            if first < 192:
                size = first
            elif first < 224:
                size, at = ((first - 192) << 8) + data[at] + 192, at + 1
            elif first == 255:
                size, at = struct.unpack('>I', data[at:at + 4])[0], at + 4
            else:
                raise ValueError('partial body length')
        else:
            tag, kind = (head >> 2) & 0x0F, head & 3
            width = {0: 1, 1: 2, 2: 4}.get(kind)
            if width is None:
                raise ValueError('indeterminate length')
            size, at = int.from_bytes(data[at:at + width], 'big'), at + width
        yield tag, data[at:at + size]
        at += size


def dearmor(text):
    lines = text.strip().splitlines()
    begin = lines.index('-----BEGIN PGP PUBLIC KEY BLOCK-----')
    body = []
    for line in lines[begin + 1:]:
        if line.startswith('-----END') or line.startswith('='):
            break
        if ':' in line and not body:
            continue
        if line:
            body.append(line)
    return base64.b64decode(''.join(body), validate=True)


def fingerprint(key_body):
    """The v4 fingerprint of a public key packet (RFC 4880 section 12.2)."""
    return hashlib.sha1(b'\x99' + struct.pack('>H', len(key_body)) + key_body).hexdigest().upper()


def signature(data):
    """Version, type, public key and hash algorithms and issuer fingerprint of a lone signature packet."""
    (tag, body), = list(packets(data))
    if tag != 2:
        raise ValueError(f'packet {tag} is not a signature')
    size = struct.unpack('>H', body[4:6])[0]
    hashed, at, subpackets = body[6:6 + size], 0, {}
    while at < len(hashed):
        length = hashed[at]
        at += 1
        if 192 <= length < 255:
            length, at = ((length - 192) << 8) + hashed[at] + 192, at + 1
        subpackets[hashed[at] & 0x7F] = hashed[at + 1:at + length]
        at += length
    issuer = subpackets.get(33, b'')
    return {'version': body[0], 'type': body[1], 'key': body[2], 'hash': body[3],
            'issuer': issuer[1:].hex().upper() if issuer[:1] == b'\x04' else None}


def coverage(unit):
    return json.loads((RELEASE / unit / 'coverage' / 'assessment.json').read_text(encoding='utf-8'))


def check(recipe_file, release_dir):
    assert BASH, 'bash is required: the checker is a bash script'
    done = subprocess.run([BASH, str(RELEASE / 'java21' / 'check-recipe-pins.sh'), str(recipe_file),
                           str(release_dir)], capture_output=True, text=True, timeout=60, check=False)
    return done.returncode, done.stdout


def flip(value):
    return value[:-1] + ('0' if value[-1] != '0' else '1')


class CheckerTests(unittest.TestCase):
    def test_each_recipe_matches_its_pins(self):
        for unit in UNITS:
            with self.subTest(unit=unit):
                code, out = check(recipe_path(unit), RELEASE / unit)
                self.assertEqual(code, 0, out)
                self.assertEqual(out.splitlines()[-1], 'RESULT PASS')
                self.assertTrue(out.splitlines()[-2].startswith(f'version {pins(unit)["version"][0]} (apk '))

    def test_the_scripts_of_the_two_units_are_one_file_and_executable(self):
        for name in ('check-recipe-pins.sh', 'verify-release.sh'):
            scripts = [RELEASE / unit / name for unit in UNITS]
            with self.subTest(script=name):
                self.assertEqual(scripts[0].read_bytes(), scripts[1].read_bytes())
                for script in scripts:
                    self.assertTrue(os.access(script, os.X_OK), script)

    def test_a_recipe_never_passes_with_the_pins_of_the_other_unit(self):
        code, out = check(recipe_path('java25'), RELEASE / 'java21')
        self.assertEqual((code, out.splitlines()[-1].split(':')[0]), (1, 'RESULT FAIL version'))


class CheckerNegativeControlTests(unittest.TestCase):
    """Each control changes one thing in a copy and expects the code of the rule that must catch it."""

    def mutated(self, unit, recipe_edit=None, pins_edit=None):
        text, pinned = recipe(unit), (RELEASE / unit / 'PINS').read_text(encoding='utf-8')
        for edit, name in ((recipe_edit, 'recipe'), (pins_edit, 'PINS')):
            if edit is None:
                continue
            for old, new in (edit if isinstance(edit, list) else [edit]):
                self.assertEqual((text if name == 'recipe' else pinned).count(old), 1, (name, old))
                if name == 'recipe':
                    text = text.replace(old, new)
                else:
                    pinned = pinned.replace(old, new)
        with tempfile.TemporaryDirectory() as work:
            (Path(work) / 'release').mkdir()
            (Path(work) / 'release' / 'PINS').write_text(pinned, encoding='utf-8')
            (Path(work) / 'recipe.yaml').write_text(text, encoding='utf-8')
            return check(Path(work) / 'recipe.yaml', Path(work) / 'release')

    def assertFails(self, result, code, reason):
        """The checker stops at the rule expected: its code and the reason that rule prints."""
        returned, out = result
        self.assertEqual(returned, 1, out)
        last = out.splitlines()[-1]
        self.assertTrue(last.startswith(f'RESULT FAIL {code}: '), out)
        self.assertIn(reason, last)

    def test_every_rule_catches_its_change(self):
        for unit, spec in UNITS.items():
            pinned = pins(unit)
            version, number = pinned['version'][0], major(unit)
            names = tarball_names(unit)
            jdk_x64, jdk_arm = pinned['tarball'][names[0]], pinned['tarball'][names[1]]
            java = pinned['file'][('x86_64', 'jdk', 'bin/java')]
            modules = pinned['file'][('aarch64', 'jdk', 'lib/modules')]
            base = f'https://github.com/adoptium/temurin{number}-binaries/releases/download/jdk-{version.replace("+", "%2B")}'
            arm_block = ("  - if: ${{build.arch}} == 'aarch64'\n    uses: fetch\n    with:\n"
                         f"      uri: {base}/{names[1]}\n      expected-sha256: {jdk_arm}\n      directory: jdk\n"
                         f"      purl-name: temurin\n      purl-version: {version}\n\n")
            arm_line = f'tarball {names[1]} {jdk_arm}\n'
            sig_arm = pinned['signature'][names[1]]
            path = 'jmods' if spec['jmods'] else 'jdk/jmods'
            other_path = 'jdk/jmods' if spec['jmods'] else 'jmods'
            given_twice = 'a line out of form or a pin given twice'
            per_tarball = 'expected one fetch per tarball of PINS and no other'
            apk = field(recipe(unit), 'version')
            cases = {
                'JDK tarball hash of the recipe': ('tarball', 'x86_64 jdk: recipe ',
                                                   (f'expected-sha256: {jdk_x64}', f'expected-sha256: {flip(jdk_x64)}'), None),
                'arm64 JDK hash of PINS': ('tarball', 'aarch64 jdk: recipe ', None, (arm_line, arm_line.replace(jdk_arm, flip(jdk_arm)))),
                'bin/java of the JDK in the recipe': ('file', 'x86_64 jdk: the recipe does not pin',
                                                      (f'x86_64) java={java} ', f'x86_64) java={flip(java)} '), None),
                'lib/modules of the JDK in PINS': ('file', 'aarch64 jdk: the recipe does not pin', None,
                                                   (f'aarch64 jdk lib/modules {modules}', f'aarch64 jdk lib/modules {flip(modules)}')),
                'second JDK case line': ('file', 'x86_64 jdk: expected one case line',
                                         ('\n        *) echo', '\n        x86_64) java=x ;;\n        *) echo'), None),
                'arm64 JDK fetch removed': ('fetch', per_tarball, (arm_block, ''), None),
                'arm64 JDK fetch given twice': ('fetch', per_tarball, (arm_block, arm_block + arm_block), None),
                'fetch of a third architecture': ('fetch', per_tarball,
                                                  (arm_block, arm_block + arm_block.replace("'aarch64'", "'riscv64'")), None),
                'two JDK blocks of one architecture': ('fetch', 'x86_64 jdk: 2 blocks for this architecture and tree',
                                                       (arm_block, arm_block.replace("'aarch64'", "'x86_64'")), None),
                'arm64 JDK extracted into another tree': ('fetch', 'aarch64 jdk: 0 blocks for this architecture and tree',
                                                          (f'{jdk_arm}\n      directory: jdk\n', f'{jdk_arm}\n      directory: jre\n'), None),
                'arm64 JDK block that is not a fetch': ('fetch', 'aarch64 jdk: the block is not a fetch',
                                                        (arm_block, arm_block.replace('    uses: fetch\n', '    uses: patch\n')
                                                         + '  - name: a fetch outside the blocks\n    uses: fetch\n\n'), None),
                'uri through the API redirect': ('uri', 'x86_64 jdk: https://api.adoptium.net/',
                                                 (f'uri: {base}/{names[0]}',
                                                  f'uri: https://api.adoptium.net/v3/binary/version/jdk-{version}/linux/x64/jdk/hotspot/normal/eclipse'), None),
                'uri over http': ('uri', 'aarch64 jdk: http://github.com/',
                                  (f'uri: {base}/{names[1]}', f'uri: {base.replace("https://", "http://")}/{names[1]}'), None),
                'version of the recipe': ('version', f'recipe 1.0.0, PINS {version}', (f'version: "{apk}"', 'version: "1.0.0"'), None),
                'page of the package': ('url', 'the url of the recipe is not https://adoptium.net/temurin/releases/',
                                        ('  url: https://adoptium.net/temurin/releases/', '  url: https://example.invalid/'), None),
                'release check of the JDK': ('release', 'the jdk step does not check the release file',
                                             (f"""'JAVA_RUNTIME_VERSION="{version}-LTS"' jdk/release""",
                                              """'JAVA_RUNTIME_VERSION="1.0.0+1-LTS"' jdk/release"""), None),
                'release check of the JRE': ('release', 'the jre step does not check the release file',
                                             (f"""'JAVA_VERSION="{version.split('+')[0]}"' jre/release""",
                                              """'JAVA_VERSION="1.0.0"' jre/release"""), None),
                'jlink reads other jmods': ('jlink', f'jlink does not read the jmods at {path}',
                                            (f'jdk/bin/jlink --module-path {path} ', f'jdk/bin/jlink --module-path {other_path} '), None),
                'a second jlink': ('jlink', 'expected one jlink', ('      rm jre-files jre-links\n', '      rm jre-files jre-links\n      jdk/bin/jlink --list-plugins\n'), None),
                'tarball given twice': ('pins', given_twice, None, (arm_line, arm_line + arm_line)),
                'version given twice': ('pins', given_twice, None, (f'version {version}\n', f'version {version}\nversion {version}\n')),
                'signer given twice': ('pins', given_twice, None, (f'signer {SIGNER}\n', f'signer {SIGNER}\nsigner {SIGNER}\n')),
                'unknown line': ('pins', given_twice, None, (f'version {version}\n', f'version {version}\nkey ABCDEF\n')),
                'version out of form': ('pins', 'is not a Temurin release', None, (f'version {version}\n', f'version {version.split("+")[0]}\n')),
                'signer out of form': ('pins', 'is not a primary fingerprint', None, (f'signer {SIGNER}\n', f'signer {SIGNER.lower()}\n')),
                'hash out of form': ('pins', 'is not a SHA-256', None, (f'x86_64 jdk bin/java {java}', f'x86_64 jdk bin/java {java[:-1]}')),
                'signature of another name': ('pins', 'the signatures do not name the tarballs', None,
                                              (f'signature {names[1]} ', f'signature {names[1].replace("_aarch64_", "_s390x_")} ')),
                'signature given twice': ('pins', given_twice, None, (f'signature {names[1]} {sig_arm}\n', f'signature {names[1]} {sig_arm}\n' * 2)),
                'arm64 JDK tarball absent': ('pins', 'expected the jdk tarball of both architectures, found 1', None,
                                             [(arm_line, ''), (f'signature {names[1]} {sig_arm}\n', '')]),
                'tarball of another platform': ('pins', f'{names[1].replace("_aarch64_", "_s390x_")} is not a Linux x64 or aarch64', None,
                                                [(arm_line, arm_line.replace('_aarch64_', '_s390x_')),
                                                 (f'signature {names[1]} ', f'signature {names[1].replace("_aarch64_", "_s390x_")} ')]),
                'file absent': ('pins', 'expected eight files', None, (f'file aarch64 jdk lib/modules {modules}\n', '')),
                'file of another tree': ('pins', 'a file line names a tree other than jdk', None,
                                         (f'aarch64 jdk lib/modules {modules}', f'aarch64 jre lib/modules {modules}')),
            }
            if spec['jmods']:
                jm_arm = pinned['tarball'][names[3]]
                jm_line = f'tarball {names[3]} {jm_arm}\n'
                cases['arm64 jmods tarball absent'] = ('pins', 'expected the jmods tarball of both architectures, found 1', None,
                                                       [(jm_line, ''), (f'signature {names[3]} {pinned["signature"][names[3]]}\n', '')])
                cases['arm64 jmods extracted into the JDK'] = ('fetch', 'aarch64 jdk: 2 blocks for this architecture and tree',
                                                               (f'{jm_arm}\n      directory: jmods\n', f'{jm_arm}\n      directory: jdk\n'), None)
            for name, (code, reason, recipe_edit, pins_edit) in cases.items():
                with self.subTest(unit=unit, change=name):
                    self.assertFails(self.mutated(unit, recipe_edit, pins_edit), code, reason)


class RecipeTests(unittest.TestCase):
    def test_the_names_are_the_file_and_the_version_is_of_the_unit(self):
        for unit in UNITS:
            with self.subTest(unit=unit):
                text = recipe(unit)
                self.assertEqual(field(text, 'name'), package(unit))
                self.assertEqual(re.findall(r'^  - name: (\S+)$', split(text)[1], re.M), [package(unit) + '-jre'])
                self.assertTrue(field(text, 'version').startswith(major(unit) + '.0.'), field(text, 'version'))
                self.assertEqual(pins(unit)['signer'], [SIGNER])

    def test_each_package_declares_the_runtime_of_its_wolfi_package_less_d39(self):
        for unit, spec in UNITS.items():
            with self.subTest(unit=unit):
                main, sub = split(recipe(unit))
                self.assertEqual(block(main, '    runtime:'), spec['jdk_runtime'])
                self.assertEqual(block(sub, '      runtime:'), spec['jre_runtime'])
                for name in D39_LEAVE:
                    self.assertNotIn(name, spec['jdk_runtime'] + spec['jre_runtime'])
                self.assertNotIn('provides:', recipe(unit))

    def test_only_the_official_tarballs_are_fetched_each_into_its_tree(self):
        for unit, spec in UNITS.items():
            with self.subTest(unit=unit):
                version = pins(unit)['version'][0]
                base = (f'https://github.com/adoptium/temurin{major(unit)}-binaries/releases/download/'
                        f'jdk-{version.replace("+", "%2B")}/')
                uris = re.findall(r'^ +uri: (.*)$', recipe(unit), re.M)
                self.assertEqual(sorted(uris), sorted(base + name for name in tarball_names(unit)))
                trees = sorted(re.findall(r'^ +directory: (.*)$', recipe(unit), re.M))
                self.assertEqual(trees, ['jdk', 'jdk', 'jmods', 'jmods'] if spec['jmods'] else ['jdk', 'jdk'])

    def test_no_step_changes_or_rebuilds_an_executable_or_library(self):
        for unit in UNITS:
            with self.subTest(unit=unit):
                steps = re.findall(r'^ +uses: (\S+)', recipe(unit), re.M)
                self.assertEqual(steps, ['fetch'] * len(tarball_names(unit)))
                code = re.sub(r'^\s*#.*$', '', recipe(unit), flags=re.M)
                for forbidden in ('strip', 'patch', 'git-checkout', 'objcopy', 'configure', 'make ', 'compress', 'exclude-',
                                  'sed -i', 'cds', 'release-info'):
                    self.assertNotIn(forbidden, code)
                # The only sed reads the MODULES line of the release file jlink wrote; nothing is edited in place.
                self.assertEqual([line.strip() for line in code.splitlines() if 'sed ' in line],
                                 ['found="$(sed -n \'s/^MODULES="\\(.*\\)"$/\\1/p\' jre/release | tr \' \' \'\\n\' | sort)"'])

    def test_the_jdk_files_and_release_are_checked_before_anything_uses_them(self):
        for unit in UNITS:
            with self.subTest(unit=unit):
                text = step(recipe(unit), 'Check the official JDK')
                self.assertIn('for pair in ' + ' '.join(f'"{f} ${{{n}}}"' for f, n in
                                                         zip(FILES, ('java', 'javac', 'jvm', 'modules'))) + '; do', text)
                self.assertIn("""grep -qx 'IMPLEMENTOR="Eclipse Adoptium"' jdk/release""", text)
                order = [m.group(1) for m in re.finditer(r'^  - name: (.+)$', split(recipe(unit))[0], re.M)]
                self.assertEqual(order[-3:], ['Check the official JDK', 'Generate the JRE with jlink of the official JDK (D38)',
                                              f"Install the JDK in the paths of Wolfi's openjdk-{major(unit)}"])

    def test_the_jre_has_the_modules_of_the_wolfi_jre(self):
        # D38: the list of the recipe and the list of Wolfi's JRE, compared as sets and as sizes.
        for unit, spec in UNITS.items():
            with self.subTest(unit=unit):
                found = re.findall(r'^      modules=(\S+)$', recipe(unit), re.M)
                self.assertEqual(len(found), 1)
                listed = found[0].split(',')
                self.assertEqual(len(listed), len(set(listed)))
                self.assertEqual(sorted(listed), sorted(spec['modules']))
                self.assertEqual(len(listed), {'java21': 50, 'java25': 49}[unit])

    def test_jlink_reads_the_official_jmods_and_changes_no_file(self):
        for unit, spec in UNITS.items():
            with self.subTest(unit=unit):
                text = step(recipe(unit), 'Generate the JRE with jlink of the official JDK (D38)')
                path = 'jmods' if spec['jmods'] else 'jdk/jmods'
                # D38: only the module image is assembled, so no plugin that writes or changes another file.
                command = (f'      jdk/bin/jlink --module-path {path} --add-modules "${{modules}}" --no-header-files '
                           '--no-man-pages --output jre\n')
                self.assertEqual(text.count(command), 1)
                options = re.findall(r'(?<![\w-])--[a-z][a-z-]*', text)
                self.assertEqual(sorted(set(options)), ['--add-modules', '--module-path', '--no-header-files',
                                                        '--no-man-pages', '--output'])

    def test_the_build_proves_that_the_jre_takes_the_jdk_bytes(self):
        # D38: every file and link jlink took from the JDK is the one of the official JDK; only the module image is
        # assembled, and jlink writes its release file.
        for unit in UNITS:
            with self.subTest(unit=unit):
                text = step(recipe(unit), 'Generate the JRE with jlink of the official JDK (D38)')
                self.assertIn('          ' + ' | '.join(GENERATED) + ')\n', text)
                self.assertIn('        cmp -s "jre/${file}" "jdk/${file}" || {', text)
                self.assertIn('[ "${generated}" -eq 2 ] || {', text)
                self.assertIn('[ "$(readlink "jre/${link}")" = "$(readlink "jdk/${link}")" ]', text)
                self.assertIn('[ "${found}" = "${expected}" ] || { echo "the JRE does not hold the modules', text)
                self.assertIn(f"""grep -qx 'JAVA_VERSION="{pins(unit)['version'][0].split('+')[0]}"' jre/release""", text)

    def test_the_paths_and_the_links_of_the_wolfi_packages(self):
        for unit, spec in UNITS.items():
            with self.subTest(unit=unit):
                home = f'/usr/lib/jvm/java-{major(unit)}-openjdk'
                main, sub = split(recipe(unit))
                for text, dest, indent, tree in ((main, 'destdir', '      ', 'jdk'), (sub, 'subpkgdir', '          ', 'jre')):
                    lines = text.splitlines()
                    for line in (f'root="${{{{targets.{dest}}}}}{home}"', f'cp -a {tree}/. "${{root}}/"',
                                 'rm "${root}/lib/security/cacerts"',
                                 'ln -s /etc/ssl/certs/java/cacerts "${root}/lib/security/cacerts"', 'ln -s . "${root}/jre"'):
                        self.assertEqual(lines.count(indent + line), 1, line)
                removed = 'rm -r ' + ' '.join(f'"${{root}}/{path}"' for path in spec['left_out'])
                self.assertEqual(main.splitlines().count('      ' + removed), 1, removed)
                self.assertNotIn('rm -r', sub)

    def test_the_license_and_the_cpe_of_the_wolfi_jdk(self):
        for unit in UNITS:
            with self.subTest(unit=unit):
                self.assertEqual(block(recipe(unit), '  copyright:'), ['license: GPL-2.0 WITH Classpath-exception-2.0'])
                self.assertEqual(re.findall(r'^    (vendor|product): (\S+)$', recipe(unit), re.M),
                                 [('vendor', 'oracle'), ('product', 'jdk')])

    def test_the_build_environment_of_the_node22_route(self):
        for unit in UNITS:
            with self.subTest(unit=unit):
                text = recipe(unit)
                self.assertEqual(block(text, '    repositories:'), ['https://packages.wolfi.dev/os'])
                self.assertEqual(block(text, '    keyring:'), ['keys/wolfi-signing.rsa.pub'])
                self.assertTrue((MELANGE / 'keys/wolfi-signing.rsa.pub').is_file())
                self.assertEqual(block(text, '    packages:'), ['busybox'])


class PinsTests(unittest.TestCase):
    def test_the_official_tarballs_their_signatures_and_eight_files(self):
        for unit in UNITS:
            with self.subTest(unit=unit):
                pinned = pins(unit)
                self.assertEqual(sorted(pinned['tarball']), sorted(tarball_names(unit)))
                self.assertEqual(sorted(pinned['signature']), sorted(tarball_names(unit)))
                self.assertEqual(sorted(pinned['file']), sorted((arch, 'jdk', f) for arch, _ in ARCHES for f in FILES))
                for value in (*pinned['tarball'].values(), *pinned['signature'].values(), *pinned['file'].values()):
                    self.assertRegex(value, r'\A[0-9a-f]{64}\Z')
                text = (RELEASE / unit / 'PINS').read_text(encoding='utf-8')
                self.assertIn('# Read on ', text)
                self.assertIn(ANCHORS[0].format(major=major(unit)), text)


class AnchorTests(unittest.TestCase):
    def test_pinned_lists_one_key_whose_file_and_fingerprint_match(self):
        for unit in UNITS:
            with self.subTest(unit=unit):
                keys = RELEASE / unit / 'keys'
                rows = [line.split() for line in (keys / 'PINNED').read_text(encoding='utf-8').splitlines()
                        if line.strip() and not line.startswith('#')]
                self.assertEqual(rows, [[SIGNER, hashlib.sha256((keys / f'{SIGNER}.asc').read_bytes()).hexdigest(),
                                         f'{SIGNER}.asc']])
                self.assertEqual(sorted(path.name for path in keys.iterdir()), [f'{SIGNER}.asc', 'PINNED'])

    def test_the_key_file_holds_one_primary_key_with_the_pinned_fingerprint(self):
        for unit in UNITS:
            with self.subTest(unit=unit):
                data = dearmor((RELEASE / unit / 'keys' / f'{SIGNER}.asc').read_text(encoding='ascii'))
                found = list(packets(data))
                primaries = [body for tag, body in found if tag == 6]
                self.assertEqual(len(primaries), 1)
                self.assertEqual((primaries[0][0], primaries[0][5]), (4, 1))  # v4, RSA
                self.assertEqual(fingerprint(primaries[0]), SIGNER)
                self.assertEqual([tag for tag, _ in found], [6, 13, 2, 14, 2])
        self.assertEqual((RELEASE / 'java21' / 'keys').joinpath(f'{SIGNER}.asc').read_bytes(),
                         (RELEASE / 'java25' / 'keys').joinpath(f'{SIGNER}.asc').read_bytes())

    def test_each_tarball_has_a_detached_signature_by_the_pinned_key(self):
        for unit in UNITS:
            with self.subTest(unit=unit):
                folder = RELEASE / unit / 'sig'
                self.assertEqual(sorted(path.name for path in folder.iterdir()),
                                 sorted(name + '.sig' for name in tarball_names(unit)))
                for name in tarball_names(unit):
                    data = (folder / f'{name}.sig').read_bytes()
                    # v4 signature of a binary document, RSA, SHA-512, issued by the pinned primary key; and the file
                    # that verify-release.sh checked for this tarball, so a signature of another tarball is refused.
                    self.assertEqual(signature(data), {'version': 4, 'type': 0, 'key': 1, 'hash': 10, 'issuer': SIGNER}, name)
                    self.assertEqual(hashlib.sha256(data).hexdigest(), pins(unit)['signature'][name], name)

    def test_the_offline_reader_refuses_what_is_not_the_pinned_key_or_a_signature(self):
        key = (RELEASE / 'java21' / 'keys' / f'{SIGNER}.asc').read_text(encoding='ascii')
        data = dearmor(key)
        body = next(body for tag, body in packets(data) if tag == 6)
        changed = body[:20] + bytes([body[20] ^ 1]) + body[21:]
        self.assertNotEqual(fingerprint(changed), SIGNER)
        with self.assertRaises(ValueError):
            signature(data)
        sig = (RELEASE / 'java21' / 'sig' / (tarball_names('java21')[0] + '.sig')).read_bytes()
        with self.assertRaises(ValueError):
            list(packets(b'\x00' + sig))

    def test_the_readme_fixes_where_and_how_to_check_the_tarballs(self):
        for unit in UNITS:
            with self.subTest(unit=unit):
                text = (RELEASE / unit / 'README.md').read_text(encoding='utf-8')
                for anchor in ANCHORS:
                    self.assertIn(anchor.format(major=major(unit)), text)
                self.assertIn('Muda só por PR revisado.', text)
                self.assertIn(f'jdk-{pins(unit)["version"][0]}', text)
                self.assertIn('bash verify-release.sh . ', text)
                self.assertIn(f'bash check-recipe-pins.sh ../../melange/{package(unit)}.yaml .\n', text)

    def test_the_readme_says_the_jre_the_coverage_the_gate_and_the_differences(self):
        for unit, spec in UNITS.items():
            with self.subTest(unit=unit):
                text = (RELEASE / unit / 'README.md').read_text(encoding='utf-8')
                for header in ('## O JRE (D38)', '## O que a âncora não cobre', '## Cobertura das bibliotecas embutidas (D41)',
                               '## Diferenças em relação ao Wolfi'):
                    self.assertIn(header, text)
                self.assertIn('Não são iguais:', text)
                self.assertIn(GATE.format(major=major(unit)), text)
                self.assertIn('--with-freetype=bundled --with-zlib=bundled', text)
                for name in spec['lost_packages']:
                    self.assertIn(f'`{name}`', text.split('## Diferenças em relação ao Wolfi', 1)[1])


class CoverageTests(unittest.TestCase):
    """D41: the coverage of the bundled libraries, bound to the bytes PINS fixes."""

    def test_it_covers_the_six_libraries_of_both_architectures(self):
        for unit in UNITS:
            with self.subTest(unit=unit):
                doc = coverage(unit)
                self.assertEqual((doc['schema_version'], doc['scope']), (1, 'official-temurin-bundled-native'))
                self.assertEqual(doc['release']['version'], pins(unit)['version'][0])
                self.assertEqual([c['name'] for c in doc['components']], list(BUNDLED))
                self.assertEqual(sorted(doc['subjects']), ['aarch64', 'x86_64'])
                for arch, subject in doc['subjects'].items():
                    carried = {c for f in subject['files'] for c in f['components']}
                    self.assertEqual(carried, set(BUNDLED), arch)
                    for entry in subject['files']:
                        self.assertTrue(entry['path'].startswith(f'usr/lib/jvm/java-{major(unit)}-openjdk/lib/'), entry)
                        self.assertRegex(entry['sha256'], r'\A[0-9a-f]{64}\Z')
                        self.assertRegex(entry['gnu_build_id'], r'\A[0-9a-f]{40}\Z')

    def test_it_is_valid_only_for_the_jdk_bytes_of_pins(self):
        # A mechanical update of PINS without a new assessment fails here.
        for unit in UNITS:
            with self.subTest(unit=unit):
                doc, pinned = coverage(unit), pins(unit)
                for arch, platform in ARCHES:
                    subject = doc['subjects'][arch]
                    self.assertEqual(subject['temurin_version'], pinned['version'][0])
                    self.assertEqual(pinned['tarball'].get(subject['jdk_tarball']), subject['jdk_tarball_sha256'])
                    self.assertIn(f'-jdk_{platform}_', subject['jdk_tarball'])
                self.assertIn('Exact bytes only.', doc['validity'])

    def test_every_cve_that_matched_has_a_status_and_a_mechanism(self):
        for unit in UNITS:
            with self.subTest(unit=unit):
                doc = coverage(unit)
                matched = {cve for query in doc['queries'] for cve in query['cves']}
                assessed = {c['id']: c for c in doc['conditions']}
                self.assertEqual(set(assessed), matched)
                sources = {s['id'] for s in doc['sources']}
                for condition in assessed.values():
                    self.assertIn(condition['product_status'], ('not_affected', 'affected', 'fixed', 'under_investigation'))
                    self.assertTrue(condition['mechanism'])
                    self.assertTrue(set(condition['source_ids']) <= sources, condition['id'])
                self.assertEqual({q['component'] for q in doc['queries']}, set(BUNDLED))

    def test_the_jpeg_evidence_is_the_embedded_source_of_the_release(self):
        for unit in UNITS:
            with self.subTest(unit=unit):
                doc = coverage(unit)
                source = next(s for s in doc['sources'] if s['id'] == 'openjdk-jmemnobs.c')
                data = base64.b64decode(source['content_b64'])
                self.assertEqual((len(data), hashlib.sha256(data).hexdigest()), (source['bytes'], source['sha256']))
                self.assertIn(b'if (cinfo->mem->max_memory_to_use)\n    return cinfo->mem->max_memory_to_use - already_allocated;', data)
                self.assertIn(doc['release']['source'].rsplit('/', 1)[1], source['url'])


class ParityTests(unittest.TestCase):
    """D38: the parity proof of the JRE, recorded from the APKs of the local melange build of both architectures."""

    def parity(self, unit):
        return json.loads((RELEASE / unit / 'jre-parity.json').read_text(encoding='utf-8'))

    def test_the_jre_executables_and_libraries_are_the_jdk_files_of_pins(self):
        for unit in UNITS:
            with self.subTest(unit=unit):
                doc, pinned = self.parity(unit), pins(unit)
                self.assertEqual((doc['decision'], doc['unit'], sorted(doc['subjects'])), ('D38', unit, ['aarch64', 'x86_64']))
                for arch, subject in doc['subjects'].items():
                    elf = subject['elf_same_as_jdk']
                    # The JRE's JVM and launcher are the JDK files that PINS fixes for this architecture.
                    self.assertEqual(elf['lib/server/libjvm.so'], pinned['file'][(arch, 'jdk', 'lib/server/libjvm.so')], arch)
                    self.assertEqual(elf['bin/java'], pinned['file'][(arch, 'jdk', 'bin/java')], arch)
                    self.assertGreaterEqual(len(elf), 40, arch)
                    self.assertTrue(all(path.startswith(('bin/', 'lib/')) for path in elf), arch)

    def test_jlink_assembled_only_the_module_image_with_the_wolfi_modules(self):
        for unit, spec in UNITS.items():
            with self.subTest(unit=unit):
                doc = self.parity(unit)
                for arch, subject in doc['subjects'].items():
                    self.assertEqual(sorted(subject['generated_by_jlink']), ['lib/modules', 'release'], arch)
                    self.assertEqual(subject['modules'], sorted(spec['modules']), arch)
                    self.assertEqual(subject['java_version'], pins(unit)['version'][0].split('+')[0], arch)
                    self.assertEqual(subject['route_links'], {'jre': '.', 'lib/security/cacerts': '/etc/ssl/certs/java/cacerts'})
                self.assertIn('byte for byte, the file of the official JDK', doc['result'])


class UnitNotSwitchedTests(unittest.TestCase):
    def test_the_java_images_still_use_the_wolfi_packages(self):
        for unit, spec in UNITS.items():
            with self.subTest(unit=unit):
                runtime = (PIPELINE / 'frameworks' / f'{unit}.yaml').read_text(encoding='utf-8')
                dev = (PIPELINE / 'frameworks' / f'{unit}-dev.yaml').read_text(encoding='utf-8')
                self.assertEqual(block(runtime, '  packages:'), [spec['jre']])
                self.assertEqual(block(dev, '  packages:'), [spec['jdk'], 'busybox'])

    def test_nothing_that_builds_an_image_names_the_route_packages(self):
        route = {recipe_path(unit) for unit in UNITS}
        found = []
        for folder in (PIPELINE, ROOT / '.github', ROOT / 'src'):
            for path in folder.rglob('*'):
                if not path.is_file() or path in route or RELEASE in path.parents:
                    continue
                try:
                    text = path.read_text(encoding='utf-8')
                except UnicodeDecodeError:
                    continue
                if 'image-base-java-' in text:
                    found.append(str(path.relative_to(ROOT)))
        self.assertEqual(found, [])


if __name__ == '__main__':
    unittest.main()
