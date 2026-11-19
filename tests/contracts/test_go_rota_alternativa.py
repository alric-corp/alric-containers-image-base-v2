"""Static checks of the Go alternative route (#217, D21 and D25): the Factory recipes that package the official
go.dev toolchain for go1-25 and go1-26, their pins, their trust anchor, and that no image uses them yet.

Nothing is built or downloaded here. The only process started is release/<unit>/check-recipe-pins.sh, which reads
text files. The recipes are read line by line, as in test_pipeline_frameworks.py. No network, no AWS.

Versions and hashes are not written here: each recipe is compared with its PINS, so a mechanical update (D19)
changes only the recipe and the PINS. What this does not prove: that PINS holds what go.dev publishes (README.md
says how to check it, and the fetch of the build checks the tarball again), that melange builds the recipe (CI),
and that an image keeps its paths and variables after a unit switches route (the consumer smoke, #210).
"""
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PIPELINE = ROOT / 'pipeline'
MELANGE = PIPELINE / 'melange'
RELEASE = PIPELINE / 'release'
# The unit, the Wolfi package its -dev image uses today and the runtime dependencies that package declares
# (.PKGINFO of go-1.25 1.25.12-r1 and go-1.26 1.26.11-r0, read on 2026-11-19).
UNITS = {'go1-25': ('go-1.25', ['bash', 'build-base']), 'go1-26': ('go-1.26', [])}
ANCHORS = ('https://go.dev/dl/?mode=json&include=all', 'https://dl.google.com/go/<arquivo>.sha256',
           'https://dl.google.com/go/<arquivo>')
# The files Wolfi's go-1.NN removes from src, in its order.
PRUNED = (('f', '*_test.go'), ('d', 'testdata'), ('f', '*.rc'), ('f', '*.bat'), ('f', '*.pem'), ('f', 'go.mod'),
          ('f', 'go.sum'), ('f', 'package.json'))
BASH = shutil.which('bash')


def package(unit):
    return 'image-base-go-' + unit.removeprefix('go')


def recipe_path(unit):
    return MELANGE / f'{package(unit)}.yaml'


def recipe(unit):
    return recipe_path(unit).read_text(encoding='utf-8')


def pins(unit):
    found = {'version': [], 'tarball': {}, 'binary': {}}
    for line in (RELEASE / unit / 'PINS').read_text(encoding='utf-8').splitlines():
        fields = line.split()
        if not fields or fields[0].startswith('#'):
            continue
        if fields[0] == 'version':
            found['version'].append(fields[1])
        elif fields[0] == 'tarball':
            found['tarball'][fields[1]] = fields[2]
        elif fields[0] == 'binary':
            found['binary'][(fields[1], fields[2])] = fields[3]
    return found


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


def check(recipe_file, release_dir):
    assert BASH, 'bash is required: the checker is a bash script'
    done = subprocess.run([BASH, str(RELEASE / 'go1-26' / 'check-recipe-pins.sh'), str(recipe_file),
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
                self.assertEqual(out.splitlines()[-2:], [f'version {pins(unit)["version"][0]}', 'RESULT PASS'])

    def test_the_two_checkers_are_one_file_and_executable(self):
        scripts = [RELEASE / unit / 'check-recipe-pins.sh' for unit in UNITS]
        self.assertEqual(scripts[0].read_bytes(), scripts[1].read_bytes())
        for script in scripts:
            with self.subTest(script=script.parent.name):
                self.assertTrue(os.access(script, os.X_OK))

    def test_a_recipe_never_passes_with_the_pins_of_the_other_unit(self):
        code, out = check(recipe_path('go1-26'), RELEASE / 'go1-25')
        self.assertEqual((code, out.splitlines()[-1].split(':')[0]), (1, 'RESULT FAIL version'))


class CheckerNegativeControlTests(unittest.TestCase):
    """Each control changes one thing in a copy and expects the code of the rule that must catch it."""

    def mutated(self, unit, recipe_edit=None, pins_edit=None):
        text, pinned = recipe(unit), (RELEASE / unit / 'PINS').read_text(encoding='utf-8')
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
            return check(Path(work) / 'recipe.yaml', Path(work) / 'release')

    def assertFails(self, result, code, reason):
        """The checker stops at the rule expected: its code and the reason that rule prints."""
        returned, out = result
        self.assertEqual(returned, 1, out)
        last = out.splitlines()[-1]
        self.assertTrue(last.startswith(f'RESULT FAIL {code}: '), out)
        self.assertIn(reason, last)

    def tarball(self, unit, platform):
        version = pins(unit)['version'][0]
        return pins(unit)['tarball'][f'go{version}.linux-{platform}.tar.gz']

    def test_every_rule_catches_its_change(self):
        for unit in UNITS:
            version = pins(unit)['version'][0]
            amd64, arm64 = self.tarball(unit, 'amd64'), self.tarball(unit, 'arm64')
            go, gofmt = pins(unit)['binary'][('x86_64', 'bin/go')], pins(unit)['binary'][('aarch64', 'bin/gofmt')]
            arm64_block = ("  - if: ${{build.arch}} == 'aarch64'\n    uses: fetch\n    with:\n"
                           "      uri: https://dl.google.com/go/go${{package.version}}.linux-arm64.tar.gz\n"
                           f"      expected-sha256: {arm64}\n      purl-name: go\n"
                           "      purl-version: ${{package.version}}\n\n")
            arm64_line = f'tarball go{version}.linux-arm64.tar.gz {arm64}\n'
            given_twice = 'a line out of form or a pin given twice'
            per_arch = 'expected one fetch per architecture and no other'
            cases = {
                'tarball hash of the recipe': ('tarball', 'x86_64: recipe ',
                                               (f'expected-sha256: {amd64}', f'expected-sha256: {flip(amd64)}'), None),
                'tarball hash of PINS': ('tarball', 'aarch64: recipe ', None,
                                         (f'linux-arm64.tar.gz {arm64}', f'linux-arm64.tar.gz {flip(arm64)}')),
                'bin/go of the recipe': ('binary', 'x86_64: the recipe does not pin', (f'go_sha={go} ', f'go_sha={flip(go)} '), None),
                'bin/gofmt of PINS': ('binary', 'aarch64: the recipe does not pin', None,
                                      (f'aarch64 bin/gofmt {gofmt}', f'aarch64 bin/gofmt {flip(gofmt)}')),
                'second case line': ('binary', 'x86_64: expected one case line',
                                     ('        *) echo', f'        x86_64) go_sha={go} gofmt_sha=x ;;\n        *) echo'), None),
                'arm64 fetch removed': ('fetch', per_arch, (arm64_block, ''), None),
                'arm64 fetch given twice': ('fetch', per_arch, (arm64_block, arm64_block + arm64_block), None),
                'fetch of a third architecture': ('fetch', per_arch,
                                                  (arm64_block, arm64_block + arm64_block.replace("'aarch64'", "'riscv64'")), None),
                'two blocks of one architecture': ('fetch', 'x86_64: 2 blocks for this architecture',
                                                   (arm64_block, arm64_block.replace("'aarch64'", "'x86_64'")), None),
                'arm64 block that is not a fetch': ('fetch', 'aarch64: the block is not a fetch',
                                                    (arm64_block, arm64_block.replace('    uses: fetch\n', '    uses: patch\n')
                                                     + '  - name: a fetch outside the blocks\n    uses: fetch\n\n'), None),
                'uri through the redirect': ('uri', 'x86_64: https://go.dev/dl/',
                                             ('uri: https://dl.google.com/go/go${{package.version}}.linux-amd64',
                                              'uri: https://go.dev/dl/go${{package.version}}.linux-amd64'), None),
                'uri over http': ('uri', 'aarch64: http://dl.google.com/',
                                  ('uri: https://dl.google.com/go/go${{package.version}}.linux-arm64',
                                   'uri: http://dl.google.com/go/go${{package.version}}.linux-arm64'), None),
                'version of the recipe': ('version', f'recipe 1.0.0, PINS {version}', (f'version: "{version}"', 'version: "1.0.0"'), None),
                'page of the package': ('url', 'the url of the recipe is not https://go.dev/dl/',
                                        ('  url: https://go.dev/dl/', '  url: https://example.invalid/'), None),
                'tarball given twice': ('pins', given_twice, None, (arm64_line, arm64_line + arm64_line)),
                'version given twice': ('pins', given_twice, None, (f'version {version}\n', f'version {version}\nversion {version}\n')),
                'unknown line': ('pins', given_twice, None, (f'version {version}\n', f'version {version}\nsigner ABCDEF\n')),
                'version out of form': ('pins', 'is not a Go release', None, (f'version {version}\n', 'version 1.25\n')),
                'hash out of form': ('pins', 'is not a SHA-256', None, (f'x86_64 bin/go {go}', f'x86_64 bin/go {go[:-1]}')),
                'arm64 tarball absent': ('pins', 'expected two tarballs', None, (arm64_line, '')),
                'executable absent': ('pins', 'expected four binaries', None, (f'binary aarch64 bin/gofmt {gofmt}\n', '')),
                'tarball of another platform': ('pins', f'PINS has no go{version}.linux-arm64.tar.gz', None,
                                                (arm64_line, arm64_line.replace('linux-arm64', 'linux-riscv64'))),
                'executable of another name': ('pins', 'PINS has no bin/go or bin/gofmt for aarch64', None,
                                               (f'aarch64 bin/gofmt {gofmt}', f'aarch64 bin/vet {gofmt}')),
            }
            for name, (code, reason, recipe_edit, pins_edit) in cases.items():
                with self.subTest(unit=unit, change=name):
                    self.assertFails(self.mutated(unit, recipe_edit, pins_edit), code, reason)


class RecipeTests(unittest.TestCase):
    def test_the_name_is_the_file_and_the_version_is_of_the_unit(self):
        for unit in UNITS:
            with self.subTest(unit=unit):
                text = recipe(unit)
                self.assertEqual(field(text, 'name'), package(unit))
                line = '1.' + unit.removeprefix('go1-') + '.'
                self.assertTrue(field(text, 'version').startswith(line), field(text, 'version'))
                self.assertEqual(pins(unit)['version'], [field(text, 'version')])

    def test_it_provides_go_and_declares_the_runtime_of_the_wolfi_package(self):
        for unit, (_, runtime) in UNITS.items():
            with self.subTest(unit=unit):
                text = recipe(unit)
                self.assertEqual(block(text, '    provides:'), ['go=${{package.full-version}}'])
                self.assertEqual(block(text, '    runtime:') if '    runtime:' in text.splitlines() else [], runtime)

    def test_only_the_official_tarballs_are_fetched(self):
        for unit in UNITS:
            with self.subTest(unit=unit):
                uris = re.findall(r'^ +uri: (.*)$', recipe(unit), re.M)
                self.assertEqual(uris, [f'https://dl.google.com/go/go${{{{package.version}}}}.linux-{p}.tar.gz'
                                        for p in ('amd64', 'arm64')])

    def test_no_step_changes_or_rebuilds_the_executables(self):
        for unit in UNITS:
            with self.subTest(unit=unit):
                steps = re.findall(r'^ +uses: (\S+)', recipe(unit), re.M)
                self.assertEqual(steps, ['fetch', 'fetch'])
                for forbidden in ('strip', 'patch', 'git-checkout', 'make.bash', 'objcopy'):
                    self.assertNotIn(forbidden, re.sub(r'^\s*#.*$', '', recipe(unit), flags=re.M))

    def test_the_executables_and_the_version_are_checked_before_install(self):
        for unit in UNITS:
            with self.subTest(unit=unit):
                text = recipe(unit)
                checked = text.index('[ "${found}" = "${pair#* }" ] || {')
                versioned = text.index('[ "$(head -n 1 VERSION)" = "go${{package.version}}" ] || {')
                self.assertIn('for pair in "bin/go ${go_sha}" "bin/gofmt ${gofmt_sha}"; do', text)
                self.assertLess(max(checked, versioned), text.index('install -m 0755 "bin/${tool}"'))

    def test_the_paths_of_the_wolfi_package(self):
        expected = ('      root="${{targets.destdir}}/usr/lib/go"',
                    '      for tool in go gofmt; do',
                    '        install -m 0755 "bin/${tool}" "${root}/bin/${tool}"',
                    '        ln -s "/usr/lib/go/bin/${tool}" "${{targets.destdir}}/usr/bin/${tool}"',
                    '      cp -a pkg lib src "${root}/"',
                    '      cp -p go.env "${root}/go.env"')
        for unit in UNITS:
            with self.subTest(unit=unit):
                lines = recipe(unit).splitlines()
                for line in expected:
                    self.assertEqual(lines.count(line), 1, line)

    def test_the_license_and_the_patent_grant_are_installed(self):
        for unit in UNITS:
            with self.subTest(unit=unit):
                lines = recipe(unit).splitlines()
                for name in ('LICENSE', 'PATENTS'):
                    line = (f'      install -D -m 0644 {name} '
                            f'"${{{{targets.destdir}}}}/usr/share/licenses/${{{{package.name}}}}/{name}"')
                    self.assertEqual(lines.count(line), 1, line)
                self.assertEqual(block(recipe(unit), '  copyright:'), ['license: BSD-3-Clause'])

    def test_the_files_the_wolfi_package_removes_from_src(self):
        for unit in UNITS:
            with self.subTest(unit=unit):
                found = re.findall(r'^      find "\$\{root\}/src" \\\( -type (f|d) -a -name "([^"]+)" \\\) '
                                   r'-exec rm -rf \{\} \+$', recipe(unit), re.M)
                self.assertEqual(tuple(found), PRUNED)

    def test_the_build_environment_of_the_node22_route(self):
        for unit in UNITS:
            with self.subTest(unit=unit):
                text = recipe(unit)
                self.assertEqual(block(text, '    repositories:'), ['https://packages.wolfi.dev/os'])
                self.assertEqual(block(text, '    keyring:'), ['keys/wolfi-signing.rsa.pub'])
                self.assertTrue((MELANGE / 'keys/wolfi-signing.rsa.pub').is_file())
                self.assertEqual(block(text, '    packages:'), ['busybox'])


class PinsTests(unittest.TestCase):
    def test_two_official_tarballs_and_four_executables(self):
        for unit in UNITS:
            with self.subTest(unit=unit):
                pinned = pins(unit)
                version = pinned['version'][0]
                self.assertEqual(sorted(pinned['tarball']),
                                 [f'go{version}.linux-{p}.tar.gz' for p in ('amd64', 'arm64')])
                self.assertEqual(sorted(pinned['binary']),
                                 [(a, f) for a in ('aarch64', 'x86_64') for f in ('bin/go', 'bin/gofmt')])
                for value in (*pinned['tarball'].values(), *pinned['binary'].values()):
                    self.assertRegex(value, r'\A[0-9a-f]{64}\Z')
                self.assertIn('# Read on ', (RELEASE / unit / 'PINS').read_text(encoding='utf-8'))
                self.assertIn(ANCHORS[0], (RELEASE / unit / 'PINS').read_text(encoding='utf-8'))


class AnchorTests(unittest.TestCase):
    def test_the_readme_fixes_where_and_how_to_check_the_checksums(self):
        for unit in UNITS:
            with self.subTest(unit=unit):
                text = (RELEASE / unit / 'README.md').read_text(encoding='utf-8')
                for anchor in ANCHORS:
                    self.assertIn(anchor, text)
                self.assertIn('Muda só por PR revisado.', text)
                self.assertIn(f'v={pins(unit)["version"][0]}\n', text)
                self.assertIn(f'bash check-recipe-pins.sh ../../melange/{package(unit)}.yaml .\n', text)

    def test_the_readme_says_what_the_anchor_does_not_cover(self):
        for unit in UNITS:
            with self.subTest(unit=unit):
                text = (RELEASE / unit / 'README.md').read_text(encoding='utf-8')
                self.assertIn('## O que a âncora não cobre', text)
                self.assertIn('Não há verificação OpenPGP aqui.', text)
                self.assertIn('Não são reproduzidos:', text)


class UnitNotSwitchedTests(unittest.TestCase):
    def test_the_go_dev_images_still_use_the_wolfi_package(self):
        for unit, (wolfi, _) in UNITS.items():
            with self.subTest(unit=unit):
                text = (PIPELINE / 'frameworks' / f'{unit}-dev.yaml').read_text(encoding='utf-8')
                self.assertEqual(block(text, '  packages:'), [wolfi, 'busybox'])
                self.assertNotIn('packages:', (PIPELINE / 'frameworks' / f'{unit}.yaml').read_text(encoding='utf-8'))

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
                if 'image-base-go-' in text:
                    found.append(str(path.relative_to(ROOT)))
        self.assertEqual(found, [])


if __name__ == '__main__':
    unittest.main()
