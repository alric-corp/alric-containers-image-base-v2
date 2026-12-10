"""Contrato da rota A da dotnet10: receitas melange e apko, pins e as duas fontes oficiais.

Sem rede: lê os arquivos do repositório e roda check-recipe-pins.sh sobre eles e sobre cópias
alteradas. A troca de versão da Microsoft (D19) muda upstream.json, as receitas melange e a
versão nas receitas apko; estes testes pegam qualquer divergência entre eles.
"""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
PIPELINE = ROOT / 'pipeline'
RELEASE = PIPELINE / 'release/dotnet10'
# DOTNET_PINS_CHECK troca o verificador (usado pelo script de mutantes).
CHECK = Path(os.environ.get('DOTNET_PINS_CHECK', RELEASE / 'check-recipe-pins.sh'))
UPSTREAM = RELEASE / 'upstream.json'
RECIPES = {'factory-aspnet-10': PIPELINE / 'melange/dotnet10.melange.yaml',
           'factory-dotnet-10-sdk': PIPELINE / 'melange/dotnet10-dev.melange.yaml'}
FRAMEWORKS = {'factory-aspnet-10': PIPELINE / 'frameworks/dotnet10.yaml',
              'factory-dotnet-10-sdk': PIPELINE / 'frameworks/dotnet10-dev.yaml'}
RIDS = {'x86_64': 'linux-x64', 'aarch64': 'linux-arm64'}


def upstream():
    return json.loads(UPSTREAM.read_text(encoding='utf-8'))


def packages():
    return {entry['package']: entry for entry in upstream()['packages']}


def check(recipe, pins=UPSTREAM):
    done = subprocess.run(['bash', str(CHECK), str(recipe), str(pins)], capture_output=True, text=True, timeout=60)
    return done.returncode, done.stdout + done.stderr


class PinsTests(unittest.TestCase):
    def test_each_recipe_carries_exactly_the_pins(self):
        for package, recipe in RECIPES.items():
            with self.subTest(recipe=recipe.name):
                code, out = check(recipe)
                self.assertEqual(code, 0, out)
                self.assertTrue(out.rstrip().endswith('RESULT PASS'), out)
                self.assertIn(f'package {package} version {packages()[package]["version"]}', out)

    def test_a_divergent_recipe_fails_the_pin_check_for_the_right_reason(self):
        recipe = RECIPES['factory-aspnet-10']
        text = recipe.read_text(encoding='utf-8')
        x64 = packages()['factory-aspnet-10']['files']
        x64 = next(f for f in x64 if f['arch'] == 'x86_64')['sha512']
        cases = {
            'tarball': text.replace(x64, x64[:-1] + ('0' if x64[-1] != '0' else '1')),
            'version': text.replace('version: "10.0.16"', 'version: "10.0.17"'),
            'url': text.replace('aspnetcore/Runtime/${{package.version}}/aspnetcore-runtime-${{package.version}}-linux-x64',
                                'aspnetcore/Runtime/${{package.version}}/aspnetcore-runtime-${{package.version}}-linux-musl-x64'),
            'extract': text.replace('      extract: false\n', '      extract: true\n', 1),
            'hash': text.replace('      extract: false\n', '      extract: false\n      expected-none: true\n', 1),
            'fetch': text.replace("  - if: ${{build.arch}} == 'aarch64'", "  - if: ${{build.arch}} == 'riscv64'"),
            'package': text.replace('name: factory-aspnet-10', 'name: aspnet-10-runtime'),
        }
        for code_name, changed in cases.items():
            with self.subTest(change=code_name):
                self.assertNotEqual(changed, text)
                with tempfile.TemporaryDirectory() as folder:
                    copy = Path(folder) / recipe.name
                    copy.write_text(changed, encoding='utf-8')
                    code, out = check(copy)
                self.assertEqual(code, 1, out)
                self.assertIn(f'RESULT FAIL {code_name}:', out)

    def test_divergent_pins_fail_against_the_real_recipe(self):
        with tempfile.TemporaryDirectory() as folder:
            data = upstream()
            data['packages'][1]['files'][1]['sha512'] = '0' * 128
            pins = Path(folder) / 'upstream.json'
            pins.write_text(json.dumps(data), encoding='utf-8')
            code, out = check(RECIPES['factory-dotnet-10-sdk'], pins)
        self.assertEqual(code, 1, out)
        self.assertIn('RESULT FAIL tarball: aarch64', out)

    def test_upstream_pins_both_glibc_architectures_with_sha512_from_official_urls(self):
        release = upstream()['release']['version']
        for package, entry in packages().items():
            with self.subTest(package=package):
                self.assertEqual(sorted(f['arch'] for f in entry['files']), ['aarch64', 'x86_64'])
                kind = 'aspnetcore/Runtime' if package == 'factory-aspnet-10' else 'Sdk'
                name = 'aspnetcore-runtime' if package == 'factory-aspnet-10' else 'dotnet-sdk'
                for pinned in entry['files']:
                    self.assertRegex(pinned['sha512'], r'^[0-9a-f]{128}$')
                    self.assertEqual(pinned['rid'], RIDS[pinned['arch']])
                    self.assertEqual(pinned['url'], f'https://builds.dotnet.microsoft.com/dotnet/{kind}/{entry["version"]}/'
                                                    f'{name}-{entry["version"]}-{pinned["rid"]}.tar.gz')
        self.assertEqual(packages()['factory-aspnet-10']['version'], release)

    def test_the_anchors_are_the_two_official_microsoft_sources(self):
        anchors = {a['id']: a for a in upstream()['anchors']}
        release = upstream()['release']['version']
        self.assertEqual(sorted(anchors), ['checksums', 'release-json'])
        self.assertRegex(anchors['release-json']['url'], r'^https://raw\.githubusercontent\.com/dotnet/core/[0-9a-f]{40}/'
                                                          rf'release-notes/10\.0/{re.escape(release)}/release\.json$')
        self.assertEqual(anchors['checksums']['url'], f'https://builds.dotnet.microsoft.com/dotnet/checksums/{release}-sha.txt')
        for anchor in anchors.values():
            self.assertRegex(anchor['sha256'], r'^[0-9a-f]{64}$')


class PairTests(unittest.TestCase):
    def test_the_sdk_of_the_dev_variant_bundles_the_runtime_of_the_run_variant(self):
        entries = packages()
        self.assertEqual(entries['factory-dotnet-10-sdk']['runtime_version'], entries['factory-aspnet-10']['version'])
        self.assertEqual(entries['factory-aspnet-10']['runtime_version'], entries['factory-aspnet-10']['version'])

    def test_each_apko_recipe_selects_its_package_by_exact_version_and_keeps_the_variables(self):
        for package, framework in FRAMEWORKS.items():
            with self.subTest(framework=framework.name):
                text = framework.read_text(encoding='utf-8')
                items = re.findall(r'^    - (\S+)$', text, re.M)
                self.assertIn(f'{package}={packages()[package]["version"]}-r0', items)
                self.assertEqual([i for i in items if re.search(r'dotnet|aspnet', i)],
                                 [f'{package}={packages()[package]["version"]}-r0'])
                self.assertNotIn('environment:', text)
                self.assertEqual(re.findall(r'^include: (\S+)$', text, re.M), ['distroless/runtime.yaml'])

    def test_the_coverage_subjects_are_of_the_pinned_runtime(self):
        assessment = json.loads((RELEASE / 'coverage/assessment.json').read_text(encoding='utf-8'))
        runtime = packages()['factory-aspnet-10']['runtime_version']
        self.assertEqual(sorted(assessment['subjects']), ['aarch64', 'x86_64'])
        for subject in assessment['subjects'].values():
            self.assertEqual(subject['runtime_version'], runtime)
            self.assertIn(f'/Microsoft.NETCore.App/{runtime}/', subject['native']['path'])


class RecipeShapeTests(unittest.TestCase):
    def test_both_recipes_install_the_tarball_unmodified_under_the_same_root(self):
        for package, recipe in RECIPES.items():
            with self.subTest(recipe=recipe.name):
                text = recipe.read_text(encoding='utf-8')
                self.assertIn(f'  name: {package}\n', text)
                self.assertIn('root="${{targets.destdir}}/usr/share/dotnet"', text)
                self.assertIn('ln -s ../share/dotnet/dotnet "${{targets.destdir}}/usr/bin/dotnet"', text)
                self.assertNotRegex(text, r'uses: strip|\bstrip\b -|rm -|patchelf')
                self.assertEqual(text.count('expected-sha512:'), 2)
                self.assertIn('no-provides: true', text)

    def test_the_wolfi_packages_left_the_dotnet_recipes(self):
        for framework in FRAMEWORKS.values():
            with self.subTest(framework=framework.name):
                items = re.findall(r'^    - (\S+)$', framework.read_text(encoding='utf-8'), re.M)
                self.assertFalse({'aspnet-10-runtime', 'dotnet-10-sdk', 'dotnet-10-runtime'} & set(items))


if __name__ == '__main__':
    unittest.main()
