"""What is specific to the Node.js 26 alternative route (#217, D21): the recipe, the pins, the signed manifest and the
coverage of ``nodejs26`` are checked generically by ``test_node_rota_oficial.py`` (the unit is in its tables). These are the
facts of the line 26 that no generic table says, and the line the route measured on 2026-12-05 (the evidence, the README).

Nothing is built or downloaded here. That the recipe builds (melange), that the image keeps its paths and variables and that
its consumer smoke passes were measured locally and are told in release/nodejs26/README.md; they are not proved by this file,
and a route is not "operationally validated" (D21-R1) by contract tests: the job of the D36 builds it in CI, and the consumer
smoke of #210 proves the paths and variables before a unit switches.
"""
import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RELEASE = ROOT / 'pipeline' / 'release' / 'nodejs26'
RECIPE = ROOT / 'pipeline' / 'melange' / 'image-base-nodejs-26.yaml'
# The components the official 26.x binary reports in ``process.versions``, less the six metadata the gate discards and the two
# QUIC components that come empty (no QUIC): measured by executing each bin/node, 2026-12-05.
INVENTORY = ('acorn', 'ada', 'amaro', 'ares', 'brotli', 'icu', 'libffi', 'lief', 'llhttp', 'merve', 'nbytes', 'ncrypto',
             'nghttp2', 'openssl', 'simdjson', 'simdutf', 'sqlite', 'undici', 'uv', 'uvwasi', 'v8', 'zlib', 'zstd')


def pins():
    folders = sorted(path for path in RELEASE.iterdir() if path.is_dir() and path.name.startswith('v'))
    assert len(folders) == 1, folders
    found = {}
    for line in (folders[0] / 'PINS').read_text(encoding='utf-8').splitlines():
        fields = line.split()
        if fields and not fields[0].startswith('#'):
            found.setdefault(fields[0], []).append(fields[1:])
    return folders[0], found


class LineTests(unittest.TestCase):
    def test_the_route_is_of_the_line_26_and_its_names_say_so(self):
        folder, found = pins()
        version = found['version'][0][0]
        self.assertRegex(version, r'\A26\.[0-9]+\.[0-9]+\Z')
        self.assertEqual(folder.name, 'v' + version)
        text = RECIPE.read_text(encoding='utf-8')
        self.assertIn('  name: image-base-nodejs-26\n', text)
        self.assertIn(f'  version: "{version}"\n', text)
        self.assertIn(f'https://nodejs.org/dist/v{version}/', text)
        self.assertNotIn('nodejs-24', text.replace('image-base-nodejs-26', ''))

    def test_the_signer_is_one_of_the_pinned_releasers_and_the_keys_are_the_eight_of_the_line(self):
        _, found = pins()
        keys = [line.split()[0] for line in (RELEASE / 'keys' / 'PINNED').read_text(encoding='utf-8').splitlines()
                if line.strip() and not line.startswith('#')]
        self.assertEqual(len(keys), 8)
        self.assertEqual(len(set(keys)), 8)
        self.assertIn(found['signer'][0][0], keys)

    def test_the_scripts_and_the_key_anchor_are_the_ones_of_the_other_node_routes(self):
        for script, others in (('verify-release.sh', ('nodejs22', 'nodejs24')), ('derive-binary-hash.sh', ('nodejs22', 'nodejs24')),
                               ('check-recipe-pins.sh', ('nodejs24',))):       # the checker of the nodejs22 route is another file
            for other in others:
                self.assertEqual((RELEASE / script).read_bytes(), (ROOT / 'pipeline' / 'release' / other / script).read_bytes(),
                                 f'{script} differs from the one of {other}')
        self.assertEqual({path.name for path in (RELEASE / 'keys').glob('*.asc')},
                         {path.name for path in (ROOT / 'pipeline' / 'release' / 'nodejs24' / 'keys').glob('*.asc')})


class ImageEnvTests(unittest.TestCase):
    """The image variables a unit needs when it switches to the route are data in the release folder, not only prose."""

    def test_the_declaration_has_the_variable_the_official_binary_needs_and_the_readme_points_at_it(self):
        rows = [line.split(' ', 1) for line in (RELEASE / 'IMAGE_ENV').read_text(encoding='utf-8').splitlines()
                if line.strip() and not line.startswith('#')]
        self.assertEqual(rows, [['NODE_OPTIONS', '--use-openssl-ca']])
        readme = (RELEASE / 'README.md').read_text(encoding='utf-8')
        self.assertIn('`IMAGE_ENV`', readme)
        self.assertIn('NODE_OPTIONS=--use-openssl-ca', readme)

    HASHES = ('RSA-MD4', 'cshake-128', 'cshake-256', 'cshake-keccak-128', 'cshake-keccak-256', 'cshake128', 'cshake256', 'md4', 'md4WithRSAEncryption')

    def test_the_api_diff_is_the_nine_hashes_wolfi_has_and_the_route_has_not_and_the_readme_points_at_it(self):
        rows = [line.split() for line in (RELEASE / 'API_DIFF').read_text(encoding='utf-8').splitlines()
                if line.strip() and not line.startswith('#')]
        self.assertEqual(rows, [[f'crypto.getHashes:{name}', 'absent', 'present'] for name in self.HASHES])
        readme = (RELEASE / 'README.md').read_text(encoding='utf-8')
        self.assertIn('`API_DIFF`', readme)
        for name in ('md4', 'RSA-MD4', 'cshake'):
            self.assertIn(name, readme)

    def test_the_api_diff_holds_only_while_the_official_binary_embeds_openssl_3(self):
        document = json.loads((RELEASE / 'coverage' / 'assessment.json').read_text(encoding='utf-8'))
        for subject in document['subjects']:
            self.assertRegex(subject['inventory']['openssl'], r'\A3\.')     # another line in the binary is a new measurement, not a silent pass

    def test_nothing_applies_the_declaration_yet(self):
        for name in ('nodejs26.yaml', 'nodejs26-dev.yaml'):
            text = (ROOT / 'pipeline' / 'frameworks' / name).read_text(encoding='utf-8')
            self.assertNotIn('NODE_OPTIONS', text)


class CoverageTests(unittest.TestCase):
    def test_the_inventory_is_the_measured_one_and_no_component_is_declared_clean(self):
        document = json.loads((RELEASE / 'coverage' / 'assessment.json').read_text(encoding='utf-8'))
        self.assertEqual({subject['architecture'] for subject in document['subjects']}, {'amd64', 'arm64'})
        for subject in document['subjects']:
            with self.subTest(architecture=subject['architecture']):
                self.assertEqual(tuple(sorted(subject['inventory'])), INVENTORY)
                for component in subject['components']:
                    self.assertEqual(component['proof']['kind'], 'unresolved_v1')       # no advisory review was done
                    self.assertEqual(component['advisories'], [])
        self.assertEqual(document['sources'], [])
        self.assertEqual(len(document['review_basis']), 1)
        self.assertIn('Não é revisão de advisories', document['review_basis'][0]['scope_note'])

    def test_the_readme_tells_what_was_measured_and_what_was_not(self):
        text = (RELEASE / 'README.md').read_text(encoding='utf-8')
        for fact in ('Saem 13 pacotes do Wolfi', 'Saem 165 caminhos', '**O conjunto `default` muda:**', 'libatomic',
                     'não prova a rota "operacionalmente validada"', 'revisão dos advisories deles não foi feita'):
            self.assertIn(fact, text)
        self.assertRegex(text, r'(?m)^v=26\.[0-9]+\.[0-9]+$')


if __name__ == '__main__':
    unittest.main()
