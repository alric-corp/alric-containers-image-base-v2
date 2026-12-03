"""Tests for pipeline/scripts/cycle_facts.py (#179): the material facts of a unit at a commit.

The script computes three facts of a unit from the files of a checkout: `source`, `components` and
`reevaluation`. Most cases run on a small tree held in memory, in the forms the real recipes have,
so each rule is shown by the one file that decides it. The last classes read the real tree of this
repository, with the catalog of the real installed CLI, and start that CLI as a process: the same
route a workflow takes.

Every origin of a run written here (repository, run, attempt) is a fixture. Nothing in this file is
a fact of a real run, and nothing here builds, signs, promotes or reads a service.

The script lives in pipeline/scripts and is not the installed package, so this test imports it by
path and lives in build_tests/. Run, without network, with the package installed:

    <python> -m unittest discover -s build_tests -t build_tests -p 'test_cycle_facts.py' -v
"""
import ast
import builtins
from contextlib import redirect_stderr, redirect_stdout
import errno
import hashlib
import importlib.util
import io
import json
import mmap
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest import mock

from distroless_factory.cli import main as cli_main

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'pipeline' / 'scripts' / 'cycle_facts.py'


def _load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


cf = _load(SCRIPT, 'cycle_facts')
# How a guard maps its output: as Python 3.12 always does, keeping a duplicate of the descriptor until the
# guard is closed, which runs on every Python; and with no descriptor of its own, which needs 3.13.
MAPPINGS = ({}, {'trackfd': False}) if sys.version_info >= (3, 13) else ({},)
catalog_unit = _load(SCRIPT.with_name('catalog_unit.py'), 'catalog_unit')

COMMIT = '1' * 40
CATALOG = [{'unit': 'alpha', 'members': ['alpha', 'alpha-dev']}, {'unit': 'beta', 'members': ['beta', 'beta-dev']}]
PINS = {'APKO_IMAGE': 'registry.example/tools/apko@sha256:' + 'a' * 64,
        'MELANGE_IMAGE': 'registry.example/tools/melange@sha256:' + 'b' * 64}
# A fixture: no run has this identity.
ORIGIN = {'repository': 'example-owner/example-name', 'run_id': '101', 'run_attempt': '1', 'sha': COMMIT,
          'ref': 'refs/heads/develop',
          'workflow_ref': 'example-owner/example-name/.github/workflows/cycle-facts.yml@refs/heads/develop',
          'workflow_sha': '2' * 40}
BASE = (b'contents:\n  repositories:\n    - https://packages.example/os\n  keyring:\n'
        b'    - melange/keys/wolfi-signing.rsa.pub\n  # a comment inside the block\n  packages:\n'
        b'    - ca-certificates-bundle\n    - tzdata\n\nwork-dir: /app\n\narchs:\n  - amd64\n')
ANCHORS = 'pipeline/melange/certificates/anchors'


def workflow(pins=None, extra=''):
    pins = PINS if pins is None else pins
    lines = ''.join(f'  {name}: {pin}\n' for name, pin in pins.items())
    return f'name: build\nenv:\n  OTHER: value\n{lines}{extra}jobs: {{}}\n'.encode()


def policy(*entries, **changes):
    document = {'policy': 'reevaluation', 'schema_version': 1, 'entries': list(entries)}
    document.update(changes)
    return json.dumps(document).encode()


def request(identifier, unit, **changes):
    entry = {'id': identifier, 'unit': unit, 'requested_on': '2026-11-16', 'requested_by': 'owner',
             'reason': 'a fixture of a request', 'reference': 'fixture-1'}
    entry.update(changes)
    return entry


def tree(**changes):
    """The files of a small checkout by path; a change of None takes the file out."""
    files = {
        cf.BUILD_WORKFLOW: workflow(),
        'pipeline/distroless/image-base.yaml': BASE,
        'pipeline/distroless/runtime.yaml': b'include: distroless/image-base.yaml\naccounts:\n  run-as: "10000"\n',
        'pipeline/distroless/java.yaml': b'include: distroless/image-base.yaml\ncontents:\n  packages:\n    - locale-en\n',
        'pipeline/frameworks/alpha.yaml': b'include: distroless/runtime.yaml\ncontents:\n  packages:\n    - alpha-1\n',
        'pipeline/frameworks/alpha-dev.yaml': (b'# the build stage only\ninclude: distroless/runtime.yaml\ncontents:\n'
                                               b'  packages:\n    - alpha-1\n    - alpha-pip\n    - busybox\n'),
        'pipeline/frameworks/beta.yaml': b'include: distroless/java.yaml\ncontents:\n  packages:\n    - beta-21\n',
        'pipeline/frameworks/beta-dev.yaml': b'include: distroless/java.yaml\ncontents:\n  packages:\n    - beta-21-jdk\n',
        'pipeline/melange/image-base-ca-certificates.yaml': b'package:\n  name: image-base-ca-certificates\n',
        'pipeline/melange/certificates/manifest.json': b'{"profile": "public", "certificates": []}\n',
        'pipeline/melange/keys/wolfi-signing.rsa.pub': b'-----BEGIN PUBLIC KEY-----\nfixture\n-----END PUBLIC KEY-----\n',
        ANCHORS + '/.gitkeep': b'',
        'README.md': b'not a material\n',
        cf.POLICY: policy(),
    }
    for path, data in changes.items():
        if data is None:
            files.pop(path, None)
        else:
            files[path] = data
    return files


def reader(files):
    return files.get


def lister(files):
    def listing(folder):
        names = sorted(path[len(folder) + 1:] for path in files if path.startswith(folder + '/'))
        return [name for name in names if '/' not in name] if names else None
    return listing


def facts(files=None, select=None, catalog=None, commit=COMMIT):
    files = tree() if files is None else files
    return cf.material_facts(commit, CATALOG if catalog is None else catalog, reader(files), lister(files), select)


def unit_of(document, name):
    return next(unit for unit in document['units'] if unit['unit'] == name)


def of(files, name, fact):
    return unit_of(facts(files), name)[fact]


def edited(path, old, new, base=None):
    files = tree() if base is None else dict(base)
    assert old in files[path], (path, old)
    files[path] = files[path].replace(old, new)
    return files


class RefusedMixin:
    def refused(self, code, call, where=None):
        with self.assertRaises(cf.Refused) as caught:
            call()
        self.assertEqual(caught.exception.code, code)
        if where is not None:
            self.assertEqual(caught.exception.where, where)


class SourceTests(RefusedMixin, unittest.TestCase):
    """source: the materials the build of the unit uses, by path and content, and the two pinned tools."""

    def test_the_materials_are_the_recipes_the_chain_of_includes_and_what_every_unit_shares(self):
        source = of(tree(), 'alpha', 'source')
        self.assertEqual([(entry['path'], entry['role']) for entry in source['materials']], [
            ('pipeline/distroless/image-base.yaml', 'INCLUDED'),
            ('pipeline/distroless/runtime.yaml', 'INCLUDED'),
            ('pipeline/frameworks/alpha-dev.yaml', 'RECIPE'),
            ('pipeline/frameworks/alpha.yaml', 'RECIPE'),
            (ANCHORS + '/.gitkeep', 'SHARED'),
            ('pipeline/melange/certificates/manifest.json', 'SHARED'),
            ('pipeline/melange/image-base-ca-certificates.yaml', 'SHARED'),
            ('pipeline/melange/keys/wolfi-signing.rsa.pub', 'SHARED'),
        ])
        self.assertEqual(source['tools'], PINS)
        files = tree()
        for entry in source['materials']:
            self.assertEqual(entry['sha256'], hashlib.sha256(files[entry['path']]).hexdigest())
            self.assertEqual(entry['bytes'], len(files[entry['path']]))

    def test_a_material_of_the_unit_changes_its_source_and_only_the_units_that_use_it(self):
        before = facts()
        for path, alpha, beta in (
                ('pipeline/frameworks/alpha.yaml', True, False),
                ('pipeline/frameworks/alpha-dev.yaml', True, False),
                ('pipeline/distroless/runtime.yaml', True, False),
                ('pipeline/distroless/java.yaml', False, True),
                ('pipeline/distroless/image-base.yaml', True, True),
                ('pipeline/melange/image-base-ca-certificates.yaml', True, True),
                ('pipeline/melange/certificates/manifest.json', True, True),
                ('pipeline/melange/keys/wolfi-signing.rsa.pub', True, True),
                (ANCHORS + '/.gitkeep', True, True)):
            with self.subTest(path=path):
                files = tree()
                files[path] = files[path] + b'# one more line\n'
                after = facts(files)
                for name, changes in (('alpha', alpha), ('beta', beta)):
                    same = unit_of(after, name)['source']['sha256'] == unit_of(before, name)['source']['sha256']
                    self.assertEqual(same, not changes, name)

    def test_a_new_anchor_or_an_anchor_taken_out_changes_the_source_of_every_unit(self):
        before = facts()
        added = facts(tree(**{ANCHORS + '/root.pem': b'fixture\n'}))
        for name in ('alpha', 'beta'):
            self.assertNotEqual(unit_of(added, name)['source']['sha256'], unit_of(before, name)['source']['sha256'])
            self.assertIn(ANCHORS + '/root.pem', [entry['path'] for entry in unit_of(added, name)['source']['materials']])
        two = tree(**{ANCHORS + '/root.pem': b'fixture\n', ANCHORS + '/other.pem': b'fixture\n'})
        taken_out = facts(tree(**{ANCHORS + '/other.pem': b'fixture\n'}))
        for name in ('alpha', 'beta'):
            self.assertNotEqual(unit_of(taken_out, name)['source']['sha256'], unit_of(facts(two), name)['source']['sha256'])
            self.assertNotEqual(unit_of(taken_out, name)['source']['sha256'], unit_of(added, name)['source']['sha256'])

    def test_a_file_that_is_not_a_material_does_not_change_the_source(self):
        before = facts()
        for path, data in (('README.md', b'changed\n'), ('pipeline/frameworks/gamma.yaml', b'contents:\n'),
                           ('pipeline/scripts/anything.py', b'pass\n'), ('pipeline/melange/keys/other.json', b'{}\n')):
            with self.subTest(path=path):
                self.assertEqual(facts(tree(**{path: data})), before)

    def test_the_pin_of_a_tool_changes_the_source_and_the_rest_of_the_workflow_does_not(self):
        before = of(tree(), 'alpha', 'source')['sha256']
        for name in cf.TOOLS:
            pins = dict(PINS, **{name: PINS[name][:-1] + 'c'})
            after = of(tree(**{cf.BUILD_WORKFLOW: workflow(pins)}), 'alpha', 'source')
            self.assertNotEqual(after['sha256'], before)
            self.assertEqual(after['tools'], pins)
        other = tree(**{cf.BUILD_WORKFLOW: workflow(extra='  TRIVY_VERSION: v1\n')})
        self.assertEqual(of(other, 'alpha', 'source')['sha256'], before)
        self.assertNotIn(cf.BUILD_WORKFLOW, [entry['path'] for entry in of(other, 'alpha', 'source')['materials']])

    def test_a_tool_that_is_not_pinned_once_by_digest_is_refused(self):
        tag = dict(PINS, APKO_IMAGE='registry.example/tools/apko:latest')
        twice = workflow(extra='  APKO_IMAGE: ' + PINS['APKO_IMAGE'][:-1] + 'd\n')
        for label, data, name in (('by tag', workflow(tag), 'APKO_IMAGE'), ('twice', twice, 'APKO_IMAGE'),
                                  ('absent', workflow({'APKO_IMAGE': PINS['APKO_IMAGE']}), 'MELANGE_IMAGE')):
            with self.subTest(label):
                self.refused('TOOL_PIN', lambda: facts(tree(**{cf.BUILD_WORKFLOW: data})), name)

    def test_a_second_line_that_names_a_tool_is_refused_wherever_it_is_and_however_it_is_written(self):
        other = PINS['MELANGE_IMAGE'][:-1] + 'd'
        job = 'jobs:\n  build:\n    env:\n'
        for label, extra in (
                ('in the env of a job, by digest', job + f'      MELANGE_IMAGE: {other}\n'),
                ('in the env of a job, by tag', job + '      MELANGE_IMAGE: registry.example/tools/melange:latest\n'),
                ('quoted', job + f'      MELANGE_IMAGE: "{other}"\n'),
                ('with a quoted name', job + f'      "MELANGE_IMAGE": {other}\n'),
                ('with a comment', job + f'      MELANGE_IMAGE: {other} # newer\n'),
                ('in one line', job[:-1] + ' {MELANGE_IMAGE: ' + other + '}\n'),
                ('with a blank before the colon', job + f'      MELANGE_IMAGE : {other}\n'),
                ('as an explicit key', job + f'      ? MELANGE_IMAGE\n      : {other}\n'),
                ('written to the environment by a step',
                 'jobs:\n  build:\n    steps:\n      - run: echo "MELANGE_IMAGE=x:latest" >> "$GITHUB_ENV"\n'),
                ('exported by a step', 'jobs:\n  build:\n    steps:\n      - run: export MELANGE_IMAGE=x:latest\n')):
            with self.subTest(label):
                data = workflow().replace(b'jobs: {}\n', extra.encode())
                self.refused('TOOL_PIN', lambda: facts(tree(**{cf.BUILD_WORKFLOW: data})), 'MELANGE_IMAGE')

    def test_a_second_top_env_is_refused(self):
        for second in ('env:\n  OTHER_TOOL: x\n', 'env:\n  MELANGE_IMAGE: ' + PINS['MELANGE_IMAGE'] + '\n'):
            with self.subTest(second=second):
                data = workflow().replace(b'jobs: {}\n', second.encode() + b'jobs: {}\n')
                self.refused('TOOL_PIN', lambda: facts(tree(**{cf.BUILD_WORKFLOW: data})), cf.BUILD_WORKFLOW)
        split = ('name: build\nenv:\n  APKO_IMAGE: ' + PINS['APKO_IMAGE'] + '\nenv:\n  MELANGE_IMAGE: '
                 + PINS['MELANGE_IMAGE'] + '\njobs: {}\n').encode()
        self.refused('TOOL_PIN', lambda: facts(tree(**{cf.BUILD_WORKFLOW: split})), cf.BUILD_WORKFLOW)

    def test_the_pins_are_the_ones_of_the_top_env_and_not_a_text_that_looks_like_them(self):
        lines = ''.join(f'  {name}: {pin}\n' for name, pin in PINS.items())
        script = ''.join(f'          {name}: {pin}\n' for name, pin in PINS.items())
        in_a_script = ('name: build\njobs:\n  build:\n    steps:\n      - run: |\n' + script).encode()
        self.refused('TOOL_PIN', lambda: facts(tree(**{cf.BUILD_WORKFLOW: in_a_script})), 'APKO_IMAGE')
        in_another_block = ('name: build\nother:\n' + lines).encode()
        self.refused('TOOL_PIN', lambda: facts(tree(**{cf.BUILD_WORKFLOW: in_another_block})), 'APKO_IMAGE')
        deeper = workflow().replace(b'  APKO_IMAGE', b'    APKO_IMAGE')
        self.refused('TOOL_PIN', lambda: facts(tree(**{cf.BUILD_WORKFLOW: deeper})), 'APKO_IMAGE')
        for label, head in (('in one line', 'env: {' + ', '.join(f'{name}: {pin}' for name, pin in PINS.items()) + '}\n'),
                            ('quoted', '"env":\n' + lines), ('with a blank before the colon', 'env :\n' + lines)):
            with self.subTest(label):
                data = ('name: build\n' + head + 'jobs: {}\n').encode()
                with self.assertRaises(cf.Refused) as caught:
                    facts(tree(**{cf.BUILD_WORKFLOW: data}))
                self.assertEqual(caught.exception.code, 'TOOL_PIN')

    def test_a_line_that_only_uses_a_tool_or_names_another_variable_is_not_a_definition(self):
        for extra in ('  NOTE: uses "$APKO_IMAGE" and ${MELANGE_IMAGE:-none}\n', '  NOTE: "$APKO_IMAGE:latest"\n',
                      '  NOTE: ${{ env.APKO_IMAGE }}\n', '  MY_APKO_IMAGE: other\n', '  APKO_IMAGE_NOTE: other\n',
                      '  # APKO_IMAGE: the old pin\n'):
            with self.subTest(extra=extra):
                self.assertEqual(of(tree(**{cf.BUILD_WORKFLOW: workflow(extra=extra)}), 'alpha', 'source')['tools'], PINS)

    def test_a_definition_whose_name_yaml_reads_through_an_escape_is_refused(self):
        """The counter-proof of the review: a key YAML reads as the name of a tool, which the text does not show."""
        other = PINS['APKO_IMAGE'][:-1] + 'd'
        job = 'jobs:\n  build-scan:\n    env:\n'
        every = ''.join(f'\\x{ord(letter):02x}' for letter in 'APKO_IMAGE')
        cases = (
            ('a unicode escape in a quoted key', job + f'      "APKO_\\u0049MAGE": {other}\n'),
            ('a hexadecimal escape', job + f'      "APKO_\\x49MAGE": {other}\n'),
            ('a long unicode escape', job + f'      "APKO_\\U00000049MAGE": {other}\n'),
            ('the underscore escaped', job + f'      "APKO\\x5fIMAGE": {other}\n'),
            ('the first letter escaped', job + f'      "\\u0041PKO_IMAGE": {other}\n'),
            ('the last letter escaped', job + f'      "MELANGE_IMAG\\u0045": {other}\n'),
            ('escapes written with small digits', job + f'      "\\u004dELANGE_I\\U0000004dAGE": {other}\n'),
            ('every letter escaped', job + f'      "{every}": {other}\n'),
            ('a name split by an escaped line break', job + f'      ? "APKO_\\\n        IMAGE"\n      : {other}\n'),
            ('split and escaped', job + f'      ? "APKO\\\n        \\x5fIMAGE"\n      : {other}\n'),
            ('in the env of a step', 'jobs:\n  build:\n    steps:\n      - run: build\n        env:\n'
                                     f'          "APKO_\\u0049MAGE": {other}\n'),
            ('in a text a step writes to the environment',
             'jobs:\n  build:\n    steps:\n      - run: printf "APKO_\\x49MAGE=x:latest" >> "$GITHUB_ENV"\n'),
            ('in the top env itself', None))
        for label, extra in cases:
            with self.subTest(label):
                data = (workflow().replace(b'jobs: {}\n', extra.encode()) if extra is not None
                        else workflow(extra=f'  "APKO_\\u0049MAGE": {other}\n'))
                self.assertEqual(data.count(b'APKO_IMAGE') + data.count(b'MELANGE_IMAGE'), 2)      # the text shows the two pins only
                self.refused('TOOL_PIN', lambda: facts(tree(**{cf.BUILD_WORKFLOW: data})), cf.BUILD_WORKFLOW)
        # The same definition with the name written as it is was already refused, and names the tool.
        literal = workflow().replace(b'jobs: {}\n', (job + f'      "APKO_IMAGE": {other}\n').encode())
        self.refused('TOOL_PIN', lambda: facts(tree(**{cf.BUILD_WORKFLOW: literal})), 'APKO_IMAGE')
        # An escape that names nothing of a tool, and a line a script continues, are read past.
        for extra in ('  NOTE: "a\\tb \\x41 \\u00e9 \\U0001F600 \\\\x49"\n', '  PATTERN: "\\\\d+ \\x4f\\x4b"\n',
                      '  NOTE: "APKO_\\x49MAGES and MY_\\x41PKO_IMAGE"\n',
                      'jobs:\n  build:\n    steps:\n      - run: |\n          docker run \\\n            "$APKO_IMAGE" \\\n'
                      '            build --arch amd64\n'):
            with self.subTest(read_past=extra):
                data = workflow(extra=extra) if extra.startswith('  ') else workflow().replace(b'jobs: {}\n', extra.encode())
                self.assertEqual(of(tree(**{cf.BUILD_WORKFLOW: data}), 'alpha', 'source')['tools'], PINS)
        spelled, places = cf._as_yaml_spells('"APKO_\\u0049MAGE" \\\n   x \\xZZ \\uD800 \\U00110000')
        self.assertEqual(spelled, '"APKO_IMAGE" x \\xZZ \\uD800 \\U00110000')
        self.assertEqual((places[:6], places[6], places[7:12], len(places)), ([0, 1, 2, 3, 4, 5], None, [12, 13, 14, 15, 16], len(spelled)))

    def test_a_hidden_definition_is_not_made_up_for_by_another_line(self):
        """The counter-proof of the second review: each name YAML reads is checked on its own, never by a total."""
        other = PINS['APKO_IMAGE'][:-1] + 'd'
        hidden = f'jobs:\n  build-scan:\n    env:\n      "APKO_\\u0049MAGE": {other}\n'
        for label, before, after in (
                ('a comment whose escape takes one name out', '# APKO_IMAGE\\u0058\n', ''),
                ('the same comment after the definition', '', '# APKO_IMAGE\\u0058\n'),
                ('a comment with another escape', '# APKO_IMAGE\\x41 was the old name\n', ''),
                ('a use the reading turns into another variable', '', '    note: "$APKO_IMAGE\\x41"\n'),
                ('a name a joined line takes out', '# APKO_IMAGE\\\nX: 1\n', ''),
                ('two that make up for one', '# APKO_IMAGE\\u0058\n# MELANGE_IMAGE\\u0058\n', ''),
                ('a comment of the other tool', '# MELANGE_IMAGE\\u0058\n', '')):
            with self.subTest(label):
                data = before.encode() + workflow().replace(b'jobs: {}\n', (hidden + after).encode())
                self.refused('TOOL_PIN', lambda: facts(tree(**{cf.BUILD_WORKFLOW: data})), cf.BUILD_WORKFLOW)
        both = (f'jobs:\n  build-scan:\n    env:\n      "APKO_\\u0049MAGE": {other}\n      "MELANGE_\\u0049MAGE": {other}\n'
                '# APKO_IMAGE\\u0058\n# MELANGE_IMAGE\\u0058\n# APKO_IMAGE\\u0058\n')
        self.refused('TOOL_PIN', lambda: facts(tree(**{cf.BUILD_WORKFLOW: workflow().replace(b'jobs: {}\n', both.encode())})),
                     cf.BUILD_WORKFLOW)
        # What made up for it is harmless alone: a line whose reading loses a name hides nothing.
        for alone in ('# APKO_IMAGE\\u0058\n', '  NOTE: "$APKO_IMAGE\\x41"\n', '# APKO_IMAGE\\\nX: 1\n'):
            with self.subTest(alone=alone):
                data = workflow(extra=alone) if alone.startswith('  ') else alone.encode() + workflow()
                self.assertEqual(of(tree(**{cf.BUILD_WORKFLOW: data}), 'alpha', 'source')['tools'], PINS)
        for text, hides in (('APKO_IMAGE', False), ('$APKO_IMAGE and ${MELANGE_IMAGE}', False), ('x \\x41 \\u00e9 y', False),
                            ('APKO_\\x49MAGE', True), ('APKO_\\\n  IMAGE', True), ('A\\\nPKO_IMAGE', True),
                            ('\\x2dAPKO_IMAGE', True), ('MY_APKO_IMAGE\\x41', False), ('APKO_IMAGE\\x58', False),
                            ('APKO_IMAGE\\x58 APKO_\\x49MAGE', True), ('APKO_\\x49MAGE APKO_IMAGE\\x58', True),
                            ('APKO_IMAGE \\\n   APKO_IMAGE', False), ('APKO_IMAGE\\\nAPKO_IMAGE', False),
                            ('MELANGE\\U0000005fIMAGE', True), ('APKO_IMAG\\x45S', False), ('', False)):
            with self.subTest(text=text):
                self.assertIs(cf._hidden_name(text), hides)

    def test_an_env_with_its_value_in_its_own_line_is_refused_wherever_it_is(self):
        """What such an env defines is not read here: an expression, an alias, a mapping in one line."""
        for label, extra in (
                ('an expression in a job', 'jobs:\n  build:\n    env: ${{ fromJSON(needs.plan.outputs.env) }}\n'),
                ('an alias', 'jobs:\n  build:\n    env: *shared\n'),
                ('an anchor', 'jobs:\n  build:\n    env: &shared\n      OTHER: x\n'),
                ('a mapping in one line', 'jobs:\n  build:\n    env: {OTHER: x}\n'),
                ('in a step', 'jobs:\n  build:\n    steps:\n      - run: build\n        env: ${{ matrix.env }}\n'),
                ('as the first key of a step', 'jobs:\n  build:\n    steps:\n      - env: ${{ matrix.env }}\n        run: build\n'),
                ('quoted', 'jobs:\n  build:\n    "env": ${{ matrix.env }}\n'),
                ('quoted with one quote', "jobs:\n  build:\n    'env': {OTHER: x}\n"),
                ('with a blank before the colon', 'jobs:\n  build:\n    env : {OTHER: x}\n'),
                ('indented with a tab', 'jobs:\n\tenv: {OTHER: x}\n')):
            with self.subTest(label):
                data = workflow().replace(b'jobs: {}\n', extra.encode())
                self.refused('TOOL_PIN', lambda: facts(tree(**{cf.BUILD_WORKFLOW: data})), cf.BUILD_WORKFLOW)
        # An env that opens a block of plain keys is the form of the repository, with or without a comment.
        for extra in ('jobs:\n  build:\n    env:\n      OTHER: x\n', 'jobs:\n  build:\n    env:   # of the job\n      OTHER: x\n',
                      'jobs:\n  build:\n    steps:\n      - run: build\n        env:\n          OTHER: ${{ env.APKO_IMAGE }}\n',
                      'jobs:\n  build:\n    environment: DEV\n    steps:\n      - name: show the env: values\n        run: env\n'):
            with self.subTest(read=extra):
                data = workflow().replace(b'jobs: {}\n', extra.encode())
                self.assertEqual(of(tree(**{cf.BUILD_WORKFLOW: data}), 'alpha', 'source')['tools'], PINS)

    def test_a_line_of_the_top_env_is_one_key_with_its_value_whole_in_its_line(self):
        """A deeper line continues the value of the line before: the pin read would not be the value the workflow has."""
        pins = ''.join(f'  {name}: {pin}\n' for name, pin in PINS.items())
        for label, block in (
                ('a pin that continues in the next line', pins.replace('\n', '\n    registry.example/other:latest\n', 1)),
                ('a pin that continues after a blank line', pins.replace('\n', '\n\n    more\n', 1)),
                ('a continuation after the last pin', pins + '      more\n'),
                ('a continuation of another variable', '  OTHER: value\n    more\n' + pins),
                ('a value that is a block of text', '  NOTE: |\n    text\n' + pins),
                ('a value that is a mapping', '  NESTED:\n    KEY: value\n' + pins),
                ('a key with no value', '  EMPTY:\n' + pins),
                ('a quoted key', '  "OTHER": value\n' + pins),
                ('a line indented with a tab', '\tOTHER: value\n' + pins),
                ('a line with one blank more', '   OTHER: value\n' + pins),
                ('an item of a list', '  - OTHER\n' + pins)):
            with self.subTest(label):
                data = ('name: build\nenv:\n' + block + 'jobs: {}\n').encode()
                self.refused('TOOL_PIN', lambda: facts(tree(**{cf.BUILD_WORKFLOW: data})), cf.BUILD_WORKFLOW)
        # Comments and blank lines between the keys are the form of the repository; a block elsewhere is not the top env.
        for block, rest in (('  # the pins\n\n' + pins + '  OTHER: "a value" # with a comment\n', 'jobs: {}\n'),
                            (pins, 'jobs:\n  build:\n    env:\n      NOTE: |\n        text\n      NESTED:\n        more\n')):
            with self.subTest(read=block + rest):
                data = ('name: build\nenv:\n' + block + rest).encode()
                self.assertEqual(of(tree(**{cf.BUILD_WORKFLOW: data}), 'alpha', 'source')['tools'], PINS)

    def test_a_name_put_together_when_the_workflow_runs_is_not_seen(self):
        # A limit, written down: a script or an expression that builds the name. `not_covered` says the steps are outside.
        built = 'jobs:\n  build:\n    steps:\n      - run: echo "APKO_$(echo IMAGE)=x:latest" >> "$GITHUB_ENV"\n'
        data = workflow().replace(b'jobs: {}\n', built.encode())
        self.assertEqual(of(tree(**{cf.BUILD_WORKFLOW: data}), 'alpha', 'source')['tools'], PINS)
        self.assertIn('steps and flags of the build workflow', ' '.join(facts()['not_covered']))

    def test_a_workflow_with_line_ends_this_reader_does_not_see_is_refused(self):
        for label, data in (('CRLF', workflow().replace(b'\n', b'\r\n')), ('a mark at the start', b'\xef\xbb\xbf' + workflow()),
                            ('a lone CR', workflow().replace(b'jobs:', b'# note\rjobs:'))):
            with self.subTest(label):
                self.refused('TOOL_PIN', lambda: facts(tree(**{cf.BUILD_WORKFLOW: data})), cf.BUILD_WORKFLOW)

    def test_an_absent_material_is_refused_with_its_path(self):
        for path in ('pipeline/frameworks/alpha.yaml', 'pipeline/frameworks/alpha-dev.yaml',
                     'pipeline/distroless/runtime.yaml', 'pipeline/distroless/image-base.yaml', cf.BUILD_WORKFLOW,
                     *cf.SHARED):
            with self.subTest(path=path):
                self.refused('MATERIAL_ABSENT', lambda: facts(tree(**{path: None}), select=('alpha',)), path)
        self.refused('MATERIAL_ABSENT', lambda: facts(tree(**{ANCHORS + '/.gitkeep': None})), ANCHORS)

    def test_a_file_of_the_anchors_folder_with_a_name_outside_the_form_is_refused(self):
        for name in ('a' * 101, 'with blank.pem', 'acento-\u00e1.pem', '-leading.pem'):
            with self.subTest(name=name):
                self.refused('MATERIAL_NAME', lambda: facts(tree(**{ANCHORS + '/' + name: b'x'})), ANCHORS)

    def test_an_absent_material_of_another_unit_does_not_refuse_the_unit_asked_for(self):
        files = tree(**{'pipeline/frameworks/beta.yaml': None})
        self.assertEqual(unit_of(facts(files, select=('alpha',)), 'alpha'), unit_of(facts(), 'alpha'))
        self.refused('MATERIAL_ABSENT', lambda: facts(files, select=('beta',)))

    def test_an_include_outside_the_form_is_refused(self):
        alpha = 'pipeline/frameworks/alpha.yaml'
        loop = tree(**{'pipeline/distroless/image-base.yaml': b'include: distroless/runtime.yaml\n'})
        self.refused('INCLUDE_CHAIN', lambda: facts(loop, select=('alpha',)))
        for label, line in (('above the pipeline', b'include: ../policies/x.yaml\n'),
                            ('a current folder in the path', b'include: distroless/./runtime.yaml\n'),
                            ('an empty part in the path', b'include: distroless//runtime.yaml\n'),
                            ('quoted', b'include: "distroless/runtime.yaml"\n'),
                            ('with a comment', b'include: distroless/runtime.yaml # the base\n'),
                            ('a path too long', b'include: ' + b'a' * 201 + b'\n'),
                            ('through a parent folder', b'include: distroless/../../policies/x.yaml\n'),
                            ('a list', b'include: [distroless/runtime.yaml]\n'), ('empty', b'include:\n')):
            with self.subTest(label):
                self.refused('INCLUDE_FORM', lambda: facts(tree(**{alpha: line}), select=('alpha',)))
        two = tree(**{alpha: b'include: distroless/runtime.yaml\ninclude: distroless/java.yaml\n'})
        self.refused('RECIPE_FORM', lambda: facts(two, select=('alpha',)), alpha)
        long = tree()
        for number in range(cf.MAX_INCLUDES + 1):
            long[f'pipeline/distroless/step{number}.yaml'] = f'include: distroless/step{number + 1}.yaml\n'.encode()
        long[alpha] = b'include: distroless/step0.yaml\n'
        self.refused('INCLUDE_CHAIN', lambda: facts(long, select=('alpha',)))

    def test_a_recipe_that_is_not_text_is_refused(self):
        self.refused('MATERIAL_NOT_TEXT', lambda: facts(tree(**{'pipeline/frameworks/alpha.yaml': b'\xff\xfe'})))

    def test_one_file_cannot_be_the_recipe_of_a_member_and_an_include_of_another(self):
        files = tree(**{'pipeline/frameworks/alpha-dev.yaml': b'include: frameworks/alpha.yaml\n'})
        self.refused('INCLUDE_CHAIN', lambda: facts(files, select=('alpha',)), 'pipeline/frameworks/alpha.yaml')


class ComponentsTests(RefusedMixin, unittest.TestCase):
    """components: what the recipes declare for each member, the same before and after a build."""

    def test_each_member_declares_the_base_first_then_its_own_in_order_without_repeating(self):
        components = of(tree(), 'alpha', 'components')
        self.assertEqual(components['declared'], [
            {'member': 'alpha', 'repositories': ['https://packages.example/os'],
             'keyring': ['melange/keys/wolfi-signing.rsa.pub'], 'packages': ['ca-certificates-bundle', 'tzdata', 'alpha-1']},
            {'member': 'alpha-dev', 'repositories': ['https://packages.example/os'],
             'keyring': ['melange/keys/wolfi-signing.rsa.pub'],
             'packages': ['ca-certificates-bundle', 'tzdata', 'alpha-1', 'alpha-pip', 'busybox']}])
        self.assertEqual(components['sha256'], cf.fingerprint(components['declared']))
        beta = of(tree(), 'beta', 'components')['declared'][0]
        self.assertEqual(beta['packages'], ['ca-certificates-bundle', 'tzdata', 'locale-en', 'beta-21'])

    def test_a_comment_changes_the_source_and_not_the_components(self):
        files = edited('pipeline/frameworks/alpha.yaml', b'contents:', b'# why this package\ncontents:')
        self.assertEqual(of(files, 'alpha', 'components'), of(tree(), 'alpha', 'components'))
        self.assertNotEqual(of(files, 'alpha', 'source')['sha256'], of(tree(), 'alpha', 'source')['sha256'])

    def test_a_package_a_repository_or_a_key_declared_changes_the_components(self):
        before = facts()
        for label, files, alpha, beta in (
                ('package of a member', edited('pipeline/frameworks/alpha.yaml', b'alpha-1', b'alpha-2'), True, False),
                ('package of the base', edited('pipeline/distroless/image-base.yaml', b'tzdata', b'tzdata-2'), True, True),
                ('repository', edited('pipeline/distroless/image-base.yaml', b'example/os', b'example/other'), True, True),
                ('key', edited('pipeline/distroless/image-base.yaml', b'wolfi-signing', b'another'), True, True),
                ('order', edited('pipeline/frameworks/alpha-dev.yaml', b'    - alpha-pip\n    - busybox\n',
                                 b'    - busybox\n    - alpha-pip\n'), True, False)):
            with self.subTest(label):
                after = facts(files)
                for name, changes in (('alpha', alpha), ('beta', beta)):
                    same = unit_of(after, name)['components'] == unit_of(before, name)['components']
                    self.assertEqual(same, not changes, name)

    def test_the_content_of_a_material_that_declares_nothing_does_not_change_the_components(self):
        files = tree(**{'pipeline/melange/keys/wolfi-signing.rsa.pub': b'another key\n'})
        self.assertEqual(of(files, 'alpha', 'components'), of(tree(), 'alpha', 'components'))
        self.assertNotEqual(of(files, 'alpha', 'source')['sha256'], of(tree(), 'alpha', 'source')['sha256'])

    def test_a_contents_block_outside_the_form_read_here_is_refused_and_nothing_is_guessed(self):
        alpha = 'pipeline/frameworks/alpha.yaml'
        head = b'include: distroless/runtime.yaml\n'
        for label, body in (
                ('a key this reader does not know', b'contents:\n  build_repositories:\n    - https://x.example\n'),
                ('a list written in one line', b'contents:\n  packages: [alpha-1]\n'),
                ('the block written as an empty map', b'contents: {}\n'),
                ('the block written as a value', b'contents: none\n'),
                ('an item before any key', b'contents:\n    - alpha-1\n'),
                ('an item at the indentation of a key', b'contents:\n  packages:\n  - alpha-1\n'),
                ('a key given twice', b'contents:\n  packages:\n    - a\n  packages:\n    - b\n'),
                ('an item with a mark of comment inside quotes', b'contents:\n  packages:\n    - "alpha-1 #x"\n'),
                ('an item with a mark of comment glued', b'contents:\n  packages:\n    - alpha-1#x\n'),
                ('an empty item', b'contents:\n  packages:\n    - ""\n'),
                ('an item with a blank inside', b'contents:\n  packages:\n    - alpha 1\n'),
                ('an item with a tab inside', b'contents:\n  packages:\n    - alpha\t1\n'),
                ('an item followed by a blank that is not a blank', 'contents:\n  packages:\n    - alpha-1\u00a0\n'.encode()),
                ('an item too long', b'contents:\n  packages:\n    - ' + b'a' * 256 + b'\n'),
                ('an item outside ASCII', 'contents:\n  packages:\n    - alph\u00e1\n'.encode()),
                ('an item with quotes that do not match', b'contents:\n  packages:\n    - "alpha-1\'\n'),
                ('a key with a blank before the colon', b'contents:\n  packages :\n    - alpha-1\n'),
                ('a deeper structure', b'contents:\n  packages:\n      nested: alpha-1\n')):
            with self.subTest(label):
                self.refused('CONTENTS_FORM', lambda: facts(tree(**{alpha: head + body}), select=('alpha',)), alpha)

    def test_a_recipe_written_in_a_form_this_reader_would_skip_is_refused(self):
        alpha = 'pipeline/frameworks/alpha.yaml'
        good = tree()[alpha]
        cases = (
            ('a mark at the start of the file', b'\xef\xbb\xbf' + good),
            ('CRLF', good.replace(b'\n', b'\r\n')),
            ('a lone CR after a comment', b'# note\r' + good),
            ('a next-line character in a comment', '# note\u0085'.encode() + good),
            ('a line separator in a comment', '# note\u2028'.encode() + good),
            ('a NUL', good + b'\x00'),
            ('a quoted include', good.replace(b'include:', b'"include":')),
            ('a quoted contents', good.replace(b'contents:', b"'contents':")),
            ('a blank before the colon of include', good.replace(b'include:', b'include :')),
            ('a blank before the colon of contents', good.replace(b'contents:', b'contents :')),
            ('an explicit key', good.replace(b'contents:', b'? contents\n:')),
            ('the whole mapping one blank to the right', b''.join(b' ' + line for line in good.splitlines(True))),
            ('a document in one line', b'{include: distroless/runtime.yaml, contents: {packages: [alpha-1]}}\n'),
            ('a document mark', b'---\n' + good),
            ('the block written in one line', b'include: distroless/runtime.yaml\ncontents: {packages: [alpha-1]}\n'),
            ('a comment glued to the block', good.replace(b'contents:', b'contents:#x')),
            ('a value glued to a key', good + b'work-dir:/x\n'),
            ('an include that goes on in the next line', good.replace(b'runtime.yaml\n', b'runtime.yaml\n  more/part.yaml\n')),
            ('a plain value that goes on in the next line', good + b'work-dir: /x\n  /y\n'),
            ('a quoted value left open', b'note: "see\n' + good + b'end: "\n'),
            ('a single-quoted value left open', b"note: 'see\n" + good + b"end: '\n"),
            ('a list left open', b'note: [a,\n' + good),
            ('an anchor at the left margin', good + b'other: &x\n  a: 1\n'),
            ('a tag at the left margin', good + b'other: !!str 1\n'),
            ('a list at the left margin', b'- alpha-1\n'),
            ('a tab at the left margin', good.replace(b'  packages:', b'\tpackages:')),
            ('the block given twice', good + b'contents:\n  packages:\n    - b\n'),
            ('the block given twice with other keys',
             good + b'work-dir: /x\ncontents:\n  repositories:\n    - https://x.example\n'),
            ('a key at the left margin given twice', good + b'work-dir: /x\nwork-dir: /y\n'),
        )
        for label, data in cases:
            with self.subTest(label):
                self.refused('RECIPE_FORM', lambda: facts(tree(**{alpha: data}), select=('alpha',)), alpha)
        base = 'pipeline/distroless/runtime.yaml'
        self.refused('RECIPE_FORM', lambda: facts(tree(**{base: b'\xef\xbb\xbf' + tree()[base]}), select=('alpha',)), base)

    def test_a_block_of_text_and_a_value_closed_in_its_line_are_read_past(self):
        alpha = 'pipeline/frameworks/alpha.yaml'
        good = tree()[alpha]
        for more in (b'note: |\n  contents:\n    packages:\n      - ghost\n', b'note: >-\n  include: other.yaml\n',
                     b'note: "closed" # here\n', b"note: 'closed'\n", b'list: [a, b]\n', b'map: {}\n',
                     b'paths:\n  - path: /app\n    contents: none\n'):
            with self.subTest(more=more):
                self.assertEqual(of(tree(**{alpha: good + more}), 'alpha', 'components'), of(tree(), 'alpha', 'components'))

    def test_an_item_yaml_does_not_read_as_text_is_refused_unless_quoted(self):
        alpha = 'pipeline/frameworks/alpha.yaml'
        head = b'include: distroless/runtime.yaml\ncontents:\n  packages:\n    - '
        for token in (b'null', b'Null', b'true', b'false', b'yes', b'no', b'on', b'off', b'3.13', b'42', b'a:'):
            with self.subTest(token=token):
                self.refused('CONTENTS_FORM', lambda: facts(tree(**{alpha: head + token + b'\n'}), select=('alpha',)), alpha)
                quoted = of(tree(**{alpha: head + b'"' + token + b'"\n'}), 'alpha', 'components')
                self.assertEqual(quoted['declared'][0]['packages'][-1], token.decode())

    def test_quotes_and_a_trailing_comment_are_not_part_of_what_is_declared(self):
        for written_as in (b'    - "alpha-1"   # pinned by the owner\n', b"    - 'alpha-1'\n", b'    - alpha-1 \t# why\n',
                           b'    - alpha-1   \n'):
            with self.subTest(written_as=written_as):
                files = edited('pipeline/frameworks/alpha.yaml', b'    - alpha-1\n', written_as)
                self.assertEqual(of(files, 'alpha', 'components'), of(tree(), 'alpha', 'components'))
        commented = edited('pipeline/frameworks/alpha.yaml', b'contents:\n  packages:\n',
                           b'contents:   # what it adds\n  packages: # list\n')
        self.assertEqual(of(commented, 'alpha', 'components'), of(tree(), 'alpha', 'components'))


class ReevaluationTests(unittest.TestCase):
    """reevaluation: the requests recorded for the unit; an empty policy that was read is not a gap."""

    def test_an_empty_policy_that_was_read_says_none_was_asked(self):
        document = facts()
        for name in ('alpha', 'beta'):
            reevaluation = unit_of(document, name)['reevaluation']
            self.assertEqual(reevaluation, {'state': 'READ', 'requests': [],
                                            'sha256': cf.fingerprint({'unit': name, 'requests': []})})
        self.assertNotEqual(unit_of(document, 'alpha')['reevaluation']['sha256'],
                            unit_of(document, 'beta')['reevaluation']['sha256'])
        self.assertTrue(cf.complete(document))

    def test_an_absent_policy_is_a_gap_and_never_none_asked(self):
        document = facts(tree(**{cf.POLICY: None}))
        for unit in document['units']:
            self.assertEqual(unit['reevaluation'], {'state': 'NOT_READ', 'reason': 'POLICY_ABSENT'})
        self.assertFalse(cf.complete(document))
        self.assertEqual(cf.gap_of(document), 'REEVALUATION_NOT_READ:POLICY_ABSENT')
        self.assertEqual(unit_of(document, 'alpha')['source'], of(tree(), 'alpha', 'source'))

    def test_a_policy_outside_the_form_is_a_gap_for_every_unit(self):
        good = request('R-1', 'alpha')
        cases = {
            'not JSON': b'{"policy": ', 'not UTF-8': b'\xff', 'a list': b'[]', 'empty file': b'',
            'another policy': policy(policy='quarantine'), 'schema 2': policy(schema_version=2),
            'schema as text': policy(schema_version='1'), 'schema true': policy(schema_version=True),
            'entries not a list': policy(entries={}), 'entries absent': b'{"policy": "reevaluation", "schema_version": 1}',
            'one more key': policy(note='x'),
            'a key given twice': b'{"policy": "reevaluation", "schema_version": 1, "entries": [], "entries": []}',
            'an entry that is not an object': policy('R-1'),
            'a unit outside the catalog': policy(request('R-1', 'gamma')),
            'a member in the place of the unit': policy(request('R-1', 'alpha-dev')),
            'a unit that is not text': policy(request('R-1', ['alpha'])),
            'an id given twice': policy(good, request('R-1', 'beta')),
            'an id outside the form': policy(request('R 1', 'alpha')), 'an empty id': policy(request('', 'alpha')),
            'a date outside the form': policy(request('R-1', 'alpha', requested_on='16/11/2026')),
            'a month that does not exist': policy(request('R-1', 'alpha', requested_on='2026-13-01')),
            'a day that does not exist': policy(request('R-1', 'alpha', requested_on='2026-02-31')),
            'a leap day in a year that has none': policy(request('R-1', 'alpha', requested_on='2025-02-29')),
            'day zero': policy(request('R-1', 'alpha', requested_on='2026-01-00')),
            'no requester': policy(request('R-1', 'alpha', requested_by='')),
            'a reason that is not text': policy(request('R-1', 'alpha', reason=None)),
            'a reference with a line break': policy(request('R-1', 'alpha', reference='a\nb')),
            'one more field': policy(request('R-1', 'alpha', decided_by='x')),
            'a field less': policy({name: value for name, value in good.items() if name != 'reference'}),
        }
        for label, data in cases.items():
            with self.subTest(label):
                document = facts(tree(**{cf.POLICY: data}))
                for unit in document['units']:
                    self.assertEqual(unit['reevaluation'], {'state': 'NOT_READ', 'reason': 'POLICY_NOT_VALID'})
                self.assertFalse(cf.complete(document))

    def test_a_real_date_is_read_including_the_leap_day(self):
        for date in ('2024-02-29', '2026-12-31', '2026-04-30', '2000-02-29'):
            with self.subTest(date=date):
                document = facts(tree(**{cf.POLICY: policy(request('R-1', 'alpha', requested_on=date))}))
                self.assertEqual(unit_of(document, 'alpha')['reevaluation']['state'], 'READ')
        for date in ('2026-04-31', '1900-02-29'):
            with self.subTest(date=date):
                document = facts(tree(**{cf.POLICY: policy(request('R-1', 'alpha', requested_on=date))}))
                self.assertEqual(unit_of(document, 'alpha')['reevaluation']['state'], 'NOT_READ')

    def test_a_request_changes_the_fact_of_its_unit_and_of_no_other(self):
        empty = facts()
        asked = facts(tree(**{cf.POLICY: policy(request('R-1', 'alpha'))}))
        self.assertNotEqual(unit_of(asked, 'alpha')['reevaluation']['sha256'],
                            unit_of(empty, 'alpha')['reevaluation']['sha256'])
        self.assertEqual(unit_of(asked, 'beta')['reevaluation'], unit_of(empty, 'beta')['reevaluation'])
        self.assertEqual(unit_of(asked, 'alpha')['reevaluation']['requests'], [request('R-1', 'alpha')])
        self.assertEqual(unit_of(asked, 'alpha')['source'], unit_of(empty, 'alpha')['source'])
        self.assertTrue(cf.complete(asked))

    def test_what_describes_a_request_is_kept_and_is_not_in_the_hash(self):
        first = of(tree(**{cf.POLICY: policy(request('R-1', 'alpha'))}), 'alpha', 'reevaluation')
        for name, value in (('requested_on', '2026-11-17'), ('requested_by', 'another person'),
                            ('reason', 'a corrected reason, com acentuação'), ('reference', 'fixture-2')):
            with self.subTest(name):
                changed = request('R-1', 'alpha', **{name: value})
                second = of(tree(**{cf.POLICY: policy(changed)}), 'alpha', 'reevaluation')
                self.assertEqual(second['sha256'], first['sha256'])
                self.assertEqual(second['requests'], [changed])

    def test_a_material_change_of_the_requests_is_in_the_hash(self):
        def fact(*entries):
            return of(tree(**{cf.POLICY: policy(*entries)}), 'alpha', 'reevaluation')['sha256']
        one = fact(request('R-1', 'alpha'))
        self.assertNotEqual(fact(request('R-2', 'alpha')), one)                              # another request
        self.assertNotEqual(fact(request('R-1', 'alpha'), request('R-2', 'alpha')), one)     # one more
        self.assertNotEqual(fact(request('R-1', 'beta')), one)                               # moved to another unit
        self.assertNotEqual(fact(), one)                                                     # taken out
        self.assertEqual(fact(request('R-2', 'alpha'), request('R-1', 'alpha')),
                         fact(request('R-1', 'alpha'), request('R-2', 'alpha')))             # the order of the file

    def test_the_policy_is_checked_against_the_whole_catalog_when_one_unit_is_asked_for(self):
        files = tree(**{cf.POLICY: policy(request('R-1', 'beta'))})
        document = facts(files, select=('alpha',))
        self.assertEqual([unit['unit'] for unit in document['units']], ['alpha'])
        self.assertEqual(document['units'][0]['reevaluation']['requests'], [])
        self.assertEqual(document['units'][0]['reevaluation']['state'], 'READ')
        outside = facts(tree(**{cf.POLICY: policy(request('R-1', 'gamma'))}), select=('alpha',))
        self.assertEqual(outside['units'][0]['reevaluation'], {'state': 'NOT_READ', 'reason': 'POLICY_NOT_VALID'})


class DocumentTests(RefusedMixin, unittest.TestCase):
    """The document: the same commit and files give the same bytes; it says what it does not cover."""

    def test_the_document_has_no_run_no_time_and_no_host(self):
        document = facts()
        self.assertEqual(sorted(document), ['commit', 'not_covered', 'record', 'schema_version', 'units'])
        self.assertEqual((document['record'], document['schema_version'], document['commit']),
                         ('cycle-material-facts', 1, COMMIT))
        self.assertEqual(cf.canonical(facts()), cf.canonical(document))
        for unit in document['units']:
            self.assertEqual(sorted(unit), ['components', 'members', 'reevaluation', 'source', 'unit'])

    def test_the_document_says_what_the_facts_do_not_cover(self):
        text = ' '.join(facts()['not_covered'])
        for words in ('versions of the packages', 'does not change when an external package changes',
                      'steps and flags of the build workflow', 'SBOM', 'Wolfi monitor',
                      'whether the checkout read is the commit declared'):
            self.assertIn(words, text)

    def test_the_units_come_in_catalog_order_and_one_can_be_asked_for(self):
        self.assertEqual([unit['unit'] for unit in facts()['units']], ['alpha', 'beta'])
        self.assertEqual([unit['unit'] for unit in facts(select=('beta', 'alpha'))['units']], ['alpha', 'beta'])
        only = facts(select=('beta',))
        self.assertEqual(only['units'], [unit_of(facts(), 'beta')])
        self.assertEqual(only['units'][0]['members'], ['beta', 'beta-dev'])

    def test_a_unit_outside_the_catalog_and_a_member_are_refused(self):
        self.refused('UNIT_NOT_IN_THE_CATALOG', lambda: facts(select=('gamma',)), 'gamma')
        self.refused('UNIT_NOT_IN_THE_CATALOG', lambda: facts(select=('alpha-dev',)), 'alpha-dev')
        for select in ((), ('alpha', 'alpha'), ('Alpha',), (None,), (['alpha'],), ({'alpha': 1},), 5, 'alpha', {'alpha'}):
            with self.subTest(select=select):
                self.refused('UNIT', lambda: facts(select=select))

    def test_a_commit_or_a_catalog_outside_the_form_is_refused(self):
        for commit in ('1' * 39, '1' * 41, 'A' * 40, 'main', None, 1):
            with self.subTest(commit=commit):
                self.refused('COMMIT', lambda: facts(commit=commit))
        twice = [CATALOG[0], CATALOG[0]]
        shared = [CATALOG[0], {'unit': 'beta', 'members': ['alpha']}]
        for catalog in ([], 'alpha', {}, [{'unit': 'alpha'}], [{'unit': 'alpha', 'members': []}], twice, shared,
                        [{'unit': 'alpha', 'members': ['alpha'], 'more': 1}], [{'unit': 'Alpha', 'members': ['alpha']}],
                        [{'unit': 'alpha', 1: 'x'}], [None], [{'unit': 'alpha', 'members': 'alpha'}]):
            with self.subTest(catalog=catalog):
                self.refused('CATALOG', lambda: facts(catalog=catalog))


def output(files=None, unit='alpha', origin=None):
    files = tree() if files is None else files
    return cf.produce(unit, ORIGIN if origin is None else origin, CATALOG, reader(files), lister(files))


def rewritten(files, change, name=cf.OUTPUT[0], seal=True):
    """An output folder with one JSON file changed; with `seal`, the hashes that point at it follow."""
    files = dict(files)
    document = json.loads(files[name])
    change(document)
    files[name] = cf.canonical(document).encode()
    if seal and name == cf.OUTPUT[0]:
        origin = json.loads(files[cf.OUTPUT[1]])
        origin['facts_sha256'] = hashlib.sha256(files[name]).hexdigest()
        files[cf.OUTPUT[1]] = cf.canonical(origin).encode()
    if seal:
        files[cf.OUTPUT[2]] = ''.join(f'{hashlib.sha256(files[item]).hexdigest()}  {item}\n'
                                      for item in cf.OUTPUT[:2]).encode()
    return files


class OutputTests(RefusedMixin, unittest.TestCase):
    """The three files: the facts apart from the origin of the run, and what `validate` holds them to."""

    def test_the_facts_are_the_same_bytes_for_any_run_and_the_origin_is_what_changes(self):
        first, _ = output()
        second, _ = output(origin=dict(ORIGIN, run_id='202', run_attempt='3', workflow_sha='3' * 40))
        self.assertEqual(sorted(first), sorted(cf.OUTPUT))
        self.assertEqual(first[cf.OUTPUT[0]], second[cf.OUTPUT[0]])
        self.assertNotEqual(first[cf.OUTPUT[1]], second[cf.OUTPUT[1]])
        self.assertNotEqual(first[cf.OUTPUT[2]], second[cf.OUTPUT[2]])
        for word in (b'run_id', b'run_attempt', b'workflow_ref', b'workflow_sha', b'example-owner', b'refs/heads'):
            self.assertNotIn(word, first[cf.OUTPUT[0]])
        self.assertEqual(json.loads(first[cf.OUTPUT[0]]), facts(select=('alpha',)))

    def test_the_origin_is_what_the_caller_declared_and_points_at_the_facts(self):
        files, _ = output()
        origin = json.loads(files[cf.OUTPUT[1]])
        self.assertEqual(origin, {'record': 'cycle-facts-origin', 'schema_version': 1, 'unit': 'alpha',
                                  'facts_sha256': hashlib.sha256(files[cf.OUTPUT[0]]).hexdigest(), **ORIGIN})
        self.assertEqual(files[cf.OUTPUT[2]].decode(), ''.join(
            f'{hashlib.sha256(files[name]).hexdigest()}  {name}\n' for name in cf.OUTPUT[:2]))

    def test_validate_accepts_what_produce_gives_and_returns_the_facts(self):
        files, document = output()
        self.assertEqual(cf.validate(files), document)
        self.assertTrue(cf.complete(cf.validate(files)))

    def test_facts_with_a_gap_and_refused_facts_are_coherent_and_not_complete(self):
        files, document = output(tree(**{cf.POLICY: None}))
        self.assertEqual(cf.gap_of(cf.validate(files)), 'REEVALUATION_NOT_READ:POLICY_ABSENT')
        refused, document = output(tree(**{'pipeline/frameworks/alpha.yaml': None}))
        self.assertEqual(document, {'record': 'cycle-material-facts', 'schema_version': 1, 'commit': COMMIT,
                                    'unit': 'alpha', 'refusal': {'code': 'MATERIAL_ABSENT',
                                                                 'where': 'pipeline/frameworks/alpha.yaml'}})
        self.assertEqual(cf.gap_of(cf.validate(refused)), 'REFUSED:MATERIAL_ABSENT')
        outside, document = output(unit='gamma')
        self.assertEqual(document['refusal'], {'code': 'UNIT_NOT_IN_THE_CATALOG', 'where': 'gamma'})
        self.assertFalse(cf.complete(cf.validate(outside)))

    def test_an_origin_outside_the_form_is_refused_before_anything_is_computed(self):
        for name, value in (('repository', 'no-slash'), ('repository', 'a/b/c'), ('run_id', '0'), ('run_id', '-1'),
                            ('run_id', '1.5'), ('run_id', 7), ('run_attempt', ''), ('sha', 'main'), ('sha', '1' * 39),
                            ('ref', ''), ('ref', 'refs/heads/a b'), ('workflow_ref', 'line\nbreak'),
                            ('workflow_sha', 'F' * 40), ('workflow_sha', None)):
            with self.subTest(name=name, value=value):
                self.refused('ORIGIN', lambda: cf.origin_of(dict(ORIGIN, **{name: value}), '0' * 64, 'alpha'), name)
        missing = {name: value for name, value in ORIGIN.items() if name != 'ref'}
        self.refused('ORIGIN', lambda: cf.origin_of(missing, '0' * 64, 'alpha'), 'ref')
        for origin in (None, [], 'origin'):
            self.refused('ORIGIN', lambda: cf.origin_of(origin, '0' * 64, 'alpha'), 'origin')
        for origin in (None, {}, missing):
            self.refused('ORIGIN', lambda: output(origin=origin) if origin is not None else cf.produce(
                'alpha', None, CATALOG, reader(tree()), lister(tree())))

    def test_validate_refuses_a_folder_that_is_not_exactly_the_three_files(self):
        files, _ = output()
        for name in cf.OUTPUT:
            with self.subTest(absent=name):
                self.refused('OUTPUT_FILE_ABSENT', lambda: cf.validate({k: v for k, v in files.items() if k != name}), name)
            with self.subTest(not_a_plain_file=name):
                self.refused('OUTPUT_FILE_ABSENT', lambda: cf.validate(dict(files, **{name: None})), name)
        self.refused('OUTPUT_FILE_NOT_EXPECTED', lambda: cf.validate(dict(files, **{'facts.json': b'{}'})))
        self.refused('OUTPUT_FILE_NOT_EXPECTED', lambda: cf.validate(dict(files, **{'more': None})))
        self.refused('OUTPUT_FORM', lambda: cf.validate(None))
        self.refused('OUTPUT_FORM', lambda: cf.validate({**files, 1: b''}))

    def test_validate_refuses_a_file_that_changed_after_the_manifest(self):
        files, _ = output()
        for name in cf.OUTPUT[:2]:
            with self.subTest(name=name):
                self.refused('OUTPUT_HASH_DIVERGES', lambda: cf.validate(dict(files, **{name: files[name] + b' '})), name)
        for label, sums, where in (
                ('another order', b''.join(reversed(files[cf.OUTPUT[2]].splitlines(True))), cf.OUTPUT[2]),
                ('one more line', files[cf.OUTPUT[2]] + b'0' * 64 + b'  more\n', cf.OUTPUT[2]),
                ('one line less', files[cf.OUTPUT[2]].splitlines(True)[0], cf.OUTPUT[1]), ('empty', b'', cf.OUTPUT[0])):
            with self.subTest(label):
                self.refused('OUTPUT_HASH_DIVERGES', lambda: cf.validate(dict(files, **{cf.OUTPUT[2]: sums})), where)

    def test_validate_refuses_json_that_is_not_in_the_canonical_form_even_with_a_matching_manifest(self):
        files, _ = output()
        for label, data in (('compact', json.dumps(json.loads(files[cf.OUTPUT[0]])).encode()),
                            ('a key given twice', files[cf.OUTPUT[0]].replace(b'{\n', b'{\n  "commit": "x",\n', 1)),
                            ('not JSON', b'not json\n'), ('not UTF-8', b'\xff')):
            with self.subTest(label):
                changed = dict(files, **{cf.OUTPUT[0]: data})
                origin = json.loads(changed[cf.OUTPUT[1]])
                origin['facts_sha256'] = hashlib.sha256(data).hexdigest()
                changed[cf.OUTPUT[1]] = cf.canonical(origin).encode()
                changed[cf.OUTPUT[2]] = ''.join(f'{hashlib.sha256(changed[item]).hexdigest()}  {item}\n'
                                                for item in cf.OUTPUT[:2]).encode()
                with self.assertRaises(cf.Refused) as caught:
                    cf.validate(changed)
                self.assertIn(caught.exception.code, ('OUTPUT_FORM', 'OUTPUT_NOT_CANONICAL'))

    def test_validate_recomputes_every_fact_so_a_resealed_edit_is_refused(self):
        with_request, _ = output(tree(**{cf.POLICY: policy(request('R-1', 'alpha'))}))
        files, _ = output()

        def unit(document):
            return document['units'][0]
        cases = (
            ('the hash of a material', files, lambda d: unit(d)['source']['materials'][0].update(sha256='f' * 64), 'source'),
            ('a material taken out', files, lambda d: unit(d)['source']['materials'].pop(1), 'source'),
            ('the size of a material', files, lambda d: unit(d)['source']['materials'][0].update(bytes=0), 'source'),
            ('the size of every material', files,
             lambda d: [entry.update(bytes=0) for entry in unit(d)['source']['materials']], 'source'),
            ('the pin of a tool', files, lambda d: unit(d)['source']['tools'].update(APKO_IMAGE=PINS['APKO_IMAGE'][:-1] + 'e'),
             'source'),
            ('the hash of source', files, lambda d: unit(d)['source'].update(sha256='f' * 64), 'source'),
            ('a package declared', files, lambda d: unit(d)['components']['declared'][0]['packages'].append('more'),
             'components'),
            ('the hash of components', files, lambda d: unit(d)['components'].update(sha256='f' * 64), 'components'),
            ('a request taken out', with_request, lambda d: unit(d)['reevaluation'].update(requests=[]), 'reevaluation'),
            ('the hash of reevaluation', files, lambda d: unit(d)['reevaluation'].update(sha256='f' * 64), 'reevaluation'),
        )
        for label, base, change, where in cases:
            with self.subTest(label):
                self.refused('OUTPUT_FACT_DIVERGES', lambda: cf.validate(rewritten(base, change)), where)

    def test_validate_refuses_facts_outside_the_form(self):
        files, _ = output()
        gap, _ = output(tree(**{cf.POLICY: None}))
        refused, _ = output(unit='gamma')

        def unit(document):
            return document['units'][0]
        cases = (
            ('another record', files, lambda d: d.update(record='other')),
            ('schema as true', files, lambda d: d.update(schema_version=True)),
            ('schema 2', files, lambda d: d.update(schema_version=2)),
            ('a commit outside the form', files, lambda d: d.update(commit='main')),
            ('one more key', files, lambda d: d.update(run_id='1')),
            ('two units', files, lambda d: d['units'].append(unit(d))),
            ('no unit', files, lambda d: d.update(units=[])),
            ('what is not covered taken out', files, lambda d: d.update(not_covered=[])),
            ('what is not covered changed', files, lambda d: d['not_covered'].pop()),
            ('the facts taken out and the reevaluation kept', files,
             lambda d: [unit(d).pop(name) for name in ('members', 'source', 'components')]),
            ('one fact taken out', files, lambda d: unit(d).pop('components')),
            ('a member twice', files, lambda d: unit(d).update(members=['alpha', 'alpha'])),
            ('a material with another role', files, lambda d: unit(d)['source']['materials'][0].update(role='OTHER')),
            ('an included file named as shared', files, lambda d: unit(d)['source']['materials'][0].update(role='SHARED')),
            ('a shared file named as included', files, lambda d: unit(d)['source']['materials'][-1].update(role='INCLUDED')),
            ('a recipe named as included', files, lambda d: unit(d)['source']['materials'][2].update(role='INCLUDED')),
            ('a material with one more key', files, lambda d: unit(d)['source']['materials'][0].update(more=1)),
            ('negative bytes', files, lambda d: unit(d)['source']['materials'][0].update(bytes=-1)),
            ('materials out of order', files, lambda d: unit(d)['source']['materials'].reverse()),
            ('a tool less', files, lambda d: unit(d)['source']['tools'].pop('APKO_IMAGE')),
            ('a tool by tag', files, lambda d: unit(d)['source']['tools'].update(APKO_IMAGE='x/apko:latest')),
            ('a member not declared', files, lambda d: unit(d)['components']['declared'].pop()),
            ('declared in another order', files, lambda d: unit(d)['components']['declared'].reverse()),
            ('a gap with a hash', gap, lambda d: unit(d)['reevaluation'].update(sha256='0' * 64)),
            ('a gap with another reason', gap, lambda d: unit(d)['reevaluation'].update(reason='NONE')),
            ('a gap named READ', gap, lambda d: unit(d)['reevaluation'].update(state='READ')),
            ('a state that does not exist', files, lambda d: unit(d)['reevaluation'].update(state='NONE')),
            ('a request of another unit', files, lambda d: unit(d)['reevaluation'].update(requests=[request('R-1', 'beta')])),
            ('a refusal with a fact beside it', refused, lambda d: d.update(units=[])),
            ('a refusal with a code outside the form', refused, lambda d: d['refusal'].update(code='not a code')),
            ('a refusal with no unit', refused, lambda d: d.pop('unit')),
        )
        for label, base, change in cases:
            with self.subTest(label):
                self.refused('OUTPUT_FORM', lambda: cf.validate(rewritten(base, change)))

    def test_the_recipe_of_every_member_and_the_shared_materials_must_be_in_the_source(self):
        files, _ = output()

        def without(path):
            def change(document):
                source = document['units'][0]['source']
                source['materials'] = [entry for entry in source['materials'] if entry['path'] != path]
                source['sha256'] = cf.fingerprint({'materials': source['materials'], 'tools': source['tools']})
            return change
        for path in ('pipeline/frameworks/alpha.yaml', 'pipeline/frameworks/alpha-dev.yaml', *cf.SHARED):
            with self.subTest(path=path):
                self.refused('OUTPUT_FORM', lambda: cf.validate(rewritten(files, without(path))), 'source')

        def sealed(source):
            source['sha256'] = cf.fingerprint({'materials': source['materials'], 'tools': source['tools']})

        def another_recipe(document):        # as many recipes as members, one of them of no member
            source = document['units'][0]['source']
            entry = next(entry for entry in source['materials'] if entry['path'] == 'pipeline/frameworks/alpha.yaml')
            entry['path'] = 'pipeline/frameworks/zeta.yaml'
            sealed(source)

        def one_more_recipe(document):       # the recipe of every member, and one more
            source = document['units'][0]['source']
            place = [entry['path'] for entry in source['materials']].index('pipeline/frameworks/alpha.yaml') + 1
            source['materials'].insert(place, {'path': 'pipeline/frameworks/zeta.yaml', 'role': 'RECIPE',
                                               'sha256': '0' * 64, 'bytes': 0})
            sealed(source)
        def relabelled(document):            # a role that is not the one of the path, with the hash of the fact redone
            source = document['units'][0]['source']
            source['materials'][0]['role'] = 'SHARED'
            sealed(source)
        def through_the_current_folder(document):
            source = document['units'][0]['source']
            source['materials'][0]['path'] = 'pipeline/distroless/./image-base.yaml'
            sealed(source)

        def with_an_empty_part(document):
            source = document['units'][0]['source']
            source['materials'][0]['path'] = 'pipeline/distroless//image-base.yaml'
            sealed(source)
        for change in (another_recipe, one_more_recipe, relabelled, through_the_current_folder, with_an_empty_part):
            with self.subTest(change=change.__name__):
                self.refused('OUTPUT_FORM', lambda: cf.validate(rewritten(files, change)), 'source')

    def test_validate_refuses_an_origin_that_does_not_belong_to_the_facts(self):
        files, _ = output()
        name = cf.OUTPUT[1]
        for label, change, code in (
                ('another unit', lambda d: d.update(unit='beta'), 'OUTPUT_ORIGIN_DIVERGES'),
                ('another commit', lambda d: d.update(sha='4' * 40), 'OUTPUT_ORIGIN_DIVERGES'),
                ('the hash of other facts', lambda d: d.update(facts_sha256='0' * 64), 'OUTPUT_ORIGIN_DIVERGES'),
                ('a run outside the form', lambda d: d.update(run_id='0'), 'OUTPUT_FORM'),
                ('a run as a number', lambda d: d.update(run_id=101), 'OUTPUT_FORM'),
                ('a field less', lambda d: d.pop('workflow_sha'), 'OUTPUT_FORM'),
                ('schema 2 with no repository and no run', lambda d: (d.update(schema_version=2), d.pop('repository'),
                                                                     d.pop('run_id')), 'OUTPUT_FORM'),
                ('schema 2', lambda d: d.update(schema_version=2), 'OUTPUT_FORM'),
                ('no repository and no run', lambda d: (d.pop('repository'), d.pop('run_id')), 'OUTPUT_FORM'),
                ('one more field', lambda d: d.update(actor='x'), 'OUTPUT_FORM'),
                ('another record', lambda d: d.update(record='cycle-material-facts'), 'OUTPUT_FORM'),
                ('schema as true', lambda d: d.update(schema_version=True), 'OUTPUT_FORM')):
            with self.subTest(label):
                self.refused(code, lambda: cf.validate(rewritten(files, change, name)), name)

    def test_the_run_fields_of_the_origin_may_change_without_touching_the_facts(self):
        files, document = output()
        changed = rewritten(files, lambda d: d.update(run_id='999', run_attempt='2'), cf.OUTPUT[1])
        self.assertEqual(cf.validate(changed), document)
        self.assertEqual(changed[cf.OUTPUT[0]], files[cf.OUTPUT[0]])


def model(catalog):
    """An `ask` that answers `units list` and `units validate` as a CLI whose catalog is `catalog` would."""
    def entries(chosen):
        return [{'unit_id': entry['unit'], 'members': list(entry['members'])} for entry in chosen]

    def ask(arguments):
        if arguments[0] == 'list':
            return 0, {'schema_version': 1, 'units': entries(catalog)}
        names = list(arguments[1:])
        chosen = [entry for entry in catalog if set(entry['members']) & set(names)]
        whole = sorted(names) == sorted(member for entry in chosen for member in entry['members'])
        if not names or not whole:
            return 1, {'schema_version': 1, 'valid': False, 'issues': [{'code': 'UNKNOWN_NAME', 'subject': ''}]}
        return 0, {'schema_version': 1, 'valid': True, 'issues': [], 'units': entries(chosen),
                   'artifacts': [member for entry in chosen for member in entry['members']]}
    return ask


def real(arguments):
    """The real CLI, in this process: `units <arguments> --format json` as (exit code, JSON)."""
    out = io.StringIO()
    with redirect_stdout(out), redirect_stderr(io.StringIO()):
        code = cli_main(['units', *arguments, '--format', 'json'])
    return code, json.loads(out.getvalue())


def written(files, root):
    for path, data in files.items():
        target = Path(root, path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)


def never(arguments):
    raise AssertionError(f'the CLI was asked {arguments} although the usage was wrong')


def run(argv, ask=None):
    out, err = io.StringIO(), io.StringIO()
    code = cf.main(argv, stdout=out, stderr=err, ask=ask)
    return code, out.getvalue(), err.getvalue()


class CommandLineTests(unittest.TestCase):
    """`produce` and `validate` as a caller sees them: the arguments, the three files and the exit codes."""

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name).resolve()
        self.root, self.out = self.base / 'checkout', self.base / 'out'
        self.out.mkdir()
        self.ask = model(CATALOG)

    def checkout(self, **changes):
        written(tree(**changes), self.root)

    def argv(self, **changes):
        values = {'cli': 'not-started-in-this-test', 'root': str(self.root), 'unit': 'alpha', 'out_dir': str(self.out),
                  **ORIGIN}
        values.update(changes)
        argv = ['produce']
        for name, value in values.items():
            if value is not None:
                argv += ['--' + name.replace('_', '-'), value]
        return argv

    def folder(self):
        return {path.name: path.read_bytes() for path in sorted(self.out.iterdir())}

    def validated(self):
        code, out, _ = run(['validate', '--dir', str(self.out)])
        return code, json.loads(out)

    def test_produce_writes_the_three_files_and_validate_accepts_them(self):
        self.checkout()
        code, out, err = run(self.argv(), self.ask)
        self.assertEqual((code, err), (0, ''))
        files = self.folder()
        self.assertEqual(sorted(files), sorted(cf.OUTPUT))
        self.assertEqual(files, output()[0])
        self.assertEqual(json.loads(out), {'written': list(cf.OUTPUT), 'complete': True,
                                           'facts_sha256': hashlib.sha256(files[cf.OUTPUT[0]]).hexdigest()})
        self.assertEqual(self.validated(), (0, {'valid': True, 'complete': True}))

    def test_what_a_caller_takes_as_outputs_is_in_the_origin_and_agrees_with_the_facts(self):
        self.checkout()
        self.assertEqual(run(self.argv(unit='beta'), self.ask)[0], 0)
        files = self.folder()
        origin, document = json.loads(files[cf.OUTPUT[1]]), json.loads(files[cf.OUTPUT[0]])
        self.assertEqual((origin['sha'], origin['unit'], origin['facts_sha256']),
                         (document['commit'], document['units'][0]['unit'], hashlib.sha256(files[cf.OUTPUT[0]]).hexdigest()))
        self.assertEqual({name: origin[name] for name in cf.ORIGIN_FIELDS}, ORIGIN)

    def test_an_absent_policy_is_written_as_a_gap_and_ends_with_3(self):
        self.checkout(**{cf.POLICY: None})
        code, out, _ = run(self.argv(), self.ask)
        self.assertEqual(code, 3)
        self.assertEqual(json.loads(out)['reason'], 'REEVALUATION_NOT_READ:POLICY_ABSENT')
        self.assertIs(json.loads(out)['complete'], False)
        document = json.loads(self.folder()[cf.OUTPUT[0]])
        self.assertEqual(document['units'][0]['reevaluation'], {'state': 'NOT_READ', 'reason': 'POLICY_ABSENT'})
        self.assertEqual(self.validated(), (3, {'valid': True, 'complete': False,
                                                'reason': 'REEVALUATION_NOT_READ:POLICY_ABSENT'}))

    def test_a_request_of_another_unit_leaves_the_unit_asked_for_read_with_none(self):
        self.checkout(**{cf.POLICY: policy(request('R-1', 'beta'))})
        code, out, _ = run(self.argv(unit='alpha'), self.ask)
        self.assertEqual((code, json.loads(out)['complete']), (0, True))
        document = json.loads(self.folder()[cf.OUTPUT[0]])
        self.assertEqual(document['units'][0]['reevaluation'],
                         {'state': 'READ', 'requests': [], 'sha256': cf.fingerprint({'unit': 'alpha', 'requests': []})})
        self.assertEqual(self.validated(), (0, {'valid': True, 'complete': True}))
        for path in self.out.iterdir():
            path.unlink()
        self.assertEqual(run(self.argv(unit='beta'), self.ask)[0], 0)
        self.assertEqual(json.loads(self.folder()[cf.OUTPUT[0]])['units'][0]['reevaluation']['requests'],
                         [request('R-1', 'beta')])
        for path in self.out.iterdir():
            path.unlink()
        written({cf.POLICY: policy(request('R-1', 'gamma'))}, self.root)       # a unit the catalog does not have
        code, out, _ = run(self.argv(unit='alpha'), self.ask)
        self.assertEqual((code, json.loads(out)['reason']), (3, 'REEVALUATION_NOT_READ:POLICY_NOT_VALID'))

    def test_a_refusal_is_written_in_the_place_of_the_facts_and_ends_with_3(self):
        self.checkout()
        for label, changes, ask, code_of in (
                ('a unit outside the catalog', {'unit': 'gamma'}, self.ask, 'UNIT_NOT_IN_THE_CATALOG'),
                ('a member in the place of the unit', {'unit': 'alpha-dev'}, self.ask, 'UNIT_NOT_IN_THE_CATALOG'),
                ('a material that is absent', {'root': str(self.base / 'nowhere')}, self.ask, 'MATERIAL_ABSENT'),
                ('a CLI that does not answer the catalog', {}, lambda arguments: (0, {'schema_version': 2}),
                 'CATALOG_NOT_READ'),
                ('a CLI that lists a unit it does not validate', {},
                 lambda arguments: model(CATALOG)(arguments) if arguments[0] == 'list' else model(CATALOG[1:])(arguments),
                 'CATALOG_NOT_READ')):
            with self.subTest(label):
                for path in self.out.iterdir():
                    path.unlink()
                code, out, _ = run(self.argv(**changes), ask)
                self.assertEqual(code, 3)
                self.assertEqual(json.loads(out)['reason'], 'REFUSED:' + code_of)
                files = self.folder()
                self.assertEqual(sorted(files), sorted(cf.OUTPUT))
                document = json.loads(files[cf.OUTPUT[0]])
                self.assertEqual(document['refusal']['code'], code_of)
                self.assertNotIn('units', document)
                validated = self.validated()
                self.assertEqual(validated, (3, {'valid': True, 'complete': False, 'reason': 'REFUSED:' + code_of}))

    def test_a_cli_that_answers_what_nobody_expects_is_a_refusal_on_record_and_not_a_traceback(self):
        self.checkout()

        def raising(error):
            def ask(arguments):
                raise error
            return ask
        answers = (raising(UnicodeDecodeError('utf-8', b'\xff', 0, 1, 'invalid start byte')), raising(RecursionError()),
                   raising(TypeError('unexpected')), raising(KeyError('units')), lambda arguments: None,
                   lambda arguments: (0, None), lambda arguments: (0, {'schema_version': 1, 'units': [{'unit_id': ['a']}]}),
                   lambda arguments: (0, {'schema_version': 1, 'units': 'alpha'}))
        for number, ask in enumerate(answers):
            with self.subTest(number=number):
                for path in self.out.iterdir():
                    path.unlink()
                code, out, _ = run(self.argv(), ask)
                self.assertEqual((code, json.loads(out)['reason']), (3, 'REFUSED:CATALOG_NOT_READ'))
                self.assertEqual(json.loads(self.folder()[cf.OUTPUT[0]])['refusal'],
                                 {'code': 'CATALOG_NOT_READ', 'where': 'catalog'})
                self.assertEqual(self.validated()[0], 3)

    def test_a_real_process_that_answers_what_nobody_expects_is_a_refusal_on_record(self):
        self.checkout()
        scripts = {'not-text': "#!/bin/sh\nprintf '\\377'\n",
                   'not-text-on-the-other-stream': "#!/bin/sh\nprintf '{}'\nprintf '\\377' >&2\n",
                   'too-deep': "#!/bin/sh\nhead -c 200000 /dev/zero | tr '\\0' '['\n", 'silent': '#!/bin/sh\n',
                   'fails': '#!/bin/sh\nexit 7\n'}
        for name, text in scripts.items():
            with self.subTest(name=name):
                for path in self.out.iterdir():
                    path.unlink()
                cli = self.base / name
                cli.write_text(text, encoding='utf-8')
                cli.chmod(stat.S_IRWXU)
                code, out, _ = run(self.argv(cli=str(cli)))
                cli.unlink()
                self.assertEqual((code, json.loads(out)['reason']), (3, 'REFUSED:CATALOG_NOT_READ'))
                self.assertEqual(sorted(self.folder()), sorted(cf.OUTPUT))
                self.assertEqual(self.validated()[0], 3)

    def test_a_write_that_fails_midway_leaves_none_of_the_three_behind(self):
        self.checkout()
        real = builtins.open

        class Failing:
            def __init__(self, stream):
                self.stream, self.name = stream, stream.name

            def __enter__(self):
                return self

            def __exit__(self, *reason):
                self.stream.close()
                return False

            def fileno(self):
                return self.stream.fileno()

            def write(self, data):
                self.stream.write(data[:10])
                raise OSError(errno.ENOSPC, 'no space left on device')
        for name in cf.OUTPUT:
            with self.subTest(name=name):
                def opening(path, mode='r', *more, name=name, **named):
                    stream = real(path, mode, *more, **named)
                    return Failing(stream) if mode == 'xb' and str(path).endswith('/' + name) else stream
                with mock.patch('builtins.open', opening):
                    code, out, err = run(self.argv(), self.ask)
                self.assertEqual((code, out), (1, ''))
                self.assertIn('OSError', err)
                self.assertEqual(self.folder(), {})

    def test_the_cleanup_takes_out_only_what_this_call_created(self):
        self.checkout()
        real = builtins.open
        other = b'written by someone else'

        def opening(path, mode='r', *more, **named):
            if mode == 'xb' and str(path).endswith('/' + cf.OUTPUT[2]):
                first = self.out / cf.OUTPUT[0]        # another writer replaces the first file, then this write fails
                first.unlink()
                first.write_bytes(other)
                raise OSError(errno.ENOSPC, 'no space left on device')
            return real(path, mode, *more, **named)
        with mock.patch('builtins.open', opening):
            code, out, err = run(self.argv(), self.ask)
        self.assertEqual((code, out), (1, ''))
        self.assertEqual(self.folder(), {cf.OUTPUT[0]: other})

    def test_the_cleanup_looks_at_each_path_while_a_descriptor_still_holds_its_inode(self):
        # Linux reuses the inode number of a file that was unlinked, so (st_dev, st_ino) alone cannot tell
        # this call's file from another writer's. A descriptor kept open on the inode keeps its number taken,
        # so the cleanup must compare each path while such a descriptor is open, closed stream or not.
        self.checkout()
        real, real_lstat = builtins.open, os.lstat
        looked = []

        def holding(path):
            found = real_lstat(path)
            for number in os.listdir('/dev/fd'):
                try:
                    held = os.fstat(int(number))
                except OSError:
                    continue
                if (held.st_dev, held.st_ino) == (found.st_dev, found.st_ino):
                    return True
            return False

        def opening(path, mode='r', *more, **named):
            if mode == 'xb' and str(path).endswith('/' + cf.OUTPUT[2]):
                raise OSError(errno.ENOSPC, 'no space left on device')
            return real(path, mode, *more, **named)

        def looking(path, *more, **named):
            if str(path).startswith(str(self.out) + os.sep):
                looked.append((os.path.basename(str(path)), holding(path)))
            return real_lstat(path, *more, **named)
        with mock.patch('builtins.open', opening), mock.patch('os.lstat', looking):
            code, out, err = run(self.argv(), self.ask)
        self.assertEqual((code, out), (1, ''))
        self.assertEqual(sorted(looked), sorted((name, True) for name in cf.OUTPUT[:2]))
        self.assertEqual(self.folder(), {})

    def test_a_flush_or_close_that_fails_at_any_of_the_three_files_leaves_none_behind(self):
        self.checkout()
        real = builtins.open

        class Raw(io.FileIO):
            fails = ''

            def write(self, data):
                if self.fails == 'flush':
                    raise OSError(errno.ENOSPC, 'no space left on device')
                return super().write(data)

            def close(self):
                super().close()
                if self.fails == 'close' and not getattr(self, 'done', False):
                    self.done = True
                    raise OSError(errno.EIO, 'input/output error')

        def descriptors():
            return sorted(os.listdir('/dev/fd'))
        for name in cf.OUTPUT:
            for fails in ('flush', 'close'):
                with self.subTest(name=name, fails=fails):
                    def opening(path, mode='r', *more, name=name, fails=fails, **named):
                        if mode != 'xb' or not str(path).endswith('/' + name):
                            return real(path, mode, *more, **named)
                        raw = Raw(path, 'xb')
                        raw.fails = fails
                        return io.BufferedWriter(raw)
                    before = len(descriptors())
                    with mock.patch('builtins.open', opening):
                        code, out, err = run(self.argv(), self.ask)
                    self.assertEqual((code, out), (1, ''))
                    self.assertIn('OSError', err)
                    self.assertNotIn('was left in the folder', err)
                    self.assertEqual(self.folder(), {})
                    self.assertEqual(len(descriptors()), before)          # no pinned descriptor outlives the call

    def _failing_cycle(self, fail_dup=None, fail_close=None, fail_write=None):
        """One call with injected failures; returns (code, out, err, descriptors left open by the call)."""
        real_dup, real_close, real_open = os.dup, os.close, builtins.open
        pins, state = [], {'dups': 0}

        class TooManyFiles(OSError):                      # the report names the class, not the message
            pass

        class InputOutput(OSError):
            pass

        class NoSpace(OSError):
            pass

        def dup(fd):
            state['dups'] += 1
            if fail_dup == state['dups']:
                raise TooManyFiles(errno.EMFILE, 'too many open files')
            pins.append(real_dup(fd))
            return pins[-1]

        def close(fd):
            real_close(fd)                                # the descriptor is gone, as in a real EIO on close
            if fail_close is not None and len(pins) >= fail_close and fd == pins[fail_close - 1]:
                raise InputOutput(errno.EIO, 'input/output error')

        def opening(path, mode='r', *more, **named):
            if fail_write and mode == 'xb' and str(path).endswith('/' + cf.OUTPUT[fail_write - 1]):
                raise NoSpace(errno.ENOSPC, 'no space left on device')
            return real_open(path, mode, *more, **named)
        before = len(os.listdir('/dev/fd'))
        with mock.patch('os.dup', dup), mock.patch('os.close', close), mock.patch('builtins.open', opening):
            code, out, err = run(self.argv(), self.ask)
        return code, out, err, len(os.listdir('/dev/fd')) - before

    def test_a_dup_that_fails_at_any_of_the_three_files_leaves_none_behind(self):
        self.checkout()
        for position in (1, 2, 3):
            with self.subTest(position=position):
                code, out, err, leaked = self._failing_cycle(fail_dup=position)
                self.assertEqual((code, out, leaked), (1, '', 0))
                self.assertIn('TooManyFiles', err)
                self.assertNotIn('was left in the folder', err)
                self.assertEqual(self.folder(), {})

    def test_a_close_that_fails_at_any_of_the_three_pins_leaves_none_behind_and_closes_the_rest(self):
        self.checkout()
        for position in (1, 2, 3):
            with self.subTest(position=position):
                code, out, err, leaked = self._failing_cycle(fail_close=position)
                self.assertEqual((code, out, leaked), (1, '', 0))
                self.assertIn('InputOutput', err)
                self.assertEqual(self.folder(), {})

    def test_a_failure_on_the_last_file_keeps_its_cause_when_a_close_fails_too(self):
        self.checkout()
        code, out, err, leaked = self._failing_cycle(fail_close=1, fail_write=3)
        self.assertEqual((code, out, leaked), (1, '', 0))
        self.assertIn('NoSpace', err)
        self.assertNotIn('InputOutput', err)
        self.assertEqual(self.folder(), {})

    def test_replacement_survives_a_later_pin_close_error(self):
        self.checkout()
        path = self.out / cf.OUTPUT[0]
        foreign = b'FOREIGN: written by another writer, must survive'
        pins, closed_pins, identities = [], [], []
        real_dup, real_close = os.dup, os.close

        def dup(fd):
            pins.append(real_dup(fd))
            return pins[-1]

        def close(fd):
            real_close(fd)
            if fd not in pins:
                return
            closed_pins.append(fd)
            if len(closed_pins) == 1:
                identities.append(path.stat())
                path.unlink()
                path.write_bytes(foreign)
                identities.append(path.stat())
            elif len(closed_pins) == 2:
                raise OSError(errno.EIO, 'pin already closed')

        before = len(os.listdir('/dev/fd'))
        with mock.patch('os.dup', dup), mock.patch('os.close', close):
            code, out, err = run(self.argv(), self.ask)
        self.assertEqual((code, out, err), (1, '', 'cycle_facts: OSError\n'))
        self.assertEqual(self.folder(), {cf.OUTPUT[0]: foreign})
        self.assertFalse(os.path.samestat(*identities))
        self.assertEqual(closed_pins, pins)
        self.assertEqual(len(pins), 3)
        self.assertEqual(len(os.listdir('/dev/fd')), before)

    def test_failure_to_acquire_or_close_a_guard_reader_rolls_back(self):
        self.checkout()
        real_open, real_map, real_close = os.open, mmap.mmap, os.close

        class GuardFault(OSError):
            pass

        for name in cf.OUTPUT:
            for fault, untracked in [(fault, untracked) for fault in ('open', 'map', 'close', 'empty', 'truncated')
                                     for untracked in MAPPINGS]:
                with self.subTest(name=name, fault=fault, untracked=untracked):
                    reader = None
                    maps = []

                    def opening(path, flags):
                        nonlocal reader
                        target = Path(path).name == name
                        if target and fault == 'open':
                            raise GuardFault(errno.EMFILE, 'guard reader')
                        if target and fault == 'empty':
                            Path(path).write_bytes(b'')       # empty output fixture, same inode
                        fd = real_open(path, flags)
                        if target:
                            reader = fd
                        return fd

                    def mapping(fd, length, *, access, **named):
                        self.assertEqual((length, access, named), (1, mmap.ACCESS_READ, cf.UNTRACKED))
                        if fd == reader and fault == 'map':
                            raise GuardFault(errno.ENOMEM, 'guard mapping')
                        if fd == reader and fault == 'truncated':
                            (self.out / name).write_bytes(b'')
                        guard = real_map(fd, length, access=access, **named)
                        maps.append(guard)
                        return guard

                    def closing(fd):
                        nonlocal reader
                        real_close(fd)
                        if fd == reader:
                            reader = None
                            if fault == 'close':
                                raise GuardFault(errno.EIO, 'guard reader already closed')

                    before = len(os.listdir('/dev/fd'))
                    with mock.patch.object(cf, 'UNTRACKED', untracked), mock.patch('os.open', opening), \
                            mock.patch('mmap.mmap', mapping), mock.patch('os.close', closing):
                        code, out, err = run(self.argv(), self.ask)
                    reason = 'OSError' if fault in ('empty', 'truncated') else 'GuardFault'
                    self.assertEqual((code, out, err), (1, '', f'cycle_facts: {reason}\n'))
                    self.assertEqual(self.folder(), {})
                    self.assertTrue(all(guard.closed for guard in maps))
                    self.assertEqual(len(os.listdir('/dev/fd')), before)

    def test_mmap_is_asked_for_no_descriptor_of_its_own_exactly_where_it_takes_trackfd(self):
        # Python 3.13 added trackfd; on 3.12 the keyword is a TypeError and every mapping keeps a duplicate.
        self.assertEqual(cf.UNTRACKED, {'trackfd': False} if sys.version_info >= (3, 13) else {})
        path = self.base / 'mapped'
        path.write_bytes(b'x')
        reader = os.open(path, os.O_RDONLY)
        try:
            before = len(os.listdir('/dev/fd'))
            guard = mmap.mmap(reader, 1, access=mmap.ACCESS_READ, **cf.UNTRACKED)
            held = len(os.listdir('/dev/fd')) - before
            guard.close()
            self.assertEqual(len(os.listdir('/dev/fd')), before)
        finally:
            os.close(reader)
        self.assertEqual(held, 0 if sys.version_info >= (3, 13) else 1)

    def test_a_guard_that_keeps_a_descriptor_has_it_closed_by_the_call_itself(self):
        # The mapping of 3.12, on any Python. The guards stay referenced here, so no collector closes them:
        # every descriptor they kept is gone when the call returns only because the call closed them.
        self.checkout()
        self.assertEqual(run(self.argv(), self.ask)[0], 0)
        expected = self.folder()
        for path in self.out.iterdir():
            path.unlink()
        real_map, maps = mmap.mmap, []

        def mapping(fd, length, **named):
            maps.append(real_map(fd, length, **named))
            return maps[-1]
        before = len(os.listdir('/dev/fd'))
        with mock.patch.object(cf, 'UNTRACKED', {}), mock.patch('mmap.mmap', mapping):
            code, out, err = run(self.argv(), self.ask)
        self.assertEqual((code, err, self.folder()), (0, '', expected))
        self.assertEqual(len(maps), len(cf.OUTPUT))
        self.assertTrue(all(guard.closed for guard in maps))
        self.assertEqual(len(os.listdir('/dev/fd')), before)

    def test_guard_reader_of_another_object_is_refused(self):
        self.checkout()
        real_open = os.open
        path = self.out / cf.OUTPUT[-1]
        foreign = b'foreign guard-reader fixture'

        def opening(name, flags):
            if Path(name) == path:
                path.unlink()
                path.write_bytes(foreign)
            return real_open(name, flags)

        with mock.patch('os.open', opening):
            code, out, err = run(self.argv(), self.ask)
        self.assertEqual((code, out, err), (1, '', 'cycle_facts: OSError\n'))
        self.assertEqual(self.folder(), {path.name: foreign})

    def test_stream_close_keeps_the_earlier_write_failure(self):
        self.checkout()
        real_open = builtins.open

        class NoSpace(OSError):
            pass

        class Raw(io.FileIO):
            def write(self, data):
                super().write(data[:10])
                raise NoSpace(errno.ENOSPC, 'partial write')

            def close(self):
                super().close()
                raise OSError(errno.EIO, 'stream already closed')

        def opening(path, mode='r', *args, **kwargs):
            if mode == 'xb' and Path(path).name == cf.OUTPUT[-1]:
                return Raw(path, mode)
            return real_open(path, mode, *args, **kwargs)

        with mock.patch('builtins.open', opening):
            code, out, err = run(self.argv(), self.ask)
        self.assertEqual((code, out, err), (1, '', 'cycle_facts: NoSpace\n'))
        self.assertEqual(self.folder(), {})

    def test_a_cli_that_cannot_be_started_is_a_refusal_on_record(self):
        self.checkout()
        code, out, _ = run(self.argv(cli=str(self.base / 'no-such-cli')))
        self.assertEqual((code, json.loads(out)['reason']), (3, 'REFUSED:CATALOG_NOT_READ'))
        self.assertEqual(json.loads(self.folder()[cf.OUTPUT[0]])['refusal'],
                         {'code': 'CATALOG_NOT_READ', 'where': 'catalog'})

    def test_wrong_usage_ends_with_2_and_writes_nothing(self):
        self.checkout()
        cases = [(label, self.argv(**changes)) for label, changes in (
            ('a folder that does not exist', {'out_dir': str(self.base / 'absent')}),
            ('a file in the place of the folder', {'out_dir': str(self.root / 'README.md')}),
            ('a commit outside the form', {'sha': 'main'}), ('a short commit', {'sha': '1' * 7}),
            ('a run that is not a number', {'run_id': 'abc'}), ('run zero', {'run_id': '0'}),
            ('an attempt outside the form', {'run_attempt': '01'}), ('a repository outside the form', {'repository': 'x'}),
            ('a ref with a blank', {'ref': 'refs/heads/a b'}), ('an empty workflow ref', {'workflow_ref': ''}),
            ('a workflow commit outside the form', {'workflow_sha': 'z' * 40}),
            ('a unit outside the form', {'unit': 'Alpha!'}), ('an empty unit', {'unit': ''}),
            ('no unit', {'unit': None}), ('no cli', {'cli': None}), ('no root', {'root': None}),
            ('no folder', {'out_dir': None}), ('no run', {'run_id': None}), ('no workflow commit', {'workflow_sha': None}))]
        cases += [('no command', []), ('another command', ['build']), ('one more argument', self.argv() + ['--force']),
                  ('the first proposal of the wrapper', ['collect', '--unit', 'alpha', '--output-dir', str(self.out)]),
                  ('validate with another flag', ['validate', '--output-dir', str(self.out)]),
                  ('validate with outputs', ['validate', '--dir', str(self.out), '--github-output', str(self.base / 'o')]),
                  ('validate with no folder', ['validate']),
                  ('a shortened flag', [value if value != '--out-dir' else '--out' for value in self.argv()]),
                  ('another shortened flag', [value if value != '--repository' else '--repo' for value in self.argv()]),
                  ('validate with a shortened flag', ['validate', '--d', str(self.out)]),
                  ('a NUL in the checkout', self.argv(root=str(self.root) + chr(0))),
                  ('a NUL in the cli', self.argv(cli='cli' + chr(0))),
                  ('a NUL in the folder of validate', ['validate', '--dir', str(self.out) + chr(0)]),
                  ('half a character in the checkout', self.argv(root=str(self.root) + chr(0xd800))),
                  ('half a character in the folder of validate', ['validate', '--dir', str(self.out) + chr(0xd800)]),
                  ('a line break in the folder', self.argv(out_dir=str(self.out) + chr(10)))]
        for label, argv in cases:
            with self.subTest(label):
                with redirect_stderr(io.StringIO()):
                    code, out, _ = run(argv, never)
                self.assertEqual(code, 2)
                self.assertEqual(out, '')
                self.assertEqual(self.folder(), {})
                self.assertEqual(sorted(path.name for path in self.base.iterdir()), ['checkout', 'out'])

    def test_a_folder_that_is_not_empty_ends_with_2_and_is_left_as_it_was(self):
        self.checkout()
        for name in (*cf.OUTPUT, 'facts.json', '.hidden'):
            with self.subTest(name=name):
                for path in self.out.iterdir():
                    path.unlink()
                (self.out / name).write_bytes(b'already here')
                code, out, err = run(self.argv(), never)
                self.assertEqual((code, out), (2, ''))
                self.assertIn('is not empty', err)
                self.assertEqual(self.folder(), {name: b'already here'})
        for path in self.out.iterdir():
            path.unlink()
        (self.out / cf.OUTPUT[2]).symlink_to(self.base / 'elsewhere')        # a link that points nowhere
        self.assertEqual(run(self.argv(), never)[0], 2)
        self.assertFalse((self.base / 'elsewhere').exists())

    def test_what_produce_writes_validate_accepts_because_the_folder_had_nothing_else(self):
        self.checkout()
        self.assertEqual(run(self.argv(), self.ask)[0], 0)
        self.assertEqual(sorted(path.name for path in self.out.iterdir()), sorted(cf.OUTPUT))
        self.assertEqual(self.validated()[0], 0)

    def test_a_file_that_appears_while_the_catalog_is_asked_leaves_none_of_the_three_behind(self):
        self.checkout()
        for name in cf.OUTPUT:
            with self.subTest(name=name):
                for path in self.out.iterdir():
                    path.unlink()

                def late(arguments, name=name):
                    (self.out / name).write_bytes(b'not written by produce')
                    return self.ask(arguments)
                code, out, err = run(self.argv(), late)
                self.assertEqual((code, out), (1, ''))
                self.assertIn('FileExistsError', err)
                self.assertEqual(self.folder(), {name: b'not written by produce'})

    def test_a_second_produce_in_the_same_folder_does_not_replace_the_first(self):
        self.checkout()
        self.assertEqual(run(self.argv(), self.ask)[0], 0)
        first = self.folder()
        self.assertEqual(run(self.argv(run_id='202'), self.ask)[0], 2)
        self.assertEqual(self.folder(), first)

    def test_a_folder_that_cannot_be_written_ends_with_1(self):
        self.checkout()
        self.out.chmod(stat.S_IRUSR | stat.S_IXUSR)
        self.addCleanup(self.out.chmod, stat.S_IRWXU)
        code, out, err = run(self.argv(), self.ask)
        self.assertEqual((code, out), (1, ''))
        self.assertIn('PermissionError', err)

    def test_validate_of_a_folder_that_cannot_be_read_ends_with_1(self):
        code, out, err = run(['validate', '--dir', str(self.base / 'absent')])
        self.assertEqual((code, out), (1, ''))
        self.assertIn('FileNotFoundError', err)

    def test_validate_reads_only_plain_files_of_the_three_names(self):
        self.checkout()
        self.assertEqual(run(self.argv(), self.ask)[0], 0)
        (self.out / 'facts.json').write_bytes(b'{}')
        self.assertEqual(self.validated(), (3, {'valid': False, 'refusal': {'code': 'OUTPUT_FILE_NOT_EXPECTED',
                                                                            'where': 'folder'}}))
        (self.out / 'facts.json').unlink()
        (self.out / 'more').mkdir()
        self.assertEqual(self.validated()[1]['refusal']['code'], 'OUTPUT_FILE_NOT_EXPECTED')
        (self.out / 'more').rmdir()
        self.assertEqual(self.validated()[0], 0)
        target = self.base / 'kept.json'
        (self.out / cf.OUTPUT[1]).rename(target)
        (self.out / cf.OUTPUT[1]).symlink_to(target)
        self.assertEqual(self.validated(), (3, {'valid': False, 'refusal': {'code': 'OUTPUT_FILE_ABSENT',
                                                                            'where': cf.OUTPUT[1]}}))
        target.unlink()

    def test_validate_refuses_a_file_too_large_to_be_an_output(self):
        self.checkout()
        self.assertEqual(run(self.argv(), self.ask)[0], 0)
        (self.out / cf.OUTPUT[0]).write_bytes(b' ' * (cf.MAX_OUTPUT_BYTES + 1))
        self.assertEqual(self.validated()[1]['refusal'], {'code': 'OUTPUT_FILE_ABSENT', 'where': cf.OUTPUT[0]})

    def test_validate_ends_with_3_when_a_file_was_changed_after_produce(self):
        self.checkout()
        self.assertEqual(run(self.argv(), self.ask)[0], 0)
        path = self.out / cf.OUTPUT[0]
        path.write_bytes(path.read_bytes().replace(b'alpha-1', b'alpha-9'))
        self.assertEqual(self.validated(), (3, {'valid': False, 'refusal': {'code': 'OUTPUT_HASH_DIVERGES',
                                                                            'where': cf.OUTPUT[0]}}))

    def test_the_environment_of_the_process_is_not_read(self):
        self.checkout()
        self.assertEqual(run(self.argv(), self.ask)[0], 0)
        first = self.folder()
        for path in self.out.iterdir():
            path.unlink()
        misleading = {'GITHUB_REPOSITORY': 'other/other', 'GITHUB_RUN_ID': '999', 'GITHUB_RUN_ATTEMPT': '9',
                      'GITHUB_SHA': '9' * 40, 'GITHUB_REF': 'refs/heads/other', 'GITHUB_WORKFLOW_REF': 'other',
                      'GITHUB_WORKFLOW_SHA': '8' * 40, 'FACTS_WORKFLOW_REF': 'other', 'FACTS_WORKFLOW_SHA': '8' * 40}
        with mock.patch.dict(os.environ, misleading):
            self.assertEqual(run(self.argv(), self.ask)[0], 0)
        self.assertEqual(self.folder(), first)


class PurityTests(unittest.TestCase):
    """What the module may reach, read from its own source."""

    @classmethod
    def setUpClass(cls):
        cls.tree = ast.parse(SCRIPT.read_text(encoding='utf-8'))

    def test_the_module_imports_only_what_computes_and_reaches_the_disk_only_in_the_command_line(self):
        top = sorted(alias.name for node in self.tree.body if isinstance(node, (ast.Import, ast.ImportFrom))
                     for alias in node.names)
        self.assertEqual(top, ['argparse', 'hashlib', 'json', 're', 'sys'])
        inner = {}
        for function in [node for node in ast.walk(self.tree) if isinstance(node, ast.FunctionDef)]:
            for node in ast.walk(function):
                if isinstance(node, ast.Import):
                    inner.setdefault(function.name, set()).update(alias.name for alias in node.names)
                elif isinstance(node, ast.ImportFrom):
                    inner.setdefault(function.name, set()).add(node.module)
        self.assertEqual(inner, {'_sibling': {'importlib', 'os'}, '_lister': {'os'}, '_folder': {'os'},
                                 '_run_produce': {'mmap', 'os'}})

    def test_files_are_opened_only_by_the_three_functions_of_the_command_line(self):
        opened = set()
        for function in [node for node in self.tree.body if isinstance(node, ast.FunctionDef)]:
            for node in ast.walk(function):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'open':
                    opened.add(function.name)
        self.assertEqual(opened, {'_reader', '_folder', '_run_produce'})

    def test_nothing_names_the_environment_a_clock_a_network_or_a_process(self):
        names = {node.id for node in ast.walk(self.tree) if isinstance(node, ast.Name)}
        names |= {node.attr for node in ast.walk(self.tree) if isinstance(node, ast.Attribute)}
        for name in ('environ', 'getenv', 'time', 'datetime', 'now', 'socket', 'urllib', 'subprocess', 'system',
                     'popen', 'Popen', 'gethostname', 'uname', 'getpass', 'random', 'uuid'):
            self.assertNotIn(name, names)

    def test_the_only_process_is_the_cli_of_the_catalog_started_by_the_other_script(self):
        used = {}
        for function in [node for node in self.tree.body if isinstance(node, ast.FunctionDef)]:
            for node in ast.walk(function):
                if isinstance(node, ast.Attribute) and node.attr in ('ask_cli', 'catalog', 'members_of'):
                    used.setdefault(function.name, set()).add(node.attr)
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == '_ask_cli':
                    used.setdefault(function.name, set()).add('_ask_cli()')
        self.assertEqual(used, {'_ask_cli': {'ask_cli'}, 'catalog_of': {'catalog', 'members_of'},
                                '_run_produce': {'_ask_cli()'}})


class RealTreeTests(unittest.TestCase):
    """The real tree of this repository, with the catalog of the real installed CLI."""

    @classmethod
    def setUpClass(cls):
        cls.catalog = [{'unit': unit, 'members': list(members)} for unit, members in catalog_unit.catalog(real)]
        cls.disk = (cf._reader(str(ROOT)), cf._lister(str(ROOT)))
        cls.document = cf.material_facts(COMMIT, cls.catalog, *cls.disk)

    def test_the_model_of_the_cli_used_above_answers_as_the_real_cli_on_the_real_catalog(self):
        ask = model(self.catalog)
        self.assertEqual(catalog_unit.catalog(ask), catalog_unit.catalog(real))
        for entry in self.catalog:
            self.assertEqual(catalog_unit.members_of(ask, entry['unit']), catalog_unit.members_of(real, entry['unit']))
        self.assertEqual(cf.catalog_of(real, self.catalog[0]['unit']), self.catalog)

    def test_every_unit_of_the_catalog_has_its_three_facts_at_this_tree(self):
        self.assertEqual([unit['unit'] for unit in self.document['units']], [entry['unit'] for entry in self.catalog])
        self.assertTrue(cf.complete(self.document))
        for unit in self.document['units']:
            with self.subTest(unit=unit['unit']):
                paths = [entry['path'] for entry in unit['source']['materials']]
                for member in unit['members']:
                    self.assertIn(f'pipeline/frameworks/{member}.yaml', paths)
                self.assertIn('pipeline/distroless/image-base.yaml', paths)
                for declared in unit['components']['declared']:
                    self.assertTrue(declared['repositories'] and declared['keyring'] and declared['packages'])
                files, _ = cf.produce(unit['unit'], ORIGIN, self.catalog, *self.disk)
                self.assertEqual(json.loads(files[cf.OUTPUT[0]])['units'], [unit])

    def test_no_two_units_have_the_same_source_or_the_same_components(self):
        for fact in ('source', 'components', 'reevaluation'):
            hashes = [unit[fact]['sha256'] for unit in self.document['units']]
            self.assertEqual(len(set(hashes)), len(hashes), fact)

    def test_the_materials_are_real_files_and_the_tools_are_the_pins_of_the_build_workflow(self):
        text = (ROOT / cf.BUILD_WORKFLOW).read_text(encoding='utf-8')
        for unit in self.document['units']:
            for entry in unit['source']['materials']:
                self.assertEqual(entry['sha256'], hashlib.sha256((ROOT / entry['path']).read_bytes()).hexdigest())
            for name, pin in unit['source']['tools'].items():
                self.assertIn(f'  {name}: {pin}\n', text)

    def test_the_committed_policy_is_read_and_each_request_it_has_is_of_its_unit(self):
        entries = json.loads((ROOT / cf.POLICY).read_text(encoding='utf-8'))['entries']
        for unit in self.document['units']:
            self.assertEqual(unit['reevaluation']['state'], 'READ')
            self.assertEqual(sorted(request['id'] for request in unit['reevaluation']['requests']),
                             sorted(entry['id'] for entry in entries if entry['unit'] == unit['unit']))

    def test_the_policy_is_not_under_the_folder_the_core_reads_whole(self):
        # policies/ is exactly the files the core reads; a promotion compares every file below it with them.
        self.assertFalse(cf.POLICY.startswith('policies/'))
        self.assertTrue((ROOT / cf.POLICY).is_file())

    def test_the_installed_cli_started_as_a_process_gives_the_catalog_of_the_commit(self):
        cli = Path(sys.executable).parent / 'distroless-factory'
        self.assertTrue(cli.is_file(), f'{cli} is the CLI of the installed package')
        unit = self.catalog[0]['unit']
        with tempfile.TemporaryDirectory() as temporary:
            argv = ['produce', '--cli', str(cli), '--root', str(ROOT), '--unit', unit, '--out-dir', temporary]
            for name, value in ORIGIN.items():
                argv += ['--' + name.replace('_', '-'), value]
            code, out, err = run(argv)
            self.assertEqual((code, err), (0, ''), out)
            files = {path.name: path.read_bytes() for path in Path(temporary).iterdir()}
            self.assertEqual(json.loads(files[cf.OUTPUT[0]])['units'], [unit_of(self.document, unit)])
            self.assertEqual(run(['validate', '--dir', temporary])[0], 0)
            for path in Path(temporary).iterdir():
                path.unlink()
            outside = [value if value != unit else 'not-a-unit-of-the-catalog' for value in argv]
            self.assertEqual(run(outside)[0], 3)
            refusal = json.loads((Path(temporary) / cf.OUTPUT[0]).read_text(encoding='utf-8'))['refusal']
            self.assertEqual(refusal['code'], 'UNIT_NOT_IN_THE_CATALOG')


if __name__ == '__main__':
    unittest.main()
