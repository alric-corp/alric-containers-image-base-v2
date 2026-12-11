"""Contraprovas do seletor de origem (#216): sem rede, sem Docker e com dublês dos gates.

Cada caso monta uma árvore temporária com o seletor, as receitas apko e melange reais do repositório e
dublês de ``node_gate.py`` e ``dotnet_gate.py`` que registram o próprio argv e saem com o código pedido.
O argv esperado de cada gate vem do workflow real (``build-scan-publish-dev.yml``), com as variáveis do
runner expandidas: o seletor tem de chamar os gates exatamente como o workflow os chama hoje.
ROUTE_SELECT_SOURCE troca o arquivo do seletor (usado pelo script de mutantes).
"""
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SELECTOR = Path(os.environ.get('ROUTE_SELECT_SOURCE', ROOT / 'pipeline/scripts/route_select.py'))
WORKFLOW = ROOT / '.github/workflows/build-scan-publish-dev.yml'
SHA = 'c' * 40
MIRROR = {'schema_version': 1, 'units': {
    'nodejs22': {'origin': 'rota-alternativa', 'packages': ['image-base-nodejs-22']},
    'dotnet10': {'origin': 'rota-alternativa', 'packages': ['factory-aspnet-10', 'factory-dotnet-10-sdk']}}}
GATE = r'''
import json, os, sys
with open(os.environ['CALLS'], 'a', encoding='utf-8') as calls:
    calls.write(json.dumps({'argv': sys.argv, 'dont_write_bytecode': sys.flags.dont_write_bytecode}) + '\n')
sys.exit(int(os.environ.get(os.path.basename(sys.argv[0]).split('_')[0].upper() + '_EXIT', '0')))
'''


def workflow_commands():
    """(gate, operation) -> argv template of each gate call in the real workflow, interpreter excluded."""
    lines = WORKFLOW.read_text(encoding='utf-8').splitlines()
    start = re.compile(r'\s*python3 -B ("\$GITHUB_WORKSPACE/pipeline/scripts/(node|dotnet)_gate\.py" (build|scan)\b.*)$')
    found = {}
    for index, line in enumerate(lines):
        match = start.fullmatch(line)
        if not match:
            continue
        command = [match.group(1)]
        while command[-1].endswith('\\'):
            command[-1] = command[-1][:-1]
            index += 1
            command.append(lines[index].strip())
        key = (match.group(2), match.group(3))
        assert key not in found, f'two calls of {key} in the workflow'
        found[key] = shlex.split(' '.join(command))
    return found


class Tree:
    def __init__(self, case, declaration=MIRROR):
        self.dir = tempfile.TemporaryDirectory(prefix='route-select-')
        case.addCleanup(self.dir.cleanup)
        self.root = Path(self.dir.name)
        pipeline = self.root / 'pipeline'
        shutil.copytree(ROOT / 'pipeline/frameworks', pipeline / 'frameworks')
        shutil.copytree(ROOT / 'pipeline/melange', pipeline / 'melange', ignore=shutil.ignore_patterns('packages', '*.rsa*'))
        (pipeline / 'scripts').mkdir()
        shutil.copy2(SELECTOR, pipeline / 'scripts/route_select.py')
        for gate in ('node_gate.py', 'dotnet_gate.py'):
            (pipeline / 'scripts' / gate).write_text(GATE, encoding='utf-8')
        self.runner_temp = self.root / 'runner'
        self.members_file = self.runner_temp / 'factory-v2/unit/members'
        self.members_file.parent.mkdir(parents=True)
        self.origins = self.root / 'origins.json'
        if declaration is not None:
            self.origins.write_text(json.dumps(declaration), encoding='utf-8')
        self.calls = self.root / 'calls'
        self.reports = pipeline / 'reports'

    def run(self, operation, members, revision=SHA, reports=True, **env):
        self.members_file.write_text(''.join(m + '\n' for m in members), encoding='utf-8')
        self.calls.write_text('', encoding='utf-8')
        argv = [sys.executable, '-I', '-B', str(self.root / 'pipeline/scripts/route_select.py'), operation,
                '--members', str(self.members_file), '--origins', str(self.origins)]
        if reports:
            argv += ['--reports-root', str(self.reports)]
        if revision is not None:
            argv += ['--source-revision', revision]
        done = subprocess.run(argv, capture_output=True, text=True, timeout=120,
                              env={'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'CALLS': str(self.calls), **env})
        calls = [json.loads(line) for line in self.calls.read_text(encoding='utf-8').splitlines()]
        return done, calls

    def expected(self, gate, operation):
        """The argv the workflow uses today, with $GITHUB_WORKSPACE, $RUNNER_TEMP and $DISPATCH_SHA expanded."""
        values = {'GITHUB_WORKSPACE': str(self.root), 'RUNNER_TEMP': str(self.runner_temp), 'DISPATCH_SHA': SHA}
        return [re.sub(r'\$(\w+)', lambda m: values[m.group(1)], part) for part in workflow_commands()[(gate, operation)]]


def last_json(text):
    return json.loads(text.strip().splitlines()[-1])


class PlanTests(unittest.TestCase):
    def test_the_mirror_of_develop_puts_nodejs22_and_dotnet10_on_the_route_and_the_rest_on_wolfi(self):
        tree = Tree(self)
        members = json.loads((ROOT / 'infra/catalog/artifacts.json').read_text(encoding='utf-8'))
        done, calls = tree.run('plan', members, revision=None, reports=False)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        plan = {row['unit']: row for row in json.loads(done.stdout)['plan']}
        self.assertEqual(len(plan), len(members) // 2)
        for unit, row in plan.items():
            with self.subTest(unit=unit):
                if unit in ('nodejs22', 'dotnet10'):
                    self.assertEqual(row['origin'], 'rota-alternativa')
                    self.assertEqual(row['gates'], ['node'] if unit == 'nodejs22' else ['dotnet'])
                else:
                    self.assertEqual((row['origin'], row['packages'], row['gates']), ('wolfi', [], []))
        self.assertEqual(calls, [])

    def test_a_unit_absent_from_the_declaration_is_wolfi(self):
        tree = Tree(self)
        done, _ = tree.run('plan', ['go1-26', 'go1-26-dev'], revision=None, reports=False)
        self.assertEqual(done.returncode, 0, done.stdout)
        self.assertEqual(json.loads(done.stdout)['plan'][0]['origin'], 'wolfi')


class GateCallTests(unittest.TestCase):
    def test_the_workflow_calls_each_gate_once_per_operation(self):
        self.assertEqual(sorted(workflow_commands()), [('dotnet', 'build'), ('node', 'build'), ('node', 'scan')])

    def test_build_calls_each_route_gate_with_the_argv_of_the_workflow(self):
        for members, gates in ((['nodejs22', 'nodejs22-dev'], ['node']),
                               (['dotnet10', 'dotnet10-dev'], ['dotnet']),
                               (['dotnet10', 'dotnet10-dev', 'nodejs22', 'nodejs22-dev'], ['node', 'dotnet'])):
            with self.subTest(members=members):
                tree = Tree(self)
                done, calls = tree.run('build', members)
                self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
                self.assertEqual([c['argv'] for c in calls], [tree.expected(g, 'build') for g in gates])
                self.assertTrue(all(c['dont_write_bytecode'] for c in calls))
                decision = json.loads((tree.reports / 'route-select/decision.json').read_text())
                self.assertEqual((decision['result'], [c['gate'] for c in decision['calls']]), ('GATES_PASSED', gates))

    def test_scan_calls_the_node_gate_with_the_argv_of_the_workflow_and_no_dotnet_scan(self):
        tree = Tree(self)
        done, calls = tree.run('scan', ['nodejs22', 'nodejs22-dev'])
        self.assertEqual(done.returncode, 0, done.stdout)
        self.assertEqual([c['argv'] for c in calls], [tree.expected('node', 'scan')])
        tree = Tree(self)
        done, calls = tree.run('scan', ['dotnet10', 'dotnet10-dev'])
        self.assertEqual((done.returncode, calls), (0, []))

    def test_wolfi_units_call_no_gate(self):
        tree = Tree(self)
        for operation in ('build', 'scan'):
            with self.subTest(operation=operation):
                done, calls = tree.run(operation, ['go1-26', 'go1-26-dev', 'python3-14', 'python3-14-dev'])
                self.assertEqual((done.returncode, calls), (0, []), done.stdout)

    def test_a_failing_gate_stops_the_next_and_its_exit_is_returned(self):
        members = ['dotnet10', 'dotnet10-dev', 'nodejs22', 'nodejs22-dev']
        for env, code, gates in (({'NODE_EXIT': '1'}, 1, ['node']), ({'DOTNET_EXIT': '3'}, 3, ['node', 'dotnet']),
                                 ({'NODE_EXIT': '2'}, 2, ['node'])):
            with self.subTest(env=env):
                tree = Tree(self)
                done, calls = tree.run('build', members, **env)
                self.assertEqual(done.returncode, code, done.stdout)
                self.assertEqual([Path(c['argv'][0]).name.split('_')[0] for c in calls], gates)
                self.assertEqual(last_json(done.stdout)['result'], 'GATE_FAILED')


class RefusalTests(unittest.TestCase):
    """Every refusal exits 2, calls no gate and says why."""

    def refused(self, tree, members, reason, operation='build', **kwargs):
        done, calls = tree.run(operation, members, **kwargs)
        self.assertEqual(done.returncode, 2, done.stdout + done.stderr)
        self.assertEqual(calls, [])
        self.assertIn(reason, last_json(done.stdout)['reason'])

    def declared(self, change):
        declaration = json.loads(json.dumps(MIRROR))
        change(declaration)
        return declaration

    def test_a_declaration_that_contradicts_the_recipes_is_refused(self):
        cases = (
            (lambda d: d['units'].pop('nodejs22'), ['nodejs22', 'nodejs22-dev'], 'nodejs22 declarada wolfi, mas as receitas usam'),
            (lambda d: d['units'].update(nodejs22={'origin': 'wolfi'}), ['nodejs22', 'nodejs22-dev'], 'declarada wolfi'),
            (lambda d: d['units']['dotnet10'].update(packages=['factory-aspnet-10']), ['dotnet10', 'dotnet10-dev'],
             "dotnet10 declara a rota com ['factory-aspnet-10'], mas as receitas usam"),
            (lambda d: d['units'].update({'go1-26': {'origin': 'rota-alternativa', 'packages': ['image-base-go-1-26']}}),
             ['go1-26', 'go1-26-dev'], 'go1-26 declara a rota'),
        )
        for change, members, reason in cases:
            with self.subTest(reason=reason):
                self.refused(Tree(self, self.declared(change)), members, reason)

    def test_a_route_package_without_a_gate_is_refused(self):
        tree = Tree(self, self.declared(lambda d: d['units'].update(
            {'go1-26': {'origin': 'rota-alternativa', 'packages': ['image-base-go-1-26']}})))
        recipe = tree.root / 'pipeline/melange/image-base-go-1-26.yaml'
        recipe.write_text('package:\n  name: image-base-go-1-26\n  version: "1.26.11"\n', encoding='utf-8')
        for member in ('go1-26', 'go1-26-dev'):
            path = tree.root / 'pipeline/frameworks' / (member + '.yaml')
            path.write_text(path.read_text().replace('    - go-1.26', '    - image-base-go-1-26=1.26.11-r0'))
        self.refused(tree, ['go1-26', 'go1-26-dev'], "pacote de rota sem gate ['image-base-go-1-26']")

    def test_the_node_gate_answers_for_nodejs24_on_the_route_and_still_not_for_nodejs26(self):
        """The gate cut of #31: image-base-nodejs-24 has the node gate (plan with it, build calls it); image-base-nodejs-26
        still has none and is refused."""
        for unit, line, refusal in (('nodejs24', '24', None),
                                    ('nodejs26', '26', "pacote de rota sem gate ['image-base-nodejs-26']")):
            with self.subTest(unit=unit):
                package = f'image-base-nodejs-{line}'
                tree = Tree(self, self.declared(lambda d: d['units'].update(
                    {unit: {'origin': 'rota-alternativa', 'packages': [package]}})))
                for member in (unit, unit + '-dev'):
                    path = tree.root / 'pipeline/frameworks' / (member + '.yaml')
                    text = path.read_text(encoding='utf-8')
                    self.assertEqual(text.count(f'    - nodejs-{line}\n'), 1)
                    path.write_text(text.replace(f'    - nodejs-{line}\n', f'    - {package}\n'), encoding='utf-8')
                if refusal is not None:
                    self.refused(tree, [unit, unit + '-dev'], refusal)
                    continue
                done, calls = tree.run('plan', [unit, unit + '-dev'], revision=None, reports=False)
                self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
                row = json.loads(done.stdout)['plan'][0]
                self.assertEqual((row['origin'], row['packages'], row['gates']), ('rota-alternativa', [package], ['node']))
                done, calls = tree.run('build', [unit, unit + '-dev'])
                self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
                self.assertEqual([c['argv'] for c in calls], [tree.expected('node', 'build')])

    def test_recipe_packages_outside_the_one_form_are_refused_whatever_the_declaration(self):
        """P2-1 of 7032870584: no form of contents.packages may hide a route package and skip its gate."""
        item = '    - image-base-nodejs-22\n'
        cases = (
            (item, '    - "image-base-nodejs-22"\n', 'item de packages fora do formato'),
            (item, "    - 'image-base-nodejs-22=22.23.5-r0'\n", 'item de packages fora do formato'),
            (item, '  - image-base-nodejs-22\n', 'item de packages fora do formato'),
            ('  packages:\n' + item, '  packages: [image-base-nodejs-22]\n', 'chave packages fora do formato'),
            ('contents:\n  packages:\n' + item, 'contents: {packages: [image-base-nodejs-22]}\n', 'chave contents fora do formato'),
            (item, '    - image-base-nodejs-22 # rota\n', 'item de packages fora do formato'),
            (item, item + '  packages:\n    - busybox\n', 'chave packages fora do formato'),
            # A second packages key after another key of contents: only the repeated-key rule decides (mutant S30).
            (item, item + '  repositories:\n    - https://packages.wolfi.dev/os\n  packages:\n    - busybox\n',
             'chave packages fora do formato'),
            (item, '\t- image-base-nodejs-22\n', 'tabulação'),
            ('  packages:\n', '  "packages":\n', 'indicador YAML no início da linha'),
            (item, '    - &rota image-base-nodejs-22\n', 'item de packages fora do formato'),
            (item, '      - image-base-nodejs-22\n', 'item de packages fora do formato'),
        )
        for old, new, reason in cases:
            for declaration in ({'schema_version': 1, 'units': {}}, MIRROR):
                with self.subTest(form=new, declaration=sorted(declaration['units'])):
                    tree = Tree(self, declaration)
                    recipe = tree.root / 'pipeline/frameworks/nodejs22.yaml'
                    text = recipe.read_text(encoding='utf-8')
                    self.assertEqual(text.count(old), 1)
                    recipe.write_text(text.replace(old, new), encoding='utf-8')
                    for operation in ('plan', 'build'):
                        reports = operation != 'plan'
                        done, calls = tree.run(operation, ['nodejs22', 'nodejs22-dev'],
                                               revision=SHA if reports else None, reports=reports)
                        self.assertEqual(done.returncode, 2, done.stdout + done.stderr)
                        self.assertEqual(calls, [])
                        self.assertIn('receita nodejs22.yaml, linha', last_json(done.stdout)['reason'])
                        self.assertIn(reason, last_json(done.stdout)['reason'])

    def test_yaml_spellings_that_hide_contents_packages_are_refused(self):
        """P2-1 of 7073766107 (the eleven measured forms) and the quoted contents key (mutant R07).

        Each spelling pins the rule that refuses it, so that no refusal is carried only by another rule.
        """
        item = '    - image-base-nodejs-22\n'
        block = 'contents:\n  packages:\n' + item
        flow = '[image-base-nodejs-22]'
        indicator = 'indicador YAML no início da linha'
        spellings = (
            ('  packages:\n' + item, '  ? packages\n  : ' + flow + '\n', indicator),
            ('  packages:\n' + item, '  ? packages\n  :\n' + item, indicator),
            ('  packages:\n', '  "pack\\x61ges":\n', indicator),
            ('  packages:\n' + item, '  "\\u0070ackages": ' + flow + '\n', indicator),
            ('  packages:\n', '  !!str packages:\n', indicator),
            ('  packages:\n', '  &k packages:\n', indicator),
            (block, 'contents:\n  {packages: ' + flow + '}\n', indicator),
            (block, 'contents:\n  <<: {packages: ' + flow + '}\n', indicator),
            (block, '"cont\\x65nts": {packages: ' + flow + '}\n', indicator),
            (block, '? contents\n: {packages: ' + flow + '}\n', indicator),
            (block, '"contents": {packages: ' + flow + '}\n', indicator),
            (block, '--- {contents: {packages: ' + flow + '}}\n', 'linha de topo fora do formato'),
            ('  packages:\n' + item, '  packages:\n' + item + "  : x\n", indicator),
            ('  packages:\n' + item, '  packages:\n' + item + "  [a]: x\n", indicator),
            ('  packages:\n' + item, '  packages:\n' + item + "  *k : x\n", indicator),
            ('  packages:\n' + item, '  packages:\n' + item + "  'packages': [x]\n", indicator),
            ('  packages:\n', '  packages :\n', 'chave de contents fora do formato'),
            ('  packages:\n', ' packages:\n', 'linha de contents fora do formato'),
            ('  packages:\n', '   packages:\n', 'linha de contents fora do formato'),
            (block, block + 'contents:\n  packages:\n    - busybox\n', 'chave contents fora do formato'),
            (block, block + 'packages:\n  - image-base-nodejs-22\n', 'chave packages fora do formato'),
            ('environment:\n', 'environment:\n  packages: [x]\n', 'chave packages fora do formato'),
        )
        for old, new, reason in spellings:
            for declaration in ({'schema_version': 1, 'units': {}}, MIRROR):
                with self.subTest(spelling=new, declaration=sorted(declaration['units'])):
                    tree = Tree(self, declaration)
                    recipe = tree.root / 'pipeline/frameworks/nodejs22.yaml'
                    text = recipe.read_text(encoding='utf-8')
                    self.assertEqual(text.count(old), 1)
                    recipe.write_bytes(text.replace(old, new).encode('utf-8'))
                    for operation in ('plan', 'build'):
                        reports = operation != 'plan'
                        done, calls = tree.run(operation, ['nodejs22', 'nodejs22-dev'],
                                               revision=SHA if reports else None, reports=reports)
                        self.assertEqual(done.returncode, 2, done.stdout + done.stderr)
                        self.assertEqual(calls, [])
                        self.assertIn('receita nodejs22.yaml', last_json(done.stdout)['reason'])
                        self.assertIn(reason, last_json(done.stdout)['reason'])

    def test_the_same_spellings_cannot_hide_the_dotnet_route_packages(self):
        pinned = '    - factory-aspnet-10=10.0.15-r0\n'
        for new in ('  ? packages\n  : [factory-aspnet-10]\n', '  "pack\\x61ges":\n' + pinned,
                    '  !!str packages:\n' + pinned, '  &k packages:\n' + pinned,
                    '  <<: {packages: [factory-aspnet-10]}\n'):
            with self.subTest(spelling=new):
                tree = Tree(self, {'schema_version': 1, 'units': {}})
                recipe = tree.root / 'pipeline/frameworks/dotnet10.yaml'
                text = recipe.read_text(encoding='utf-8')
                self.assertEqual(text.count('  packages:\n' + pinned), 1, text)
                recipe.write_text(text.replace('  packages:\n' + pinned, new), encoding='utf-8')
                self.refused(tree, ['dotnet10', 'dotnet10-dev'], 'receita dotnet10.yaml')
                self.refused(tree, ['dotnet10', 'dotnet10-dev'], 'receita dotnet10.yaml', operation='plan', revision=None, reports=False)

    def test_a_melange_recipe_the_reader_cannot_read_exactly_is_refused(self):
        """P2-2 of 7073766107: a package of the route that stops counting as a Factory package skips its gate."""
        name, head = '  name: image-base-nodejs-22\n', '\npackage:\n'
        no_name = 'o bloco package não tem exatamente um "  name:" válido'
        no_head = 'não tem exatamente uma linha "package:"'
        spellings = (
            (name, '  name: "image-base-nodejs-22"\n', no_name),
            (name, "  name: 'image-base-nodejs-22'\n", no_name),
            (name, '  name: image-base-nodejs-22 # rota\n', no_name),
            (name, '  "name": image-base-nodejs-22\n', 'do bloco package começa com indicador YAML'),
            (name, '  ? name\n  : image-base-nodejs-22\n', 'do bloco package começa com indicador YAML'),
            (name, '  {name: image-base-nodejs-22}\n', 'do bloco package começa com indicador YAML'),
            (name, '  name : image-base-nodejs-22\n', 'do bloco package fora do formato'),
            (name, name + '  name: other\n', no_name),
            (name, '  version: "1"\n', no_name),
            (head, '\npackage: # a Factory package\n', no_head),
            (head, '\npackage: {name: image-base-nodejs-22}\n', no_head),
            (head, '\n"package":\n', 'de topo, começa com indicador YAML'),
            (head, '\n? package\n:\n', 'de topo, começa com indicador YAML'),
            (head, '\npackage :\n', 'de topo, fora do formato'),
            (head, '\npackage:\npackage:\n', no_head),
            (head, '\npackages:\n', no_head),
        )
        for old, new, reason in spellings:
            for declaration in ({'schema_version': 1, 'units': {}}, MIRROR):
                with self.subTest(spelling=new, declaration=sorted(declaration['units'])):
                    tree = Tree(self, declaration)
                    recipe = tree.root / 'pipeline/melange/image-base-nodejs-22.yaml'
                    text = recipe.read_text(encoding='utf-8')
                    self.assertEqual(text.count(old), 1)
                    recipe.write_text(text.replace(old, new), encoding='utf-8')
                    for operation in ('plan', 'build'):
                        reports = operation != 'plan'
                        done, calls = tree.run(operation, ['nodejs22', 'nodejs22-dev'],
                                               revision=SHA if reports else None, reports=reports)
                        self.assertEqual(done.returncode, 2, done.stdout + done.stderr)
                        self.assertEqual(calls, [])
                        self.assertIn('receita melange image-base-nodejs-22.yaml', last_json(done.stdout)['reason'])
                        self.assertIn(reason, last_json(done.stdout)['reason'])

    def test_a_dotnet_melange_recipe_is_read_the_same_way(self):
        tree = Tree(self, {'schema_version': 1, 'units': {}})
        recipe = tree.root / 'pipeline/melange/dotnet10.melange.yaml'
        text = recipe.read_text(encoding='utf-8')
        self.assertEqual(text.count('  name: factory-aspnet-10\n'), 1)
        recipe.write_text(text.replace('  name: factory-aspnet-10\n', '  name: "factory-aspnet-10"\n'), encoding='utf-8')
        self.refused(tree, ['dotnet10', 'dotnet10-dev'], 'receita melange dotnet10.melange.yaml')

    def test_an_indented_root_mapping_or_an_indented_contents_key_is_refused(self):
        """P2-1 of 7104975119: apko accepts a root mapping indented as a whole, so no line may be skipped there."""
        units = (('nodejs22', 'nodejs22', '  packages:\n    - image-base-nodejs-22\n', '[image-base-nodejs-22]'),
                 ('dotnet10', 'dotnet10', '  packages:\n    - factory-aspnet-10=10.0.15-r0\n', '[factory-aspnet-10]'))
        before = 'linha indentada antes da primeira chave de topo'
        for unit, name, block, flow in units:
            def indent(text, width):
                return ''.join(' ' * width + line if line.strip() and not line.lstrip().startswith('#') else line
                               for line in text.splitlines(keepends=True))
            forms = (
                ('root at two spaces', lambda t: indent(t.replace('contents:\n' + block, 'contents: {packages: ' + flow + '}\n'), 2), before),
                ('root at one space', lambda t: indent(t.replace('contents:\n' + block, 'contents: {packages: ' + flow + '}\n'), 1), before),
                ('indented block form', lambda t: indent(t, 2), before),
                ('tagged root, indented body', lambda t: '!!map\n' + indent(t, 2), 'indicador YAML no início da linha'),
                ('contents under another key', lambda t: t.replace('environment:\n', 'environment:\n  contents: {packages: ' + flow + '}\n'),
                 'chave contents fora da coluna 0'),
                ('contents with a space before the colon', lambda t: t.replace('environment:\n', 'environment:\n  contents : {packages: ' + flow + '}\n'),
                 'chave contents fora da coluna 0'),
                ('contents key indented under contents', lambda t: t.replace('contents:\n', 'contents:\n  contents: {packages: ' + flow + '}\n'),
                 'chave contents fora da coluna 0'),
            )
            for label, change, reason in forms:
                for declaration in ({'schema_version': 1, 'units': {}}, MIRROR):
                    with self.subTest(unit=unit, form=label, declaration=sorted(declaration['units'])):
                        tree = Tree(self, declaration)
                        recipe = tree.root / 'pipeline/frameworks' / (name + '.yaml')
                        text = recipe.read_text(encoding='utf-8')
                        if 'environment:\n' not in text and 'contents' in label and 'under contents' not in label:
                            text += 'environment:\n  X: y\n'
                        self.assertIn('contents:\n' + block, text)
                        recipe.write_text(change(text), encoding='utf-8')
                        members = [unit, unit + '-dev']
                        for operation in ('plan', 'build'):
                            reports = operation != 'plan'
                            done, calls = tree.run(operation, members, revision=SHA if reports else None, reports=reports)
                            self.assertEqual(done.returncode, 2, done.stdout + done.stderr)
                            self.assertEqual(calls, [])
                            self.assertIn('receita ' + name + '.yaml, linha', last_json(done.stdout)['reason'])
                            self.assertIn(reason, last_json(done.stdout)['reason'])
                            if reports:
                                decision = json.loads((tree.reports / 'route-select/decision.json').read_text())
                                self.assertEqual((decision['result'], decision.get('calls')), ('REFUSED', None))

    def test_a_byte_order_mark_hides_the_first_line_and_is_refused(self):
        for target, reason in (('frameworks/nodejs22.yaml', 'receita nodejs22.yaml: marca de ordem de bytes'),
                               ('melange/image-base-nodejs-22.yaml', 'receita melange image-base-nodejs-22.yaml: marca de ordem')):
            for declaration in ({'schema_version': 1, 'units': {}}, MIRROR):
                with self.subTest(target=target, declaration=sorted(declaration['units'])):
                    tree = Tree(self, declaration)
                    path = tree.root / 'pipeline' / target
                    path.write_bytes(b'\xef\xbb\xbf' + path.read_bytes())
                    done, calls = tree.run('build', ['nodejs22', 'nodejs22-dev'])
                    self.assertEqual((done.returncode, calls), (2, []), done.stdout + done.stderr)
                    self.assertIn(reason, last_json(done.stdout)['reason'])

    def test_bytes_that_are_not_utf8_are_refused_with_exit_2_and_a_decision(self):
        """P3-3 of 7073766107: no traceback, no exit 1, and the decision file is written."""
        for target in ('frameworks/nodejs22.yaml', 'melange/image-base-nodejs-22.yaml', 'members'):
            for operation in ('plan', 'build'):
                with self.subTest(target=target, operation=operation):
                    tree = Tree(self)
                    members = ['nodejs22', 'nodejs22-dev']
                    reports = operation != 'plan'
                    if target == 'members':
                        tree.members_file.write_bytes(b'nodejs22\n\xff\n')
                        argv = [sys.executable, '-I', '-B', str(tree.root / 'pipeline/scripts/route_select.py'), operation,
                                '--members', str(tree.members_file), '--origins', str(tree.origins)]
                        if reports:
                            argv += ['--reports-root', str(tree.reports), '--source-revision', SHA]
                        done = subprocess.run(argv, capture_output=True, text=True, timeout=120)
                    else:
                        path = tree.root / 'pipeline' / target
                        path.write_bytes(path.read_bytes() + b'\n# \xff\n')
                        done, _ = tree.run(operation, members, revision=SHA if reports else None, reports=reports)
                    self.assertEqual(done.returncode, 2, done.stdout + done.stderr)
                    self.assertNotIn('Traceback', done.stderr)
                    self.assertIn('UTF-8 inválido', last_json(done.stdout)['reason'])
                    if reports:
                        decision = json.loads((tree.reports / 'route-select/decision.json').read_text())
                        self.assertEqual(decision['result'], 'REFUSED')

    def test_unknown_origin_and_entries_outside_the_contract_are_refused(self):
        cases = ((lambda d: d['units'].update(nodejs22={'origin': 'mista', 'packages': ['image-base-nodejs-22']}), 'origem desconhecida'),
                 (lambda d: d['units'].update({'go1-26': {'origin': 'wolfi', 'packages': ['go-1.26']}}), 'unidade wolfi não declara pacotes'),
                 (lambda d: d['units']['dotnet10'].update(packages=[]), 'rota sem lista válida de pacotes'),
                 (lambda d: d['units']['dotnet10'].update(packages=['factory-aspnet-10', 'factory-aspnet-10']), 'rota sem lista válida'),
                 (lambda d: d['units'].update({'nodejs22-dev': {'origin': 'wolfi'}}), 'nome de unidade inválido'),
                 (lambda d: d['units'].update(go={}), 'entrada sem origem'),
                 (lambda d: d.update(schema_version=2), 'schema_version não suportado'),
                 (lambda d: d.update(approved=True), 'campos de topo'))
        for change, reason in cases:
            with self.subTest(reason=reason):
                self.refused(Tree(self, self.declared(change)), ['nodejs22', 'nodejs22-dev'], reason)

    def test_an_unreadable_absent_symlinked_or_oversized_declaration_is_refused(self):
        tree = Tree(self, None)
        self.refused(tree, ['nodejs22', 'nodejs22-dev'], 'declaração de origem ausente ou não regular')
        tree.origins.write_text('{"schema_version": 1, "schema_version": 1, "units": {}}', encoding='utf-8')
        self.refused(tree, ['nodejs22', 'nodejs22-dev'], 'chave duplicada')
        tree.origins.write_text('{"schema_version": 1, "units": {"x": NaN}}', encoding='utf-8')
        self.refused(tree, ['nodejs22', 'nodejs22-dev'], 'constante não finita')
        tree.origins.write_text(' ' * (64 * 1024 + 1), encoding='utf-8')
        self.refused(tree, ['nodejs22', 'nodejs22-dev'], 'excede o limite')
        real = tree.root / 'real.json'
        real.write_text(json.dumps(MIRROR), encoding='utf-8')
        tree.origins.unlink()
        tree.origins.symlink_to(real)
        self.refused(tree, ['nodejs22', 'nodejs22-dev'], 'ausente ou não regular')

    def test_members_that_are_not_complete_units_with_recipes_are_refused(self):
        for members, reason in ((['nodejs22'], 'unidade nodejs22 incompleta'),
                                (['nodejs22', 'nodejs22-dev', 'nodejs22'], 'com repetição'),
                                ([], 'lista de membros vazia'),
                                (['ruby3', 'ruby3-dev'], 'membro ruby3 sem receita')):
            with self.subTest(members=members):
                self.refused(Tree(self), members, reason)

    def test_build_and_scan_need_the_reports_root_and_a_full_revision(self):
        for kwargs, reason in (({'revision': None}, '--source-revision ausente ou inválida'),
                               ({'revision': 'abc'}, '--source-revision ausente ou inválida'),
                               ({'reports': False}, '--reports-root é obrigatório')):
            for operation in ('build', 'scan'):
                with self.subTest(operation=operation, kwargs=kwargs):
                    self.refused(Tree(self), ['nodejs22', 'nodejs22-dev'], reason, operation=operation, **kwargs)


class DeclarationReadTests(unittest.TestCase):
    """The declaration is read once and parsed from the bytes (#239): ``load_declaration`` is the two together, with the same refusals."""

    def module(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location('route_select_under_test', SELECTOR)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_the_parse_of_the_bytes_is_the_load_of_the_file(self):
        module = self.module()
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'origins.json'
            path.write_text(json.dumps(MIRROR), encoding='utf-8')
            raw = module.read_declaration(path)
            self.assertEqual(raw, path.read_bytes())
            self.assertEqual(module.parse_declaration(raw), module.load_declaration(path))
            self.assertEqual(module.parse_declaration(raw)['nodejs22'], ('rota-alternativa', frozenset({'image-base-nodejs-22'})))

    def test_the_refusals_are_the_same_in_the_file_and_in_the_bytes(self):
        module = self.module()
        with tempfile.TemporaryDirectory() as folder:
            real, link, big = Path(folder) / 'a.json', Path(folder) / 'link.json', Path(folder) / 'big.json'
            real.write_text(json.dumps(MIRROR), encoding='utf-8')
            link.symlink_to(real)
            big.write_bytes(b' ' * (module.DECLARATION_LIMIT + 1))
            for path in (Path(folder) / 'absent.json', link, Path(folder), big):
                with self.subTest(path=path.name), self.assertRaises(module.Refused):
                    module.read_declaration(path)
                with self.subTest(load=path.name), self.assertRaises(module.Refused):
                    module.load_declaration(path)
            for raw in (b'{', b'[]', b'{"schema_version": 1}', b'{"schema_version": 1, "schema_version": 1, "units": {}}',
                        b'{"schema_version": 2, "units": {}}'):
                with self.subTest(raw=raw), self.assertRaises(module.Refused):
                    module.parse_declaration(raw)


if __name__ == '__main__':
    unittest.main()
