"""#234 (D59): the identity matrix is bound, both ways, to the workflows on disk and to the CL-09 §10.6 inventory.

The verifier (pipeline/scripts/identity_policy_check.py, V-5 and V-11) reads the workflow files with a line
scan. This test reads them a second time with the YAML subset of ``test_workflow_inventory`` (a different
reader) and compares the answers:

- the workflow files in ``.github/workflows`` are exactly the workflows of the matrix, and every workflow
  a function lists exists;
- the workflows that obtain the OIDC token (the independent reader) are exactly the workflows the matrix
  declares with ``id_token``, and that set is exactly the inventory of CL-09 §10.6; a workflow that mints
  the token declares that it assumes the role, and the reverse;
- a workflow that is only planned for HOM (D57: the role is not provisioned yet, the template stays in
  ``pipeline/hom``) is not installed, has a template with the declared shape (dispatch only, token and role,
  no environment) and is named like its template.

Standard library only; no network, no AWS, no git.
"""
import importlib.util
import json
from pathlib import Path
import shutil
import tempfile
import unittest

from tests.contracts.test_workflow_inventory import CONTRACT, contract_inventory, hom_inventory, workflow_writers

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / '.github' / 'workflows'
_SCRIPT = ROOT / 'pipeline' / 'scripts' / 'identity_policy_check.py'


def _verifier():
    spec = importlib.util.spec_from_file_location('identity_policy_check_binding', _SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ipc = _verifier()
MATRIX = json.loads((ROOT / ipc.MATRIX).read_text(encoding='utf-8'))
CONTRACT_TEXT = CONTRACT.read_text(encoding='utf-8')


def binding_problems(matrix, directory, contract_text, root=ROOT):
    problems = []
    on_disk = {item.name for item in Path(directory).iterdir()
               if item.is_file() and item.suffix.lower() in ('.yml', '.yaml')}
    declared = {item['file']: item for item in matrix['workflows']}
    problems += [f'{name}: on disk, not in the matrix' for name in sorted(on_disk - set(declared))]
    problems += [f'{name}: in the matrix, not on disk' for name in sorted(set(declared) - on_disk)]
    for function in matrix['functions']:
        problems += [f'{function["id"]}: lists {name}, which is not on disk'
                     for name in function['workflows'] if name not in on_disk]
    for name, entry in sorted(declared.items()):
        if entry['id_token'] != entry['assumes_role']:
            problems.append(f'{name}: id_token {entry["id_token"]} and assumes_role {entry["assumes_role"]} differ')
    writers, reading = workflow_writers(Path(directory))
    problems += reading
    minted = {f'{name}.yml' for name in writers}
    declared_token = {name for name, entry in declared.items() if entry['id_token']}
    problems += [f'{name}: obtains the token (YAML reader), the matrix says no' for name in sorted(minted - declared_token)]
    problems += [f'{name}: the matrix says it obtains the token, the YAML reader finds none'
                 for name in sorted(declared_token - minted)]
    _, inside, outside, readers, outside_readers = contract_inventory(contract_text)
    status, _, hom_names = hom_inventory(contract_text)
    installed_hom = hom_names if status == 'instalado' else []
    listed = {f'{name}.yml' for name in inside + outside + readers + outside_readers + installed_hom}
    problems += [f'{name}: declared with the token in the matrix, not in CL-09 §10.6' for name in sorted(declared_token - listed)]
    problems += [f'{name}: in CL-09 §10.6, not declared with the token in the matrix' for name in sorted(listed - declared_token)]
    for function in matrix['functions']:
        for entry in function.get('planned_workflows', []):
            name = entry['file']
            template = Path(root) / entry['template']
            if name in on_disk:
                problems.append(f'{name}: planned for HOM but installed')
            if template.name != name:
                problems.append(f'{name}: not named like its template {entry["template"]}')
            if not template.is_file():
                problems.append(f'{name}: template {entry["template"]} not found')
                continue
            scanned = ipc.scan_workflow(template.read_text(encoding='utf-8'))
            if scanned['triggers'] != ['workflow_dispatch']:
                problems.append(f'{name}: template triggers {scanned["triggers"]}, planned dispatch only')
            if scanned['id_token'] != entry['id_token'] or scanned['assumes_role'] != entry['assumes_role']:
                problems.append(f'{name}: template token or role differs from the plan')
            if scanned['environment']:
                problems.append(f'{name}: template declares an environment, which changes the OIDC subject')
    return problems


class RealTree(unittest.TestCase):
    def test_the_workflows_the_matrix_and_the_inventory_agree(self):
        self.assertEqual(binding_problems(MATRIX, WORKFLOWS, CONTRACT_TEXT), [])

    def test_the_real_tree_is_not_vacuous(self):
        self.assertGreaterEqual(len(MATRIX['workflows']), 17)
        status, _, hom_names = hom_inventory(CONTRACT_TEXT)
        installed_hom = len(hom_names) if status == 'instalado' else 0
        self.assertEqual(len(workflow_writers(WORKFLOWS)[0]), 14 + installed_hom)
        planned = [entry['file'] for item in MATRIX['functions'] for entry in item.get('planned_workflows', [])]
        expected = [] if status == 'instalado' else [name + '.yml' for name in hom_names]
        self.assertEqual(sorted(planned), sorted(expected))


class Mutants(unittest.TestCase):
    def setUp(self):
        self.scratch = Path(tempfile.mkdtemp(prefix='identity-binding-'))
        self.addCleanup(shutil.rmtree, self.scratch, True)
        self.directory = self.scratch / 'workflows'
        shutil.copytree(WORKFLOWS, self.directory)

    def problems(self, matrix=None, contract=None):
        return binding_problems(matrix or json.loads(json.dumps(MATRIX)), self.directory, contract or CONTRACT_TEXT)

    def test_new_workflow_not_in_the_matrix(self):
        (self.directory / 'extra.yml').write_text('name: x\non:\n  workflow_dispatch:\npermissions:\n  contents: read\njobs: {}\n')
        self.assertIn('extra.yml: on disk, not in the matrix', self.problems())

    def test_workflow_removed_from_disk(self):
        (self.directory / 'sign-dev.yml').unlink()
        found = self.problems()
        self.assertIn('sign-dev.yml: in the matrix, not on disk', found)
        self.assertIn('sign: lists sign-dev.yml, which is not on disk', found)

    def test_workflow_that_mints_the_token_but_the_matrix_says_no(self):
        matrix = json.loads(json.dumps(MATRIX))
        entry = next(item for item in matrix['workflows'] if item['file'] == 'inspect-dev.yml')
        entry['id_token'] = entry['assumes_role'] = False
        found = self.problems(matrix)
        self.assertIn('inspect-dev.yml: obtains the token (YAML reader), the matrix says no', found)
        self.assertIn('inspect-dev.yml: in CL-09 §10.6, not declared with the token in the matrix', found)

    def test_matrix_says_token_but_the_workflow_has_none(self):
        matrix = json.loads(json.dumps(MATRIX))
        entry = next(item for item in matrix['workflows'] if item['file'] == 'ci.yml')
        entry['id_token'] = entry['assumes_role'] = True
        found = self.problems(matrix)
        self.assertIn('ci.yml: the matrix says it obtains the token, the YAML reader finds none', found)
        self.assertIn('ci.yml: declared with the token in the matrix, not in CL-09 §10.6', found)

    def test_token_without_role_or_role_without_token(self):
        matrix = json.loads(json.dumps(MATRIX))
        next(item for item in matrix['workflows'] if item['file'] == 'sign-dev.yml')['assumes_role'] = False
        self.assertTrue(any(item.startswith('sign-dev.yml: id_token True and assumes_role False') for item in self.problems(matrix)))

    def test_inventory_without_a_workflow_the_matrix_declares(self):
        text = CONTRACT_TEXT.replace('`sign-dev`, ', '', 1)
        self.assertNotEqual(text, CONTRACT_TEXT)
        self.assertIn('sign-dev.yml: declared with the token in the matrix, not in CL-09 §10.6', self.problems(contract=text))

    def pending_promote(self):
        matrix = json.loads(json.dumps(MATRIX))
        name = 'promote-hom.yml'
        item = next(f for f in matrix['functions'] if f['id'] == 'promote_hom')
        entry = {'file': name, 'template': 'pipeline/hom/' + name, 'installed': False,
                 'triggers': ['workflow_dispatch'], 'id_token': True, 'assumes_role': True}
        item.update(workflows=[], planned_workflows=[entry])
        matrix['workflows'] = [row for row in matrix['workflows'] if row['file'] != name]
        (self.directory / name).unlink(missing_ok=True)
        return matrix, entry

    def test_planned_workflow_installed(self):
        matrix, _ = self.pending_promote()
        shutil.copy(ROOT / 'pipeline' / 'hom' / 'promote-hom.yml', self.directory / 'promote-hom.yml')
        self.assertIn('promote-hom.yml: planned for HOM but installed', self.problems(matrix))

    def test_planned_template_changed_shape(self):
        matrix, entry = self.pending_promote()
        entry['template'] = 'pipeline/hom/approve-policy-hom.yml'
        self.assertTrue(any('not named like its template' in item for item in self.problems(matrix)))
        entry['template'] = 'pipeline/hom/missing.yml'
        found = self.problems(matrix)
        self.assertTrue(any('template pipeline/hom/missing.yml not found' in item for item in found))
        entry['template'] = 'pipeline/hom/promote-hom.yml'
        entry['assumes_role'] = False
        self.assertTrue(any('template token or role differs from the plan' in item for item in self.problems(matrix)))


if __name__ == '__main__':
    unittest.main()
