"""The contract of the build by unit and the publication in DEV (CL-15, #23) agrees with the code of the ``develop``.

Source: docs/engineering/contrato-build-por-unidade-cl-15.md. Every check below reads the real text of the workflows, the
real scripts or the contract itself, never only the presence of a word, and each rule has a counter-proof: a mutation of
the text that the rule must reject.

- T-2: the job ``build-scan`` has one step that resolves the selection from the catalog, only that step calls
  ``catalog_unit.py``, and the other steps read the members from the file it wrote;
- T-3: the Melange key and the CA package come before ``apko`` of any member, no ``continue-on-error`` exists in the
  workflow, ``publish`` needs ``build-scan`` and is the only job with ``id-token``;
- T-5: the offline part of the partial publication: artifacts named by attempt, one evidence file per member, a register
  that wants a run that concluded success, and a runner that does not dispatch ``build``, ``publish`` or ``sign`` again by
  reconciliation;
- T-6: only the present state of the repetition of the signature (decision D-C pending): no read for an existing
  signature before the signing step, and the signature outside ``RECONCILE_BY_RERUN``. This test changes if the Owner
  decides C2 or C3;
- T-8: one OIDC step in each workflow of DEV that writes in this CL, with the role from the repository variable and no
  literal role;
- C-1: the contract is tied to the code: the literals of its table of anchors exist in the files, the paths it cites
  exist, the states of the signature and the number of bundles are the ones of the script, the decisions of the Owner
  are marked pending and the catalog count is not repeated.

Already integrated and only cited here: T-1 (#422), T-4 (#421), P-1 (#407) and the offline part of T-7 (#420). What stays
unproven and is not claimed: a hosted run, the content of the IAM role, create-once repeated in a hosted run (T-7).
No network, no AWS. Standard library only.
"""
import ast
import re
import unittest
from pathlib import Path

from tests.contracts.test_promote_dev_workflow import load

ROOT = Path(__file__).resolve().parents[2]
CONTRACT = ROOT / 'docs' / 'engineering' / 'contrato-build-por-unidade-cl-15.md'
BUILD = 'build-scan-publish-dev.yml'
SIGN = 'sign-dev.yml'
REGISTER = 'release-register-dev.yml'
SELECTION = 'Resolve the unit from the catalog and check its build definitions'
CA_PACKAGE = 'Build the reviewed CA anchors package (amd64 + arm64)'
MELANGE_KEY = 'Generate an ephemeral melange signing key'
BUILD_IMAGES = 'Build each image to a multi-arch OCI layout'
SIGN_STEP = 'Sign and attest each image by digest'
ROLE = '${{ vars.FACTORY_V2_DEV_OPERATOR_ROLE_ARN }}'
OIDC_ACTION = 'aws-actions/configure-aws-credentials'


def workflow(name):
    return (ROOT / '.github' / 'workflows' / name).read_text(encoding='utf-8')


def steps(text, job):
    return load(text)['jobs'][job]['steps']


def named(text, job, name):
    return [item for item in steps(text, job) if item.get('name') == name]


def index_of(text, job, name):
    found = [i for i, item in enumerate(steps(text, job)) if item.get('name') == name]
    return found[0] if len(found) == 1 else None


# ---- T-2 ---------------------------------------------------------------------------------------------------------

MEMBERS_FILE = 'unit/members'


def t2_failures(text):
    found = []
    job = steps(text, 'build-scan')
    selection = [item for item in job if item.get('id') == 'selection']
    if len(selection) != 1:
        found.append(f'expected exactly one step with id selection, found {len(selection)}')
        return found
    run = selection[0].get('run', '')
    if selection[0].get('name') != SELECTION:
        found.append('the selection step is not the one the contract names')
    for call in ('catalog_unit.py" members \\', 'catalog_unit.py" members-of-units \\'):
        if call not in run:
            found.append(f'the selection step does not call {call.split(chr(34))[1]}')
    if f'> "$base/{MEMBERS_FILE}"' not in run:
        found.append('the selection step does not write the members file')
    callers = [item.get('name') for item in job if 'catalog_unit.py' in item.get('run', '')]
    if callers != [SELECTION]:
        found.append(f'steps that call catalog_unit.py: {callers}')
    for item in job:
        body = item.get('run', '')
        loops = re.findall(r'for (?:framework|member) in ([^;\n]+); do', body)
        if any(not words.startswith('"${members[@]}"') for words in loops):
            found.append(f'{item.get("name")}: loops over members that are not the resolved ones')
        if loops and MEMBERS_FILE not in body:
            found.append(f'{item.get("name")}: loops over members without reading the resolved file')
    publish = steps(text, 'publish')
    if any('catalog_unit.py' in item.get('run', '') for item in publish):
        found.append('the publish job resolves the catalog again')
    return found


# ---- T-3 ---------------------------------------------------------------------------------------------------------

def t3_failures(text):
    found = []
    key = index_of(text, 'build-scan', MELANGE_KEY)
    package = index_of(text, 'build-scan', CA_PACKAGE)
    build = index_of(text, 'build-scan', BUILD_IMAGES)
    if None in (key, package, build):
        return ['a step the contract names is missing or duplicated in build-scan']
    if not key < package < build:
        found.append('the order is not key, then CA package, then apko build of the members')
    package_run = steps(text, 'build-scan')[package].get('run', '')
    if 'for arch in x86_64 aarch64; do' not in package_run or '--privileged' not in package_run:
        found.append('the CA package is not built once per architecture, in sequence')
    if 'continue-on-error' in text:
        found.append('continue-on-error exists in the workflow')
    doc = load(text)
    jobs = doc['jobs']
    needs = jobs['publish'].get('needs')
    if needs not in ('build-scan', ['build-scan']):
        found.append('publish does not need build-scan')
    if 'inputs.publish' not in str(jobs['publish'].get('if', '')):
        found.append('publish does not depend on the publish input')
    for name, job in jobs.items():
        has = 'id-token' in (job.get('permissions') or {})
        if name == 'publish' and not has:
            found.append('publish has no id-token')
        if name != 'publish' and has:
            found.append(f'{name} has id-token')
    if 'id-token' in (doc.get('permissions') or {}):
        found.append('the workflow has id-token at the top level')
    return found


# ---- T-8 ---------------------------------------------------------------------------------------------------------

def t8_failures(text, job_name):
    found = []
    doc = load(text)
    users = []
    for name, job in doc['jobs'].items():
        for item in job['steps']:
            if str(item.get('uses', '')).startswith(OIDC_ACTION):
                users.append((name, item))
    if len(users) != 1:
        return [f'expected one OIDC step, found {len(users)}']
    name, item = users[0]
    if name != job_name:
        found.append(f'the OIDC step is in {name}, not in {job_name}')
    if item['with'].get('role-to-assume') != ROLE:
        found.append('role-to-assume is not the repository variable of the contract')
    if 'id-token' not in (doc['jobs'][name].get('permissions') or {}):
        found.append('the job of the OIDC step has no id-token')
    if text.count('role-to-assume') != 1 + len(re.findall(r'(?m)^\s*#.*role-to-assume', text)):
        found.append('role-to-assume appears outside the one OIDC step')
    if re.search(r'arn:aws[a-z-]*:iam::', text):
        found.append('a literal IAM ARN is written in the workflow')
    return found


# ---- T-5 and T-6 -------------------------------------------------------------------------------------------------

def module_constants(name):
    tree = ast.parse((ROOT / 'pipeline' / 'scripts' / name).read_text(encoding='utf-8'))
    found = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            try:
                found[node.targets[0].id] = ast.literal_eval(node.value)
            except ValueError:
                pass
    return found


def t5_failures(build, register, runner):
    found = []
    names = re.findall(r'(?m)^\s+name: (.*\$\{\{.*)$', build)
    artifacts = [n for n in names if re.match(r'(oci-layouts|sbom-and-build-inputs|scan-evidence|publish-evidence|dev-publish-preflight)', n)]
    if len(artifacts) < 6:
        found.append(f'artifact names read: {len(artifacts)}')
    for artifact in artifacts:
        if 'github.run_attempt' not in artifact:
            found.append(f'the artifact {artifact} is not named by attempt')
    publish_calls = re.findall(r'scripts/publish_ecr.py [^\n]*\\\n[^\n]*"reports/publish/\$\{member\}\.json"', build)
    if len(publish_calls) != 1:
        found.append('publish does not write exactly one evidence file per member')
    if 'path: pipeline/reports/publish/' not in build:
        found.append('the evidence folder is not the one uploaded')
    if '[ "$conclusion" = success ]' not in register:
        found.append('the register does not require the origin run to conclude success')
    if 'publish-evidence-${SOURCE_ATTEMPT}' not in register:
        found.append('the register does not read the evidence of the informed attempt')
    rerun = runner.get('RECONCILE_BY_RERUN')
    if rerun != ('register', 'approve'):
        found.append(f'RECONCILE_BY_RERUN is {rerun}')
    if 'promote' not in runner.get('NEVER_REDISPATCHED', ()):
        found.append('promote can be dispatched again')
    return found


def t6_failures(sign, runner):
    found = []
    if 'sign' in runner.get('RECONCILE_BY_RERUN', ()):
        found.append('the runner reconciles the signature by dispatching it again')
    names = [item.get('name') for item in steps(sign, 'sign')]
    if names.count(SIGN_STEP) != 1:
        return found + ['the signing step is missing or duplicated']
    for item in steps(sign, 'sign')[:names.index(SIGN_STEP)]:
        body = item.get('run', '')
        if re.search(r'cosign (verify|verify-attestation|tree|triangulate)\b', body):
            found.append(f'{item.get("name")}: reads an existing signature before signing')
    return found


# ---- C-1 ---------------------------------------------------------------------------------------------------------

def sections(text):
    return text.split('## 18. ')[1].split('## 19. ')[0]


def anchor_rows(text):
    return re.findall(r'(?m)^\| `([^`]+)` \| `([^`]+)` \|$', sections(text))


def anchor_failures(text):
    found = []
    rows = anchor_rows(text)
    if len(rows) < 20:
        found.append(f'anchor rows read: {len(rows)}')
    for path, literal in rows:
        file = ROOT / path
        if not file.is_file():
            found.append(f'{path}: the anchor file does not exist')
        elif literal not in file.read_text(encoding='utf-8'):
            found.append(f'{path}: the literal {literal!r} is not in the file')
    return found


PATH = re.compile(r'`((?:\.github|build_tests|docs|pipeline|src|tests|tools|infra)/[^`\s]+)`')
ABSENT_ON_PURPOSE = {'tests/runtime/'}      # §3 item 3 says these do not exist in the V2


def path_failures(text):
    found = []
    for raw in PATH.findall(text):
        path = raw.split('@')[0]
        line = re.search(r':(\d+)(?:-(\d+))?$', path)
        path = re.sub(r':\d+(?:-\d+)?$', '', path)
        if '*' in path or '<' in path or path in ABSENT_ON_PURPOSE:
            continue
        file = ROOT / path
        if not file.exists():
            found.append(f'cited path does not exist: {path}')
        elif line and file.is_file():
            count = len(file.read_text(encoding='utf-8').splitlines())
            if max(int(g) for g in line.groups() if g) > count:
                found.append(f'{path}: the cited line is beyond the end of the file ({count} lines)')
    return found


def sign_selection_names():
    tree = ast.parse((ROOT / 'pipeline' / 'scripts' / 'sign_selection.py').read_text(encoding='utf-8'))
    strings = {n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
    return strings, module_constants('sign_selection.py')


STATES = ('PENDING', 'SIGNING', 'SIGNED', 'VERIFIED', 'INCOMPLETE', 'COMPLETE', 'NOT_PROCESSED')
DECISIONS = 'ABCDEF'


def state_failures(text):
    found = []
    strings, constants = sign_selection_names()
    for state in STATES:
        if state not in strings:
            found.append(f'{state} is not a state of sign_selection.py')
        if f'`{state}`' not in text:
            found.append(f'{state} is not named by the contract')
    if len(constants['BUNDLES']) != 5 or '**cinco bundles**' not in text:
        found.append('the number of bundles of the contract and of the script differ')
    return found


def decision_failures(text):
    found = []
    block = text.split('## 19. ')[1].split('## 20. ')[0]
    for letter in DECISIONS:
        heads = re.findall(rf'(?m)^\*\*D-{letter}\. .*\. PENDENTE \(Owner\)\.\*\*$', block)
        options = re.findall(rf'(?m)^- {letter}[1-9]: ', block)
        if len(heads) != 1:
            found.append(f'D-{letter} is not marked pending exactly once')
        if len(options) < 2:
            found.append(f'D-{letter} has {len(options)} options')
    return found


def hygiene_failures(text):
    found = []
    if re.search(r'\b\d+ (unidades|artefatos|membros)\b', text):
        found.append('the contract repeats a count of the catalog')
    if '/Users/' in text or re.search(r'arn:aws', text) or re.search(r'(?<![0-9a-f])\d{12}(?![0-9a-f])', text):
        found.append('a local path, an ARN or an account number is written')
    numbers = re.findall(r'(?m)^## (\d+)\. ', text)
    if numbers != [str(n) for n in range(1, 21)]:
        found.append(f'sections read: {numbers}')
    return found


def contract():
    return CONTRACT.read_text(encoding='utf-8')


class SelectionTests(unittest.TestCase):          # T-2
    def test_one_resolution_by_run_and_no_literal_member_list(self):
        self.assertEqual(t2_failures(workflow(BUILD)), [])

    def test_a_second_step_that_resolves_the_catalog_is_caught(self):
        text = workflow(BUILD)
        mutant = text.replace('      - name: Install the pinned apko\n',
                              '      - name: Resolve again\n        run: python3 -I -B pipeline/scripts/catalog_unit.py members x y\n'
                              '      - name: Install the pinned apko\n', 1)
        self.assertNotEqual(mutant, text)
        self.assertTrue(t2_failures(mutant))

    def test_a_literal_member_list_in_a_loop_is_caught(self):
        text = workflow(BUILD)
        mutant = text.replace('for framework in "${members[@]}"; do', 'for framework in java21 java21-dev; do', 1)
        self.assertNotEqual(mutant, text)
        self.assertTrue(t2_failures(mutant))

    def test_a_missing_selection_id_is_caught(self):
        text = workflow(BUILD)
        self.assertTrue(t2_failures(text.replace('id: selection', 'id: picked', 1)))

    def test_the_batch_form_removed_from_the_selection_is_caught(self):
        text = workflow(BUILD)
        self.assertTrue(t2_failures(text.replace('catalog_unit.py" members-of-units', 'catalog_unit.py" members', 1)))

    def test_the_publish_job_does_not_resolve_the_catalog(self):
        text = workflow(BUILD)
        mutant = text.replace('      - name: Confirm the assumed identity and the registry account\n',
                              '      - name: Members\n        run: python3 pipeline/scripts/catalog_unit.py members x y\n'
                              '      - name: Confirm the assumed identity and the registry account\n', 1)
        self.assertNotEqual(mutant, text)
        self.assertTrue(t2_failures(mutant))


class BatchLimitTests(unittest.TestCase):         # T-3
    def test_the_order_and_the_privilege_of_the_jobs_are_the_contracted_ones(self):
        self.assertEqual(t3_failures(workflow(BUILD)), [])

    def test_apko_before_the_ca_package_is_caught(self):
        text = workflow(BUILD)
        head, tail = text.split('      - name: Build the reviewed CA anchors package (amd64 + arm64)\n', 1)
        package, rest = tail.split('      - name: Build the upstream runtime package when selected\n', 1)
        apko_head, apko_tail = rest.split('      - name: Install the pinned Trivy\n', 1)
        mutant = (head + '      - name: Build the upstream runtime package when selected\n' + apko_head
                  + '      - name: Build the reviewed CA anchors package (amd64 + arm64)\n' + package
                  + '      - name: Install the pinned Trivy\n' + apko_tail)
        self.assertTrue(t3_failures(mutant))

    def test_continue_on_error_is_caught(self):
        text = workflow(BUILD)
        mutant = text.replace('    timeout-minutes: 30\n    permissions:\n      contents: read\n    outputs:',
                              '    timeout-minutes: 30\n    continue-on-error: true\n    permissions:\n      contents: read\n    outputs:', 1)
        self.assertNotEqual(mutant, text)
        self.assertTrue(t3_failures(mutant))

    def test_publish_without_needs_is_caught(self):
        text = workflow(BUILD)
        self.assertTrue(t3_failures(text.replace('    needs: build-scan\n', '', 1)))

    def test_a_token_in_the_build_job_is_caught(self):
        text = workflow(BUILD)
        mutant = text.replace('    timeout-minutes: 30\n    permissions:\n      contents: read\n    outputs:',
                              '    timeout-minutes: 30\n    permissions:\n      contents: read\n      id-token: write\n    outputs:', 1)
        self.assertNotEqual(mutant, text)
        self.assertTrue(t3_failures(mutant))

    def test_publish_without_its_token_is_caught(self):
        text = workflow(BUILD)
        self.assertTrue(t3_failures(text.replace('      id-token: write\n', '', 1)))


class PartialPublicationTests(unittest.TestCase):  # T-5 and T-6
    def setUp(self):
        self.build, self.register, self.sign = workflow(BUILD), workflow(REGISTER), workflow(SIGN)
        self.runner = module_constants('cycle_runner.py')

    def test_the_offline_rules_of_the_partial_publication_hold(self):
        self.assertEqual(t5_failures(self.build, self.register, self.runner), [])

    def test_an_artifact_without_the_attempt_is_caught(self):
        mutant = self.build.replace('name: publish-evidence-${{ github.run_attempt }}', 'name: publish-evidence-${{ github.run_id }}', 1)
        self.assertNotEqual(mutant, self.build)
        self.assertTrue(t5_failures(mutant, self.register, self.runner))

    def test_a_register_that_does_not_need_success_is_caught(self):
        mutant = self.register.replace('[ "$conclusion" = success ]', '[ -n "$conclusion" ]', 1)
        self.assertNotEqual(mutant, self.register)
        self.assertTrue(t5_failures(self.build, mutant, self.runner))

    def test_a_publish_that_writes_one_shared_evidence_file_is_caught(self):
        mutant = self.build.replace('"reports/publish/${member}.json"', '"reports/publish/all.json"', 1)
        self.assertNotEqual(mutant, self.build)
        self.assertTrue(t5_failures(mutant, self.register, self.runner))

    def test_a_runner_that_reconciles_the_publication_by_rerun_is_caught(self):
        for stage in ('build', 'sign', 'publish'):
            runner = dict(self.runner, RECONCILE_BY_RERUN=self.runner['RECONCILE_BY_RERUN'] + (stage,))
            self.assertTrue(t5_failures(self.build, self.register, runner), stage)

    def test_a_promotion_that_can_be_dispatched_again_is_caught(self):
        self.assertTrue(t5_failures(self.build, self.register, dict(self.runner, NEVER_REDISPATCHED=())))

    def test_the_present_state_of_the_signature_repetition_is_the_one_of_C1(self):
        self.assertEqual(t6_failures(self.sign, self.runner), [])

    def test_a_read_of_an_existing_signature_before_signing_changes_the_state(self):
        mutant = self.sign.replace('      - name: Sign and attest each image by digest\n',
                                   '      - name: Already signed\n        run: cosign verify "$REF"\n'
                                   '      - name: Sign and attest each image by digest\n', 1)
        self.assertNotEqual(mutant, self.sign)
        self.assertTrue(t6_failures(mutant, self.runner))

    def test_the_signature_reconciled_by_rerun_changes_the_state(self):
        runner = dict(self.runner, RECONCILE_BY_RERUN=self.runner['RECONCILE_BY_RERUN'] + ('sign',))
        self.assertTrue(t6_failures(self.sign, runner))

    def test_the_offline_create_once_proof_the_contract_cites_exists(self):
        path = ROOT / 'tests' / 'unit' / 'adapters' / 'test_s3_releases_create_once_matrix.py'
        text = path.read_text(encoding='utf-8')
        self.assertIn('ALREADY_PRESENT', text)
        self.assertIn('RecordConflict', text)


class IdentityStepTests(unittest.TestCase):       # T-8
    def test_the_publish_and_the_sign_jobs_use_the_role_variable_once(self):
        self.assertEqual(t8_failures(workflow(BUILD), 'publish'), [])
        self.assertEqual(t8_failures(workflow(SIGN), 'sign'), [])

    def test_another_variable_is_caught(self):
        text = workflow(SIGN)
        mutant = text.replace('vars.FACTORY_V2_DEV_OPERATOR_ROLE_ARN', 'vars.FACTORY_V2_OTHER_ROLE_ARN', 1)
        self.assertNotEqual(mutant, text)
        self.assertTrue(t8_failures(mutant, 'sign'))

    def test_a_literal_role_is_caught(self):
        text = workflow(BUILD)
        mutant = text.replace(ROLE, 'arn:aws:iam::123456789012:role/x', 1)
        self.assertNotEqual(mutant, text)
        self.assertTrue(t8_failures(mutant, 'publish'))

    def test_a_second_oidc_step_is_caught(self):
        text = workflow(SIGN)
        start = text.index('      - name: Configure AWS credentials by OIDC (external operator role)\n')
        end = text.index('      - name: Confirm the assumed identity and the registry account\n')
        self.assertTrue(t8_failures(text[:end] + text[start:end] + text[end:], 'sign'))

    def test_an_oidc_step_in_the_build_job_is_caught(self):
        text = workflow(BUILD)
        start = text.index('      - name: Configure AWS credentials by OIDC (external operator role)\n')
        end = text.index('      - name: Confirm the assumed identity and the registry account\n')
        block = text[start:end]
        anchor = '      - name: Install the pinned apko\n'
        self.assertTrue(t8_failures(text.replace(anchor, block + anchor, 1), 'publish'))

    def test_a_missing_token_permission_is_caught(self):
        text = workflow(SIGN)
        self.assertTrue(t8_failures(text.replace('      id-token: write', '      checks: read', 1), 'sign'))


class ContractTests(unittest.TestCase):           # C-1
    def test_the_anchors_exist_in_the_code(self):
        self.assertEqual(anchor_failures(contract()), [])

    def test_the_cited_paths_and_lines_exist(self):
        self.assertEqual(path_failures(contract()), [])

    def test_the_states_and_the_bundles_are_the_ones_of_the_script(self):
        self.assertEqual(state_failures(contract()), [])

    def test_the_owner_decisions_are_pending_and_have_options(self):
        self.assertEqual(decision_failures(contract()), [])

    def test_the_contract_repeats_no_count_and_no_private_value(self):
        self.assertEqual(hygiene_failures(contract()), [])

    def test_a_changed_literal_is_caught(self):
        text = contract().replace('`COSIGN_VERSION: v3.1.3`', '`COSIGN_VERSION: v9.9.9`', 1)
        self.assertTrue(anchor_failures(text))

    def test_a_missing_anchor_file_is_caught(self):
        text = contract().replace('| `pipeline/scripts/publish_ecr.py` | `imageTag is NEVER sent` |',
                                  '| `pipeline/scripts/publish_gone.py` | `imageTag is NEVER sent` |', 1)
        self.assertTrue(anchor_failures(text))

    def test_a_cited_path_that_does_not_exist_is_caught(self):
        self.assertTrue(path_failures(contract() + '\n`pipeline/scripts/does_not_exist.py`\n'))

    def test_a_cited_line_beyond_the_file_is_caught(self):
        self.assertTrue(path_failures(contract() + '\n`pipeline/scripts/sign_selection.py:99999`\n'))

    def test_a_state_the_script_does_not_have_is_caught(self):
        self.assertTrue(state_failures(contract().replace('`NOT_PROCESSED`', '`NOT_PROCESSED_X`')))

    def test_a_bundle_count_that_differs_is_caught(self):
        self.assertTrue(state_failures(contract().replace('**cinco bundles**', '**seis bundles**', 1)))

    def test_a_decision_taken_by_the_contract_is_caught(self):
        text = contract().replace('**D-C. Repetição da assinatura sobre o mesmo digest. PENDENTE (Owner).**',
                                  '**D-C. Repetição da assinatura sobre o mesmo digest. DECIDIDA.**', 1)
        self.assertTrue(decision_failures(text))

    def test_a_decision_with_one_option_is_caught(self):
        self.assertTrue(decision_failures(contract().replace('- E3: ', '- X3: ').replace('- E2: ', '- X2: ')))

    def test_a_repeated_count_is_caught(self):
        self.assertTrue(hygiene_failures(contract() + '\nO catálogo tem 24 artefatos.\n'))

    def test_a_private_value_is_caught(self):
        self.assertTrue(hygiene_failures(contract() + '\nrole arn:aws:iam::123456789012:role/x\n'))

    def test_a_missing_section_is_caught(self):
        self.assertTrue(hygiene_failures(contract().replace('## 12. Registro', '## 12b. Registro', 1)))


if __name__ == '__main__':
    unittest.main()
