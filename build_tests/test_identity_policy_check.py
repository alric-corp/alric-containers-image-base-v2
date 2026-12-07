"""Offline tests of pipeline/scripts/identity_policy_check.py (#234), outside the CI discovery.

The tests run the verifier on the real matrix and on directed mutants of the matrix and of the
workflow texts. Every mutant must be reported with the expected rule id; the clean base must
report nothing. No AWS, no network.

Run from the repository root:
    <python> -m unittest discover -s build_tests -t build_tests -p 'test_identity_policy_check.py' -v
"""
import contextlib
import copy
import hashlib
import io
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
_SCRIPT = ROOT / 'pipeline' / 'scripts' / 'identity_policy_check.py'


def _load():
    spec = importlib.util.spec_from_file_location('identity_policy_check', _SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ipc = _load()
MATRIX = json.loads((ROOT / ipc.MATRIX).read_text(encoding='utf-8'))
WORKFLOWS = {item.name: item.read_text(encoding='utf-8') for item in (ROOT / ipc.WORKFLOWS).glob('*.yml')}

DISPATCH = 'name: x\non:\n  workflow_dispatch:\npermissions:\n  contents: read\njobs: {}\n'


def run(argv):
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        return ipc.main(argv)


def mutant():
    return copy.deepcopy(MATRIX)


def ids(findings):
    return {item.split(' ', 1)[0] for item in findings}


def function(matrix, name):
    return next(item for item in matrix['functions'] if item['id'] == name)


def klass(matrix, name):
    return next(item for item in matrix['role']['classes'] if item['id'] == name)


class CleanBase(unittest.TestCase):
    def test_real_matrix_and_workflows_have_no_violation(self):
        self.assertEqual(ipc.verify(MATRIX, MATRIX, WORKFLOWS), [])

    def test_matrix_has_one_role_and_every_requested_function(self):
        wanted = {'detection', 'planning', 'pr_creation', 'independent_verification', 'auto_merge',
                  'build_publish', 'sign', 'approve_dev', 'promote_dev', 'approve_hom', 'promote_hom', 'recover_hom',
                  'independent_read', 'retry_remediate', 'terraform_plan', 'terraform_apply',
                  's3_records_preflight_read'}
        self.assertEqual(MATRIX['role']['count'], 1)
        self.assertTrue(wanted <= {item['id'] for item in MATRIX['functions']})

    def test_excess_is_reported_for_functions_with_needs_only(self):
        extra = ipc.excess(MATRIX)
        self.assertIn('detection', extra)
        self.assertNotIn('planning', extra)
        self.assertIn('ecr:PutImage@P-4a', extra['detection'])  # R-ISOL: read function, write granted

    def test_cli_exits_zero_on_the_clean_tree(self):
        self.assertEqual(run(['--repo-root', str(ROOT)]), 0)

    def test_cli_exits_two_when_the_base_ref_is_unreadable(self):
        self.assertEqual(run(['--repo-root', str(ROOT), '--base-ref', 'no-such-ref-xyz']), 2)

    def test_the_matrix_is_outside_the_policies_folder(self):
        # policies/ is the closed set of the CL-08: promote-dev and inspect-dev compare the whole folder with
        # provenance.policies, so the matrix there stopped every real promotion (#246; reported on #124).
        self.assertEqual(ipc.MATRIX, 'pipeline/identity/matriz-identidades-autonomia.json')
        self.assertTrue((ROOT / ipc.MATRIX).is_file())
        self.assertFalse((ROOT / 'policies' / 'identity').exists())

    def test_cli_exits_two_when_the_base_keeps_the_matrix_only_at_the_old_path(self):
        # Fail closed: the rules of the base are read at the one path of the matrix, never at a second one.
        text = (ROOT / ipc.MATRIX).read_text(encoding='utf-8')
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            git = ['git', '-C', scratch, '-c', 'user.name=t', '-c', 'user.email=t@example.invalid',
                   '-c', 'commit.gpgsign=false']
            old = root / 'policies' / 'identity' / 'matriz-identidades-autonomia.json'
            old.parent.mkdir(parents=True)
            old.write_text(text, encoding='utf-8')
            subprocess.run(['git', 'init', '-q', scratch], check=True, capture_output=True)
            subprocess.run(git + ['add', '.'], check=True, capture_output=True)
            subprocess.run(git + ['commit', '-q', '-m', 'base'], check=True, capture_output=True)
            new = root / ipc.MATRIX
            new.parent.mkdir(parents=True)
            new.write_text(text, encoding='utf-8')
            workflows = root / ipc.WORKFLOWS
            workflows.mkdir(parents=True)
            for name, body in WORKFLOWS.items():
                (workflows / name).write_text(body, encoding='utf-8')
            self.assertEqual(run(['--repo-root', scratch]), 0)
            self.assertEqual(run(['--repo-root', scratch, '--base-ref', 'HEAD']), 2)
            subprocess.run(git + ['add', '.'], check=True, capture_output=True)
            subprocess.run(git + ['commit', '-q', '-m', 'moved'], check=True, capture_output=True)
            self.assertEqual(run(['--repo-root', scratch, '--base-ref', 'HEAD']), 0)

    def test_scan_workflow_reads_triggers_token_and_role(self):
        text = ('on:\n  pull_request:\n    branches: [x]\n  push:\njobs:\n  a:\n    permissions:\n'
                '      id-token: write\n    steps:\n      - with:\n          role-to-assume: ${{ vars.X }}\n')
        got = ipc.scan_workflow(text)
        self.assertEqual(got['triggers'], ['pull_request', 'push'])
        self.assertTrue(got['id_token'])
        self.assertTrue(got['assumes_role'])

    def test_scan_workflow_ignores_comments_and_inline_on(self):
        got = ipc.scan_workflow('on: [workflow_dispatch]\n  # id-token: write\n  # role-to-assume: x\n')
        self.assertEqual(got, {'triggers': ['workflow_dispatch'], 'id_token': False,
                               'assumes_role': False, 'environment': False, 'reuses_workflow': False})


class RoleMutants(unittest.TestCase):
    def test_wildcard_action(self):
        matrix = mutant()
        klass(matrix, 'P-1')['actions'].append('s3:*')
        self.assertIn('V-1', ids(ipc.verify(matrix, MATRIX)))

    def test_single_character_wildcard_action(self):
        """Claude C (#435, outside the delta): IAM reads ``?`` as a wildcard too, so ``ecr:BatchDeleteImag?`` is not an exact action."""
        for role in ('role', 'role_hom'):
            for action in ('ecr:BatchDeleteImag?', 's3:Get?bject', 'ecr:?'):
                with self.subTest(role=role, action=action):
                    matrix = mutant()
                    matrix[role]['classes'][0]['actions'].append(action)
                    found = ipc.verify(matrix, MATRIX)
                    self.assertTrue([item for item in found if item.startswith('V-1') and 'wildcard' in item and action in item], found)

    def test_forbidden_service(self):
        matrix = mutant()
        klass(matrix, 'P-1')['actions'].append('iam:PassRole')
        self.assertIn('V-1', ids(ipc.verify(matrix, MATRIX)))

    def test_forbidden_action_sts_assume_role(self):
        matrix = mutant()
        klass(matrix, 'P-1')['actions'].append('sts:AssumeRole')
        self.assertIn('V-1', ids(ipc.verify(matrix, MATRIX)))

    def test_delete_in_production_class(self):
        matrix = mutant()
        klass(matrix, 'P-3')['actions'].append('s3:DeleteObject')
        self.assertIn('V-1', ids(ipc.verify(matrix, MATRIX)))

    def test_delete_is_allowed_only_in_test_classes(self):
        self.assertIn('s3:DeleteObject', klass(MATRIX, 'TS-2')['actions'])
        self.assertEqual(ipc.check_role(MATRIX, MATRIX['rules']), [])

    def test_second_role(self):
        matrix = mutant()
        matrix['role']['count'] = 2
        self.assertIn('V-1', ids(ipc.verify(matrix, MATRIX)))

    def test_hom_class_in_the_dev_role(self):
        matrix = mutant()
        klass(matrix, 'P-4a')['env'] = 'HOM'
        self.assertIn('V-8', ids(ipc.verify(matrix, MATRIX)))


class FunctionMutants(unittest.TestCase):
    def test_write_action_in_a_read_only_function(self):
        matrix = mutant()
        function(matrix, 'detection')['needs']['P-4a'].append('ecr:PutImage')
        found = ipc.verify(matrix, MATRIX, WORKFLOWS)
        self.assertIn('V-2', ids(found))
        self.assertIn('V-4', ids(found))

    def test_write_in_the_s3_records_read_line(self):
        matrix = mutant()
        function(matrix, 's3_records_preflight_read')['needs']['P-3'] = ['s3:PutObject']
        found = ids(ipc.verify(matrix, MATRIX))
        self.assertTrue({'V-2', 'V-9'} <= found)

    def test_write_action_in_a_read_class_of_the_s3_records_read_line(self):
        matrix = mutant()
        function(matrix, 's3_records_preflight_read')['needs']['P-2'] = ['s3:PutObject']
        self.assertTrue(any(item.startswith('V-9') and 'requires write' in item for item in ipc.verify(matrix, MATRIX)))

    def test_s3_records_read_line_not_read_only_or_not_consumed_by_237(self):
        for field, value in (('read_only', False), ('consumed_by', '#1')):
            matrix = mutant()
            function(matrix, 's3_records_preflight_read')[field] = value
            self.assertTrue(any(item.startswith('V-9') and 'consumed by #237' in item
                                for item in ipc.verify(matrix, MATRIX)), field)

    def test_s3_records_read_line_removed(self):
        matrix = mutant()
        matrix['functions'] = [item for item in matrix['functions'] if item['id'] != 's3_records_preflight_read']
        self.assertIn('V-9', ids(ipc.verify(matrix, MATRIX)))

    def test_function_aggregates_the_write_of_another(self):
        matrix = mutant()
        function(matrix, 'approve_dev')['needs']['P-4b'] = ['ecr:UploadLayerPart']
        self.assertIn('V-4', ids(ipc.verify(matrix, MATRIX)))

    def test_need_not_granted_by_the_role(self):
        matrix = mutant()
        function(matrix, 'detection')['needs']['P-1'].append('s3:DeleteBucket')
        self.assertIn('V-3', ids(ipc.verify(matrix, MATRIX)))

    def test_unknown_class(self):
        matrix = mutant()
        function(matrix, 'detection')['needs']['P-9'] = ['s3:GetObject']
        self.assertIn('V-3', ids(ipc.verify(matrix, MATRIX)))

    def test_new_write_without_owner(self):
        matrix = mutant()
        klass(matrix, 'P-3')['actions'].append('s3:PutObjectAcl')
        function(matrix, 'approve_dev')['needs']['P-3'].append('s3:PutObjectAcl')
        self.assertIn('V-4', ids(ipc.verify(matrix, MATRIX)))

    def test_hom_function_with_needs(self):
        matrix = pending_hom_matrix()
        function(matrix, 'promote_hom')['needs'] = {'P-4a': ['ecr:PutImage']}
        self.assertIn('V-8', ids(ipc.verify(matrix, MATRIX)))

    def test_hom_function_not_marked_pending(self):
        matrix = pending_hom_matrix()
        function(matrix, 'approve_hom')['status'] = 'DEV completo'
        self.assertIn('V-8', ids(ipc.verify(matrix, MATRIX)))


class WorkflowMutants(unittest.TestCase):
    def test_workflow_with_two_functions(self):
        matrix = mutant()
        matrix['workflows'].append({'file': 'sign-dev.yml', 'function': 'build_publish',
                                    'triggers': ['workflow_dispatch'], 'id_token': True, 'assumes_role': True})
        self.assertIn('V-5', ids(ipc.verify(matrix, MATRIX)))

    def test_workflow_unknown_function(self):
        matrix = mutant()
        matrix['workflows'][0]['function'] = 'nope'
        self.assertIn('V-5', ids(ipc.verify(matrix, MATRIX)))

    def test_workflow_on_disk_not_in_the_matrix(self):
        texts = dict(WORKFLOWS, **{'extra.yml': DISPATCH})
        self.assertIn('V-5', ids(ipc.verify(MATRIX, MATRIX, texts)))

    def test_workflow_in_the_matrix_not_on_disk(self):
        texts = {key: value for key, value in WORKFLOWS.items() if key != 'sign-dev.yml'}
        self.assertIn('V-5', ids(ipc.verify(MATRIX, MATRIX, texts)))

    def test_disk_assumes_role_but_matrix_says_no(self):
        texts = dict(WORKFLOWS)
        texts['cycle-facts.yml'] = DISPATCH + '      id-token: write\n'
        self.assertIn('V-5', ids(ipc.verify(MATRIX, MATRIX, texts)))

    def test_matrix_declares_untrusted_trigger_with_privilege(self):
        matrix = mutant()
        entry = next(item for item in matrix['workflows'] if item['file'] == 'sign-dev.yml')
        entry['triggers'] = ['pull_request']
        self.assertIn('V-6', ids(ipc.verify(matrix, MATRIX)))

    def test_same_workflow_mapped_twice_to_one_function(self):
        matrix = mutant()
        matrix['workflows'].append(dict(matrix['workflows'][0]))
        self.assertIn('V-5', ids(ipc.verify(matrix, MATRIX)))

    def test_merge_runs_untrusted_code_with_the_role(self):
        texts = dict(WORKFLOWS)
        texts['ci.yml'] = ('on:\n  pull_request:\n    branches: [develop]\njobs:\n  t:\n    permissions:\n'
                           '      id-token: write\n    steps:\n      - with:\n          role-to-assume: ${{ vars.A_OPERATOR_ROLE_ARN }}\n')
        found = ipc.verify(MATRIX, MATRIX, texts)
        self.assertTrue(any(item.startswith('V-6') and 'ci.yml' in item and 'untrusted trigger' in item
                            for item in found))

    def test_push_trigger_with_the_role(self):
        texts = dict(WORKFLOWS)
        texts['promote-dev.yml'] = texts['promote-dev.yml'].replace('  workflow_dispatch:', '  push:\n  workflow_dispatch:', 1)
        self.assertIn('V-6', ids(ipc.verify(MATRIX, MATRIX, texts)))

    def test_pull_request_target_anywhere(self):
        texts = dict(WORKFLOWS)
        texts['cycle-facts.yml'] = 'on:\n  pull_request_target:\njobs: {}\n'
        self.assertIn('V-6', ids(ipc.verify(MATRIX, MATRIX, texts)))

    def test_privileged_workflow_with_another_trigger(self):
        texts = dict(WORKFLOWS)
        texts['sign-dev.yml'] = texts['sign-dev.yml'].replace('  workflow_dispatch:', '  schedule:\n  workflow_dispatch:', 1)
        self.assertIn('V-6', ids(ipc.verify(MATRIX, MATRIX, texts)))

    def test_environment_changes_the_subject(self):
        texts = dict(WORKFLOWS)
        texts['sign-dev.yml'] += '\n    environment: x\n'
        self.assertIn('V-5', ids(ipc.verify(MATRIX, MATRIX, texts)))

    def _env_findings(self, text, matrix=None, name='cycle-facts.yml'):
        texts = dict(WORKFLOWS)
        texts[name] = text
        found = ipc.verify(matrix or MATRIX, matrix or MATRIX, texts)
        return [item for item in found if f'V-5 {name}: declares an environment' in item]

    def test_environment_in_a_workflow_without_oidc_is_allowed(self):
        text = 'name: x\non:\n  workflow_dispatch:\npermissions:\n  contents: read\njobs:\n  m:\n    environment: e\n'
        self.assertEqual([], self._env_findings(text))

    def test_environment_with_id_token_at_workflow_level(self):
        text = ('on:\n  workflow_dispatch:\npermissions:\n  id-token: write\njobs:\n  m:\n    environment: e\n')
        self.assertTrue(self._env_findings(text))

    def test_environment_with_id_token_at_job_level(self):
        text = ('on:\n  workflow_dispatch:\njobs:\n  m:\n    permissions:\n      id-token: write\n'
                '    environment: e\n')
        self.assertTrue(self._env_findings(text))

    def test_environment_with_write_all(self):
        text = 'on:\n  workflow_dispatch:\npermissions: write-all\njobs:\n  m:\n    environment: e\n'
        self.assertTrue(self._env_findings(text))

    def test_environment_with_a_reusable_workflow(self):
        text = ('on:\n  workflow_dispatch:\npermissions:\n  contents: read\njobs:\n  m:\n'
                '    uses: ./.github/workflows/other.yml\n    environment: e\n')
        self.assertTrue(self._env_findings(text))

    def test_environment_with_role_assumption(self):
        text = ('on:\n  workflow_dispatch:\npermissions:\n  contents: read\njobs:\n  m:\n    environment: e\n'
                '    steps:\n      - run: echo $AWS_ROLE_ARN\n')
        self.assertTrue(self._env_findings(text))

    def test_environment_with_matrix_saying_oidc(self):
        for key in ('id_token', 'assumes_role'):
            matrix = mutant()
            next(item for item in matrix['workflows'] if item['file'] == 'cycle-facts.yml')[key] = True
            text = 'on:\n  workflow_dispatch:\npermissions:\n  contents: read\njobs:\n  m:\n    environment: e\n'
            self.assertTrue(self._env_findings(text, matrix), key)

    HEAD = 'on:\n  workflow_dispatch:\n'

    def _with_block(self, block, level):
        if level == 'workflow':
            return self.HEAD + block + 'jobs:\n  m:\n    environment: e\n'
        indented = ''.join('    ' + line + '\n' for line in block.splitlines())
        return self.HEAD + 'jobs:\n  m:\n' + indented + '    environment: e\n'

    def test_hidden_id_token_forms_in_the_second_position_are_capable(self):
        forms = {
            'escaped key': 'permissions:\n  contents: read\n  "id-\\x74oken": write\n',
            'quoted key': 'permissions:\n  contents: read\n  "id-token": write\n',
            'complex key': 'permissions:\n  contents: read\n  ? id-token\n  : write\n',
            'flow value in the block': 'permissions:\n  contents: read\n  id-token: {x: write}\n',
        }
        for level in ('workflow', 'job'):
            for label, block in forms.items():
                with self.subTest(level=level, form=label):
                    self.assertTrue(self._env_findings(self._with_block(block, level)))

    def test_plain_read_or_none_permissions_are_not_capable(self):
        for level in ('workflow', 'job'):
            block = 'permissions:\n  contents: read\n  actions: none\n  checks: read\n'
            with self.subTest(level=level):
                self.assertEqual([], self._env_findings(self._with_block(block, level)))

    def test_write_of_a_known_key_other_than_id_token_is_not_capable(self):
        for key in ('actions', 'contents', 'pull-requests'):
            for level in ('workflow', 'job'):
                with self.subTest(key=key, level=level):
                    self.assertEqual([], self._env_findings(self._with_block(f'permissions:\n  {key}: write\n', level)))

    def test_id_token_write_an_unknown_key_or_value_is_capable(self):
        for block in ('  id-token: write\n', '  idtoken: read\n', '  contents: admin\n', '  id-token: maybe\n'):
            for level in ('workflow', 'job'):
                with self.subTest(block=block, level=level):
                    self.assertTrue(self._env_findings(self._with_block('permissions:\n' + block, level)))

    def test_a_dotted_path_to_a_local_reusable_workflow(self):
        for path in ('./.github/./workflows/o.yml', './.github//workflows/o.yml'):
            with self.subTest(path=path):
                text = (self.HEAD + 'permissions:\n  contents: read\njobs:\n  m:\n    uses: ' + path + '\n    environment: e\n')
                self.assertTrue(self._env_findings(text))

    def test_run_is_exempt_only_as_the_run_of_a_step(self):
        for label, text in {
            'job named run in flow form with an escaped id-token': 'jobs:\n  run: {runs-on: x, permissions: {"id-\\x74oken": write}, steps: []}\n',
            'job named run in block form': 'jobs:\n  run:\n    "permis\\x73ions":\n      contents: read\n',
            'env key run with a tag': 'env:\n  run: !!str x\n',
            'step run with a tag': 'jobs:\n  m:\n    steps:\n      - run: !!str x\n',
            'step run with an alias': 'jobs:\n  m:\n    steps:\n      - run: *x\n',
            'step run with a flow map': 'jobs:\n  m:\n    steps:\n      - run: {a: &b 1}\n',
            'run key of a mapping nested in a step': 'jobs:\n  m:\n    steps:\n      - name: n\n        with:\n          run: !!str x\n',
        }.items():
            with self.subTest(case=label):
                self.assertTrue(self._unsupported(self.HEAD + text))

    def test_a_backslash_in_double_quotes_does_not_end_the_string_before_a_hash(self):
        line = 'm: {runs-on: x, a: "q\\" # ", permissions: {"id-\\x74oken": write}}\n'
        job = self.HEAD + 'jobs:\n  ' + line + '  n:\n    environment: e\n'
        workflow = self.HEAD + line.replace('m: ', '', 1).replace('{runs-on: x, ', 'a: "q\\" # ", ', 1).replace(
            ', permissions: {"id-\\x74oken": write}}', '\nb: {"id-\\x74oken": write}')
        self.assertTrue(self._unsupported(job))
        self.assertTrue(self._unsupported(workflow))

    def test_marks_inside_quotes_are_not_forms(self):
        text = (self.HEAD + 'name: "Check: *all* &x !y"\nA: ["a, *b", \'c: &d\']\nB: don\'t *b\n'
                'jobs:\n  m:\n    steps:\n      - name: "x: *y"\n')
        self.assertEqual([], self._unsupported(text))

    def test_an_unterminated_quote_does_not_hide_the_rest_of_the_line(self):
        self.assertTrue(self._unsupported(self.HEAD + 'a: x "b: *c\n'))

    def test_an_apostrophe_and_a_hash_without_space_hide_nothing(self):
        self.assertTrue(self._unsupported(self.HEAD + "a: don't b: *c can't\n"))
        self.assertTrue(self._unsupported(self.HEAD + 'a: [x#y, *z]\n'))

    def test_comment_and_quote_rules_of_the_line_splitter(self):
        split = ipc._split_line
        self.assertEqual(('a: b ', 'a: b ', False), split('a: b # c'))
        self.assertEqual(('a: "b # c"', 'a: "QQQQQ"', False), split('a: "b # c"'))
        self.assertEqual(('a: \'it\'\'s # x\'', 'a: \'QQQQQQQQQ\'', False), split("a: 'it''s # x'"))
        self.assertEqual(("a: don't # x"[:9], "a: don't # x"[:9], False), split("a: don't # x"))
        self.assertEqual('a: "q\\\\"', split('a: "q\\\\" # c')[0].rstrip())
        self.assertEqual('a: "q\\" # "', split('a: "q\\" # "')[0])

    def test_indicator_forms_for_the_run_of_a_step_in_both_item_forms(self):
        for indicator in ('|', '>', '|-', '>-', '|+', '>+', '|2', '>2', '|2-', '>-2', '|+2'):
            for shape in ('      - run: {i}\n          *x &y !z\n', '      - name: n\n        run: {i}\n          *x &y !z\n'):
                with self.subTest(indicator=indicator, shape=shape[:24]):
                    text = self.HEAD + 'jobs:\n  m:\n    steps:\n' + shape.format(i=indicator)
                    self.assertEqual([], self._unsupported(text))

    def test_exact_positions_of_the_steps_block_and_its_items(self):
        bad = '"k\\x41": 1'
        cases = {
            'a deeper dash item under with': 'jobs:\n  m:\n    steps:\n      - name: n\n        with:\n          - run: ' + bad + '\n',
            'a sibling key ends the steps block': 'jobs:\n  m:\n    steps:\n      - name: n\n    env:\n      x:\n        run: ' + bad + '\n',
            'a key at the indent of the step dash ends the scalar': ('jobs:\n  m:\n    steps:\n      - run: |\n          x\n      - name: ' + bad + '\n'),
            'a key at the indent of the step key ends the scalar': ('jobs:\n  m:\n    steps:\n      - name: n\n        run: |\n          x\n        ' + bad + '\n'),
            'steps with an inline flow value is not a steps block': 'jobs:\n  m:\n    steps: [a]\n      - run: ' + bad + '\n',
            'a key that only ends in steps': 'jobs:\n  m:\n    other_steps:\n      - run: ' + bad + '\n',
        }
        for label, text in cases.items():
            with self.subTest(case=label):
                self.assertTrue(self._unsupported(self.HEAD + text))

    def test_marks_after_a_flow_key_marker_or_glued_to_a_colon(self):
        for text in ('env: {? &p permissions : read, ? &t id-token : read}\n', 'm: {runs-on: x, ? *p : {? *t : write}}\n',
                     'a: !!str x\n', 'a:!!str x\n', 'a: {b:*c}\n', 'a: [? !t x]\n'):
            with self.subTest(text=text):
                self.assertTrue(self._unsupported(self.HEAD + text))

    def test_an_open_quote_in_the_shell_of_a_step_is_not_a_form(self):
        text = self.HEAD + 'jobs:\n  m:\n    steps:\n      - run: echo "hi\n      - name: n\n        run: echo "a\n'
        self.assertEqual([], self._unsupported(text))

    def test_a_quote_that_does_not_close_on_its_line_is_refused(self):
        for text in ('jobs:\n  m: {runs-on: x, a: "one\n    two", permissions: {"id-\\x74oken": write}}\n',
                     "jobs:\n  m: {a: 'one\n    two # x'}\n", 'a: "x\n'):
            with self.subTest(text=text):
                self.assertTrue(self._unsupported(self.HEAD + text))
        self.assertEqual([], self._unsupported(self.HEAD + "a: don't\nb: \"x\"\n"))

    def test_marks_inside_quotes_of_every_kind_and_a_quote_right_after_a_colon(self):
        for text in ('A: "!x"\n', "A: '&x'\n", 'A: "*x"\n', 'A: {"a":"!b"}\n'):
            with self.subTest(text=text):
                self.assertEqual([], self._unsupported(self.HEAD + text))
        self.assertTrue(self._unsupported(self.HEAD + 'a: {"k":"b # ", "id-\\x74oken": write}\n'))

    def test_quoted_steps_and_block_scalar_indicators(self):
        for key in ("steps", '"steps"', "'steps'"):
            for indicator in ('|', '|-', '|+', '>', '>2', '|2-'):
                with self.subTest(key=key, indicator=indicator):
                    text = (self.HEAD + 'jobs:\n  m:\n    ' + key + ':\n      - run: ' + indicator
                            + '\n          echo *x &y !z \\\\x\n')
                    self.assertEqual([], self._unsupported(text))

    def test_a_run_key_at_the_wrong_place_is_read_like_any_other(self):
        nested = 'jobs:\n  m:\n    steps:\n      - name: n\n        with:\n          run: "k\\x41": 1\n'
        after = 'jobs:\n  m:\n    steps:\n      - name: n\n  z:\n    q:\n      w:\n        run: "k\\x41": 1\n'
        before = 'jobs:\n  m:\n    run: "k\\x41": 1\n'
        for label, text in {'nested in a step': nested, 'after the steps block': after, 'no steps block': before}.items():
            with self.subTest(case=label):
                self.assertTrue(self._unsupported(self.HEAD + text))

    def test_the_run_of_a_step_in_the_two_item_forms_is_exempt(self):
        text = (self.HEAD + 'jobs:\n  m:\n    steps:\n      - name: n\n        run: echo *x &y !z\n'
                '      - run: |\n          echo *x &y !z \\x\n        name: n\n')
        self.assertEqual([], self._unsupported(text))

    def test_an_unknown_key_in_a_job_block_after_a_clean_workflow_block(self):
        for block in ('      contents: read\n      idtoken: read\n', '      contents: read\n      id-token: {x: y}\n'):
            with self.subTest(block=block):
                text = (self.HEAD + 'permissions:\n  contents: read\njobs:\n  m:\n    permissions:\n' + block
                        + '    environment: e\n')
                self.assertTrue(self._env_findings(text))

    def test_a_dotted_path_with_the_value_on_the_next_line(self):
        text = (self.HEAD + 'permissions:\n  contents: read\njobs:\n  m:\n    uses:\n      ./.github/./workflows/o.yml\n    environment: e\n')
        self.assertTrue(self._env_findings(text))

    def test_unsupported_forms_outside_run_scripts_are_refused_inside_them_are_not(self):
        inside = self.HEAD + 'jobs:\n  m:\n    steps:\n      - run: echo *x &y !z \\x\n      -   run: echo *x &y\n        name: n\n      - run: |\n          echo *x &y !z \\x\n'
        self.assertEqual([], self._unsupported(inside))
        outside = self.HEAD + 'jobs:\n  m:\n    steps:\n      - uses: a/b@' + 'a' * 40 + '\n        with:\n          script: |\n            x\n        env: *e\n'
        self.assertTrue(self._unsupported(outside))

    def test_an_escaped_job_header_after_an_innocent_workflow_block(self):
        text = (self.HEAD + 'permissions:\n  contents: read\njobs:\n  m:\n    "permis\\x73ions":\n      "id-\\x74oken": write\n'
                '    environment: e\n')
        self.assertTrue(self._unsupported(text))
        self.assertTrue(self._env_findings(text) or self._unsupported(text))

    def test_an_empty_permissions_block_is_capable(self):
        text = self.HEAD + 'permissions:\njobs:\n  m:\n    environment: e\n'
        self.assertTrue(self._env_findings(text))

    def test_permissions_forms_that_already_work(self):
        forms = ('permissions: write-all\n', 'permissions: {id-token: write}\n', 'permissions :\n  id-token: write\n',
                 'permissions: *anchor\n', 'permissions:\n  id-token:\n    write\n')
        for block in forms:
            with self.subTest(block=block):
                self.assertTrue(self._env_findings(self._with_block(block, 'workflow')))

    def test_crlf_workflow_with_id_token(self):
        text = self._with_block('permissions:\n  id-token: write\n', 'workflow').replace('\n', '\r\n')
        self.assertTrue(self._env_findings(text))

    def test_reusable_workflow_with_the_value_on_the_next_line(self):
        text = self.HEAD + 'permissions:\n  contents: read\njobs:\n  m:\n    uses:\n      ./.github/workflows/o.yml\n    environment: e\n'
        self.assertTrue(self._env_findings(text))

    def test_external_reusable_workflow_pinned_by_sha(self):
        text = (self.HEAD + 'permissions:\n  contents: read\njobs:\n  m:\n'
                '    uses: org/repo/.github/workflows/o.yml@' + 'a' * 40 + '\n    environment: e\n')
        self.assertTrue(self._env_findings(text))

    def _unsupported(self, text, name='cycle-facts.yml'):
        texts = dict(WORKFLOWS)
        texts[name] = text
        return [item for item in ipc.verify(MATRIX, MATRIX, texts) if f'V-6 {name}: unsupported YAML form' in item]

    def test_every_unsupported_yaml_form_is_refused_in_the_workflow_and_in_the_job(self):
        forms = {
            'tag': '!!str permissions:\n  id-token: write\n',
            'anchor': '&p permissions:\n  "id-token": write\n',
            'alias': 'permissions: *p\n',
            'complex key': '? permissions\n: {id-token: write}\n',
            'escaped key': '"permis\\x73ions":\n  "id-\\x74oken": write\n',
            'escaped unicode key': '"permis\\u0073ions":\n  contents: read\n',
            'single tag in a value': 'permissions:\n  contents: !!str read\n',
        }
        for label, block in forms.items():
            for level in ('workflow', 'job'):
                with self.subTest(form=label, level=level):
                    text = self._with_block(block, level)
                    self.assertTrue(self._unsupported(text))
                    self.assertTrue(self._env_findings(text) or self._unsupported(text))

    def test_marks_in_comments_and_block_scalars_are_not_forms(self):
        text = (self.HEAD + 'permissions:\n  contents: read  # n: *alias, &anchor, !tag, \"\\\\x\": 1\njobs:\n  m:\n    steps:\n'
                '      - run: |\n          if ! grep -q "*" f; then echo "a" && b; fi\n          &x *y !z\n'
                '      - if: ${{ !cancelled() }}\n        run: echo ok\n')
        self.assertEqual([], self._unsupported(text))

    def test_a_comment_inside_a_permissions_block_does_not_hide_an_unreadable_line(self):
        text = self.HEAD + 'permissions:\n  contents: read\n  # note\n  "id-token": write\njobs:\n  m:\n    environment: e\n'
        self.assertTrue(self._env_findings(text))
        clean = self.HEAD + 'permissions:\n  contents: read\n  # note\njobs:\n  m:\n    environment: e\n'
        self.assertEqual([], self._env_findings(clean))

    def test_a_job_block_hidden_after_a_clean_workflow_block(self):
        text = (self.HEAD + 'permissions:\n  contents: read\njobs:\n  m:\n    permissions:\n      contents: read\n'
                '      "id-token": write\n    environment: e\n')
        self.assertTrue(self._env_findings(text))

    def test_the_real_workflows_have_no_unsupported_form(self):
        for name, text in WORKFLOWS.items():
            with self.subTest(workflow=name):
                self.assertEqual([], ipc.unsupported_forms(text))

    def test_environment_fails_closed_when_triggers_cannot_be_read(self):
        text = 'permissions:\n  contents: read\njobs:\n  m:\n    environment: e\n'
        self.assertTrue(self._env_findings(text))

    def test_write_all_permissions_with_role_variable_in_ci(self):
        texts = dict(WORKFLOWS)
        texts['ci.yml'] = ('on:\n  pull_request:\npermissions: write-all\njobs:\n  t:\n    env:\n'
                           '      AWS_ROLE_ARN: x\n      AWS_WEB_IDENTITY_TOKEN_FILE: y\n')
        found = ipc.verify(MATRIX, MATRIX, texts)
        self.assertTrue(any(item.startswith('V-6') and 'ci.yml' in item and 'untrusted' in item for item in found))

    def test_flow_map_permissions_with_role_variable_in_ci(self):
        texts = dict(WORKFLOWS)
        texts['ci.yml'] = ('on:\n  pull_request:\npermissions: { id-token: write }\njobs:\n  t:\n    env:\n'
                           '      AWS_ROLE_ARN: x\n')
        found = ipc.verify(MATRIX, MATRIX, texts)
        self.assertTrue(any(item.startswith('V-6') and 'ci.yml' in item and 'untrusted' in item for item in found))

    def test_write_all_alone_is_privileged(self):
        texts = dict(WORKFLOWS, **{'cycle-facts.yml': DISPATCH.replace('permissions:\n  contents: read',
                                                                       'permissions: write-all')})
        self.assertIn('V-5', ids(ipc.verify(MATRIX, MATRIX, texts)))

    def test_flow_map_permissions_alone_is_privileged(self):
        self.assertTrue(ipc.scan_workflow('permissions: { id-token: write }\n')['id_token'])

    def test_aws_role_arn_alone_marks_role_assumption(self):
        self.assertTrue(ipc.scan_workflow('env:\n  AWS_ROLE_ARN: x\n')['assumes_role'])

    def test_configure_aws_credentials_marks_role_assumption(self):
        self.assertTrue(ipc.scan_workflow('jobs:\n  a:\n    steps:\n      - uses: aws-actions/configure-aws-credentials@v4\n')['assumes_role'])

    def test_web_identity_token_file_marks_role_assumption(self):
        self.assertTrue(ipc.scan_workflow('env:\n  AWS_WEB_IDENTITY_TOKEN_FILE: x\n')['assumes_role'])

    def test_read_permissions_forms_are_not_privileged(self):
        for form in ('read-all', '{}'):
            self.assertFalse(ipc.scan_workflow(f'permissions: {form}\n')['id_token'])

    def test_ci_reuses_the_promote_workflow(self):
        texts = dict(WORKFLOWS)
        texts['ci.yml'] += '  reuse:\n    uses: ./.github/workflows/promote-dev.yml\n'
        found = ipc.verify(MATRIX, MATRIX, texts)
        self.assertTrue(any(item.startswith('V-5') and 'ci.yml' in item and 'reuses' in item for item in found))

    def test_id_token_equivalent_yaml_forms_are_privileged(self):
        forms = ('  id-token: "write"\n', "  id-token: 'write'\n", '  "id-token": write\n',
                 '  id-token : write\n', '  id-token:\n    write\n', '  id-token:  # c\n    "write"\n',
                 '  ID-TOKEN: write\n')
        for form in forms:
            with self.subTest(form=form):
                self.assertTrue(ipc.scan_workflow(f'permissions:\n{form}')['id_token'])

    def test_permissions_value_on_the_next_line_is_privileged(self):
        for form in ('  { id-token: write }\n', '  write-all\n', '  *perms\n'):
            with self.subTest(form=form):
                self.assertTrue(ipc.scan_workflow(f'permissions:\n{form}')['id_token'])
        self.assertTrue(ipc.scan_workflow('"permissions": write-all\n')['id_token'])
        self.assertTrue(ipc.scan_workflow('permissions:\njobs:\n  a:\n')['id_token'])
        self.assertTrue(ipc.scan_workflow("'permissions': { id-token: write }\n")['id_token'])

    def test_block_permissions_without_write_are_not_privileged(self):
        self.assertFalse(ipc.scan_workflow('permissions:\n  contents: read\n  id-token: none\n')['id_token'])
        self.assertFalse(ipc.scan_workflow('permissions:\n  contents: read\n')['id_token'])

    def test_role_assumption_forms_in_any_case(self):
        for line in ('      - uses: AWS-Actions/Configure-AWS-Credentials@v4\n',
                     '      - run: aws sts assume-role-with-web-identity --role-arn x\n',
                     '  aws_role_arn: x\n'):
            with self.subTest(line=line):
                self.assertTrue(ipc.scan_workflow(line)['assumes_role'])

    def test_reuse_with_quotes_or_another_repository(self):
        for line in ("    uses: './.github/workflows/x.yml'\n", '    uses: org/repo/.github/workflows/x.yml@main\n'):
            with self.subTest(line=line):
                self.assertTrue(ipc.scan_workflow(line)['reuses_workflow'])

    def test_triggers_as_list_or_quoted_key(self):
        self.assertEqual(ipc.scan_workflow('on:\n  - push\n  - workflow_dispatch\n')['triggers'],
                         ['push', 'workflow_dispatch'])
        self.assertEqual(ipc.scan_workflow('"on":\n  pull_request:\n')['triggers'], ['pull_request'])

    def test_yaml_extension_is_read_and_checked(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / 'a.yml').write_text('on: push\n', encoding='utf-8')
            (Path(directory) / 'evil.yaml').write_text('on: push\npermissions:\n  id-token: write\n', encoding='utf-8')
            texts = ipc._read_workflows(directory)
        self.assertEqual(sorted(texts), ['a.yml', 'evil.yaml'])
        found = ipc.verify(MATRIX, MATRIX, dict(WORKFLOWS, **{'evil.yaml': texts['evil.yaml']}))
        self.assertTrue(any('evil.yaml' in item and item.startswith('V-5') for item in found))
        self.assertTrue(any('evil.yaml' in item and item.startswith('V-6') for item in found))

    def test_quoted_id_token_in_ci_is_a_violation(self):
        texts = dict(WORKFLOWS)
        texts['ci.yml'] = 'on:\n  pull_request:\n  push:\npermissions:\n  id-token: "write"\n'
        found = ipc.verify(MATRIX, MATRIX, texts)
        self.assertTrue(any(item.startswith('V-6') and 'ci.yml' in item and 'untrusted' in item for item in found))

    def test_id_token_with_tag_anchor_or_expression_is_privileged(self):
        for value in ('!!str write', '&a write', '*a', '${{ x }}', '!!str "write"'):
            with self.subTest(value=value):
                self.assertTrue(ipc.scan_workflow(f'permissions:\n  id-token: {value}\n')['id_token'])
        self.assertTrue(ipc.scan_workflow('permissions: { id-token: !!str write, contents: read }\n')['id_token'])
        for value in ('read', '"none"', 'none  # c'):
            with self.subTest(value=value):
                self.assertFalse(ipc.scan_workflow(f'permissions:\n  id-token: {value}\n')['id_token'])

    def test_uppercase_yaml_extension_is_read(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / 'EVIL.YML').write_text('on: push\n', encoding='utf-8')
            (Path(directory) / 'notes.txt').write_text('x', encoding='utf-8')
            self.assertEqual(sorted(ipc._read_workflows(directory)), ['EVIL.YML'])

    def test_reuse_in_a_flow_map_is_seen(self):
        for line in ('    { uses: ./.github/workflows/x.yml }\n', '  a: {uses: "./.github/workflows/x.yml", with: {}}\n'):
            with self.subTest(line=line):
                self.assertTrue(ipc.scan_workflow(line)['reuses_workflow'])
        self.assertFalse(ipc.scan_workflow('      - uses: actions/checkout@v4\n')['reuses_workflow'])

    def test_triggers_with_four_space_indent_tab_and_unindented_list(self):
        self.assertEqual(ipc.scan_workflow('on:\n    pull_request_target:\n        branches: [x]\n    push:\n')['triggers'],
                         ['pull_request_target', 'push'])
        self.assertEqual(ipc.scan_workflow('on:\n\tpush:\n')['triggers'], ['push'])
        self.assertEqual(ipc.scan_workflow('on:\n- push\n- workflow_dispatch\njobs: {}\n')['triggers'],
                         ['push', 'workflow_dispatch'])
        self.assertEqual(ipc.scan_workflow('on: # c\n  workflow_dispatch:\n    inputs:\n      push:\n')['triggers'],
                         ['workflow_dispatch'])

    def test_quoted_on_in_one_line(self):
        self.assertEqual(ipc.scan_workflow("'on': push\n")['triggers'], ['push'])
        self.assertEqual(ipc.scan_workflow('"on": [pull_request, workflow_dispatch]\n')['triggers'],
                         ['pull_request', 'workflow_dispatch'])
        texts = dict(WORKFLOWS, **{'ci.yml': "'on': push\npermissions:\n  id-token: write\n"})
        self.assertTrue(any(item.startswith('V-6') and 'untrusted' in item for item in ipc.verify(MATRIX, MATRIX, texts)))

    def test_permissions_with_a_comment_before_a_block_is_not_privileged(self):
        self.assertFalse(ipc.scan_workflow('permissions: # least privilege\n  contents: read\n')['id_token'])
        self.assertTrue(ipc.scan_workflow('permissions: # c\n  id-token: write\n')['id_token'])
        self.assertTrue(ipc.scan_workflow('permissions: write-all # c\n')['id_token'])

    def test_exemption_of_v4_is_only_for_conformance_tests(self):
        matrix = mutant()
        function(matrix, 'sign')['needs']['TE-1w'] = ['ecr:BatchDeleteImage']
        self.assertTrue(any(item.startswith('V-4') and 'sign' in item and 'no declared owner' in item
                            for item in ipc.verify(matrix, MATRIX)))
        self.assertFalse(any('conformance_tests' in item for item in ipc.verify(MATRIX, MATRIX)))


def matrix_before_g6():
    """Model the role and the disclosed missing read at the time of Proof A."""
    matrix = mutant()
    action = 's3:GetLifecycleConfiguration'
    key = action + '@P-1'
    klass(matrix, 'P-1')['actions'].remove(action)
    for item in matrix['functions']:
        reads = item['needs'].get('P-1', [])
        if action in reads:
            reads.remove(action)
    function(matrix, 's3_records_preflight_read')['not_granted'] = [key]
    gap = next(item for item in matrix['gaps'] if item['id'] == 'G-6')
    gap.clear()
    gap.update(id='G-6', env='DEV', missing_actions=[key])
    return matrix


class S3RecordsPreflightReads(unittest.TestCase):
    def test_the_reader_and_writers_cover_the_four_bucket_reads_of_the_preflight(self):
        script = ROOT / 'pipeline' / 'scripts' / 's3_records_preflight.py'
        spec = importlib.util.spec_from_file_location('s3_preflight_for_identity', script)
        preflight = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(preflight)

        required = sorted(preflight.READ_ACTIONS.values())
        reader = function(MATRIX, 's3_records_preflight_read')
        self.assertEqual(reader['needs'], {'P-1': required})
        self.assertNotIn('not_granted', reader)
        self.assertEqual(function(MATRIX, 'build_publish')['needs']['P-1'], required)
        for writer in ('release_register', 'approve_dev', 'promote_dev'):
            self.assertLessEqual(set(required), set(function(MATRIX, writer)['needs']['P-1']))

    def test_lifecycle_is_granted_for_the_dev_records_bucket(self):
        action = 's3:GetLifecycleConfiguration'
        self.assertEqual([item['id'] for item in MATRIX['role']['classes'] if action in item['actions']], ['P-1'])
        self.assertNotIn('s3:GetBucketLifecycleConfiguration', json.dumps(
            [item['actions'] for role in (MATRIX['role'], MATRIX['role_hom']) for item in role['classes']]))
        independent = function(MATRIX, 'independent_read')
        self.assertIn(action, independent['needs']['P-1'])
        self.assertNotIn(action + '@P-1', independent['workflow_reads']['aws-readonly-proof.yml']['outside_needs'])
        gap = next(item for item in MATRIX['gaps'] if item['id'] == 'G-6')
        self.assertNotIn('missing_actions', gap)

    def test_gap_removed_while_the_line_declares_it(self):
        matrix = matrix_before_g6()
        matrix['gaps'] = [item for item in matrix['gaps'] if item['id'] != 'G-6']
        self.assertTrue(any(item.startswith('V-9') and 'no gap names it' in item for item in ipc.verify(matrix, MATRIX)))

    def test_gap_without_the_declaration_in_the_line(self):
        matrix = matrix_before_g6()
        del function(matrix, 's3_records_preflight_read')['not_granted']
        self.assertTrue(any(item.startswith('V-9') and 'does not declare' in item for item in ipc.verify(matrix, MATRIX)))

    def test_declared_as_not_granted_but_the_class_grants_it(self):
        matrix = matrix_before_g6()
        klass(matrix, 'P-1')['actions'].append('s3:GetLifecycleConfiguration')
        self.assertTrue(any(item.startswith('V-9') and 'class grants it' in item for item in ipc.verify(matrix, MATRIX)))

    def test_a_write_cannot_be_declared_as_not_granted(self):
        matrix = matrix_before_g6()
        function(matrix, 's3_records_preflight_read')['not_granted'].append('s3:PutLifecycleConfiguration@P-1')
        self.assertTrue(any(item.startswith('V-9') and 'declares write' in item for item in ipc.verify(matrix, MATRIX)))


class NeedsMatchTheCode(unittest.TestCase):
    """P2-2 of the review D: needs read from the code and the workflows of develop."""

    def test_consumer_smoke_reads_the_release_record_from_s3(self):
        needs = function(MATRIX, 'consumer_smoke')['needs']
        self.assertIn('s3:GetObject', needs['P-2'])
        self.assertIn('s3:ListBucket', needs['P-1'])
        self.assertTrue(function(MATRIX, 'consumer_smoke')['read_only'])
        self.assertFalse(any(ipc.is_write(a, MATRIX['rules']['write_action_prefixes'])
                             for actions in needs.values() for a in actions))

    def test_retry_remediate_runs_the_destination_gates(self):
        item = function(MATRIX, 'retry_remediate')
        self.assertIn('s3:GetBucketPolicy', item['needs']['P-1'])
        self.assertIn('--resume', item['status'])
        self.assertNotIn('repair/resume roda', item['status'])


class TrustAndRuleMutants(unittest.TestCase):
    def test_second_assume_action(self):
        matrix = mutant()
        matrix['role']['trust']['actions'].append('sts:AssumeRole')
        self.assertIn('V-7', ids(ipc.verify(matrix, MATRIX)))

    def test_audience_not_exact(self):
        matrix = mutant()
        matrix['role']['trust']['audience_exact'] = False
        self.assertIn('V-7', ids(ipc.verify(matrix, MATRIX)))

    def test_subject_wildcard_elsewhere(self):
        matrix = mutant()
        matrix['role']['trust']['subject_wildcards_after'] = 'repo:'
        self.assertIn('V-7', ids(ipc.verify(matrix, MATRIX)))

    def test_risk_removed(self):
        matrix = mutant()
        matrix['risks'] = []
        self.assertIn('V-7', ids(ipc.verify(matrix, MATRIX)))

    def test_risk_without_existing_controls(self):
        matrix = mutant()
        matrix['risks'][0]['controls'] = ['C-99']
        self.assertIn('V-7', ids(ipc.verify(matrix, MATRIX)))

    def test_risk_not_needed_when_trust_tells_workflows_apart(self):
        matrix = mutant()
        matrix['risks'] = []
        matrix['role']['trust']['distinguishes_workflow'] = True
        self.assertIn('V-7', ids(ipc.verify(matrix, MATRIX)))  # the HOM role still does not tell them apart
        matrix['role_hom']['trust']['distinguishes_workflow'] = True
        self.assertNotIn('V-7', ids(ipc.verify(matrix, MATRIX)))

    def test_candidate_removes_a_forbidden_action_from_the_rules(self):
        matrix = mutant()
        matrix['rules']['forbidden_in_production'].remove('s3:DeleteObject')
        klass(matrix, 'P-3')['actions'].append('s3:DeleteObject')
        found = ipc.verify(matrix, MATRIX)
        self.assertIn('V-10', ids(found))
        self.assertIn('V-1', ids(found))  # rules come from the base, not from the candidate

    def test_candidate_widens_an_exclusive_write_owner_list(self):
        matrix = mutant()
        matrix['rules']['exclusive_writes']['ecr:PutImage@P-4a'].append('detection')
        self.assertIn('V-10', ids(ipc.verify(matrix, MATRIX)))

    def test_candidate_drops_an_exclusive_write(self):
        matrix = mutant()
        del matrix['rules']['exclusive_writes']['s3:PutObject@P-3']
        self.assertIn('V-10', ids(ipc.verify(matrix, MATRIX)))

    def test_candidate_removes_an_untrusted_trigger(self):
        matrix = mutant()
        matrix['rules']['untrusted_triggers'].remove('pull_request')
        self.assertIn('V-10', ids(ipc.verify(matrix, MATRIX)))

    def test_weakened_rules_alone_would_pass_without_a_base(self):
        matrix = mutant()
        matrix['rules']['forbidden_in_production'].remove('s3:DeleteObject')
        klass(matrix, 'P-3')['actions'].append('s3:DeleteObject')
        self.assertEqual(ids(ipc.verify(matrix)) & {'V-1'}, set())  # why the base is required

    def test_cli_reads_the_rules_from_the_base_ref(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / ipc.MATRIX).parent.mkdir(parents=True)
            (repo / ipc.WORKFLOWS).mkdir(parents=True)
            (repo / ipc.MATRIX).write_text(json.dumps(MATRIX), encoding='utf-8')
            for name, text in WORKFLOWS.items():
                (repo / ipc.WORKFLOWS / name).write_text(text, encoding='utf-8')
            git = ['git', '-C', str(repo), '-c', 'user.name=t', '-c', 'user.email=t@example.invalid']
            subprocess.run(git[:3] + ['init', '-q', '-b', 'base'], check=True)
            subprocess.run(git + ['add', '.'], check=True)
            subprocess.run(git + ['commit', '-q', '-m', 'base'], check=True)
            self.assertEqual(run(['--repo-root', str(repo), '--base-ref', 'base']), 0)
            weak = mutant()
            weak['rules']['untrusted_triggers'].remove('push')
            (repo / ipc.MATRIX).write_text(json.dumps(weak), encoding='utf-8')
            self.assertEqual(run(['--repo-root', str(repo), '--base-ref', 'base']), 1)


# ---------------------------------------------------------------------------------------------------
# #234, D59: binding of workflows to the matrix (V-11), the HOM role block of D57 (V-12), the effective
# permissions (E-1 to E-4) and the rules judged against the base.

def hom(matrix, name):
    return next(item for item in matrix['role_hom']['classes'] if item['id'] == name)


READ_BACK_PROOF = {'issue_comment': 7100000001, 'policy_sha256': 'a' * 64, 'trust_sha256': 'b' * 64}


def messages(findings, rule):
    return [item for item in findings if item.startswith(rule)]


class BindingV11(unittest.TestCase):
    def run_verify(self, matrix=None, texts=None, actions=None):
        return ipc.verify(matrix or mutant(), MATRIX, dict(WORKFLOWS) if texts is None else texts, actions)

    def test_the_real_tree_is_closed(self):
        self.assertEqual(messages(self.run_verify(), 'V-11'), [])

    def test_retry_remediate_is_carried_by_promote_dev_which_covers_its_needs(self):
        line = function(MATRIX, 'retry_remediate')
        self.assertEqual(line['carried_by'], ['promote-dev.yml'])
        self.assertEqual(line['workflows'], [])

    def test_function_that_needs_the_role_with_no_workflow_carrier_or_consumer(self):
        matrix = mutant()
        del function(matrix, 'retry_remediate')['carried_by']
        self.assertTrue(messages(self.run_verify(matrix), 'V-11 retry_remediate: needs the role and has no workflow'))

    def test_carrier_that_is_not_a_workflow_of_the_matrix(self):
        matrix = mutant()
        function(matrix, 'retry_remediate')['carried_by'] = ['nao-existe.yml']
        self.assertTrue(messages(self.run_verify(matrix), 'V-11 retry_remediate: carrier nao-existe.yml'))

    def test_carrier_that_does_not_assume_the_role(self):
        matrix = mutant()
        function(matrix, 'retry_remediate')['carried_by'] = ['ci.yml']
        self.assertTrue(messages(self.run_verify(matrix), 'V-11 retry_remediate: carrier ci.yml is not a workflow'))

    def test_carrier_that_does_not_cover_the_needs_of_the_function(self):
        matrix = mutant()
        function(matrix, 'retry_remediate')['carried_by'] = ['inspect-dev.yml']  # a reader: no PutImage, no PutObject
        found = messages(self.run_verify(matrix), 'V-11 retry_remediate: carrier inspect-dev.yml does not cover')
        self.assertTrue(any('s3:PutObject@P-3' in item for item in found))

    def test_function_whose_workflows_none_assumes_the_role(self):
        matrix = mutant()
        entry = next(item for item in matrix['workflows'] if item['file'] == 'sign-dev.yml')
        entry['assumes_role'] = False
        found = self.run_verify(matrix)
        self.assertTrue(messages(found, 'V-11 sign: needs the role but none of its workflows assumes it'))

    def test_carried_by_on_a_function_that_needs_nothing(self):
        matrix = mutant()
        function(matrix, 'planning')['carried_by'] = ['promote-dev.yml']
        self.assertTrue(messages(self.run_verify(matrix), 'V-11 planning: carried_by'))

    def test_the_s3_records_line_is_allowed_without_a_workflow_by_its_consumer(self):
        matrix = mutant()
        self.assertEqual(function(matrix, 's3_records_preflight_read')['workflows'], [])
        self.assertEqual(messages(self.run_verify(matrix), 'V-11 s3_records'), [])

    def test_scan_local_reuse_sees_local_actions_not_reusable_workflows_nor_comments(self):
        self.assertTrue(ipc.scan_local_reuse('      - uses: ./.github/actions/x\n'))
        self.assertTrue(ipc.scan_local_reuse("      - uses: './local/action'\n"))
        self.assertTrue(ipc.scan_local_reuse('  a: { uses: ./.github/actions/x }\n'))
        self.assertFalse(ipc.scan_local_reuse('      - uses: ./.github/workflows/x.yml\n'))
        self.assertFalse(ipc.scan_local_reuse('      # uses: ./.github/actions/x\n'))
        self.assertFalse(ipc.scan_local_reuse('      - uses: actions/checkout@v4\n'))

    def test_local_action_in_a_workflow_declared_without_the_role(self):
        texts = dict(WORKFLOWS)
        texts['ci.yml'] += '      - uses: ./.github/actions/deploy\n'
        self.assertTrue(messages(self.run_verify(texts=texts), 'V-11 ci.yml: uses a local action'))

    def test_local_action_in_a_workflow_declared_with_the_role_is_not_this_rule(self):
        texts = dict(WORKFLOWS)
        texts['sign-dev.yml'] += '      - uses: ./.github/actions/deploy\n'
        self.assertEqual(messages(self.run_verify(texts=texts), 'V-11 sign-dev.yml'), [])

    def test_local_action_file_that_assumes_the_role(self):
        actions = {'.github/actions/x/action.yml': 'runs:\n  using: composite\n  steps:\n    - uses: aws-actions/configure-aws-credentials@v4\n'}
        self.assertTrue(messages(self.run_verify(actions=actions), 'V-11 .github/actions/x/action.yml'))
        self.assertEqual(messages(self.run_verify(actions={'.github/actions/x/action.yml': 'runs:\n  using: composite\n'}), 'V-11'), [])

    def test_cli_reads_local_actions_from_the_tree(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            (root / ipc.MATRIX).parent.mkdir(parents=True)
            (root / ipc.MATRIX).write_text(json.dumps(MATRIX), encoding='utf-8')
            (root / ipc.WORKFLOWS).mkdir(parents=True)
            for name, body in WORKFLOWS.items():
                (root / ipc.WORKFLOWS / name).write_text(body, encoding='utf-8')
            self.assertEqual(run(['--repo-root', scratch]), 0)
            action = root / '.github' / 'actions' / 'x' / 'action.yaml'
            action.parent.mkdir(parents=True)
            action.write_text('steps:\n  - run: echo $AWS_WEB_IDENTITY_TOKEN_FILE\n', encoding='utf-8')
            self.assertEqual(run(['--repo-root', scratch]), 1)

    def test_workflow_on_disk_and_matrix_agree_both_ways_on_the_real_tree(self):
        self.assertEqual(sorted(WORKFLOWS), sorted(item['file'] for item in MATRIX['workflows']))
        self.assertEqual(sorted(name for item in MATRIX['functions'] for name in item['workflows']),
                         sorted(WORKFLOWS))


HOM_FILES = {'approve_hom': 'approve-policy-hom.yml', 'promote_hom': 'promote-hom.yml',
             'recover_hom': 'recover-hom.yml'}


def hom_needs(item):
    return item['planned_needs'] if 'planned_needs' in item else item['needs']


def pending_hom_matrix():
    """The pending fixture is explicit even when the on-disk matrix has already been materialized."""
    matrix = mutant()
    matrix['role_hom']['status'] = 'NAO_PROVISIONADA'
    matrix['role_hom'].pop('read_back', None)
    matrix['workflows'] = [row for row in matrix['workflows'] if row['file'] not in HOM_FILES.values()]
    for name, file in HOM_FILES.items():
        item = function(matrix, name)
        needs = hom_needs(item)
        item.update(status='PENDENTE', needs={}, workflows=[], planned_needs=needs, planned_workflows=[
            {'file': file, 'template': 'pipeline/hom/' + file, 'installed': False, 'triggers': ['workflow_dispatch'],
             'id_token': True, 'assumes_role': True}])
    return matrix


class HomBlockV12(unittest.TestCase):
    def test_the_real_block_is_one_external_role_not_provisioned(self):
        block = MATRIX['role_hom']
        self.assertEqual((block['count'], block['environment'], block['external_to_iac'], block['decision']),
                         (1, 'HOM', True, 'D57'))
        if block['status'] == 'NAO_PROVISIONADA':
            self.assertFalse(set(HOM_FILES.values()) & set(WORKFLOWS))
        else:
            self.assertTrue(ipc.hom_provisioned(MATRIX))
            self.assertLessEqual(set(HOM_FILES.values()), set(WORKFLOWS))
        self.assertEqual(ipc.check_hom_block(MATRIX, WORKFLOWS), [])

    def test_the_foundation_reads_object_lock_and_encryption_on_the_hom_bucket(self):
        required = {'s3:GetBucketObjectLockConfiguration', 's3:GetEncryptionConfiguration'}
        self.assertLessEqual(required, set(hom(MATRIX, 'H-1')['actions']))
        for name in ('approve_hom', 'promote_hom'):
            with self.subTest(function=name):
                self.assertLessEqual(required, set(hom_needs(function(MATRIX, name))['H-1']))

    def test_the_hom_classes_have_no_dev_resource_and_no_destructive_or_iam_action(self):
        for item in MATRIX['role_hom']['classes']:
            self.assertEqual(item['env'], 'HOM')
            for action in item['actions']:
                self.assertFalse(action.startswith(('iam:', 'kms:', 'sts:')), action)
                self.assertNotRegex(action, r'Delete|\*|CreateRepository|PutBucket|PutLifecycle')

    def test_block_missing(self):
        matrix = pending_hom_matrix()
        del matrix['role_hom']
        self.assertTrue(messages(ipc.verify(matrix, MATRIX), 'V-12 the matrix must declare the HOM role block'))

    def test_block_not_external_wrong_environment_or_status(self):
        for key, value, text in (('external_to_iac', False, 'external to the IaC'), ('environment', 'DEV', 'environment HOM'),
                                 ('status', 'PROVISIONADA', 'neither NAO_PROVISIONADA')):
            matrix = pending_hom_matrix()
            matrix['role_hom'][key] = value
            self.assertTrue(any(text in item for item in messages(ipc.verify(matrix, MATRIX), 'V-12')), key)

    def test_second_hom_role_per_account(self):
        matrix = pending_hom_matrix()
        matrix['role_hom']['count'] = 2
        self.assertTrue(any('per account (HOM)' in item for item in messages(ipc.verify(matrix, MATRIX), 'V-1')))

    def test_dev_class_inside_the_hom_role_and_the_reverse(self):
        matrix = pending_hom_matrix()
        hom(matrix, 'H-1')['env'] = 'DEV'
        self.assertTrue(messages(ipc.verify(matrix, MATRIX), 'V-12 H-1: class of environment DEV in the HOM role'))
        matrix = pending_hom_matrix()
        klass(matrix, 'P-1')['env'] = 'HOM'
        self.assertIn('V-8', ids(ipc.verify(matrix, MATRIX)))

    def test_class_id_declared_in_both_roles(self):
        matrix = pending_hom_matrix()
        hom(matrix, 'H-1')['id'] = 'P-1'
        self.assertTrue(messages(ipc.verify(matrix, MATRIX), 'V-12 P-1: class id declared twice'))

    def test_hom_wildcard_forbidden_service_and_destructive_action(self):
        for action, rule in (('s3:*', 'V-1'), ('iam:PassRole', 'V-1'), ('ecr:BatchDeleteImage', 'V-1'), ('sts:AssumeRole', 'V-1')):
            matrix = pending_hom_matrix()
            hom(matrix, 'H-6')['actions'].append(action)
            self.assertIn(rule, ids(ipc.verify(matrix, MATRIX)), action)

    def test_hom_trust_is_checked_like_the_dev_trust(self):
        matrix = pending_hom_matrix()
        matrix['role_hom']['trust']['audience_exact'] = False
        self.assertTrue(messages(ipc.verify(matrix, MATRIX), 'V-7 T-R3 (HOM)'))

    def test_dev_function_needing_a_hom_class(self):
        matrix = pending_hom_matrix()
        function(matrix, 'detection')['needs']['H-1'] = ['s3:ListBucket']
        self.assertTrue(messages(ipc.verify(matrix, MATRIX), 'V-12 detection: DEV function needs the HOM class H-1'))

    def test_hom_function_that_writes_in_dev(self):
        matrix = pending_hom_matrix()
        function(matrix, 'promote_hom')['planned_needs']['P-3'] = ['s3:PutObject']
        found = ipc.verify(matrix, MATRIX)
        self.assertTrue(messages(found, 'V-12 promote_hom: HOM function writes s3:PutObject@P-3'))
        self.assertTrue(messages(found, 'V-4 promote_hom: aggregates s3:PutObject@P-3'))

    def test_planned_need_that_the_hom_class_does_not_grant(self):
        matrix = pending_hom_matrix()
        function(matrix, 'approve_hom')['planned_needs']['H-3'].append('s3:DeleteObject')
        self.assertTrue(messages(ipc.verify(matrix, MATRIX), 'V-3 approve_hom: s3:DeleteObject is not granted by H-3'))

    def test_dropping_the_owner_of_a_planned_write_is_a_weakening(self):
        matrix = pending_hom_matrix()
        del matrix['rules']['exclusive_writes']['ecr:PutImage@H-6']
        found = ipc.verify(matrix, MATRIX)
        self.assertIn('V-10', ids(found))  # a dropped owner entry is also a weakening against the base

    def test_planned_write_owned_by_the_other_function(self):
        matrix = pending_hom_matrix()
        function(matrix, 'approve_hom')['planned_needs']['H-6'] = ['ecr:PutImage']
        self.assertTrue(messages(ipc.verify(matrix, MATRIX), 'V-4 approve_hom: aggregates ecr:PutImage@H-6'))

    def test_read_only_hom_function_cannot_plan_a_write(self):
        matrix = pending_hom_matrix()
        function(matrix, 'approve_hom')['read_only'] = True
        self.assertTrue(messages(ipc.verify(matrix, MATRIX), 'V-2 approve_hom'))

    def test_planned_workflow_installed_before_the_role_is_read_back(self):
        texts = dict(WORKFLOWS)
        texts['promote-hom.yml'] = DISPATCH
        found = ipc.verify(pending_hom_matrix(), MATRIX, texts)
        self.assertTrue(messages(found, 'V-12 promote-hom.yml: installed in the workflows folder before the HOM role was read back'))
        self.assertTrue(messages(found, 'V-5 promote-hom.yml: workflow on disk is not in the matrix'))

    def test_planned_workflow_also_in_the_matrix_or_planned_twice(self):
        matrix = pending_hom_matrix()
        matrix['workflows'].append({'file': 'approve-policy-hom.yml', 'function': 'approve_hom', 'triggers': ['workflow_dispatch'],
                                    'id_token': True, 'assumes_role': True})
        self.assertTrue(messages(ipc.verify(matrix, MATRIX), 'V-12 approve-policy-hom.yml: planned and also installed'))
        matrix = pending_hom_matrix()
        function(matrix, 'promote_hom')['planned_workflows'].append(
            dict(function(matrix, 'approve_hom')['planned_workflows'][0]))
        self.assertTrue(messages(ipc.verify(matrix, MATRIX), 'V-12 approve-policy-hom.yml: planned twice'))

    def test_planned_workflow_must_be_marked_not_installed_and_dispatch_only(self):
        matrix = pending_hom_matrix()
        entry = function(matrix, 'promote_hom')['planned_workflows'][0]
        entry['installed'] = True
        entry['triggers'] = ['workflow_dispatch', 'push']
        found = messages(ipc.verify(matrix, MATRIX), 'V-12 promote-hom.yml')
        self.assertEqual(len(found), 2)

    def test_dev_function_cannot_carry_a_plan(self):
        matrix = pending_hom_matrix()
        function(matrix, 'detection')['planned_workflows'] = [dict(
            function(matrix, 'promote_hom')['planned_workflows'][0], file='x.yml')]
        self.assertTrue(messages(ipc.verify(matrix, MATRIX), 'V-12 detection: planned needs or workflows not allowed'))

    def test_hom_function_with_installed_needs_while_not_provisioned_is_v8(self):
        matrix = pending_hom_matrix()
        function(matrix, 'approve_hom')['needs'] = {'H-1': ['s3:ListBucket']}
        self.assertIn('V-8', ids(ipc.verify(matrix, MATRIX)))

    def test_after_the_read_back_the_plan_moves_into_needs_and_workflows(self):
        matrix, texts = self.installed_tree(dict(READ_BACK_PROOF))
        self.assertEqual(ipc.verify(matrix, MATRIX, texts), [])
        # the same tree with the plan left behind is refused
        function(matrix, 'approve_hom')['planned_needs'] = {'H-1': ['s3:ListBucket']}
        self.assertTrue(messages(ipc.verify(matrix, MATRIX, texts), 'V-12 approve_hom: planned needs or workflows not allowed'))

    def installed_tree(self, read_back):
        matrix = pending_hom_matrix()
        matrix['role_hom']['status'] = 'READ_BACK'
        if read_back is not None:
            matrix['role_hom']['read_back'] = read_back
        for name, file in HOM_FILES.items():
            item = function(matrix, name)
            item['needs'], item['workflows'] = item.pop('planned_needs'), [file]
            del item['planned_workflows']
            item['status'] = 'HOM completo'
            matrix['workflows'].append({'file': file, 'function': name, 'triggers': ['workflow_dispatch'],
                                        'id_token': True, 'assumes_role': True})
        texts = dict(WORKFLOWS)
        for file in HOM_FILES.values():
            texts[file] = ('name: x\non:\n  workflow_dispatch:\npermissions: {}\njobs:\n  a:\n    permissions:\n'
                           '      id-token: write\n    env:\n      ROLE: ${{ vars.FACTORY_V2_HOM_OPERATOR_ROLE_ARN }}\n')
        return matrix, texts

    def test_read_back_needs_a_verifiable_reference_to_the_record(self):
        # P3-3 of both reviews of 277: the status is a flag of the change under review, not proof.
        self.assertTrue(ipc.hom_provisioned(self.installed_tree(dict(READ_BACK_PROOF))[0]))
        self.assertEqual(ipc.verify(*self.installed_tree(dict(READ_BACK_PROOF))[:1], MATRIX, self.installed_tree(None)[1]), [])
        matrix, texts = self.installed_tree(None)
        found = ipc.verify(matrix, MATRIX, texts)
        self.assertTrue(messages(found, 'V-12 the HOM role is declared READ_BACK without a verifiable reference'))
        self.assertIn('V-8', ids(found))  # not proved, so the HOM functions stay without needs or workflow
        self.assertFalse(ipc.hom_provisioned(matrix))

    def test_each_part_of_the_reference_is_required_and_checked(self):
        bad = ({}, {**READ_BACK_PROOF, 'issue_comment': 0}, {**READ_BACK_PROOF, 'issue_comment': 12}, {**READ_BACK_PROOF, 'issue_comment': '7100000001'},
               {**READ_BACK_PROOF, 'issue_comment': True}, {**READ_BACK_PROOF, 'policy_sha256': 'a' * 63},
               {**READ_BACK_PROOF, 'trust_sha256': 'B' * 64}, {**READ_BACK_PROOF, 'trust_sha256': None},
               {key: value for key, value in READ_BACK_PROOF.items() if key != 'policy_sha256'}, 'x', None)
        for proof in bad:
            matrix, texts = self.installed_tree(proof)
            self.assertFalse(ipc.hom_provisioned(matrix), proof)
            self.assertTrue(messages(ipc.verify(matrix, MATRIX, texts), 'V-12 the HOM role is declared READ_BACK'), proof)

    def test_a_hash_with_a_trailing_newline_or_extra_text_is_refused(self):
        # P3-1 of both reviews: `$` matched before a final newline.
        for value in ('a' * 64 + '\n', '\n' + 'a' * 64, 'a' * 64 + ' ', 'a' * 64 + 'a', ' ' + 'a' * 64):
            for key in ('policy_sha256', 'trust_sha256'):
                matrix, _ = self.installed_tree({**READ_BACK_PROOF, key: value})
                self.assertFalse(ipc.hom_provisioned(matrix), (key, value))

    def test_the_reference_does_not_matter_while_the_role_is_not_provisioned(self):
        matrix = pending_hom_matrix()
        matrix['role_hom']['read_back'] = dict(READ_BACK_PROOF)
        self.assertFalse(ipc.hom_provisioned(matrix))
        self.assertEqual(ipc.check_hom_block(matrix, set(WORKFLOWS) - set(HOM_FILES.values())), [])

    def test_recovery_operates_only_in_hom_and_never_uploads_layers(self):
        needs = hom_needs(function(MATRIX, 'recover_hom'))
        self.assertEqual(set(needs), {'H-1', 'H-2', 'H-3', 'H-4', 'H-5', 'H-6'})
        self.assertEqual(set(needs['H-6']), {'ecr:GetDownloadUrlForLayer', 'ecr:PutImage'})
        self.assertEqual(needs['H-3'], ['s3:PutObject'])
        self.assertEqual(set(needs['H-4']), {'s3:GetObject', 's3:PutObject'})

    def test_the_hom_functions_read_dev_only(self):
        for name in ('approve_hom', 'promote_hom'):
            for class_id, actions in hom_needs(function(MATRIX, name)).items():
                if class_id.startswith('P-'):
                    self.assertFalse([a for a in actions if ipc.is_write(a, MATRIX['rules']['write_action_prefixes'])], class_id)

    def test_excess_reports_hom_functions_only_when_they_have_needs(self):
        matrix = pending_hom_matrix()
        self.assertNotIn('approve_hom', ipc.excess(matrix))
        function(matrix, 'approve_hom')['needs'] = {'H-1': ['s3:ListBucket']}
        self.assertTrue(all(key.endswith(tuple(f'@H-{n}' for n in range(1, 7))) for key in ipc.excess(matrix)['approve_hom']))


class HomRecoveryOwnerTransition(unittest.TestCase):
    def setUp(self):
        self.base = mutant()
        self.base['rules'].pop(ipc.RECOVERY_TRANSITION, None)
        self.base['rules']['exclusive_writes'].update(copy.deepcopy(ipc.RECOVERY_WRITES))
        self.base['role_hom']['status'] = 'NAO_PROVISIONADA'
        self.base['role_hom'].pop('read_back', None)
        self.base['functions'] = [f for f in self.base['functions'] if f['env'] != 'HOM']
        self.base['workflows'] = [w for w in self.base['workflows'] if w['file'] not in ipc.HOM_ENTRYPOINTS]
        self.workflows = {name: text for name, text in WORKFLOWS.items() if name not in ipc.HOM_ENTRYPOINTS}
        pin = patch.object(ipc, 'HOM_RECOVERY_DECISION', 1_000_001)
        pin.start()
        self.addCleanup(pin.stop)
        self.staged = copy.deepcopy(self.base)
        # Fixture only. A real admission cites the reviewed decision on issue #234.
        self.staged['rules'][ipc.RECOVERY_TRANSITION] = {
            'issue_234_comment': 1_000_001, 'function': 'recover_hom',
            'writes': ['ecr:PutImage@H-6', 's3:PutObject@H-3', 's3:PutObject@H-4']}
        self.consumed = copy.deepcopy(self.base)
        for key in self.staged['rules'][ipc.RECOVERY_TRANSITION]['writes']:
            self.consumed['rules']['exclusive_writes'][key].append('recover_hom')

    def test_without_the_exact_decision_pin_in_the_judging_code_both_stages_fail(self):
        for value in (None, True, 1_000_002):
            with self.subTest(pin=value), patch.object(ipc, 'HOM_RECOVERY_DECISION', value):
                self.assertIn('V-10', ids(ipc.verify(self.staged, self.base, self.workflows)))
                self.assertIn('V-10', ids(ipc.verify(self.consumed, self.staged, self.workflows)))

    def test_the_reviewed_base_may_admit_only_the_three_owner_edges(self):
        self.assertEqual(ipc.verify(self.staged, self.base, self.workflows), [])
        self.assertEqual(ipc.verify(self.consumed, self.staged, self.workflows), [])
        self.assertEqual(len(messages(ipc.verify(self.consumed, self.base, self.workflows), 'V-10')), 3)
        self.assertEqual(ipc.effective_rules(self.consumed['rules'], self.staged['rules'])['exclusive_writes'],
                         self.base['rules']['exclusive_writes'])

    def test_an_admission_created_or_retained_by_the_consumer_does_not_authorize_it(self):
        candidate = copy.deepcopy(self.consumed)
        candidate['rules'][ipc.RECOVERY_TRANSITION] = self.staged['rules'][ipc.RECOVERY_TRANSITION]
        for base in (self.base, self.staged):
            self.assertIn('V-10', ids(ipc.verify(candidate, base, self.workflows)))

    def test_partial_wider_different_owner_and_extra_resource_all_fail(self):
        for key, owners in (('s3:PutObject@H-3', ['approve_hom', 'promote_hom']),
                            ('s3:PutObject@H-4', ['recover_hom']),
                            ('ecr:PutImage@H-6', ['promote_hom', 'recover_hom', 'sign']),
                            ('s3:PutObject@P-3', ['recover_hom']),
                            ('ecr:InitiateLayerUpload@H-6', ['promote_hom', 'recover_hom']),
                            ('s3:PutObject@H-99', ['recover_hom'])):
            with self.subTest(key=key, owners=owners):
                candidate = copy.deepcopy(self.consumed)
                candidate['rules']['exclusive_writes'][key] = owners
                self.assertIn('V-10', ids(ipc.verify(candidate, self.staged, self.workflows)))

    def test_different_or_incomplete_decisions_and_replaced_decision_fail(self):
        staged = self.staged['rules'][ipc.RECOVERY_TRANSITION]
        for bad in (None, {}, dict(staged, issue_234_comment=True), dict(staged, function='sign'),
                    dict(staged, writes=staged['writes'][:-1]), dict(staged, writes=staged['writes'] * 2)):
            candidate = copy.deepcopy(self.staged)
            candidate['rules'][ipc.RECOVERY_TRANSITION] = bad
            with self.subTest(bad=bad):
                self.assertIn('V-10', ids(ipc.verify(candidate, self.base, self.workflows)))
                self.assertIn('V-10', ids(ipc.verify(self.consumed, candidate, self.workflows)))
        candidate = copy.deepcopy(self.staged)
        candidate['rules'][ipc.RECOVERY_TRANSITION]['issue_234_comment'] += 1
        self.assertIn('V-10', ids(ipc.verify(candidate, self.staged, self.workflows)))

    def test_consuming_the_record_does_not_also_authorize_use_or_installation(self):
        candidate = copy.deepcopy(self.consumed)
        candidate['functions'].append({'id': 'recover_hom', 'env': 'HOM', 'status': 'PENDENTE',
            'read_only': False, 'needs': {}, 'workflows': [],
            'planned_needs': {'H-3': ['s3:PutObject'], 'H-4': ['s3:PutObject'], 'H-6': ['ecr:PutImage']}})
        self.assertEqual(len(messages(ipc.verify(candidate, self.staged, self.workflows), 'V-4 recover_hom')), 3)
        self.assertEqual(ipc.verify(candidate, self.consumed, self.workflows), [])
        early = dict(self.workflows, **{'recover-hom.yml': DISPATCH})
        self.assertTrue(messages(ipc.verify(candidate, self.consumed, early),
                                 'V-12 recover-hom.yml: installed in the workflows folder before the HOM role was read back'))
        self.assertFalse(ipc.hom_provisioned(candidate))


class RulesAgainstTheBase(unittest.TestCase):
    def test_a_write_key_declared_only_by_the_change_is_refused(self):
        # P3-1 of the second review of 277: the owner of a new write is not taken from the change that adds it.
        matrix = mutant()
        matrix['role']['classes'].append({'id': 'P-9', 'sid': 'New', 'resource_class': 'x', 'actions': ['s3:PutObject']})
        matrix['rules']['exclusive_writes']['s3:PutObject@P-9'] = ['detection']
        function(matrix, 'detection')['read_only'] = False
        function(matrix, 'detection')['needs']['P-9'] = ['s3:PutObject']
        found = ipc.verify(matrix, MATRIX)
        self.assertTrue(messages(found, 'V-4 detection: write s3:PutObject@P-9 has no declared owner'))
        self.assertEqual(messages(ipc.verify(matrix), 'V-4'), [])  # the matrix alone, with no base, would accept it

    def test_the_key_declared_by_the_base_is_accepted_for_its_owner(self):
        matrix = pending_hom_matrix()
        self.assertEqual(messages(ipc.verify(matrix, MATRIX), 'V-4'), [])
        function(matrix, 'approve_hom')['planned_needs']['H-6'] = ['ecr:PutImage']  # owned by promote_hom only
        self.assertTrue(messages(ipc.verify(matrix, MATRIX), 'V-4 approve_hom: aggregates ecr:PutImage@H-6'))

    def test_effective_rules_are_the_base_plus_additions_and_never_looser(self):
        base = mutant()['rules']
        candidate = mutant()['rules']
        candidate['forbidden_services'] = [item for item in candidate['forbidden_services'] if item != 'iam'] + ['zz']
        candidate['exclusive_writes'] = {**candidate['exclusive_writes'], 'x:Put@Z-1': ['detection']}
        candidate['exclusive_writes']['s3:PutObject@P-3'] = candidate['exclusive_writes']['s3:PutObject@P-3'] + ['detection']
        effective = ipc.effective_rules(candidate, base)
        self.assertIn('iam', effective['forbidden_services'])      # removal ignored
        self.assertIn('zz', effective['forbidden_services'])       # addition applied (restrictive list)
        self.assertEqual(effective['exclusive_writes'], base['exclusive_writes'])  # owners: the base's only
        again = ipc.effective_rules(base, base)
        for key in ('write_action_prefixes', 'forbidden_services', 'forbidden_actions', 'forbidden_in_production',
                    'untrusted_triggers', 'production_classes'):
            self.assertEqual(again[key], sorted(base[key]), key)
        self.assertEqual(again['exclusive_writes'], base['exclusive_writes'])
        self.assertEqual(again['pull_request_target_allowed'], base['pull_request_target_allowed'])

    def test_a_candidate_that_weakens_is_judged_by_the_rules_of_the_base(self):
        matrix = mutant()
        matrix['rules']['forbidden_services'].remove('iam')
        klass(matrix, 'P-1')['actions'].append('iam:GetRole')
        found = ipc.verify(matrix, MATRIX)
        self.assertIn('V-10', ids(found))
        self.assertTrue(messages(found, 'V-1 P-1: forbidden service in iam:GetRole'))
        self.assertEqual(messages(ipc.verify(matrix), 'V-1 P-1'), [])  # without a base the weakening passes

    def test_an_addition_to_the_restrictive_lists_applies_at_once(self):
        matrix = mutant()
        matrix['rules']['forbidden_services'].append('ec2')
        klass(matrix, 'P-1')['actions'].append('ec2:DescribeInstances')
        self.assertTrue(messages(ipc.verify(matrix, MATRIX), 'V-1 P-1: forbidden service in ec2:DescribeInstances'))


class DestructiveOnlyInTestClasses(unittest.TestCase):
    """The destructive-action exemption is a map class -> actions from the base (P3-2 of both reviews of 277 and
    P3-2 of the last review): not a name pattern, not a whole class, and only conformance_tests may use it."""

    def test_the_exemption_is_exactly_the_destructive_actions_of_the_conformance_classes(self):
        destructive = set(MATRIX['rules']['forbidden_in_production'])
        carried = {item['id']: sorted(destructive & set(item['actions']))
                   for role in (MATRIX['role'], MATRIX['role_hom']) for item in role['classes']
                   if destructive & set(item['actions'])}
        self.assertEqual(sorted(carried), ['TE-1w', 'TE-3', 'TS-2'])
        self.assertEqual(MATRIX['rules']['destructive_exempt_actions'], carried)
        self.assertEqual(ipc.check_role(MATRIX, MATRIX['rules']), [])

    def test_the_exemption_is_per_action_not_per_class(self):
        # TS-2 may delete objects; it may not put a bucket policy, and neither may TE-3 delete a bucket policy.
        for class_id, action in (('TS-2', 's3:PutBucketPolicy'), ('TS-2', 'ecr:DeleteRepository'),
                                 ('TE-3', 's3:PutBucketVersioning'), ('TE-1w', 'ecr:DeleteRepository'),
                                 ('TE-1w', 's3:DeleteObject')):
            matrix = mutant()
            klass(matrix, class_id)['actions'].append(action)
            self.assertTrue(messages(ipc.check_role(matrix, MATRIX['rules']), f'V-1 {class_id}: destructive action {action}'),
                            (class_id, action))
            self.assertTrue(messages(ipc.verify(matrix, MATRIX), f'V-1 {class_id}: destructive action {action}'))

    def test_a_new_class_outside_the_exemption_with_a_destructive_action_is_refused(self):
        for action in ('s3:DeleteObject', 's3:PutBucketPolicy', 'ecr:DeleteRepository', 'ecr:BatchDeleteImage'):
            matrix = mutant()
            matrix['role']['classes'].append({'id': 'Z-1', 'sid': 'New', 'resource_class': 'x', 'actions': [action]})
            self.assertTrue(messages(ipc.verify(matrix, MATRIX), 'V-1 Z-1: destructive action'), action)

    def test_the_name_of_a_class_is_not_an_exemption_only_the_base_map_is(self):
        for name in ('TS-9', 'TE-9', 'TX-1', 'T-1'):
            matrix = mutant()
            matrix['role']['classes'].append({'id': name, 'sid': 'New', 'resource_class': 'x', 'actions': ['s3:DeleteObject']})
            self.assertTrue(messages(ipc.check_role(matrix, MATRIX['rules']), f'V-1 {name}'), name)
            self.assertTrue(messages(ipc.verify(matrix, MATRIX), f'V-1 {name}'), name)

    def test_a_candidate_that_widens_the_exemption_is_refused_by_v10_and_the_base_map_is_applied(self):
        matrix = mutant()
        matrix['role']['classes'].append({'id': 'TS-9', 'sid': 'New', 'resource_class': 'x', 'actions': ['s3:DeleteObject']})
        matrix['rules']['destructive_exempt_actions']['TS-9'] = ['s3:DeleteObject']
        found = ipc.verify(matrix, MATRIX)
        self.assertTrue(messages(found, 'V-10 rules.destructive_exempt_actions: candidate adds the class TS-9'))
        self.assertTrue(messages(found, 'V-1 TS-9'))
        matrix = mutant()
        matrix['rules']['destructive_exempt_actions']['TS-2'].append('s3:PutBucketPolicy')
        klass(matrix, 'TS-2')['actions'].append('s3:PutBucketPolicy')
        found = ipc.verify(matrix, MATRIX)
        self.assertTrue(messages(found, "V-10 rules.destructive_exempt_actions TS-2: candidate adds ['s3:PutBucketPolicy']"))
        self.assertTrue(messages(found, 'V-1 TS-2: destructive action s3:PutBucketPolicy'))

    def test_a_base_that_names_only_classes_or_nothing_has_its_exemption_derived(self):
        only_classes = mutant()
        del only_classes['rules']['destructive_exempt_actions']
        only_classes['rules']['destructive_exempt_classes'] = ['TE-1w', 'TE-3', 'TS-2']
        nothing = mutant()
        del nothing['rules']['destructive_exempt_actions']
        for old_base in (only_classes, nothing):
            effective = ipc.effective_rules(mutant()['rules'], old_base['rules'], old_base)
            self.assertEqual(effective['destructive_exempt_actions'], MATRIX['rules']['destructive_exempt_actions'])
            self.assertEqual(ipc.verify(mutant(), old_base), [])
        matrix = mutant()
        matrix['rules']['destructive_exempt_actions']['TS-2'].append('s3:PutBucketPolicy')
        self.assertTrue(messages(ipc.verify(matrix, nothing), 'V-10 rules.destructive_exempt_actions TS-2'))

    def test_only_conformance_tests_may_use_an_exempt_class(self):
        matrix = mutant()
        function(matrix, 'build_publish')['needs']['TE-3'] = ['ecr:DeleteRepository']
        self.assertTrue(messages(ipc.verify(matrix, MATRIX), 'V-4 build_publish: uses the destructive test class TE-3'))
        self.assertEqual(messages(ipc.verify(mutant(), MATRIX), 'V-4'), [])

    def test_conformance_tests_is_excused_from_an_owner_only_on_an_exempt_class(self):
        # P3-2 of the first last review: in one PR conformance_tests got a new, non-test class with writes and no owner.
        matrix = mutant()
        matrix['role']['classes'].append({'id': 'TS-7', 'sid': 'New', 'resource_class': 'x', 'actions': ['s3:PutObject']})
        function(matrix, 'conformance_tests')['needs']['TS-7'] = ['s3:PutObject']
        self.assertTrue(messages(ipc.verify(matrix, MATRIX), 'V-4 conformance_tests: write s3:PutObject@TS-7 has no declared owner'))
        matrix = mutant()
        matrix['role']['classes'].append({'id': 'P-9', 'sid': 'New', 'resource_class': 'x', 'actions': ['s3:PutObject']})
        function(matrix, 'conformance_tests')['needs']['P-9'] = ['s3:PutObject']
        self.assertTrue(messages(ipc.verify(matrix, MATRIX), 'V-4 conformance_tests: write s3:PutObject@P-9 has no declared owner'))
        self.assertEqual(messages(ipc.verify(mutant(), MATRIX), 'V-4'), [])   # the real classes TS-2, TE-1w, TE-3 stay excused

    def test_the_exempt_map_is_the_base_s_even_when_the_candidate_drops_the_key(self):
        # The test of the first round that the rewrite by action had dropped (P3-4 of the review of 289).
        matrix = mutant()
        del matrix['rules']['destructive_exempt_actions']
        self.assertEqual(messages(ipc.verify(matrix, MATRIX), 'V-1'), [])          # TS-2 and friends stay exempt by the base
        self.assertTrue(messages(ipc.check_role(matrix, matrix['rules']), 'V-1 TS-2'))   # with no base there is no exemption

    def test_production_and_hom_classes_stay_refused(self):
        for target in ('P-3', 'H-6'):
            matrix = mutant()
            (klass(matrix, target) if target.startswith('P') else hom(matrix, target))['actions'].append('s3:DeleteObject')
            self.assertTrue(messages(ipc.check_role(matrix, MATRIX['rules']), f'V-1 {target}: destructive'), target)

    def test_the_matrix_carries_every_write_prefix_that_was_found_to_pass_as_a_read(self):
        prefixes = MATRIX['rules']['write_action_prefixes']
        names = ('Start', 'Restore', 'Replicate', 'Import', 'BatchImport', 'Bypass', 'ObjectOwnerOverride',
                 'Write', 'Reset', 'Enable', 'Apply', 'Revoke', 'Associate', 'Dissociate', 'Submit', 'Register')
        for name in names:
            self.assertIn(name, prefixes)
        actions = ('ecr:StartImageScan', 's3:RestoreObject', 's3:ReplicateObject', 'ecr:ImportRepository',
                   'ecr:BatchImportUpstreamImage', 's3:BypassGovernanceRetention', 's3:ObjectOwnerOverrideToBucketOwner',
                   's3:WriteGetObjectResponse', 's3:ResetSomething', 's3:EnableSomething', 'ecr:ApplySomething',
                   's3:RevokeSomething', 's3:AssociateAccessGrantsIdentityCenter', 's3:DissociateAccessGrantsIdentityCenter',
                   's3:SubmitMultiRegionAccessPointRoutes', 'ecr:RegisterPullTimeUpdateExclusion')
        for action in actions:
            self.assertTrue(ipc.is_write(action, prefixes), action)
            matrix = mutant()
            matrix['role']['classes'].append({'id': 'Z-2', 'sid': 'New', 'resource_class': 'x', 'actions': [action]})
            function(matrix, 'detection')['needs']['Z-2'] = [action]
            self.assertTrue(messages(ipc.verify(matrix, MATRIX), 'V-2 detection: read-only function requires write'), action)

    def test_no_real_action_of_the_matrix_is_reclassified_as_a_write_by_the_new_prefixes(self):
        prefixes = MATRIX['rules']['write_action_prefixes']
        for role in (MATRIX['role'], MATRIX['role_hom']):
            for item in role['classes']:
                for action in item['actions']:
                    if action.split(':', 1)[1].startswith(('Write', 'Reset', 'Enable', 'Apply', 'Revoke', 'Associate',
                                                          'Dissociate', 'Submit', 'Register', 'Start', 'Restore',
                                                          'Replicate', 'Import', 'BatchImport', 'Bypass', 'ObjectOwnerOverride')):
                        self.fail(f'{action} in {item["id"]} would now count as a write')
        self.assertEqual(ipc.verify(MATRIX), [])

    def test_a_candidate_that_drops_a_new_prefix_is_a_weakening(self):
        for name in ('Restore', 'Write', 'Register'):
            matrix = mutant()
            matrix['rules']['write_action_prefixes'].remove(name)
            self.assertTrue(messages(ipc.compare_rules(matrix['rules'], MATRIX['rules']), 'V-10 rules.write_action_prefixes'), name)


class ProtectedGateRules(unittest.TestCase):
    """V-6 and ``rules.pull_request_target_allowed``: the one named pull_request_target file of the protected gate
    (D60 5) is a name PLUS the SHA-256 of its exact content, both read from the base only."""

    GATE = ('name: gate\non:\n  pull_request_target:\n    branches: [develop]\npermissions:\n  contents: read\n'
            '  pull-requests: read\njobs:\n  gate:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo ok\n')

    @staticmethod
    def digest(text):
        return hashlib.sha256(text.encode('utf-8')).hexdigest()

    def tree(self, text=None, pinned=None, file='identity-gate.yml', pin=True):
        """A candidate tree with the gate file ``text`` and a base that pins ``pinned`` (default: the clean GATE)."""
        matrix = mutant()
        matrix['functions'] = [dict(item) for item in matrix['functions']]
        matrix['workflows'] = [item for item in matrix['workflows'] if item['file'] != file]   # the matrix may already install it
        function(matrix, 'identity_gate')['workflows'] = [file]
        matrix['workflows'].append({'file': file, 'function': 'identity_gate', 'triggers': ['pull_request_target'],
                                    'id_token': False, 'assumes_role': False})
        base = mutant()
        pins = {file: [self.digest(self.GATE if pinned is None else pinned)]} if pin else {}
        base['rules']['pull_request_target_allowed'] = pins
        matrix['rules']['pull_request_target_allowed'] = dict(pins)
        texts = dict(WORKFLOWS)
        texts[file] = self.GATE if text is None else text
        return matrix, base, texts

    def found(self, text, pinned=None):
        matrix, base, texts = self.tree(text, pinned=pinned)
        return ipc.verify(matrix, base, texts)

    def test_the_named_file_with_the_pinned_content_passes(self):
        matrix, base, texts = self.tree()
        self.assertEqual(ipc.verify(matrix, base, texts), [])

    def test_without_the_name_in_the_base_it_is_refused(self):
        matrix, base, texts = self.tree(pin=False)
        found = ipc.verify(matrix, base, texts)
        self.assertTrue(messages(found, 'V-6 identity-gate.yml: uses pull_request_target'))
        self.assertTrue(messages(found, 'V-6 identity-gate.yml: the matrix declares pull_request_target outside'))

    def test_any_other_content_of_the_pinned_name_is_refused_even_the_forms_a_list_of_texts_missed(self):
        # P2 of the second review of 289: contents write, the merge commit of the PR, a cache by key, secrets by index,
        # the head by index, a different case of the owner of an action, and a step that runs a script of the repo.
        changes = ('  contents: read\n', '  contents: write\n'), \
                  ('    steps:\n', '    steps:\n      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n'
                                    '        with:\n          ref: ${{ github.event.pull_request.merge_commit_sha }}\n'), \
                  ('    steps:\n', '    steps:\n      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0\n'
                                    '        with:\n          cache: pip\n'), \
                  ('      - run: echo ok\n', "      - run: echo ${{ secrets['X'] }}\n"), \
                  ('      - run: echo ok\n', '      - run: echo ${{ toJSON(secrets) }}\n'), \
                  ('      - run: echo ok\n', "      - run: echo ${{ github['event']['pull_request']['head']['sha'] }}\n"), \
                  ('      - run: echo ok\n', '      - uses: Actions/Cache@3d3c42e5aac5ba805825da76410c181273ba90b1\n'), \
                  ('      - run: echo ok\n', '      - run: python3 pipeline/scripts/anything.py\n'), \
                  ('      - run: echo ok\n', '      - run: echo ok\n      # a comment is content too\n'), \
                  ('runs-on: ubuntu-24.04', 'runs-on: self-hosted'), \
                  ('name: gate\n', 'name: gate\nenv:\n  PYTHONPATH: x\n'), \
                  ('echo ok\n', 'echo ok\n\n')
        for old, new in changes:
            self.assertEqual(self.GATE.count(old), 1, old)
            found = self.found(self.GATE.replace(old, new))
            self.assertTrue(messages(found, 'V-6 identity-gate.yml: the content'), (old, new))

    def test_the_pin_is_of_bytes_not_of_text_a_changed_line_ending_is_another_content(self):
        with tempfile.TemporaryDirectory() as scratch:
            (Path(scratch) / 'a.yml').write_bytes(self.GATE.replace('\n', '\r\n').encode())
            text = ipc._read_workflows(scratch)['a.yml']
            self.assertIn('\r\n', text)
            self.assertNotEqual(self.digest(text), self.digest(self.GATE))
        self.assertTrue(messages(self.found(self.GATE.replace('\n', '\r\n')), 'V-6 identity-gate.yml: the content'))

    def test_a_candidate_that_pins_its_own_content_changes_nothing_the_base_applies(self):
        # The inert first step: a candidate that adds a name or a digest to the key is not judged by it.
        evil = self.GATE.replace('  contents: read\n', '  contents: write\n')
        matrix, base, texts = self.tree(evil, pinned=self.GATE)
        matrix['rules']['pull_request_target_allowed'] = {'identity-gate.yml': [self.digest(self.GATE), self.digest(evil)],
                                                         'other.yml': ['0' * 64]}
        found = ipc.verify(matrix, base, texts)
        self.assertTrue(messages(found, 'V-6 identity-gate.yml: the content'))
        self.assertEqual(messages(found, 'V-10 rules.pull_request_target_allowed'), [])       # not a violation: it is inert
        notes = ipc.inert_additions(matrix['rules'], ipc.effective_rules(matrix['rules'], base['rules'], base))
        self.assertEqual(len(notes), 2)
        self.assertTrue(any('identity-gate.yml' in item and self.digest(evil) in item for item in notes))
        self.assertTrue(any('other.yml' in item and 'the name' in item for item in notes))

    def test_changing_the_gate_takes_two_prs_the_first_adds_a_digest_and_changes_no_file(self):
        new = self.GATE.replace('echo ok', 'echo changed')
        matrix, base, texts = self.tree()                                  # PR 1: the file is the old one, the key lists both
        matrix['rules']['pull_request_target_allowed'] = {'identity-gate.yml': [self.digest(self.GATE), self.digest(new)]}
        self.assertEqual(ipc.verify(matrix, base, texts), [])
        base['rules']['pull_request_target_allowed'] = matrix['rules']['pull_request_target_allowed']   # PR 1 landed
        matrix2, base2, texts2 = self.tree(new)                            # PR 2: the new content, the key drops the old digest
        matrix2['rules']['pull_request_target_allowed'] = {'identity-gate.yml': [self.digest(new)]}
        base2['rules']['pull_request_target_allowed'] = base['rules']['pull_request_target_allowed']
        self.assertEqual(ipc.verify(matrix2, base2, texts2), [])
        matrix3, base3, texts3 = self.tree(new)                            # the new content in one PR with the old base
        self.assertTrue(messages(ipc.verify(matrix3, base3, texts3), 'V-6 identity-gate.yml: the content'))

    def test_a_bare_list_of_names_pins_nothing(self):
        matrix, base, texts = self.tree()
        base['rules']['pull_request_target_allowed'] = ['identity-gate.yml']
        matrix['rules']['pull_request_target_allowed'] = ['identity-gate.yml']
        found = ipc.verify(matrix, base, texts)
        self.assertTrue(messages(found, 'V-6 identity-gate.yml: the content'))
        self.assertEqual(ipc.effective_rules(matrix['rules'], base['rules'])['pull_request_target_allowed'], {'identity-gate.yml': []})

    def test_another_file_with_pull_request_target_is_refused_even_when_the_gate_is_pinned(self):
        matrix, base, texts = self.tree()
        texts['other.yml'] = self.GATE
        self.assertTrue(messages(ipc.verify(matrix, base, texts), 'V-6 other.yml: uses pull_request_target'))

    def test_the_gate_runs_only_by_pull_request_target(self):
        text = self.GATE.replace('on:\n  pull_request_target:\n    branches: [develop]\n',
                                 'on:\n  pull_request_target:\n  pull_request:\n  workflow_dispatch:\n')
        matrix, base, texts = self.tree(text, pinned=text)
        matrix['workflows'][-1]['triggers'] = ['pull_request', 'pull_request_target', 'workflow_dispatch']
        self.assertTrue(messages(ipc.verify(matrix, base, texts), 'V-6 identity-gate.yml: the protected gate runs only by'))

    def test_the_gate_has_no_token_and_no_role_even_when_the_content_is_pinned(self):
        for extra in ('  id-token: write\n', '  contents: read\n  id-token: write\n'):
            text = self.GATE.replace('  pull-requests: read\n', extra)
            matrix, base, texts = self.tree(text, pinned=text)
            matrix['workflows'][-1]['id_token'] = True
            self.assertTrue(messages(ipc.verify(matrix, base, texts), 'V-6 identity-gate.yml: the protected gate has no id-token'), extra)

    def test_on_top_of_the_pin_the_gate_may_not_use_a_secret_a_cache_or_the_head_of_the_pr(self):
        for line, what in (('      - run: echo ${{ secrets.TOKEN }}\n', 'a secret'),
                           ('      - uses: actions/cache@v4\n', 'a cache'),
                           ('      - run: echo ${{ github.head_ref }}\n', 'the head ref of the PR'),
                           ('      - run: echo ${{ github.event.pull_request.head.sha }}\n', 'the head of the PR'),
                           ('      - run: git fetch origin refs/pull/1/head\n', 'a pull request ref')):
            text = self.GATE + line
            matrix, base, texts = self.tree(text, pinned=text)
            self.assertTrue(messages(ipc.verify(matrix, base, texts), f'V-6 identity-gate.yml: the protected gate may not use {what}'), line)

    def test_a_comment_that_names_the_forbidden_things_is_not_a_use_when_the_content_is_pinned(self):
        text = self.GATE + '      # secrets.X and actions/cache and github.head_ref\n'
        matrix, base, texts = self.tree(text, pinned=text)
        self.assertEqual(messages(ipc.verify(matrix, base, texts), 'V-6'), [])

    # An `on` the line reader cannot read (P2 of the second review of 289): the same pwn request, four valid YAML forms.
    HIDDEN_ON = {
        'space before the colon': ('on:\n', 'on :\n'),
        'flow list on the next line': ('on:\n  pull_request_target:\n    branches: [develop]\n', 'on:\n  [pull_request_target]\n'),
        'flow map on the next line': ('on:\n  pull_request_target:\n    branches: [develop]\n', 'on:\n  {pull_request_target: {branches: [develop]}}\n'),
        'alias': ('on:\n  pull_request_target:\n    branches: [develop]\n', 'x-events: &events [pull_request_target]\non: *events\n'),
    }
    PWN = ('  contents: read\n', '  contents: write\n')

    def hidden(self, how):
        old, new = self.HIDDEN_ON[how]
        text = self.GATE.replace(old, new)
        self.assertNotEqual(text, self.GATE, how)
        return text

    def test_the_pin_is_checked_whatever_the_line_reader_saw_of_the_triggers(self):
        # (a) the digest is checked for every workflow the base names: the pwn request in a hidden `on` is another content
        for how in self.HIDDEN_ON:
            text = self.hidden(how).replace(*self.PWN)
            matrix, base, texts = self.tree(text, pinned=self.GATE)
            matrix['workflows'][-1]['triggers'] = []
            self.assertNotIn('pull_request_target', ipc.scan_workflow(text)['triggers'], how)       # the reader does not see it
            self.assertTrue(messages(ipc.verify(matrix, base, texts), 'V-6 identity-gate.yml: the content'), how)

    def test_an_on_with_no_readable_trigger_is_refused_in_every_workflow(self):
        # (b) fail closed: zero triggers (or an alias) is a violation, even when the matrix declares zero and the
        # content is the pinned one, and for a workflow that is not the gate
        for how in self.HIDDEN_ON:
            text = self.hidden(how)
            matrix, base, texts = self.tree(text, pinned=text)
            matrix['workflows'][-1]['triggers'] = []
            self.assertTrue(messages(ipc.verify(matrix, base, texts), 'V-6 identity-gate.yml: the triggers (on) cannot be read'), how)
            matrix, base, texts = self.tree(pin=False)
            texts['hidden.yml'] = text
            matrix['workflows'].append({'file': 'hidden.yml', 'function': 'identity_gate', 'triggers': [], 'id_token': False,
                                        'assumes_role': False})
            self.assertTrue(messages(ipc.verify(matrix, base, texts), 'V-6 hidden.yml: the triggers (on) cannot be read'), how)

    def test_the_readable_forms_of_on_are_not_refused_and_the_real_workflows_have_triggers(self):
        for text, expected in (('on: push\n', ['push']), ('on: [push, pull_request]\n', ['pull_request', 'push']),
                               ('on:\n  push:\n  workflow_dispatch:\n', ['push', 'workflow_dispatch']),
                               ('on:\n  - push\n', ['push']), ('"on":\n  schedule:\n', ['schedule'])):
            scanned = ipc.scan_workflow(f'name: x\n{text}jobs: {{}}\n')
            self.assertEqual((scanned['triggers'], ipc.on_unreadable(f'name: x\n{text}')), (expected, False), text)
        for name, body in WORKFLOWS.items():
            scanned = ipc.scan_workflow(body)
            self.assertTrue(scanned['triggers'] and not ipc.on_unreadable(body), name)

    # Round 4 (P3 of the reviews of 289): forms of `on` the line reader reads only in part, in a workflow the base does not name.
    def other(self, text):
        matrix, base, texts = self.tree(pin=False)
        del texts['identity-gate.yml']
        matrix['workflows'] = [item for item in matrix['workflows'] if item['file'] != 'identity-gate.yml']
        function(matrix, 'identity_gate')['workflows'] = []
        texts['other.yml'] = text
        matrix['workflows'].append({'file': 'other.yml', 'function': 'identity_gate', 'triggers': ipc.scan_workflow(text)['triggers'],
                                    'id_token': False, 'assumes_role': False})
        function(matrix, 'identity_gate')['workflows'] = ['other.yml']
        return ipc.verify(matrix, base, texts)

    PARTIAL = {
        'a flow list that does not close on the line': 'on: [push,\n  pull_request_target]\n',
        'a flow map that does not close on the line': 'on: {push: {},\n  pull_request_target: {}}\n',
        'a ? key next to a visible trigger': 'on:\n  push:\n  ? pull_request_target\n  : {}\n',
        'a tagged key': 'on:\n  push:\n  !!str pull_request_target:\n',
        'an anchored key': 'on:\n  push:\n  &a pull_request_target:\n',
        'an escape in a key': 'on:\n  push:\n  "pull_request_\\x74arget":\n',
        'an escape in a flow list that closes': 'on: ["push", "pull_request_\\u0074arget"]\n',
        'an escape in a list item': 'on:\n  - push\n  - "pull_request_\\x74arget"\n',
        'a quoted on key with a flow list that does not close': '"on": [push,\n  pull_request_target]\n',
        'a single-quoted on key with a ? key': "'on':\n  push:\n  ? pull_request_target\n  : {}\n",
    }

    def workflow(self, on):
        return f'name: x\n{on}permissions:\n  contents: read\njobs:\n  j:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo ok\n'

    def test_a_trigger_hidden_in_a_form_the_reader_reads_in_part_is_refused_outside_the_named_gate(self):
        for how, on in self.PARTIAL.items():
            found = self.other(self.workflow(on))
            self.assertTrue(messages(found, 'V-6 other.yml'), how)
        self.assertTrue(messages(self.other(self.workflow(self.PARTIAL['a flow list that does not close on the line'])),
                                 'V-6 other.yml: a flow value of on that does not close'))
        self.assertTrue(messages(self.other(self.workflow(self.PARTIAL['a ? key next to a visible trigger'])),
                                 'V-6 other.yml: a ? (complex) key in on'))
        for how in ('a quoted on key with a flow list that does not close', 'a single-quoted on key with a ? key'):
            self.assertTrue(messages(self.other(self.workflow(self.PARTIAL[how])), 'V-6 other.yml: a '), how)
        for how in ('a quoted on key with a flow list that does not close',):
            self.assertTrue(messages(self.other(self.workflow(self.PARTIAL[how])), 'V-6 other.yml: a flow value'), how)
        self.assertTrue(messages(self.other(self.workflow(self.PARTIAL['an escape in a key'])),
                                 'V-6 other.yml: an escape'))
        self.assertTrue(messages(self.other(self.workflow(self.PARTIAL['an escape in a flow list that closes'])),
                                 'V-6 other.yml: an escape'))

    def test_the_word_pull_request_target_outside_a_comment_is_refused_outside_the_named_gate(self):
        for line in ('      - run: echo pull_request_target\n', '      - run: echo ok # pull_request_target\n    x: !tag pull_request_target\n'):
            found = self.other(self.workflow('on:\n  push:\n') + line)
            self.assertTrue(messages(found, 'V-6 other.yml: the word pull_request_target'), line)
        found = self.other(self.workflow('on:\n  push:\n') + '      # pull_request_target in a comment\n')
        self.assertEqual(messages(found, 'V-6 other.yml'), [])
        found = self.other(self.workflow('on:\n  push:\n') + '      - run: echo ok # pull_request_target\n')
        self.assertEqual(messages(found, 'V-6 other.yml'), [])

    def test_the_legitimate_forms_of_on_are_not_refused(self):
        for on in ('on: push\n', 'on: [push, pull_request]\n', 'on: {push: {}}\n', '"on": [push]\n',
                   'on:\n  push:\n    branches: [develop,\n      main]\n    paths:\n      - "a/**"\n  workflow_dispatch:\n',
                   'on:\n  schedule:\n    - cron: "0 6 * * *"\n', 'on:\n  workflow_dispatch:\n    inputs:\n      x:\n        description: "a \\"b\\""\n'):
            self.assertEqual(ipc.on_hidden_forms(self.workflow(on)), [], on)
            self.assertFalse(ipc.mentions_pull_request_target(self.workflow(on)), on)

    # P3 reservation of the gate (#234): the forms that hide a trigger are closed by the rule of #292 for the whole file, and each
    # one has a test that says WHICH rule closes it. Escaped line breaks inside double quotes, and an anchor with an escape defined
    # outside the on block (reviews 7177257836 and 7177208858).
    HIDDEN_BY_ESCAPED_LINE_BREAK = {
        'a list item': 'on:\n  - push\n  - "pull_request_\\\n    target"\n',
        'a list item, another point of the name': 'on:\n  - push\n  - "pull_re\\\n    quest_target"\n',
        'a key': 'on:\n  push:\n  "pull_request\\\n    _target":\n',
        'a flow list that closes on its first line': 'on: ["push", "pull_request_\\\n  target"]\n',
        'a description of an input': 'on:\n  workflow_dispatch:\n    inputs:\n      x:\n        description: "a \\\n          b"\n',
    }
    HIDDEN_BY_AN_ANCHOR_OUTSIDE_ON = {
        'an anchor in env used as a key': 'env:\n  N: &n "pull_request_\\x74arget"\non:\n  push:\n  *n : {}\n',
        'an anchor at the top used in a flow list': 'x-names: &n "pull_request_\\x74arget"\non: [push, *n]\n',
        'an anchor merged with a key': 'x-base: &b {a: 1}\non:\n  push:\n    <<: *b\n',
        'an anchor in a job env': 'jobs_env: &e {K: "pull_request_\\u0074arget"}\non:\n  push:\n  *e : {}\n',
    }

    def test_the_forms_that_hide_a_trigger_are_closed_by_the_rule_of_the_whole_file_of_292(self):
        for how, on in self.HIDDEN_BY_ESCAPED_LINE_BREAK.items():
            text = self.workflow(on)
            self.assertIn('a quote that does not close on its line', ipc.unsupported_forms(text), how)      # the rule of 292
            self.assertTrue(messages(self.other(text), 'V-6 other.yml: unsupported YAML form, a quote that does not close'), how)
        for how, on in self.HIDDEN_BY_AN_ANCHOR_OUTSIDE_ON.items():
            text = self.workflow(on)
            forms = ipc.unsupported_forms(text)
            self.assertTrue('a YAML anchor' in forms and ('a YAML alias' in forms), (how, forms))             # the rule of 292
            found = self.other(text)
            self.assertTrue(messages(found, 'V-6 other.yml: unsupported YAML form, a YAML anchor'), how)
            self.assertTrue(messages(found, 'V-6 other.yml: unsupported YAML form, a YAML alias'), how)
        # the on block rules of this gate do not see the anchor outside the block: the whole-file rule is what closes it
        self.assertEqual(ipc.on_hidden_forms(self.workflow(self.HIDDEN_BY_AN_ANCHOR_OUTSIDE_ON['an anchor in env used as a key'])), [])
        # and the named gate is NOT refused for them: it is judged by its digest (R12-03 and J06 of the reviews of 4b3f982)
        for extra in ('x: &a b\n', 'y: !!str c\n', 'z: *a\n', '? k\n: v\n'):
            text = self.GATE.replace('name: gate\n', 'name: gate\n' + extra)
            matrix, base, texts = self.tree(text, pinned=text)
            found = ipc.verify(matrix, base, texts)
            self.assertEqual(messages(found, 'V-6 identity-gate.yml: unsupported YAML form'), [], extra)
            self.assertEqual(messages(found, 'V-6'), [], extra)
            under_another_name = self.other(text.replace('pull_request_target', 'workflow_dispatch'))
            self.assertTrue(messages(under_another_name, 'V-6 other.yml: unsupported YAML form'), extra)

    def test_a_legitimate_escape_in_an_input_of_the_on_block_is_refused_with_a_message_that_explains_it(self):
        # P3 of the reviews of 289 and 290: `default: "\x41"` in an input is refused (fail closed), and the message says why and what to do
        refused = self.workflow('on:\n  workflow_dispatch:\n    inputs:\n      x:\n        default: "\\x41"\n')
        found = self.other(refused)
        message = messages(found, 'V-6 other.yml: an escape')
        self.assertTrue(message)
        self.assertIn('refused even in an input value', message[0])
        self.assertIn('single quotes', message[0])
        self.assertIn('move it out of the on block', message[0])
        # what the message says to do works: single quotes (no escapes there) and the same text outside the on block
        for ok in ('on:\n  workflow_dispatch:\n    inputs:\n      x:\n        default: \'\\x41\'\n',
                   'on:\n  workflow_dispatch:\n', 'on:\n  workflow_dispatch:\n    inputs:\n      x:\n        default: "plain"\n'):
            self.assertEqual(ipc.on_hidden_forms(self.workflow(ok)), [], ok)
        # an escape outside the on block is not an on block form (the unsupported forms rule only looks at keys there)
        self.assertEqual(ipc.on_hidden_forms(self.workflow('on:\n  push:\nenv:\n  X: "\\x41"\n')), [])

    def test_the_word_violation_says_how_to_fix_it(self):
        found = self.other(self.workflow('on:\n  push:\n') + '      - run: echo pull_request_target\n')
        message = messages(found, 'V-6 other.yml: the word pull_request_target')
        self.assertTrue(message)
        self.assertIn('rewrite the mention', message[0])
        self.assertIn('exception map', message[0])
        self.assertIn('in a trigger, a name or a run line', message[0])

    def test_marks_inside_quotes_and_the_exempt_run_are_not_unsupported_forms(self):
        # mutants R10-07, D09, D11 and D13 of the reviews of 292: each has an input that tells it from the original
        for line in ('name: "a, !t"', 'name: "x: !!str y"', "name: '[!t]'", 'name: "a, *b"', "name: 'x: &c y'"):          # R10-07
            self.assertEqual(ipc.unsupported_forms(f'{line}\n'), [], line)
        steps = 'jobs:\n  j:\n    steps:\n      - run: echo a, *b ; echo x: !t ; echo [&c] ; echo ? ; echo a: *d\n'
        self.assertEqual(ipc.unsupported_forms(steps), [])                                                          # D09: the inline run
        self.assertEqual(ipc.unsupported_forms(steps.replace('- run:', '- name: n\n        run:')), [])
        for line in ('"a: !t": 1', "'b, *c': 2", '"[&d]": 3', "'x: *e': 4"):                                       # D11: a quote at column 0
            self.assertEqual(ipc.unsupported_forms(f'{line}\n'), [], line)
        for header in ('"steps":', "'steps':", 'steps:'):                                                          # D13: steps between quotes
            quoted = f'jobs:\n  j:\n    {header}\n      - run: echo a, *b\n'
            self.assertEqual(ipc.unsupported_forms(quoted), [], header)
        # the same marks OUTSIDE quotes and outside an exempt run are still refused
        self.assertIn('a YAML tag', ipc.unsupported_forms('name: x, !t\nk: [!t]\n'))
        self.assertIn('a YAML alias', ipc.unsupported_forms('k: [a, *b]\n'))
        self.assertIn('a YAML anchor', ipc.unsupported_forms('k: {a: &c 1}\n'))
        self.assertIn('a YAML alias', ipc.unsupported_forms('jobs:\n  j:\n    nosteps:\n      - run: echo a, *b\n'))

    def test_the_named_gate_is_not_judged_by_the_word_rules_its_digest_holds_it(self):
        matrix, base, texts = self.tree()
        self.assertEqual(messages(ipc.verify(matrix, base, texts), 'V-6'), [])       # it names the trigger and is pinned

    def test_an_anchor_a_tag_a_block_scalar_and_a_quoted_on_are_unreadable(self):
        # mutants R02, R03, R04 and R09 of the reviews of 289: each branch of on_unreadable needs its own case
        for on in ('on: &events [push]\n', 'on: !!seq [push]\n', 'on: |\n  push\n', 'on: >\n  push\n', 'on: *events\n',
                   '"on": *events\n', "'on': &events [push]\n", '"on": !!seq [push]\n', "'on': |\n  push\n"):
            self.assertTrue(ipc.on_unreadable(self.workflow(on)), on)
            matrix, base, texts = self.tree(pin=False)
            texts['hidden.yml'] = self.workflow(on)
            matrix['workflows'].append({'file': 'hidden.yml', 'function': 'identity_gate', 'triggers': ipc.scan_workflow(texts['hidden.yml'])['triggers'],
                                        'id_token': False, 'assumes_role': False})
            self.assertTrue(messages(ipc.verify(matrix, base, texts), 'V-6 hidden.yml: the triggers (on) cannot be read'), on)
        for on in ('on: push\n', '"on": push\n', 'on: [push]\n', 'on:\n  push:\n'):
            self.assertFalse(ipc.on_unreadable(self.workflow(on)), on)

    def test_pull_request_target_without_a_workflow_on_disk_but_in_the_matrix(self):
        matrix, base, texts = self.tree(pin=False)
        del texts['identity-gate.yml']
        self.assertTrue(messages(ipc.verify(matrix, base, texts), 'V-6 identity-gate.yml: the matrix declares pull_request_target'))


class BaseMatrixOption(unittest.TestCase):
    """``--base-matrix FILE``: the protected gate has the PR as plain data, so the base rules come from a file."""

    def tree(self, root, matrix):
        (root / ipc.MATRIX).parent.mkdir(parents=True, exist_ok=True)
        (root / ipc.MATRIX).write_text(json.dumps(matrix), encoding='utf-8')
        (root / ipc.WORKFLOWS).mkdir(parents=True, exist_ok=True)
        for name, body in WORKFLOWS.items():
            (root / ipc.WORKFLOWS / name).write_text(body, encoding='utf-8')

    def test_exit_codes_with_a_base_matrix_file(self):
        with tempfile.TemporaryDirectory() as scratch:
            root, base_file = Path(scratch) / 'pr', Path(scratch) / 'base.json'
            base_file.write_text(json.dumps(MATRIX), encoding='utf-8')
            self.tree(root, MATRIX)
            self.assertEqual(run(['--repo-root', str(root), '--base-matrix', str(base_file)]), 0)
            weak = mutant()
            weak['rules']['untrusted_triggers'].remove('push')
            self.tree(root, weak)
            self.assertEqual(run(['--repo-root', str(root), '--base-matrix', str(base_file)]), 1)
            self.assertEqual(run(['--repo-root', str(root), '--base-matrix', str(Path(scratch) / 'missing.json')]), 2)
            base_file.write_text('{', encoding='utf-8')
            self.assertEqual(run(['--repo-root', str(root), '--base-matrix', str(base_file)]), 2)

    def test_the_cli_prints_the_inert_first_step_and_still_exits_zero(self):
        # P3 of the reviews of 289: the CI prints one INFO per addition the candidate makes to the pin; nothing tested the print.
        with tempfile.TemporaryDirectory() as scratch:
            root, base_file = Path(scratch) / 'pr', Path(scratch) / 'base.json'
            base_file.write_text(json.dumps(MATRIX), encoding='utf-8')
            added = mutant()
            added['rules']['pull_request_target_allowed'] = {'identity-gate.yml': ['a' * 64]}
            self.tree(root, added)
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                code = ipc.main(['--repo-root', str(root), '--base-matrix', str(base_file)])
            self.assertEqual(code, 0)
            self.assertIn('INFO inert first step: rules.pull_request_target_allowed identity-gate.yml', out.getvalue())
            self.assertIn('inert until the base has it', out.getvalue())
            clean = io.StringIO()
            self.tree(root, MATRIX)
            with contextlib.redirect_stdout(clean), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(ipc.main(['--repo-root', str(root), '--base-matrix', str(base_file)]), 0)
            self.assertNotIn('INFO inert first step', clean.getvalue())

    def test_base_ref_and_base_matrix_are_exclusive(self):
        # With a ref that EXISTS: without the exclusivity the check would run and pass (exit 0), so exit 2 proves it.
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch) / 'pr'
            self.tree(root, MATRIX)
            git = ['git', '-C', str(root), '-c', 'user.name=t', '-c', 'user.email=t@example.invalid', '-c', 'commit.gpgsign=false']
            subprocess.run(['git', 'init', '-q', str(root)], check=True, capture_output=True)
            subprocess.run(git + ['add', '.'], check=True, capture_output=True)
            subprocess.run(git + ['commit', '-q', '-m', 'base'], check=True, capture_output=True)
            (Path(scratch) / 'b.json').write_text(json.dumps(MATRIX), encoding='utf-8')
            self.assertEqual(run(['--repo-root', str(root), '--base-ref', 'HEAD']), 0)
            self.assertEqual(run(['--repo-root', str(root), '--base-matrix', str(Path(scratch) / 'b.json')]), 0)
            self.assertEqual(run(['--repo-root', str(root), '--base-ref', 'HEAD', '--base-matrix', str(Path(scratch) / 'b.json')]), 2)

    def test_the_pr_tree_is_not_a_git_repository_and_the_check_does_not_need_one(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch) / 'pr'
            self.tree(root, MATRIX)
            (Path(scratch) / 'b.json').write_text(json.dumps(MATRIX), encoding='utf-8')
            self.assertFalse((root / '.git').exists())
            self.assertEqual(run(['--repo-root', str(root), '--base-matrix', str(Path(scratch) / 'b.json')]), 0)


class HomTrustPinned(unittest.TestCase):
    def test_a_hom_trust_with_a_fixed_ref_is_stricter_and_passes_while_dev_keeps_the_prefix_rule(self):
        matrix = mutant()
        matrix['role_hom']['trust']['subject_wildcard_count'] = 0
        matrix['role_hom']['trust']['subject_wildcards_after'] = None
        self.assertEqual(messages(ipc.verify(matrix, MATRIX), 'V-7'), [])
        matrix['role']['trust']['subject_wildcard_count'] = 0
        self.assertTrue(messages(ipc.verify(matrix, MATRIX), 'V-7 T-R4:'))
        matrix = mutant()
        matrix['role_hom']['trust']['subject_wildcard_count'] = 2
        self.assertTrue(messages(ipc.verify(matrix, MATRIX), 'V-7 T-R4 (HOM)'))

    def test_a_boolean_wildcard_count_is_not_a_count(self):
        # P3-1 of the first review: False == 0 passed the fixed-ref branch and True == 1 the prefix rule.
        for role, value in (('role_hom', False), ('role_hom', True), ('role', True), ('role', False)):
            matrix = mutant()
            matrix[role]['trust']['subject_wildcard_count'] = value
            self.assertTrue(messages(ipc.verify(matrix, MATRIX), 'V-7 T-R4'), (role, value))


class EffectiveReconciliation(unittest.TestCase):
    def doc(self, *rows, environment='DEV', scope=None):
        return {'schema': 'identity-effective-observations/v1', 'role_environment': environment,
                'scope': [f'{a}@{c}' for a, c, _ in rows] if scope is None else scope,
                'observations': [{'action': a, 'class': c, 'result': r} for a, c, r in rows]}

    def full(self, result='ALLOWED', skip=()):
        """A probe of every read action granted by the present DEV role."""
        rows = [(action, item['id'], result) for item in MATRIX['role']['classes'] for action in item['actions']
                if not ipc.is_write(action, MATRIX['rules']['write_action_prefixes'])]
        return self.doc(*[row for row in rows if f'{row[0]}@{row[1]}' not in skip], scope='full')

    def test_the_gap_confirmed_absent_and_a_granted_read_allowed_are_clean(self):
        findings, unobserved = ipc.reconcile_effective(matrix_before_g6(), self.doc(
            ('s3:GetLifecycleConfiguration', 'P-1', 'DENIED'), ('s3:ListBucket', 'P-1', 'ALLOWED')))
        self.assertEqual(findings, [])
        self.assertIn('s3:GetBucketPolicy@P-1', unobserved)
        self.assertNotIn('s3:ListBucket@P-1', unobserved)

    def test_e1_the_matrix_grants_what_the_role_denies(self):
        findings, _ = ipc.reconcile_effective(MATRIX, self.doc(('s3:ListBucket', 'P-1', 'DENIED')))
        self.assertEqual(findings, ['E-1 s3:ListBucket@P-1: the matrix grants it but the role was DENIED'])

    def test_e2_the_gap_is_closed_in_the_role_but_the_matrix_still_declares_it(self):
        findings, _ = ipc.reconcile_effective(matrix_before_g6(), self.doc(('s3:GetLifecycleConfiguration', 'P-1', 'ALLOWED')))
        self.assertEqual(len(findings), 1)
        self.assertTrue(findings[0].startswith('E-2 s3:GetLifecycleConfiguration@P-1'))

    def test_e3_the_role_allows_what_the_matrix_does_not_grant(self):
        findings, _ = ipc.reconcile_effective(MATRIX, self.doc(('iam:GetRole', 'P-1', 'ALLOWED'), scope=['s3:ListBucket@P-1']) | {
            'observations': [{'action': 'iam:GetRole', 'class': 'P-1', 'result': 'ALLOWED'},
                             {'action': 's3:ListBucket', 'class': 'P-1', 'result': 'ALLOWED'}]})
        self.assertEqual(findings, ['E-3 iam:GetRole@P-1: observed ALLOWED but the matrix does not grant it'])

    def test_e4_error_is_inconclusive_never_a_pass(self):
        findings, _ = ipc.reconcile_effective(MATRIX, self.doc(('s3:ListBucket', 'P-1', 'ERROR')))
        self.assertTrue(findings[0].startswith('E-4 s3:ListBucket@P-1'))

    def test_e4_contradictory_observations_of_one_action_are_inconclusive(self):
        document = self.doc(('s3:ListBucket', 'P-1', 'ALLOWED'), ('s3:ListBucket', 'P-1', 'DENIED'))
        findings, _ = ipc.reconcile_effective(MATRIX, document)
        self.assertEqual(len(findings), 1)
        self.assertTrue(findings[0].startswith('E-4 s3:ListBucket@P-1: contradictory'))

    def test_e5_an_action_in_the_claimed_scope_that_was_not_observed(self):
        document = self.doc(('s3:ListBucket', 'P-1', 'ALLOWED'), scope=['s3:ListBucket@P-1', 's3:GetBucketPolicy@P-1'])
        findings, _ = ipc.reconcile_effective(MATRIX, document)
        self.assertEqual(findings, ['E-5 s3:GetBucketPolicy@P-1: in the claimed scope and not observed'])

    def test_a_full_probe_is_clean_and_a_partial_one_is_not(self):
        self.assertEqual(ipc.reconcile_effective(MATRIX, self.full())[0], [])
        findings, _ = ipc.reconcile_effective(MATRIX, self.full(skip=('s3:GetObject@P-2', 'ecr:BatchGetImage@P-4a')))
        self.assertEqual(sorted(findings), ['E-5 ecr:BatchGetImage@P-4a: in the claimed scope and not observed',
                                            'E-5 s3:GetObject@P-2: in the claimed scope and not observed'])
        findings, _ = ipc.reconcile_effective(MATRIX, self.full(skip=('s3:GetLifecycleConfiguration@P-1',)))
        self.assertEqual(len(findings), 1)  # lifecycle must be probed along with the other granted reads
        self.assertTrue(findings[0].startswith('E-5 s3:GetLifecycleConfiguration@P-1'))

    def test_a_full_scope_does_not_require_a_write_to_be_probed(self):
        required = [key for key in ipc.reconcile_effective(MATRIX, self.full(skip=('s3:ListBucket@P-1',)))[0]]
        self.assertEqual(required, ['E-5 s3:ListBucket@P-1: in the claimed scope and not observed'])
        self.assertNotIn('E-5 s3:PutObject@P-3', ' '.join(ipc.reconcile_effective(MATRIX, self.full())[0]))

    def test_the_hom_role_has_no_gap_in_the_dev_list(self):
        findings, _ = ipc.reconcile_effective(MATRIX, self.doc(('s3:GetLifecycleConfiguration', 'H-1', 'ALLOWED'), environment='HOM'))
        self.assertEqual(findings, [])

    def test_bad_documents_are_input_errors(self):
        good = self.doc(('s3:ListBucket', 'P-1', 'ALLOWED'))
        bad = [{}, self.doc(environment='PROD'), dict(good, schema='v0'), self.doc(('s3:ListBucket', 'P-1', 'MAYBE')),
               dict(good, observations=[]), dict(good, observations=None), dict(good, observations=['x']),
               {key: value for key, value in good.items() if key != 'scope'}, dict(good, scope=[]), dict(good, scope='partial'),
               dict(good, scope=['s3:Nope@P-1']), dict(good, scope=[3]), dict(good, scope=None)]
        for document in bad:
            with self.assertRaises(ipc.InputError, msg=document):
                ipc.reconcile_effective(MATRIX, document)

    def test_cli_exit_codes(self):
        with tempfile.TemporaryDirectory() as scratch:
            path = Path(scratch) / 'obs.json'
            cases = ((self.doc(('s3:GetLifecycleConfiguration', 'P-1', 'ALLOWED')), 0),
                     (self.doc(('s3:GetLifecycleConfiguration', 'P-1', 'DENIED')), 1),
                     (self.full(), 0),
                     (self.full(skip=('s3:GetObject@P-2',)), 1),        # partial: not a pass
                     (self.doc(('s3:ListBucket', 'P-1', 'DENIED')), 1),
                     (dict(self.doc(('s3:ListBucket', 'P-1', 'ALLOWED')), observations=[]), 2),   # empty
                     ({'schema': 'x'}, 2))
            for document, expected in cases:
                path.write_text(json.dumps(document), encoding='utf-8')
                self.assertEqual(run(['--repo-root', str(ROOT), '--observations', str(path)]), expected, document.get('scope'))
            path.write_text('', encoding='utf-8')                        # an empty file
            self.assertEqual(run(['--repo-root', str(ROOT), '--observations', str(path)]), 2)
            path.write_text('{"schema": "identity-effective-observations/v1", "role_envi', encoding='utf-8')  # truncated
            self.assertEqual(run(['--repo-root', str(ROOT), '--observations', str(path)]), 2)
            self.assertEqual(run(['--repo-root', str(ROOT), '--observations', str(Path(scratch) / 'missing.json')]), 2)


class RulesV10EveryKey(unittest.TestCase):
    """P3-3 of the second review of #249: every key V-10 compares has a test that removing it breaks."""

    def test_removing_one_item_of_each_compared_key_is_refused(self):
        keys = ('write_action_prefixes', 'forbidden_services', 'forbidden_actions', 'forbidden_in_production',
                'untrusted_triggers', 'production_classes')
        for key in keys:
            for item in MATRIX['rules'][key]:
                matrix = mutant()
                matrix['rules'][key].remove(item)
                found = ipc.compare_rules(matrix['rules'], MATRIX['rules'])
                self.assertEqual(found, [f'V-10 rules.{key}: candidate removes [{item!r}]'], (key, item))
                self.assertIn('V-10', ids(ipc.verify(matrix, MATRIX)), (key, item))

    def test_emptying_each_compared_key_or_dropping_it_is_refused(self):
        for key in ('write_action_prefixes', 'forbidden_services', 'forbidden_actions', 'forbidden_in_production',
                    'untrusted_triggers', 'production_classes'):
            for how in ('empty', 'drop'):
                matrix = mutant()
                if how == 'empty':
                    matrix['rules'][key] = []
                else:
                    del matrix['rules'][key]
                self.assertTrue(messages(ipc.compare_rules(matrix['rules'], MATRIX['rules']), f'V-10 rules.{key}'), (key, how))

    def test_a_weaker_write_prefix_list_lets_a_write_pass_as_a_read_so_the_base_is_applied(self):
        matrix = mutant()
        matrix['rules']['write_action_prefixes'].remove('Put')
        function(matrix, 'detection')['needs']['P-3'] = ['s3:PutObject']
        matrix['role']['classes'][2]['actions']  # P-3 grants PutObject
        found = ipc.verify(matrix, MATRIX)
        self.assertIn('V-10', ids(found))
        self.assertTrue(messages(found, 'V-2 detection: read-only function requires write s3:PutObject'))

    def test_adding_to_the_compared_keys_is_not_a_weakening(self):
        matrix = mutant()
        for key in ('write_action_prefixes', 'forbidden_services', 'forbidden_actions', 'untrusted_triggers'):
            matrix['rules'][key].append('Zz' if key == 'write_action_prefixes' else 'zz')
        self.assertEqual(ipc.compare_rules(matrix['rules'], MATRIX['rules']), [])


class CandidateMatrixPath(unittest.TestCase):
    """P3-2 of the second review of #249: the candidate matrix is read at one path, with no fallback."""

    def test_a_tree_with_the_matrix_only_at_the_old_path_is_an_input_error_not_a_pass(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            old = root / 'policies' / 'identity' / 'matriz-identidades-autonomia.json'
            old.parent.mkdir(parents=True)
            old.write_text(json.dumps(MATRIX), encoding='utf-8')
            (root / ipc.WORKFLOWS).mkdir(parents=True)
            for name, body in WORKFLOWS.items():
                (root / ipc.WORKFLOWS / name).write_text(body, encoding='utf-8')
            self.assertEqual(run(['--repo-root', scratch]), 2)

    def test_a_matrix_at_the_old_path_never_overrides_the_one_at_the_current_path(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            for relative, document in (('policies/identity/matriz-identidades-autonomia.json', MATRIX), (ipc.MATRIX, {**MATRIX, 'role_hom': None})):
                (root / relative).parent.mkdir(parents=True, exist_ok=True)
                (root / relative).write_text(json.dumps(document), encoding='utf-8')
            (root / ipc.WORKFLOWS).mkdir(parents=True)
            for name, body in WORKFLOWS.items():
                (root / ipc.WORKFLOWS / name).write_text(body, encoding='utf-8')
            self.assertEqual(run(['--repo-root', scratch]), 1)  # the current path is the one judged

    def test_the_verifier_names_no_other_matrix_path(self):
        self.assertEqual(ipc.MATRIX.count('identity/'), 1)
        self.assertNotIn('policies/identity', _SCRIPT.read_text(encoding='utf-8').replace('# Outside policies/', ''))


# ---------------------------------------------------------------------------------------------------
# A3 (#218): the one secretsmanager action the role may carry, the read of the merge credential secret.

SECRET_ACTION = 'secretsmanager:GetSecretValue'
MERGE_WORKFLOWS = ('mechanical-update.yml', 'mechanical-update-open.yml')


def with_secret_class(matrix):
    """The matrix with the class S-1 and the auto_merge need. A no-op when the matrix already has them, so the same
    tests judge the step that lands the rules key and the step that lands the class."""
    matrix = copy.deepcopy(matrix)
    if not any(item['id'] == 'S-1' for item in matrix['role']['classes']):
        matrix['role']['classes'].append({'id': 'S-1', 'sid': 'MergeCredentialSecretRead', 'resource_class': 'x',
                                          'actions': [SECRET_ACTION]})
    function(matrix, 'auto_merge')['needs'] = {'S-1': [SECRET_ACTION]}
    return _with_workflow_flags(matrix, True)


class SecretReadOnlyForTheMergeCredential(unittest.TestCase):
    """The forbidden service secretsmanager stays forbidden. The one allowance is a map class -> exact actions read
    from the base only (like the destructive exemption), and only auto_merge may use the class."""

    def test_the_base_names_exactly_one_class_with_one_read_action(self):
        self.assertEqual(MATRIX['rules']['secret_read_exempt_actions'], {'S-1': [SECRET_ACTION]})
        self.assertIn('secretsmanager', MATRIX['rules']['forbidden_services'])

    def test_the_class_with_the_exact_action_passes_with_the_base_map(self):
        matrix = with_secret_class(MATRIX)
        self.assertEqual(messages(ipc.verify(matrix, MATRIX), 'V-1 '), [])
        self.assertEqual(messages(ipc.verify(matrix, MATRIX), 'V-3'), [])
        self.assertEqual(messages(ipc.verify(matrix, MATRIX), 'V-11'), [])

    def test_any_other_secretsmanager_action_is_refused_even_in_the_exempt_class(self):
        for action in ('secretsmanager:PutSecretValue', 'secretsmanager:ListSecrets', 'secretsmanager:DescribeSecret',
                       'secretsmanager:BatchGetSecretValue', 'secretsmanager:*', 'ssm:GetParameter', 'kms:Decrypt'):
            matrix = with_secret_class(MATRIX)
            klass(matrix, 'S-1')['actions'].append(action)
            self.assertTrue(messages(ipc.verify(matrix, MATRIX), 'V-1 S-1'), action)

    def test_the_same_action_in_another_class_is_refused(self):
        for class_id in ('P-1', 'P-2', 'P-3', 'TE-3'):
            matrix = with_secret_class(MATRIX)
            klass(matrix, class_id)['actions'].append(SECRET_ACTION)
            self.assertTrue(messages(ipc.verify(matrix, MATRIX), f'V-1 {class_id}: forbidden service'), class_id)

    def test_a_class_outside_the_map_is_refused_whatever_its_name(self):
        for name in ('S-2', 'S-9', 'P-9', 'TS-9'):
            matrix = with_secret_class(MATRIX)
            matrix['role']['classes'].append({'id': name, 'sid': 'New', 'resource_class': 'x', 'actions': [SECRET_ACTION]})
            self.assertTrue(messages(ipc.verify(matrix, MATRIX), f'V-1 {name}: forbidden service'), name)

    def test_only_auto_merge_may_use_the_class(self):
        for other in ('build_publish', 'detection', 'conformance_tests', 'independent_read', 'sign'):
            matrix = with_secret_class(MATRIX)
            function(matrix, other)['needs']['S-1'] = [SECRET_ACTION]
            self.assertTrue(messages(ipc.verify(matrix, MATRIX), f'V-4 {other}: uses the secret read class S-1'), other)
        self.assertEqual(messages(ipc.verify(with_secret_class(MATRIX), MATRIX), 'V-4'), [])

    def test_a_candidate_cannot_widen_the_map_and_the_base_map_is_applied(self):
        matrix = with_secret_class(MATRIX)
        matrix['role']['classes'].append({'id': 'S-2', 'sid': 'New', 'resource_class': 'x', 'actions': [SECRET_ACTION]})
        matrix['rules']['secret_read_exempt_actions']['S-2'] = [SECRET_ACTION]
        found = ipc.verify(matrix, MATRIX)
        self.assertTrue(messages(found, 'V-10 rules.secret_read_exempt_actions: candidate adds the class S-2'))
        self.assertTrue(messages(found, 'V-1 S-2: forbidden service'))
        matrix = with_secret_class(MATRIX)
        matrix['rules']['secret_read_exempt_actions']['S-1'].append('secretsmanager:PutSecretValue')
        klass(matrix, 'S-1')['actions'].append('secretsmanager:PutSecretValue')
        found = ipc.verify(matrix, MATRIX)
        self.assertTrue(messages(found, "V-10 rules.secret_read_exempt_actions S-1: candidate adds ['secretsmanager:PutSecretValue']"))
        self.assertTrue(messages(found, 'V-1 S-1: forbidden service in secretsmanager:PutSecretValue'))

    def test_a_base_without_the_key_exempts_nothing_so_the_key_lands_first(self):
        old_base = mutant()
        del old_base['rules']['secret_read_exempt_actions']
        matrix = with_secret_class(MATRIX)
        found = ipc.verify(matrix, old_base)
        self.assertTrue(messages(found, 'V-10 rules.secret_read_exempt_actions: candidate adds the class S-1'))
        self.assertTrue(messages(found, 'V-1 S-1: forbidden service'))
        self.assertEqual(ipc.effective_rules(matrix['rules'], old_base['rules'], old_base)['secret_read_exempt_actions'], {})
        # With no base there is no exemption either: the candidate's own key is never trusted by check_role alone.
        self.assertEqual(ipc.secret_map({}), {})
        self.assertTrue(messages(ipc.check_role(matrix, {**matrix['rules'], 'secret_read_exempt_actions': {}}), 'V-1 S-1'))

    def test_the_candidate_dropping_the_key_does_not_remove_the_base_allowance(self):
        matrix = with_secret_class(MATRIX)
        del matrix['rules']['secret_read_exempt_actions']
        self.assertEqual(messages(ipc.verify(matrix, MATRIX), 'V-1 '), [])

    def test_a_write_prefix_never_hides_in_the_read_class(self):
        # GetSecretValue is a read, so auto_merge stays read-only (V-2); a write action added to the need is refused.
        matrix = with_secret_class(MATRIX)
        self.assertEqual(messages(ipc.verify(matrix, MATRIX), 'V-2'), [])
        function(matrix, 'auto_merge')['needs']['S-1'].append('secretsmanager:PutSecretValue')
        found = ipc.verify(matrix, MATRIX)
        self.assertTrue(messages(found, 'V-2 auto_merge'))
        self.assertTrue(messages(found, 'V-3 auto_merge'))


class SecretClassIsClosedToTheExactSetOfTheBase(unittest.TestCase):
    """Codex A (#427, 7472568583): the class the base names holds the exact actions the base gives it, and nothing else."""

    OUTSIDE = 'is outside the exact set of rules.secret_read_exempt_actions'

    def judged(self, mutate, needs=None):
        matrix = with_secret_class(MATRIX)
        klass(matrix, 'S-1')['actions'].extend(mutate)
        if needs is not None:
            function(matrix, 'auto_merge')['needs']['S-1'].extend(needs)
        return ipc.verify(matrix, MATRIX)

    def test_the_exact_set_alone_is_clean(self):
        self.assertEqual(messages(self.judged([]), 'V-1'), [])

    def test_a_read_of_an_allowed_service_is_refused_in_the_class_and_in_the_need(self):
        found = self.judged(['s3:GetObject'], ['s3:GetObject'])
        self.assertTrue([item for item in found if item.startswith('V-1 S-1') and self.OUTSIDE in item and 's3:GetObject' in item], found)

    def test_a_write_of_an_allowed_service_is_refused_even_without_a_need(self):
        found = self.judged(['s3:PutObject'])           # declared in the class and in no function need
        self.assertTrue([item for item in found if item.startswith('V-1 S-1') and self.OUTSIDE in item and 's3:PutObject' in item], found)

    def test_another_spelling_of_the_same_action_is_refused(self):
        for spelling in ('SecretsManager:GetSecretValue', 'secretsmanager:getsecretvalue', 'SECRETSMANAGER:GetSecretValue'):
            with self.subTest(spelling=spelling):
                found = self.judged([spelling])
                self.assertTrue([item for item in found if item.startswith('V-1 S-1') and self.OUTSIDE in item and spelling in item], found)
        matrix = with_secret_class(MATRIX)
        klass(matrix, 'S-1')['actions'] = ['SecretsManager:GetSecretValue']        # in place of the exact action
        self.assertTrue([item for item in ipc.verify(matrix, MATRIX) if self.OUTSIDE in item])

    def test_a_class_the_base_does_not_name_is_not_closed_by_this_rule(self):
        # the rule closes only the class of the map; another class keeps its own checks (V-1, V-3, V-4 and the others)
        matrix = copy.deepcopy(MATRIX)
        klass(matrix, 'P-1')['actions'] = list(klass(matrix, 'P-1')['actions']) + ['s3:GetObject']
        self.assertEqual([item for item in ipc.verify(matrix, MATRIX) if self.OUTSIDE in item], [])

    def test_the_step_that_lands_the_key_has_no_class_to_close(self):
        # PR-1 shape: the base gives the key and the matrix declares no S-1 yet, so nothing is declared and nothing is refused
        matrix = copy.deepcopy(MATRIX)
        matrix['role']['classes'] = [item for item in matrix['role']['classes'] if item['id'] != 'S-1']
        function(matrix, 'auto_merge')['needs'].pop('S-1', None)
        self.assertEqual([item for item in ipc.verify(matrix, MATRIX) if self.OUTSIDE in item], [])


class SecretClassWorkflowsAreFixedByTheBase(unittest.TestCase):
    """Claude C (#427, P3 2): a workflow that may use the secret read class is named by the base, like
    ``pull_request_target_allowed``. A new one needs an earlier change, visible in review, that the base already has."""

    NEW = 'new-merge-workflow.yml'

    def bound(self, matrix, function_side=True, workflow_side=True):
        if function_side:
            function(matrix, 'auto_merge')['workflows'].append(self.NEW)
        if workflow_side:
            matrix['workflows'].append({'file': self.NEW, 'function': 'auto_merge', 'triggers': ['workflow_dispatch'],
                                        'id_token': True, 'assumes_role': True})
        return matrix

    def refused(self, found):
        return [item for item in found if item.startswith('V-4 auto_merge') and self.NEW in item
                and 'rules.secret_read_exempt_workflows' in item]

    def test_the_two_workflows_of_the_base_are_clean(self):
        self.assertEqual(messages(ipc.verify(with_secret_class(MATRIX), MATRIX), 'V-4'), [])
        self.assertEqual(sorted(MATRIX['rules']['secret_read_exempt_workflows']['S-1']),
                         ['mechanical-update-open.yml', 'mechanical-update.yml'])

    def test_a_new_workflow_bound_to_auto_merge_on_both_sides_is_refused(self):
        self.assertTrue(self.refused(ipc.verify(self.bound(with_secret_class(MATRIX)), MATRIX)))

    def test_a_new_workflow_bound_on_one_side_only_is_refused_too(self):
        for function_side, workflow_side in ((True, False), (False, True)):
            with self.subTest(function_side=function_side, workflow_side=workflow_side):
                matrix = self.bound(with_secret_class(MATRIX), function_side, workflow_side)
                self.assertTrue(self.refused(ipc.verify(matrix, MATRIX)))

    def test_a_candidate_that_adds_it_to_the_list_is_still_refused_and_the_addition_is_inert(self):
        matrix = self.bound(with_secret_class(MATRIX))
        matrix['rules']['secret_read_exempt_workflows']['S-1'].append(self.NEW)
        self.assertTrue(self.refused(ipc.verify(matrix, MATRIX)))
        notes = ipc.inert_additions(matrix['rules'], ipc.effective_rules(matrix['rules'], MATRIX['rules'], MATRIX))
        self.assertTrue([n for n in notes if 'secret_read_exempt_workflows' in n and self.NEW in n and 'inert' in n], notes)

    def test_the_candidate_cannot_drop_the_list_to_loosen_it(self):
        matrix = self.bound(with_secret_class(MATRIX))
        del matrix['rules']['secret_read_exempt_workflows']
        self.assertTrue(self.refused(ipc.verify(matrix, MATRIX)))

    def test_a_base_without_the_list_lets_no_workflow_use_the_class(self):
        old_base = copy.deepcopy(MATRIX)
        del old_base['rules']['secret_read_exempt_workflows']
        found = ipc.verify(with_secret_class(MATRIX), old_base)
        for name in ('mechanical-update.yml', 'mechanical-update-open.yml'):
            self.assertTrue([item for item in found if item.startswith('V-4 auto_merge') and name in item], (name, found))

    def test_the_list_does_not_replace_the_one_function_rule(self):
        matrix = with_secret_class(MATRIX)
        function(matrix, 'detection')['needs']['S-1'] = ['secretsmanager:GetSecretValue']
        found = ipc.verify(matrix, MATRIX)
        self.assertTrue([item for item in found if item.startswith('V-4 detection') and 'only auto_merge may use' in item], found)

    def test_a_workflow_that_differs_from_a_listed_name_only_in_case_is_refused(self):
        """Claude C (#435, P3 W6): the name is compared exactly. On a Linux runner ``Mechanical-Update.yml`` is another file."""
        matrix = with_secret_class(MATRIX)
        for listed in ('mechanical-update.yml', 'mechanical-update-open.yml'):
            with self.subTest(listed=listed):
                other = listed[0].upper() + listed[1:]
                candidate = copy.deepcopy(matrix)
                function(candidate, 'auto_merge')['workflows'].append(other)
                candidate['workflows'].append({'file': other, 'function': 'auto_merge', 'triggers': ['workflow_dispatch'],
                                               'id_token': True, 'assumes_role': True})
                found = ipc.verify(candidate, MATRIX)
                self.assertTrue([item for item in found if item.startswith('V-4 auto_merge') and other in item
                                 and 'rules.secret_read_exempt_workflows' in item], found)

    def test_a_base_value_that_is_not_a_list_is_not_a_list_of_one(self):
        """Claude C (#435, P3 W7): a base that holds the text ``"mechanical-update.yml"`` allows no workflow."""
        base = copy.deepcopy(MATRIX)
        base['rules']['secret_read_exempt_workflows'] = {'S-1': 'mechanical-update.yml'}
        found = ipc.verify(with_secret_class(MATRIX), base)
        for name in ('mechanical-update.yml', 'mechanical-update-open.yml'):
            self.assertTrue([item for item in found if item.startswith('V-4 auto_merge') and name in item], (name, found))

    def test_the_step_that_binds_the_class_is_judged_by_the_base_that_already_has_the_list(self):
        """Codex A (#428, 7474908301): the base of this step (the list landed first, inert, with no class) already governs
        it. The two nominal workflows pass; a third consumer is refused."""
        base = copy.deepcopy(MATRIX)
        base['role']['classes'] = [item for item in base['role']['classes'] if item['id'] != 'S-1']
        function(base, 'auto_merge')['needs'] = {}
        for item in base['workflows']:
            if item['function'] == 'auto_merge':
                item['id_token'] = item['assumes_role'] = False
        self.assertEqual(messages(ipc.verify(MATRIX, base), 'V-4'), [])
        self.assertTrue(self.refused(ipc.verify(self.bound(with_secret_class(MATRIX)), base)))


class ActionSpellingIsReadWithoutCase(unittest.TestCase):
    """OP 1 and Claude C (#427, P3 1): IAM reads the service prefix and the action name without case, so the V-1 and V-2
    lists cannot be compared literally. The prefix must be lowercase, and the lists and the write prefixes ignore case."""

    def with_action(self, class_id, action, need_for='detection'):
        matrix = copy.deepcopy(MATRIX)
        klass(matrix, class_id)['actions'].append(action)
        function(matrix, need_for)['needs'].setdefault(class_id, []).append(action)
        return ipc.verify(matrix, MATRIX)

    def test_a_service_prefix_that_is_not_lowercase_is_refused_in_any_class(self):
        for action in ('SecretsManager:GetSecretValue', 'IAM:PassRole', 'Kms:Decrypt', 'S3:GetObject', 'ECR:DescribeImages'):
            with self.subTest(action=action):
                found = self.with_action('P-1', action)
                self.assertTrue([item for item in found if item.startswith('V-1 P-1') and 'not lowercase' in item and action in item], found)

    def test_a_forbidden_service_in_another_spelling_is_still_a_forbidden_service(self):
        for action in ('SecretsManager:GetSecretValue', 'IAM:PassRole', 'KMS:Decrypt', 'Ssm:GetParameter'):
            with self.subTest(action=action):
                found = self.with_action('P-1', action)
                self.assertTrue([item for item in found if item.startswith('V-1 P-1') and 'forbidden service' in item and action in item], found)

    def test_the_forbidden_actions_ignore_case(self):
        found = self.with_action('P-1', 'STS:AssumeRole')
        self.assertTrue([item for item in found if item.startswith('V-1 P-1') and 'forbidden action' in item], found)

    def test_a_destructive_action_in_another_spelling_is_still_destructive(self):
        found = self.with_action('P-2', 's3:deleteobject')
        self.assertTrue([item for item in found if item.startswith('V-1 P-2') and 'destructive action' in item], found)

    def test_a_write_in_another_spelling_is_still_a_write_for_a_read_only_function(self):
        for action in ('ecr:putimage', 'ecr:PUTIMAGE', 's3:deleteobject'):
            with self.subTest(action=action):
                found = self.with_action('P-4a' if action.startswith('ecr') else 'P-2', action)
                self.assertTrue([item for item in found if item.startswith('V-2 detection')], found)

    def test_the_lowercase_actions_of_the_matrix_are_unchanged(self):
        self.assertEqual(messages(ipc.verify(MATRIX, MATRIX), 'V-1'), [])
        self.assertTrue(ipc.is_write('ecr:PutImage', ['Put']) and ipc.is_write('ecr:putimage', ['Put']))
        self.assertFalse(ipc.is_write('ecr:DescribeImages', ['Put']))


class MergeCredentialWorkflowsStayUnderV5(unittest.TestCase):
    """A3 gives the two workflows the shared role and the OIDC of today, with no Environment. V-5 is not relaxed."""

    TEXT = ('name: x\non:\n  workflow_dispatch:\npermissions:\n  contents: read\njobs:\n  merge:\n    permissions:\n'
            '      contents: read\n      id-token: write\n{env}    steps:\n      - uses: aws-actions/configure-aws-credentials@v4\n'
            '        with:\n          role-to-assume: ${{{{ vars.A_ROLE }}}}\n')

    def judge(self, env, matrix):
        texts = {name: self.TEXT.format(env=env) for name in MERGE_WORKFLOWS}
        found = ipc.verify(matrix, MATRIX, {**{k: v for k, v in WORKFLOWS.items() if k not in MERGE_WORKFLOWS}, **texts})
        return [item for item in found if any(name in item for name in MERGE_WORKFLOWS)]

    def test_with_the_modeled_function_and_no_environment_nothing_is_reported(self):
        self.assertEqual(self.judge('', with_secret_class(MATRIX)), [])

    def test_an_environment_is_still_refused(self):
        found = self.judge('    environment: factory-pat-read\n', with_secret_class(MATRIX))
        self.assertEqual(sorted(item.split(':')[0] for item in found if 'declares an environment' in item),
                         sorted(f'V-5 {name}' for name in MERGE_WORKFLOWS))

    def test_a_function_with_no_need_cannot_assume_the_role(self):
        matrix = with_secret_class(MATRIX)
        function(matrix, 'auto_merge')['needs'] = {}
        found = self.judge('', matrix)
        self.assertEqual(len([item for item in found if 'function auto_merge needs nothing' in item]), 2)

    def test_the_matrix_must_say_what_the_files_do(self):
        found = self.judge('', _with_workflow_flags(with_secret_class(MATRIX), False))
        self.assertEqual(len([item for item in found if 'id-token/role on disk differ from the matrix' in item]), 2)


class ServiceCaseIsNotAWayAround(unittest.TestCase):
    """IAM reads the service prefix without regard to case, so the verifier does too (V-1): a changed case of
    ``secretsmanager`` or ``sts`` is the same grant and is refused the same way."""

    def test_a_write_to_the_secret_with_another_case_of_the_service_is_refused(self):
        for action in ('SecretsManager:PutSecretValue', 'SECRETSMANAGER:DeleteSecret', 'IAM:PassRole', 'KMS:Decrypt'):
            matrix = with_secret_class(MATRIX)
            klass(matrix, 'S-1')['actions'].append(action)
            self.assertTrue(messages(ipc.verify(matrix, MATRIX), 'V-1 S-1: forbidden service'), action)

    def test_the_read_action_of_the_secret_is_refused_in_a_new_class_whatever_the_case(self):
        for action in ('SecretsManager:GetSecretValue', 'secretsmanager:GetSecretValue'):
            matrix = with_secret_class(MATRIX)
            matrix['role']['classes'].append({'id': 'S-9', 'sid': 'New', 'resource_class': 'x', 'actions': [action]})
            self.assertTrue(messages(ipc.verify(matrix, MATRIX), 'V-1 S-9: forbidden service'), action)

    def test_a_forbidden_action_with_another_case_of_the_service_is_refused(self):
        matrix = with_secret_class(MATRIX)
        klass(matrix, 'S-1')['actions'].append('STS:AssumeRole')
        self.assertTrue(messages(ipc.verify(matrix, MATRIX), 'V-1 S-1: forbidden action'))


def _with_workflow_flags(matrix, value):
    for entry in matrix['workflows']:
        if entry['file'] in MERGE_WORKFLOWS:
            entry['id_token'] = entry['assumes_role'] = value
    return matrix


if __name__ == '__main__':
    unittest.main()
