"""Offline tests of pipeline/scripts/identity_policy_check.py (#234), outside the CI discovery.

The tests run the verifier on the real matrix and on directed mutants of the matrix and of the
workflow texts. Every mutant must be reported with the expected rule id; the clean base must
report nothing. No AWS, no network.

Run from the repository root:
    <python> -m unittest discover -s build_tests -t build_tests -p 'test_identity_policy_check.py' -v
"""
import contextlib
import copy
import io
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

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
                  'build_publish', 'sign', 'approve_dev', 'promote_dev', 'approve_hom', 'promote_hom',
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
        function(matrix, 's3_records_preflight_read')['needs']['P-2'].append('s3:PutObject')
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
        matrix = mutant()
        function(matrix, 'promote_hom')['needs'] = {'P-4a': ['ecr:PutImage']}
        self.assertIn('V-8', ids(ipc.verify(matrix, MATRIX)))

    def test_hom_function_not_marked_pending(self):
        matrix = mutant()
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


if __name__ == '__main__':
    unittest.main()
