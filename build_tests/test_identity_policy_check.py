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


class S3RecordsNotGranted(unittest.TestCase):
    """P2-1 of the review D: the lifecycle read the #237 preflight needs is a declared gap."""

    def test_the_lifecycle_read_is_declared_as_a_gap_and_not_granted(self):
        line = function(MATRIX, 's3_records_preflight_read')
        self.assertEqual(line['not_granted'], ['s3:GetBucketLifecycleConfiguration@P-1'])
        self.assertNotIn('s3:GetBucketLifecycleConfiguration', klass(MATRIX, 'P-1')['actions'])
        gaps = {item['id']: item for item in MATRIX['gaps']}
        self.assertEqual(gaps['G-6']['env'], 'DEV')
        self.assertEqual(gaps['G-6']['missing_actions'], ['s3:GetBucketLifecycleConfiguration@P-1'])
        self.assertIn('PENDENTE', gaps['G-6']['adjustment'])
        self.assertEqual(gaps['G-7']['env'], 'HOM')

    def test_gap_removed_while_the_line_declares_it(self):
        matrix = mutant()
        matrix['gaps'] = [item for item in matrix['gaps'] if item['id'] != 'G-6']
        self.assertTrue(any(item.startswith('V-9') and 'no gap names it' in item for item in ipc.verify(matrix, MATRIX)))

    def test_gap_without_the_declaration_in_the_line(self):
        matrix = mutant()
        del function(matrix, 's3_records_preflight_read')['not_granted']
        self.assertTrue(any(item.startswith('V-9') and 'does not declare' in item for item in ipc.verify(matrix, MATRIX)))

    def test_declared_as_not_granted_but_the_class_grants_it(self):
        matrix = mutant()
        klass(matrix, 'P-1')['actions'].append('s3:GetBucketLifecycleConfiguration')
        self.assertTrue(any(item.startswith('V-9') and 'class grants it' in item for item in ipc.verify(matrix, MATRIX)))

    def test_a_write_cannot_be_declared_as_not_granted(self):
        matrix = mutant()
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
