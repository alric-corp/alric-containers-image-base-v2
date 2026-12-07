"""Contraprovas da leitura da PAT por OIDC no Secrets Manager (#218, #241, A3): módulo ``mechanical_update_pat`` e os dois workflows.

Offline: o ``aws`` e o filho são simulados, nenhuma credencial é lida e a PAT real nunca aparece (só fixtures sem valor real).
"""
import io
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'pipeline' / 'scripts'))
import mechanical_update_pat as pat  # noqa: E402

TOKEN = 'ghp_' + 'F1xtureNotARealToken0123456789abcdefgh'  # 40 chars, fixture
SECRET_STRING = json.dumps({'github_pat': TOKEN})
SECRET_ID = 'fixture-prefix/github/mechanical-update'
ROLE = 'arn:aws:iam::' + '0' * 12 + ':role/fixture-shared-role'
ENV = {'MECHANICAL_UPDATE_PAT_SECRET_ID': SECRET_ID, 'FACTORY_V2_DEV_OPERATOR_ROLE_ARN': ROLE, 'PATH': '/usr/bin', 'AWS_ACCESS_KEY_ID': 'FIXTUREKEYID',
       'AWS_SECRET_ACCESS_KEY': 'fixture-secret', 'AWS_SESSION_TOKEN': 'fixture-session', 'ACTIONS_ID_TOKEN_REQUEST_URL': 'https://fixture.invalid',
       'RUNNER_TEMP': '/tmp/fixture'}
MERGE = ROOT / '.github/workflows/mechanical-update.yml'
OPEN = ROOT / '.github/workflows/mechanical-update-open.yml'


class Runner:
    """Replaces ``subprocess.run``: the first call (aws) answers as configured, the next (the child) records its environment."""

    def __init__(self, stdout=SECRET_STRING + '\n', stderr='', code=0, boom=None, child_code=0):
        self.stdout, self.stderr, self.code, self.boom, self.child_code = stdout, stderr, code, boom, child_code
        self.calls = []

    def __call__(self, command, **kw):
        self.calls.append((command, kw))
        if command and command[0] == 'aws':
            if self.boom:
                raise self.boom
            return subprocess.CompletedProcess(command, self.code, self.stdout, self.stderr)
        kw['stdout'].write(b'{"result": "fixture"}\n')
        return subprocess.CompletedProcess(command, self.child_code)


def run_main(argv, runner, environ=None):
    out, err = io.StringIO(), io.StringIO()
    code = pat.main(argv, environ=ENV if environ is None else environ, runner=runner, stdout=out, stderr=err)
    return code, out.getvalue(), err.getvalue()


class ConfigTests(unittest.TestCase):
    def test_valid_configuration(self):
        self.assertEqual(pat.config(ENV), (SECRET_ID, ROLE))

    def test_absent_empty_blank_or_malformed_variables_refuse(self):
        for var, value, reason in (('MECHANICAL_UPDATE_PAT_SECRET_ID', None, 'SECRET_ID_MISSING'), ('MECHANICAL_UPDATE_PAT_SECRET_ID', '', 'SECRET_ID_MISSING'),
                                   ('MECHANICAL_UPDATE_PAT_SECRET_ID', '  ', 'SECRET_ID_MISSING'), ('MECHANICAL_UPDATE_PAT_SECRET_ID', 'a/*', 'SECRET_ID_INVALID'),
                                   ('MECHANICAL_UPDATE_PAT_SECRET_ID', 'a b', 'SECRET_ID_INVALID'), ('FACTORY_V2_DEV_OPERATOR_ROLE_ARN', None, 'ROLE_ARN_MISSING'),
                                   ('FACTORY_V2_DEV_OPERATOR_ROLE_ARN', '', 'ROLE_ARN_MISSING'), ('FACTORY_V2_DEV_OPERATOR_ROLE_ARN', 'arn:aws:iam::1:role/x', 'ROLE_ARN_INVALID'),
                                   ('FACTORY_V2_DEV_OPERATOR_ROLE_ARN', 'arn:aws:iam::' + '0' * 12 + ':role/*', 'ROLE_ARN_INVALID')):
            env = dict(ENV)
            if value is None:
                del env[var]
            else:
                env[var] = value
            with self.assertRaises(pat.Refused) as caught:
                pat.config(env)
            self.assertEqual((caught.exception.code, caught.exception.reason), (64, reason), (var, value))

    def test_check_config_command(self):
        runner = Runner()
        self.assertEqual(run_main(['check-config'], runner)[0], 0)
        env = dict(ENV)
        env['FACTORY_V2_DEV_OPERATOR_ROLE_ARN'] = ''
        code, out, err = run_main(['check-config'], runner, env)
        self.assertEqual(code, 64)
        self.assertIn('ROLE_ARN_MISSING', err)
        self.assertEqual(runner.calls, [])  # no AWS call before the configuration is valid


class ReadTests(unittest.TestCase):
    def test_reads_awscurrent_in_us_east_1_with_one_read_action(self):
        runner = Runner()
        self.assertEqual(pat.read_secret(ENV, runner), TOKEN)  # the JSON key github_pat, not the raw string
        command, kw = runner.calls[0]
        self.assertEqual(command[:3], ['aws', 'secretsmanager', 'get-secret-value'])
        self.assertEqual(command[command.index('--version-stage') + 1], 'AWSCURRENT')
        self.assertEqual(command[command.index('--region') + 1], 'us-east-1')
        self.assertEqual(command[command.index('--secret-id') + 1], SECRET_ID)
        for write in ('put-secret-value', 'update-secret', 'delete-secret', 'rotate-secret', '*'):
            self.assertNotIn(write, ' '.join(command))
        self.assertEqual(kw['env']['AWS_DEFAULT_REGION'], 'us-east-1')
        self.assertNotIn('RUNNER_TEMP', kw['env'])

    def test_an_incomplete_aws_session_is_refused_before_the_cli(self):
        """Codex A (#428, P3): without the three session variables the helper never calls the CLI."""
        for missing in ('AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'AWS_SESSION_TOKEN'):
            for blank in (None, '', '  '):
                with self.subTest(missing=missing, blank=blank):
                    env = dict(ENV)
                    if blank is None:
                        del env[missing]
                    else:
                        env[missing] = blank
                    runner = Runner()
                    with self.assertRaises(pat.Refused) as raised:
                        pat.read_secret(env, runner)
                    self.assertEqual(raised.exception.reason, 'NO_CREDENTIALS')
                    self.assertEqual(runner.calls, [])

    def test_every_failure_is_closed_with_a_fixed_reason(self):
        def secret(text):
            return Runner(stdout=text + '\n')
        cases = (('empty', Runner(stdout=''), 'SECRET_EMPTY'), ('newline only', Runner(stdout='\n'), 'SECRET_EMPTY'), ('None text (no SecretString)', Runner(stdout='None\n'), 'SECRET_EMPTY'),
                 ('plain token, not JSON', secret(TOKEN), 'SECRET_JSON_INVALID'), ('invalid JSON', secret('{"github_pat": '), 'SECRET_JSON_INVALID'),
                 ('two documents', secret(SECRET_STRING + SECRET_STRING), 'SECRET_JSON_INVALID'),
                 ('array', secret(json.dumps([TOKEN])), 'SECRET_NOT_OBJECT'), ('string', secret(json.dumps(TOKEN)), 'SECRET_NOT_OBJECT'), ('null', secret('null'), 'SECRET_NOT_OBJECT'),
                 ('empty object', secret('{}'), 'SECRET_KEY_MISSING'), ('other key only', secret(json.dumps({'token': TOKEN})), 'SECRET_KEY_MISSING'),
                 ('case variant only', secret(json.dumps({'GITHUB_PAT': TOKEN})), 'SECRET_KEY_MISSING'), ('space variant only', secret(json.dumps({' github_pat': TOKEN})), 'SECRET_KEY_MISSING'),
                 ('duplicate key', secret('{"github_pat": "' + TOKEN + '", "github_pat": "' + TOKEN + '"}'), 'SECRET_KEY_DUPLICATE'),
                 ('duplicate key, last is empty', secret('{"github_pat": "' + TOKEN + '", "github_pat": ""}'), 'SECRET_KEY_DUPLICATE'),
                 ('extra key', secret(json.dumps({'github_pat': TOKEN, 'other': 'x'})), 'SECRET_KEY_UNEXPECTED'),
                 ('ambiguous case variant', secret(json.dumps({'github_pat': TOKEN, 'GITHUB_PAT': TOKEN})), 'SECRET_KEY_UNEXPECTED'),
                 ('empty value', secret(json.dumps({'github_pat': ''})), 'SECRET_VALUE_INVALID'), ('blank value', secret(json.dumps({'github_pat': '  '})), 'SECRET_VALUE_INVALID'),
                 ('null value', secret(json.dumps({'github_pat': None})), 'SECRET_VALUE_INVALID'), ('number value', secret(json.dumps({'github_pat': 12})), 'SECRET_VALUE_INVALID'),
                 ('object value', secret(json.dumps({'github_pat': {'a': TOKEN}})), 'SECRET_VALUE_INVALID'), ('list value', secret(json.dumps({'github_pat': [TOKEN]})), 'SECRET_VALUE_INVALID'),
                 ('bad format', secret(json.dumps({'github_pat': 'not-a-pat'})), 'SECRET_FORMAT_INVALID'),
                 ('inner newline', secret(json.dumps({'github_pat': TOKEN + '\nx'})), 'SECRET_FORMAT_INVALID'),
                 ('padded value', secret(json.dumps({'github_pat': ' ' + TOKEN})), 'SECRET_FORMAT_INVALID'),
                 ('AccessDenied', Runner(code=254, stderr='An error occurred (AccessDeniedException)'), 'ACCESS_DENIED'),
                 ('KMS', Runner(code=254, stderr='An error occurred (KMSInvalidStateException)'), 'KMS_ERROR'),
                 ('KMS access', Runner(code=254, stderr='AccessDeniedException: not authorized to perform kms:Decrypt'), 'KMS_ERROR'),
                 ('no version', Runner(code=254, stderr='ResourceNotFoundException: Secrets Manager cannot find the specified secret value for staging label: AWSCURRENT'), 'SECRET_NOT_FOUND'),
                 ('OIDC', Runner(code=255, stderr='An error occurred (InvalidIdentityToken) when calling the AssumeRoleWithWebIdentity operation'), 'OIDC_FAILURE'),
                 ('no credentials', Runner(code=255, stderr='Unable to locate credentials'), 'NO_CREDENTIALS'),
                 ('Secrets Manager error', Runner(code=254, stderr='InternalServiceError'), 'AWS_ERROR'),
                 ('no aws cli', Runner(boom=FileNotFoundError('aws')), 'AWS_CLI_UNAVAILABLE'),
                 ('timeout', Runner(boom=subprocess.TimeoutExpired('aws', 60)), 'AWS_CLI_UNAVAILABLE'))
        for name, runner, reason in cases:
            with self.subTest(name), self.assertRaises(pat.Refused) as caught:
                pat.read_secret(ENV, runner)
            self.assertEqual((caught.exception.code, caught.exception.reason), (65, reason))

    def test_the_format_length_floor_is_fixed_for_both_token_forms(self):
        # body lengths after the prefix: ghp_ needs 36 or more, github_pat_ needs 22 or more
        for prefix, floor in (('ghp_', 36), ('github_pat_', 22)):
            self.assertIsNotNone(pat.PAT_FORMAT.fullmatch(prefix + 'a' * floor), prefix)
            self.assertIsNotNone(pat.PAT_FORMAT.fullmatch(prefix + 'a' * (floor + 1)), prefix)
            self.assertIsNone(pat.PAT_FORMAT.fullmatch(prefix + 'a' * (floor - 1)), prefix)
            self.assertIsNone(pat.PAT_FORMAT.fullmatch(prefix), prefix)

    def test_reads_only_the_github_pat_key_in_both_token_forms(self):
        fine = 'github_pat_' + 'A1' * 15
        for value in (TOKEN, fine):
            self.assertEqual(pat.pat_from(json.dumps({'github_pat': value})), value)
        self.assertEqual(pat.pat_from(' {"github_pat":"' + TOKEN + '"}\n '), TOKEN)  # JSON whitespace around the object is not part of the value

    def test_a_refused_secret_never_echoes_the_value(self):
        for text in (json.dumps({'github_pat': TOKEN, 'other': 'x'}), '{"github_pat": "' + TOKEN + '", "github_pat": "' + TOKEN + '"}', json.dumps({'GITHUB_PAT': TOKEN}),
                     json.dumps([TOKEN]), TOKEN, json.dumps({'github_pat': TOKEN + '!'})):
            code, out, err = run_main(['run', '--child-stdout', '/nonexistent/x', '--', 'true'], Runner(stdout=text + '\n'))
            self.assertEqual((code, out), (65, ''), text)
            self.assertNotIn(TOKEN, err)
            self.assertRegex(err, r'^::error::PAT read refused: SECRET_[A-Z_]+\n$')

    def test_the_value_never_reaches_a_refusal(self):
        runner = Runner(code=254, stderr=f'AccessDeniedException {TOKEN}')
        code, out, err = run_main(['run', '--child-stdout', '/nonexistent/x', '--', 'true'], runner)
        self.assertEqual(code, 65)
        self.assertNotIn(TOKEN, out + err)
        self.assertEqual(out, '')


    def test_a_refusal_prints_only_the_fixed_reason_not_the_environment(self):
        code, out, err = run_main(['run', '--child-stdout', '/nonexistent/x', '--', 'true'], Runner(code=254, stderr='AccessDenied'))
        self.assertEqual(err, '::error::PAT read refused: ACCESS_DENIED\n')
        for value in ENV.values():
            self.assertNotIn(value, err)


class RunTests(unittest.TestCase):
    def go(self, runner=None, **extra):
        runner = runner or Runner()
        with tempfile.TemporaryDirectory() as tmp:
            sink = Path(tmp) / 'result.json'
            code, out, err = run_main(['run', '--child-stdout', str(sink), '--', 'python3', 'child.py'], runner, extra.get('environ'))
            data = sink.read_bytes() if sink.exists() else None
            files = [p.name for p in Path(tmp).iterdir()]
        return runner, code, out, err, data, files

    def test_masks_first_and_hands_the_pat_to_the_child_only(self):
        runner, code, out, err, data, files = self.go()
        self.assertEqual((code, out, err), (0, f'::add-mask::{TOKEN}\n', ''))
        self.assertEqual(files, ['result.json'])
        self.assertNotIn(TOKEN.encode(), data)
        self.assertNotIn(b'github_pat', runner.calls[1][1]['env'].get('FACTORY_MECHANICAL_UPDATE_PAT', '').encode())  # the child gets the value, not the JSON
        command, kw = runner.calls[1]
        self.assertEqual(command, ['python3', 'child.py'])
        self.assertEqual(kw['env']['FACTORY_MECHANICAL_UPDATE_PAT'], TOKEN)
        for name in kw['env']:
            self.assertFalse(name.startswith(('AWS_', 'ACTIONS_ID_TOKEN')), name)
        self.assertNotIn('MECHANICAL_UPDATE_PAT_SECRET_ID', kw['env'])
        self.assertNotIn('FACTORY_V2_DEV_OPERATOR_ROLE_ARN', kw['env'])
        self.assertNotIn('stdout', runner.calls[0][1])  # the aws answer is captured, not streamed to the log

    def test_the_exit_of_the_child_is_the_exit(self):
        for rc in (2, 3, 4):
            self.assertEqual(self.go(Runner(child_code=rc))[1], rc)

    def test_a_refusal_never_starts_the_child(self):
        for runner in (Runner(stdout=''), Runner(code=254, stderr='AccessDenied')):
            runner, code, out, err, data, files = self.go(runner)
            self.assertEqual(code, 65)
            self.assertEqual(len(runner.calls), 1)
            self.assertIsNone(data)
            self.assertEqual(out, '')

    def test_missing_variable_makes_no_aws_call(self):
        env = dict(ENV)
        del env['MECHANICAL_UPDATE_PAT_SECRET_ID']
        runner, code, out, err, data, files = self.go(environ=env)
        self.assertEqual((code, runner.calls, out), (64, [], ''))

    def test_an_existing_result_file_is_not_overwritten(self):
        runner = Runner()
        with tempfile.TemporaryDirectory() as tmp:
            sink = Path(tmp) / 'result.json'
            sink.write_bytes(b'old')
            code, out, err = run_main(['run', '--child-stdout', str(sink), '--', 'x'], runner)
            self.assertEqual((code, sink.read_bytes()), (66, b'old'))

    def test_no_command_is_a_refusal(self):
        self.assertEqual(run_main(['run', '--child-stdout', '/tmp/x', '--'], Runner())[0], 64)

    def test_the_source_has_no_account_arn_or_key_literal(self):
        text = (ROOT / 'pipeline/scripts/mechanical_update_pat.py').read_text(encoding='utf-8')
        self.assertIsNone(re.search(r'(?<![0-9])[0-9]{12}(?![0-9])', re.sub(r'\[0-9\]\{12\}', '', text)))
        self.assertNotIn('AKIA', text)
        for name in ('put-secret-value', 'update-secret', 'GITHUB_ENV', 'GITHUB_OUTPUT', 'GITHUB_STEP_SUMMARY'):
            self.assertNotIn(name, text)


def jobs_of(text):
    body = text[text.index('\njobs:\n') + 7:]
    parts = re.split(r'^  ([a-z_]+):\n', body, flags=re.M)
    return dict(zip(parts[1::2], parts[2::2]))


def problems(text, pat_job):
    """What breaks the PAT contract of one of the two workflows; empty when it holds."""
    out = []
    jobs = jobs_of(text)
    job = jobs.get(pat_job, '')
    if re.search(r'^on:\n(?:  .*\n)*?  (pull_request|pull_request_target|push|schedule|workflow_run)\b', text, flags=re.M):
        out.append('unauthorized trigger')
    if sorted(re.findall(r'secrets\.[A-Za-z0-9_]+', text)) != sorted(['secrets.DEV_CONFIG_ROLE'] * 4 + ['secrets.DEV_CONFIG_PAT_SECRET_ID'] * 3) or 'secrets:' in text:
        out.append('a secret context is used')   # only the masked role of #413 (four times) and the masked secret id (three); never the PAT
    if 'aws-access-key-id' in text or 'AWS_ACCESS_KEY_ID' in text:
        out.append('access key')
    for name, body in jobs.items():
        if name != pat_job and ('id-token' in body or 'environment:' in body or 'configure-aws-credentials' in body or 'mechanical_update_pat' in body):
            out.append(f'{name} touches OIDC, the environment or the PAT')
    if 'environment:' in text:
        out.append('an environment changes the OIDC subject; the shared role trusts the ref')
    if 'MECHANICAL_UPDATE_AWS_ROLE_ARN' in text or 'pat-read' in text or 'pat-reader' in text:
        out.append('the isolated role or environment of the superseded design')
    if '      id-token: write\n' not in job or '      contents: read\n' not in job:
        out.append('permissions')
    if f"    if: ${{{{ vars.MECHANICAL_UPDATE_ENABLED == 'true' && github.ref == 'refs/heads/develop' && " not in job or '.result ==' not in job.split('runs-on')[0]:
        out.append('gate of the job')
    if 'name: Confirm the activation and the ref exactly' not in job or 'steps.guard.outputs.enabled' not in job:
        out.append('guard step')
    for use in re.findall(r'uses:\s*(\S+)', text):
        if not re.fullmatch(r'(actions/(checkout|upload-artifact|download-artifact)|aws-actions/configure-aws-credentials)@[0-9a-f]{40}', use):
            out.append(f'action not pinned or not admitted: {use}')
    if 'actions/checkout' in job or 'actions/cache' in text or 'upload-artifact' in job or 'GITHUB_ENV' in job:
        out.append('the PAT job checks out, caches, uploads or writes the environment')
    if 'role-to-assume: ${{ secrets.DEV_CONFIG_ROLE }}' not in job or 'aws-region: us-east-1' not in job:
        out.append('role or region')
    i_check, i_role, i_run = (job.find(s) for s in ('mechanical_update_pat.py" check-config', 'configure-aws-credentials@', 'mechanical_update_pat.py" run '))
    if not 0 < i_check < i_role < i_run:
        out.append('order check-config, OIDC, run')
    if job.count('mechanical_update_pat.py" run ') != 1 or job.count('FACTORY_MECHANICAL_UPDATE_PAT') != 0:
        out.append('the PAT is not read in exactly one step by the wrapper')
    if 'pipeline/scripts/mechanical_update_pat.py pipeline/mechanical-update/D19.json' not in job or '[ "$got" = "$want" ]' not in job:
        out.append('the wrapper is not fetched from the protected SHA with the object id check')
    if '--child-stdout' not in job or 'echo "pat' in job or '::add-mask' in job.replace('mechanical_update_pat', ''):
        out.append('result path or manual mask')
    return out


class WorkflowTests(unittest.TestCase):
    CASES = ((MERGE, 'merge'), (OPEN, 'open'))

    def test_the_contract_holds(self):
        for path, job in self.CASES:
            self.assertEqual(problems(path.read_text(encoding='utf-8'), job), [], path.name)

    def test_unauthorized_workflow_shapes_are_refused(self):
        for path, job in self.CASES:
            for name, old, new, word in (
                    ('environment on the PAT job', '    timeout-minutes: 10\n    permissions:\n', '    timeout-minutes: 10\n    environment: factory-mechanical-update\n    permissions:\n', 'environment changes'),
                    ('isolated environment', '    timeout-minutes: 10\n    permissions:\n', '    timeout-minutes: 10\n    environment: factory-pat-read\n    permissions:\n', 'environment changes'),
                    ('isolated role variable', 'role-to-assume: ${{ secrets.DEV_CONFIG_ROLE }}', 'role-to-assume: ${{ vars.MECHANICAL_UPDATE_AWS_ROLE_ARN }}', 'superseded'),
                    ('no id-token', '      id-token: write\n', '', 'permissions'),
                    ('secret context', 'secrets.DEV_CONFIG_PAT_SECRET_ID }}\n          FACTORY_V2', 'secrets.X }}\n          FACTORY_V2', 'secret context'),
                    ('the secret id from the variable, which prints it in the log', 'secrets.DEV_CONFIG_PAT_SECRET_ID }}\n          FACTORY_V2', 'vars.MECHANICAL_UPDATE_PAT_SECRET_ID }}\n          FACTORY_V2', 'secret context'),
                    ('unpinned action', 'aws-actions/configure-aws-credentials@b47578312673ae6fa5b5096b330d9fbac3d116df # v4.2.1', 'aws-actions/configure-aws-credentials@v4', 'not pinned'),
                    ('another role source', 'role-to-assume: ${{ secrets.DEV_CONFIG_ROLE }}', 'role-to-assume: ${{ vars.OTHER }}', 'role or region'),
                    ('role from the variable, which prints it in the log', 'role-to-assume: ${{ secrets.DEV_CONFIG_ROLE }}', 'role-to-assume: ${{ vars.FACTORY_V2_DEV_OPERATOR_ROLE_ARN }}', 'role or region'),
                    ('a second secret', 'secrets.DEV_CONFIG_PAT_SECRET_ID }}\n          FACTORY_V2', 'secrets.DEV_CONFIG_ROLE }}\n          FACTORY_V2', 'secret context'),
                    ('access key', 'role-duration-seconds: 900\n', 'role-duration-seconds: 900\n          aws-access-key-id: x\n', 'access key'),
                    ('PR trigger', '\non:\n', '\non:\n  pull_request:\n', 'trigger'),
                    ('id-token in another job', '    runs-on: ubuntu-latest\n', '    runs-on: ubuntu-latest\n    permissions:\n      id-token: write\n', 'touches'),
                    ('unwrapped read', 'mechanical_update_pat.py" run ', 'x.py" run ', 'exactly one step')):
                with self.subTest(case=f'{path.name} {name}'):
                    text = path.read_text(encoding='utf-8')
                    if name == 'id-token in another job':  # first occurrence is in the read-only first job
                        first = text.index(old)
                        found = problems(text[:first] + new + text[first + len(old):], job)
                    else:
                        self.assertGreaterEqual(text.count(old), 1, old)
                        found = problems(text.replace(old, new) if text.count(old) == 1 else text.replace(old, new, 1), job)
                    self.assertTrue(any(word in f for f in found), (name, found))

    def test_merge_and_open_without_their_gates_are_refused(self):
        for path, job, gate in ((MERGE, 'merge', "needs.verify.outputs.result == 'ELIGIBLE'"), (OPEN, 'open', "needs.produce.outputs.result == 'PRODUCED'")):
            text = path.read_text(encoding='utf-8')
            for old, new in ((gate, 'true'), ("github.ref == 'refs/heads/develop' && " + gate, gate), ("vars.MECHANICAL_UPDATE_ENABLED == 'true' && github.ref", 'github.ref')):
                with self.subTest(case=f'{path.name} {old}'):
                    self.assertIn(old, text)
                    self.assertIn('gate of the job', problems(text.replace(old, new, 1), job))

    def test_the_other_jobs_keep_no_identity(self):
        for path, job in self.CASES:
            text = path.read_text(encoding='utf-8')
            self.assertEqual(text.count('id-token'), 1)
            self.assertEqual(text.count('environment:'), 0)
            self.assertEqual(text.count('configure-aws-credentials@'), 1)


if __name__ == '__main__':
    unittest.main()
