"""Static and contract checks of the KI-08 workflow of the hosted S3 conformance (slice 1).

The workflow never runs here: these tests read ``.github/workflows/ki08-s3-conformance.yml`` with the
reader of the YAML subset of the KI-21 tests (``tests/contracts/test_promote_dev_workflow.py`` at
f99ffde, copied below because that file is not on the base), check each item of the request, run the
steps that only check and write files with synthetic values in bash, run the embedded token helper on
synthetic inputs, and check the command line of the runner against its own parser. No network, no AWS.
"""
import contextlib
import hashlib
import io
import json
import os
import re
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / '.github' / 'workflows' / 'ki08-s3-conformance.yml'
CI = ROOT / '.github' / 'workflows' / 'ci.yml'

GROUP = 'factory-v2-ki08-s3-conformance'

# The legacy corporate role name may not be written in the public tree, so the guard compares
# SHA-256 digests of the folded token with every window of the folded text.
# shortcut: exact-length windows over lowercase text, enough for names; use a token index if the list grows.
LEGACY_NAME_DIGESTS = (
    (5, 'bf5a35ba6c611a151e1fb85ed3e71908d9ce303d83848b662228dcad8e4c46f6'),
)


def legacy_name_in(text, digests=LEGACY_NAME_DIGESTS):
    folded = text.lower()
    return any(
        hashlib.sha256(folded[start:start + length].encode('utf-8')).hexdigest() == digest
        for length, digest in digests
        for start in range(len(folded) - length + 1)
    )

# The pins of ci.yml and of the KI-21 workflow (f99ffde), each a full commit.
PINS = {
    'actions/checkout': '3d3c42e5aac5ba805825da76410c181273ba90b1',
    'actions/setup-python': '6d4fd22b20465ccc0f7354476588e8df7c9ca0e0',
    'actions/upload-artifact': 'cf430e030ddbb5b0abf93d22962f4752f3646cd9',
}
VARIABLES = ('FACTORY_V2_DEV_ACCOUNT', 'FACTORY_V2_DEV_OPERATOR_ROLE_ARN', 'FACTORY_V2_DEV_S3_TEST_BUCKET',
             'FACTORY_V2_DEV_S3_TEST_UNVERSIONED_BUCKET', 'FACTORY_V2_DEV_S3_TEST_REGION')
RUNNER = '-P -s -m hosted.s3_conformance run'
SESSION = 'kiro-ki08-r${GITHUB_RUN_ID}-a${GITHUB_RUN_ATTEMPT}'
JOB_LIMIT = 120          # CL-11 OD-2: a window of at most 2 hours
RUNNER_LIMIT = 40        # below the 45 minutes after which botocore 1.43.114 refreshes a 3600 s session
STEP_NAMES = ['Record the start of the run', 'Check the dispatch inputs', 'Check the configuration',
              'Check out the requested commit', 'Confirm the checked-out commit', 'Set up Python',
              'Install the package with the aws extra', 'Plan the scenarios (no AWS call)',
              'Prepare the web identity profile', 'Run the conformance against hosted S3',
              'Upload the masked report (retention RD-09)', 'Verdict']

# Synthetic values of the right shapes; never real identifiers.
ACCOUNT = '111122223333'
ROLE = 'example-pipeline-role'
GOOD = {'FACTORY_V2_DEV_ACCOUNT': ACCOUNT, 'FACTORY_V2_DEV_OPERATOR_ROLE_ARN': f'arn:aws:iam::{ACCOUNT}:role/{ROLE}',
        'FACTORY_V2_DEV_S3_TEST_BUCKET': f'{ACCOUNT}-example-conformance',
        'FACTORY_V2_DEV_S3_TEST_UNVERSIONED_BUCKET': f'{ACCOUNT}-example-conformance-unversioned',
        'FACTORY_V2_DEV_S3_TEST_REGION': 'us-east-1'}


# A reader of the YAML subset of the workflow file: block mappings, block sequences of

def _indent(line):
    return len(line) - len(line.lstrip(' '))


def _scalar(text):
    if text[0] in '\'"':
        end = text.index(text[0], 1)
        if text[end + 1:].strip() and not text[end + 1:].strip().startswith('#'):
            raise ValueError(f'text after a quoted scalar: {text!r}')
        return text[1:end]
    value = re.sub(r'\s+#.*$', '', text)
    if value in ('true', 'false'):
        return value == 'true'
    if re.fullmatch(r'-?[0-9]+', value):
        return int(value)
    if value[0] in '[{&*!|>%@`':
        raise ValueError(f'construct outside the subset: {text!r}')
    return value


class _Reader:
    def __init__(self, text):
        if '\t' in text:
            raise ValueError('tab in the workflow file')
        self.lines = text.split('\n')
        self.at = 0

    def _skip(self):
        while self.at < len(self.lines) and (not self.lines[self.at].strip()
                                             or self.lines[self.at].lstrip().startswith('#')):
            self.at += 1

    def block(self, parent):
        self._skip()
        if self.at >= len(self.lines) or _indent(self.lines[self.at]) <= parent:
            raise ValueError(f'line {self.at + 1}: empty value')
        line = self.lines[self.at]
        if line.strip().startswith('- '):
            return self._sequence(_indent(line))
        return self._mapping(_indent(line))

    def _mapping(self, indent):
        result = {}
        while True:
            self._skip()
            if self.at >= len(self.lines):
                return result
            line = self.lines[self.at]
            if _indent(line) < indent or line.strip().startswith('- '):
                return result
            if _indent(line) > indent:
                raise ValueError(f'line {self.at + 1}: unexpected indentation')
            key, colon, rest = line.strip().partition(':')
            if not colon or not re.fullmatch(r'[A-Za-z0-9_-]+', key) or (rest and rest[0] != ' '):
                raise ValueError(f'line {self.at + 1}: not a mapping key')
            if key in result:
                raise ValueError(f'line {self.at + 1}: duplicate key {key}')
            rest = rest.strip()
            self.at += 1
            if rest == '|':
                result[key] = self._literal(indent)
            elif not rest or rest.startswith('#'):
                result[key] = self.block(indent)
            else:
                result[key] = _scalar(rest)

    def _sequence(self, indent):
        items = []
        while True:
            self._skip()
            if self.at >= len(self.lines):
                return items
            line = self.lines[self.at]
            if _indent(line) != indent or not line.strip().startswith('- '):
                if _indent(line) > indent:
                    raise ValueError(f'line {self.at + 1}: unexpected indentation')
                return items
            self.lines[self.at] = ' ' * (indent + 2) + line.strip()[2:]
            items.append(self._mapping(indent + 2))

    def _literal(self, parent):
        body, width = [], None
        while self.at < len(self.lines):
            line = self.lines[self.at]
            if line.strip() and _indent(line) <= parent:
                break
            if line.strip():
                width = _indent(line) if width is None else width
                if _indent(line) < width:
                    raise ValueError(f'line {self.at + 1}: less indented than its block')
            body.append(line[width:] if line.strip() else '')
            self.at += 1
        while body and not body[-1]:
            body.pop()
        return '\n'.join(body) + '\n'


def load(text):
    reader = _Reader(text)
    document = reader.block(-1)
    reader._skip()
    if reader.at != len(reader.lines):
        raise ValueError(f'line {reader.at + 1}: unread content')
    return document




TEXT = WORKFLOW.read_text(encoding='utf-8')
# The file without its comment lines: what GitHub runs, and where a forbidden word would count.
CODE = '\n'.join(line for line in TEXT.splitlines() if not line.lstrip().startswith('#'))
DOC = load(TEXT)
JOB = DOC['jobs']['conformance']
STEPS = JOB['steps']


def _step(name):
    found = [step for step in STEPS if step['name'] == name]
    if len(found) != 1:
        raise AssertionError(f'expected one step named {name!r}, found {len(found)}')
    return found[0]


def _heredoc(script, opener, terminator):
    start = script.index(opener) + len(opener)
    return script[start:script.index(f'\n{terminator}\n', start) + 1]


PROFILE_STEP = _step('Prepare the web identity profile')
OIDC_SOURCE = _heredoc(PROFILE_STEP['run'], 'cat > "$base/identity/oidc_token.py" <<\'PY\'\n', 'PY')
RUN_STEP = _step('Run the conformance against hosted S3')


def _module(source, name):
    namespace = {'__name__': name}
    exec(compile(source, f'<{name} embedded in ki08-s3-conformance.yml>', 'exec'), namespace)
    return namespace


def _bash(script, env, cwd):
    base = {'PATH': '/usr/bin:/bin', 'HOME': str(cwd), 'LANG': 'C.UTF-8'}
    return subprocess.run(['bash', '-e', '-o', 'pipefail', '-c', script], env=dict(base, **env), cwd=cwd,
                          capture_output=True, text=True)


class TriggerTests(unittest.TestCase):
    """Only a manual dispatch, with the three inputs of the request and nothing more."""

    def test_top_level_keys(self):
        self.assertEqual(list(DOC), ['name', 'run-name', 'on', 'permissions', 'defaults', 'jobs'])
        self.assertEqual(list(DOC['jobs']), ['conformance'])

    def test_the_only_trigger_is_workflow_dispatch(self):
        self.assertEqual(list(DOC['on']), ['workflow_dispatch'])
        for trigger in ('push', 'pull_request', 'schedule', 'workflow_run', 'repository_dispatch', 'workflow_call'):
            self.assertNotRegex(TEXT, rf'(?m)^\s+{trigger}:')

    def test_inputs(self):
        inputs = DOC['on']['workflow_dispatch']['inputs']
        self.assertEqual(list(inputs), ['sha', 'window', 'foundation_applied_at'])
        for name, item in inputs.items():
            self.assertEqual((item['required'], item['type']), (True, 'string'), name)
        for absent in ('keep', 'tls', 'only', 'probe'):
            self.assertFalse([name for name in inputs if absent in name])

    def test_the_inputs_are_checked_before_the_checkout(self):
        names = [step['name'] for step in STEPS]
        self.assertLess(names.index('Check the dispatch inputs'), names.index('Check out the requested commit'))
        script = _step('Check the dispatch inputs')['run']
        for fragment in ('[ "$GITHUB_EVENT_NAME" = workflow_dispatch ]', '^refs/heads/.+$',
                         '[ "$GITHUB_RUN_ATTEMPT" = 1 ]',
                         '^[0-9a-f]{40}$', '[ "$DISPATCH_SHA" = "$GITHUB_SHA" ]', '^[a-z0-9][a-z0-9-]{2,38}[a-z0-9]$',
                         '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$'):
            self.assertIn(fragment, script)


class PermissionTests(unittest.TestCase):
    """OIDC in one job, no Environment, no secret, variables in one step, masked after the checks."""

    def test_permissions(self):
        self.assertEqual(DOC['permissions'], {'contents': 'read'})
        self.assertEqual(JOB['permissions'], {'contents': 'read', 'id-token': 'write'})
        self.assertEqual(TEXT.count('id-token'), 1)

    def test_no_environment_no_secret_and_no_static_credential(self):
        self.assertNotIn('environment', JOB)
        self.assertNotRegex(TEXT, r'secrets\.')
        for value in ('aws_access_key_id', 'aws_secret_access_key', 'aws_session_token', 'AWS_ACCESS_KEY_ID',
                      'AWS_SECRET_ACCESS_KEY', 'AWS_SESSION_TOKEN', 'source_profile', 'credential_source',
                      'credential_process', 'configure-aws-credentials'):
            self.assertNotIn(value, CODE)

    def test_no_identifier_of_an_account_a_role_or_a_bucket(self):
        self.assertNotRegex(TEXT, r'(?<![0-9])[0-9]{12}(?![0-9])')
        self.assertNotRegex(TEXT, r'arn:aws:(?!iam::\(\[0-9\]\{12\}\))')
        for value in ('alric-github', 'conformance-dev', 'records-dev', 'tfstate'):
            self.assertNotIn(value, TEXT)
        self.assertFalse(legacy_name_in(TEXT))

    def test_the_legacy_name_guard_detects_a_token_by_digest(self):
        digests = ((18, hashlib.sha256(b'sample-legacy-role').hexdigest()),)
        self.assertTrue(legacy_name_in('x: Sample-Legacy-Role-1', digests))
        self.assertFalse(legacy_name_in('x: sample-legacy-rol', digests))

    def test_the_variables_come_only_into_the_step_that_checks_them(self):
        for step in STEPS:
            if step['name'] == 'Check the configuration':
                self.assertEqual(step['env'], {name: f'${{{{ vars.{name} }}}}' for name in VARIABLES})
            else:
                self.assertNotIn('vars.', json.dumps(step))
        self.assertEqual(TEXT.count('${{ vars.'), len(VARIABLES))
        self.assertNotIn('vars.', json.dumps(JOB.get('env', {})))

    def test_the_values_are_masked_only_after_their_formats_are_checked(self):
        script = _step('Check the configuration')['run']
        masks = script.index('::add-mask::')
        for check in ('^[0-9]{12}$', 'role/([A-Za-z0-9+=,.@_-]{1,64})$', '^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$',
                      '[ "$bucket" != "$unversioned" ]', '^[a-z]{2}-[a-z]+-[0-9]$'):
            self.assertLess(script.index(check), masks, check)
        self.assertLess(masks, script.index('> "$base/config/account"'))
        self.assertIn('for value in "$account" "$role_arn" "$role_name" "$bucket" "$unversioned"', script)

    def test_no_message_repeats_a_value(self):
        for step in STEPS:
            for line in step.get('run', '').splitlines():
                if 'fail "' in line or '::error::' in line:
                    message = line.split('fail "', 1)[-1] if 'fail "' in line else line.split('::error::', 1)[1]
                    with self.subTest(step=step['name'], line=line.strip()):
                        for name in ('$account', '$role_arn', '$bucket', '$unversioned', '$region', '$value',
                                     '$role_name', '${value}', '$(cat'):
                            self.assertNotIn(name, message)

    def test_no_expression_inside_a_script(self):
        for step in STEPS:
            self.assertNotIn('${{', step.get('run', ''), step['name'])

    def test_the_profile_is_a_web_identity_profile(self):
        script = PROFILE_STEP['run']
        for line in ('"[profile distroless-v2-pipeline]"', '"role_arn = $(cat "$base/config/role_arn")"',
                     '"web_identity_token_file = $base/identity/oidc-token"', '"role_session_name = ${session}"',
                     '"region = $(cat "$base/config/region")"'):
            self.assertIn(line, script)
        self.assertIn(f'session="{SESSION}"', script)
        self.assertLess(script.index('echo "::add-mask::${session}"'), script.index('printf'))

    def test_no_token_reaches_the_log(self):
        run = RUN_STEP['run']
        self.assertIn('python3 -I "$base/identity/oidc_token.py" "$base/identity/oidc-token"', run)
        self.assertIn('rm -f -- "$base/identity/oidc-token"', run)
        self.assertNotIn('cat "$base/identity/oidc-token"', TEXT)
        self.assertNotIn('set -x', TEXT)
        self.assertNotIn('ACTIONS_ID_TOKEN', run)
        self.assertEqual(TEXT.count('oidc_token.py" "$base/identity/oidc-token"'), 1)


class ConcurrencyTests(unittest.TestCase):
    def test_one_conformance_at_a_time_and_no_cancellation(self):
        self.assertEqual(JOB['concurrency'], {'group': GROUP, 'cancel-in-progress': False})
        self.assertNotIn('queue', TEXT)
        self.assertNotIn('concurrency', DOC)


class PinTests(unittest.TestCase):
    def test_every_action_is_pinned_by_a_full_commit_like_ci_and_ki21(self):
        uses = [step['uses'] for step in STEPS if 'uses' in step]
        self.assertEqual(len(uses), 3)
        for value in uses:
            action, _, sha = value.partition('@')
            self.assertIn(action, PINS)
            self.assertEqual(sha, PINS[action])
            self.assertRegex(TEXT, rf'(?m)^\s+uses: {re.escape(value)} # v[0-9]+\.[0-9]+\.[0-9]+$')
        self.assertEqual(len(re.findall(r'(?m)^\s+uses:', TEXT)), 3)
        ci = CI.read_text(encoding='utf-8')
        for action in ('actions/checkout', 'actions/setup-python'):
            self.assertIn(f'{action}@{PINS[action]}', ci)

    def test_the_checkout_does_not_keep_credentials(self):
        checkout = _step('Check out the requested commit')
        self.assertEqual(checkout['with'], {'ref': '${{ inputs.sha }}', 'persist-credentials': False})


class OrderTests(unittest.TestCase):
    def test_the_steps_and_their_order(self):
        self.assertEqual([step['name'] for step in STEPS], STEP_NAMES)

    def test_the_token_is_requested_only_by_the_runner_step_after_every_check(self):
        request = 'oidc_token.py" "$base/identity/oidc-token"'
        holders = [step['name'] for step in STEPS if request in step.get('run', '')]
        self.assertEqual(holders, ['Run the conformance against hosted S3'])
        names = [step['name'] for step in STEPS]
        for earlier in ('Check the dispatch inputs', 'Check the configuration', 'Confirm the checked-out commit',
                        'Plan the scenarios (no AWS call)', 'Prepare the web identity profile'):
            self.assertLess(names.index(earlier), names.index('Run the conformance against hosted S3'))

    def test_only_the_upload_has_a_condition(self):
        conditional = [step['name'] for step in STEPS if 'if' in step]
        self.assertEqual(conditional, ['Upload the masked report (retention RD-09)'])
        self.assertEqual(_step('Upload the masked report (retention RD-09)')['if'], 'always()')

    def test_the_verdict_is_the_exit_status_of_the_runner(self):
        verdict = _step('Verdict')['run']
        self.assertIn('rc="$(cat "$RUNNER_TEMP/ki08/run/exit")"', verdict)
        self.assertTrue(verdict.rstrip().endswith('exit "$rc"'))
        run = RUN_STEP['run']
        self.assertIn('|| rc=$?', run)
        self.assertIn('echo "$rc" > "$base/run/exit"', run)


class TimeTests(unittest.TestCase):
    def test_every_step_has_a_limit_and_the_job_holds_them_all(self):
        limits = [step['timeout-minutes'] for step in STEPS]
        self.assertTrue(all(isinstance(limit, int) and limit > 0 for limit in limits))
        self.assertEqual(JOB['timeout-minutes'], JOB_LIMIT)
        self.assertLessEqual(sum(limits), JOB['timeout-minutes'])

    def test_the_runner_ends_before_any_credential_refresh(self):
        self.assertEqual(RUN_STEP['timeout-minutes'], RUNNER_LIMIT)
        self.assertLess(RUNNER_LIMIT, (3600 - 15 * 60) // 60)


class InvocationTests(unittest.TestCase):
    def runner_lines(self, step):
        script = step['run']
        start = script.index('env -i')
        return script[start:script.index('\n', script.index('|| rc=$?' if 'rc=$?' in script else '--base-prefix',
                                                          start))]

    def test_the_runner_runs_with_an_empty_environment_outside_the_checkout(self):
        run = RUN_STEP['run']
        self.assertIn('cd "$base/run" || exit 1', run)
        command = self.runner_lines(RUN_STEP)
        for fragment in ('env -i PATH=/usr/bin:/bin HOME="$base/run" LANG=C.UTF-8 AWS_EC2_METADATA_DISABLED=true',
                         'AWS_CONFIG_FILE="$base/identity/aws-config"',
                         'AWS_SHARED_CREDENTIALS_FILE="$base/identity/no-credentials"',
                         'PYTHONPATH="$base/modules"', f'"$python_bin" {RUNNER}'):
            self.assertIn(fragment, command)

    def test_the_options_of_the_runner(self):
        command = self.runner_lines(RUN_STEP)
        for fragment in ('--profile distroless-v2-pipeline', '--account "$(cat "$base/config/account")"',
                         '--region "$(cat "$base/config/region")"', f'--session-name "{SESSION}"',
                         '--bucket "$(cat "$base/config/bucket")"',
                         '--unversioned-bucket "$(cat "$base/config/unversioned_bucket")"',
                         '--window "$DISPATCH_WINDOW"', '--base-prefix "runs/${DISPATCH_WINDOW}/"',
                         '--foundation-applied-at "$DISPATCH_FOUNDATION_APPLIED_AT"', '--out "$base/report"',
                         '--confirm-window "$DISPATCH_WINDOW"'):
            self.assertIn(fragment, command)
        for refused in ('--keep-objects', '--with-tls-probe', '--only'):
            # The runner option itself: pip's --only-binary (P2-02) is another option.
            self.assertNotRegex(TEXT, re.escape(refused) + r'(?![-A-Za-z])')

    def test_the_command_line_is_one_the_runner_accepts(self):
        from hosted.s3_conformance import runner
        command = self.runner_lines(RUN_STEP)
        options = re.findall(r'(?<![\w-])(--[a-z][a-z-]*)', command[command.index(' run ') + 5:])
        self.assertEqual(len(options), len(set(options)))
        run = runner._parser()._subparsers._group_actions[0].choices['run']
        actions = {action.option_strings[0]: action for action in run._actions if action.option_strings}
        argv = ['run']
        for option in options:
            self.assertIn(option, actions)
            argv += [option] if actions[option].nargs == 0 else [option, 'value']
        parsed = runner.parse(argv)
        self.assertFalse(parsed.keep_objects or parsed.with_tls_probe)
        required = {name for name, action in actions.items() if action.required}
        self.assertEqual(required - set(options), set())
        self.assertEqual(set(options) - required, set(), 'the workflow passes no optional option')

    def test_the_plan_runs_before_with_no_profile(self):
        plan = _step('Plan the scenarios (no AWS call)')['run']
        self.assertIn('-P -s -m hosted.s3_conformance plan', plan)
        self.assertIn('--window "$DISPATCH_WINDOW" --base-prefix "runs/${DISPATCH_WINDOW}/"', plan)
        self.assertNotIn('AWS_CONFIG_FILE', plan)


class UploadTests(unittest.TestCase):
    def test_the_upload_keeps_only_the_masked_report(self):
        upload = _step('Upload the masked report (retention RD-09)')
        self.assertEqual(upload['with'], {
            'name': 'factory-v2-ki08-s3-conformance-r${{ github.run_id }}-a${{ github.run_attempt }}',
            'path': '${{ runner.temp }}/ki08/report/', 'if-no-files-found': 'warn', 'include-hidden-files': False,
            'retention-days': 90})
        self.assertIn('# RD-09 (#36, owner decision D3): 90 days, declared in .github/artifact-retention.json', TEXT)
        self.assertNotIn('PENDING RD-09', TEXT)
        self.assertIn('--out "$base/report"', RUN_STEP['run'])


class ScriptTests(unittest.TestCase):
    """The steps that only check and write files, run in bash with synthetic values."""

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.tmp = Path(self.directory.name)
        self.summary = self.tmp / 'summary'
        self.summary.write_text('')

    def inputs_env(self, **changes):
        env = {'GITHUB_EVENT_NAME': 'workflow_dispatch', 'GITHUB_REF': 'refs/heads/develop', 'GITHUB_RUN_ATTEMPT': '1',
               'GITHUB_SHA': 'a' * 40, 'DISPATCH_SHA': 'a' * 40, 'DISPATCH_WINDOW': 'ki08-20261105-01',
               'DISPATCH_FOUNDATION_APPLIED_AT': '2026-11-05T11:00:00Z'}
        env.update(changes)
        return env

    def test_the_dispatch_inputs(self):
        script = _step('Check the dispatch inputs')['run']
        self.assertEqual(_bash(script, self.inputs_env(), self.tmp).returncode, 0)
        for change in ({'GITHUB_EVENT_NAME': 'push'}, {'GITHUB_REF': 'refs/tags/v1'}, {'GITHUB_RUN_ATTEMPT': '2'},
                       {'DISPATCH_SHA': 'A' * 40, 'GITHUB_SHA': 'A' * 40}, {'DISPATCH_SHA': 'b' * 40},
                       {'DISPATCH_WINDOW': 'Ki08'}, {'DISPATCH_WINDOW': 'ki08-'}, {'DISPATCH_WINDOW': 'k' * 41},
                       {'DISPATCH_FOUNDATION_APPLIED_AT': '2026-11-05 11:00:00'}):
            with self.subTest(change=change):
                result = _bash(script, self.inputs_env(**change), self.tmp)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn('::error::', result.stdout)

    def configuration(self, **changes):
        env = dict(GOOD, RUNNER_TEMP=str(self.tmp))
        env.update(changes)
        return _bash(_step('Check the configuration')['run'], env, self.tmp)

    def test_a_valid_configuration_is_masked_after_the_checks_and_written_to_files(self):
        result = self.configuration()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        masks = [line for line in result.stdout.splitlines() if line.startswith('::add-mask::')]
        self.assertEqual(masks, [f'::add-mask::{value}' for value in (
            ACCOUNT, GOOD['FACTORY_V2_DEV_OPERATOR_ROLE_ARN'], ROLE, GOOD['FACTORY_V2_DEV_S3_TEST_BUCKET'],
            GOOD['FACTORY_V2_DEV_S3_TEST_UNVERSIONED_BUCKET'])])
        config = self.tmp / 'ki08' / 'config'
        self.assertEqual((config / 'account').read_text(), ACCOUNT)
        self.assertEqual((config / 'unversioned_bucket').read_text(), GOOD['FACTORY_V2_DEV_S3_TEST_UNVERSIONED_BUCKET'])
        self.assertEqual(stat.S_IMODE(os.stat(config / 'role_arn').st_mode), 0o600)
        unmasked = result.stdout.replace('::add-mask::', '')
        for line in unmasked.splitlines():
            if not line.startswith(tuple(GOOD.values())):
                for value in GOOD.values():
                    if value != 'us-east-1':
                        self.assertNotIn(value, line)

    def test_each_invalid_configuration_stops_with_no_mask_and_no_value(self):
        cases = {'missing': {'FACTORY_V2_DEV_S3_TEST_REGION': ''},
                 'account': {'FACTORY_V2_DEV_ACCOUNT': '1234'},
                 'account with a newline': {'FACTORY_V2_DEV_ACCOUNT': ACCOUNT + '\n::warning::x'},
                 'role with a path': {'FACTORY_V2_DEV_OPERATOR_ROLE_ARN': f'arn:aws:iam::{ACCOUNT}:role/p/r'},
                 'role in another account': {'FACTORY_V2_DEV_OPERATOR_ROLE_ARN': 'arn:aws:iam::444455556666:role/r'},
                 'bucket': {'FACTORY_V2_DEV_S3_TEST_BUCKET': 'Bad_Bucket'},
                 'bucket with two dashes': {'FACTORY_V2_DEV_S3_TEST_BUCKET': 'a--b'},
                 'unversioned bucket': {'FACTORY_V2_DEV_S3_TEST_UNVERSIONED_BUCKET': 'x'},
                 'same buckets': {'FACTORY_V2_DEV_S3_TEST_UNVERSIONED_BUCKET': GOOD['FACTORY_V2_DEV_S3_TEST_BUCKET']},
                 'region': {'FACTORY_V2_DEV_S3_TEST_REGION': 'US-EAST-1'}}
        for name, change in cases.items():
            with self.subTest(case=name):
                result = self.configuration(**change)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertNotIn('::add-mask::', result.stdout)
                for value in list(change.values()) + [ACCOUNT]:
                    if value:
                        self.assertNotIn(value.split('\n')[0], result.stdout + result.stderr)
                self.assertFalse((self.tmp / 'ki08' / 'config' / 'account').exists())

    def test_the_profile_holds_only_the_web_identity_of_the_job(self):
        self.assertEqual(self.configuration().returncode, 0)
        script = PROFILE_STEP['run']
        result = _bash(script, {'RUNNER_TEMP': str(self.tmp), 'GITHUB_RUN_ID': '1001', 'GITHUB_RUN_ATTEMPT': '1'},
                       self.tmp)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout.splitlines()[0], '::add-mask::kiro-ki08-r1001-a1')
        profile = (self.tmp / 'ki08' / 'identity' / 'aws-config').read_text()
        self.assertEqual(profile.splitlines(), [
            '[profile distroless-v2-pipeline]', f"role_arn = {GOOD['FACTORY_V2_DEV_OPERATOR_ROLE_ARN']}",
            f"web_identity_token_file = {self.tmp}/ki08/identity/oidc-token", 'role_session_name = kiro-ki08-r1001-a1',
            'region = us-east-1'])
        self.assertEqual(stat.S_IMODE(os.stat(self.tmp / 'ki08' / 'identity' / 'aws-config').st_mode), 0o600)
        helper = (self.tmp / 'ki08' / 'identity' / 'oidc_token.py').read_text()
        self.assertEqual(helper, OIDC_SOURCE)
        self.assertFalse((self.tmp / 'ki08' / 'identity' / 'no-credentials').exists())

    def test_the_profile_is_accepted_by_the_runner(self):
        from hosted.s3_conformance import runner
        import botocore.session
        self.assertEqual(self.configuration().returncode, 0)
        _bash(PROFILE_STEP['run'], {'RUNNER_TEMP': str(self.tmp), 'GITHUB_RUN_ID': '1001', 'GITHUB_RUN_ATTEMPT': '1'},
              self.tmp)
        (self.tmp / 'ki08' / 'identity' / 'oidc-token').write_text('a.b.c')
        with mock_environ({'AWS_CONFIG_FILE': str(self.tmp / 'ki08' / 'identity' / 'aws-config'),
                           'AWS_SHARED_CREDENTIALS_FILE': str(self.tmp / 'ki08' / 'identity' / 'no-credentials')}):
            core = botocore.session.Session()
            problems, match = runner.profile_problems(core, 'distroless-v2-pipeline', 'kiro-ki08-r1001-a1')
        self.assertEqual([item for item in problems if 'account of D-A2' not in item], [])
        self.assertEqual(match.group(2), ROLE)

    def test_the_verdict_keeps_every_exit_status(self):
        script = _step('Verdict')['run']
        run = self.tmp / 'ki08' / 'run'
        run.mkdir(parents=True)
        for code in (0, 1, 2, 3, 4, 5):
            with self.subTest(code=code):
                (run / 'exit').write_text(f'{code}\n')
                result = _bash(script, {'RUNNER_TEMP': str(self.tmp), 'GITHUB_STEP_SUMMARY': str(self.summary)},
                               self.tmp)
                self.assertEqual(result.returncode, code)
                self.assertEqual('::error::' in result.stdout, code != 0)


@contextlib.contextmanager
def mock_environ(values):
    saved = {name: os.environ.get(name) for name in values}
    for name in [key for key in os.environ if key.startswith('AWS_')]:
        saved.setdefault(name, os.environ[name])
        del os.environ[name]
    os.environ.update(values)
    try:
        yield
    finally:
        for name in [key for key in os.environ if key.startswith('AWS_')]:
            del os.environ[name]
        for name, value in saved.items():
            if value is not None:
                os.environ[name] = value


def _jwt(seed='a'):
    return f'{seed * 20}.{seed * 30}.{seed * 40}'


class _Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


class OidcTokenTests(unittest.TestCase):
    """The helper of KI-21, embedded with the same text: a fresh token, masked, in a new 0600 file."""

    ENVIRON = {'ACTIONS_ID_TOKEN_REQUEST_URL': 'https://token.example/request?api-version=2.0',
               'ACTIONS_ID_TOKEN_REQUEST_TOKEN': 'request-token-value'}

    def setUp(self):
        self.main = _module(OIDC_SOURCE, 'oidc_token')['main']
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = os.path.join(self.directory.name, 'oidc-token')
        self.requests = []

    def _urlopen(self, body):
        def urlopen(request, timeout):
            self.requests.append((request.full_url, dict(request.header_items()), timeout))
            if isinstance(body, BaseException):
                raise body
            return _Response(json.dumps(body).encode())
        return urlopen

    def test_writes_the_token_alone_with_mode_0600_after_the_mask(self):
        out = io.StringIO()
        self.assertIsNone(self.main([self.path], self.ENVIRON, self._urlopen({'count': 1, 'value': _jwt()}), out))
        self.assertEqual(Path(self.path).read_bytes(), _jwt().encode())
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)
        self.assertEqual(out.getvalue(), f'::add-mask::{_jwt()}\n')
        url, headers, timeout = self.requests[0]
        self.assertEqual(url, 'https://token.example/request?api-version=2.0&audience=sts.amazonaws.com')
        self.assertEqual(headers, {'Authorization': 'bearer request-token-value'})
        self.assertEqual(timeout, 30)

    def test_a_failed_request_names_only_the_exception_type(self):
        out = io.StringIO()
        message = self.main([self.path], self.ENVIRON, self._urlopen(OSError('request-token-value leaked')), out)
        self.assertEqual(message, 'the OIDC token request failed: OSError')
        self.assertEqual(out.getvalue(), '')
        self.assertFalse(os.path.exists(self.path))

    def test_a_response_without_a_token_is_refused(self):
        for body in ({}, {'value': ''}, {'value': 'not a jwt'}, {'value': _jwt() + '\n'}, {'value': 7}):
            out = io.StringIO()
            message = self.main([self.path], self.ENVIRON, self._urlopen(body), out)
            self.assertEqual(message, 'the OIDC token response has no usable token', body)
            self.assertEqual(out.getvalue(), '')
            self.assertFalse(os.path.exists(self.path))

    def test_an_existing_file_is_never_overwritten(self):
        Path(self.path).write_text('old')
        message = self.main([self.path], self.ENVIRON, self._urlopen({'value': _jwt()}), io.StringIO())
        self.assertEqual(message, 'cannot create the token file: FileExistsError')
        self.assertEqual(Path(self.path).read_text(), 'old')


if __name__ == '__main__':
    unittest.main()
