"""Static checks of the DEV promotion workflow (KI-21, slice 1).

The workflow never runs here: these tests read ``.github/workflows/promote-dev.yml`` with a
reader of the YAML subset that the file uses, check criteria 1, 2 and 5 of KI-21 item by item,
and run the two helpers embedded in the file (``oidc_token.py`` and ``check_report.py``) on
synthetic inputs, with no network and no AWS. Standard library only.
"""
import contextlib
import copy
import email.message
import hashlib
import http.server
import io
import itertools
import json
import os
import re
import stat
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / '.github' / 'workflows' / 'promote-dev.yml'
DOCUMENT = ROOT / 'docs' / 'engineering' / 'workflow-promocao-dev-ki-21.md'

GROUP = 'factory-v2-destination-DEV'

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

PINS = {
    'actions/checkout': '3d3c42e5aac5ba805825da76410c181273ba90b1',
    'actions/setup-python': '6d4fd22b20465ccc0f7354476588e8df7c9ca0e0',
    'actions/upload-artifact': 'cf430e030ddbb5b0abf93d22962f4752f3646cd9',
}
OP_ID = 'op_id="op-promote-r${GITHUB_RUN_ID}-a${GITHUB_RUN_ATTEMPT}"'
CLI = '"$base/venv/bin/distroless-factory"'
SESSION_TIMEOUT_LIMIT = 50  # floor((3600 - 600) / 60), KI-30 §8.4


# A reader of the YAML subset of the workflow file: block mappings, block sequences of
# mappings, literal block scalars (|), plain and quoted scalars and comments. Anything else
# raises, so the file cannot drift into a construct that these tests would misread.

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
DOC = load(TEXT)
JOB = DOC['jobs']['promote-dev']
STEPS = JOB['steps']


def _step(name):
    found = [step for step in STEPS if step['name'] == name]
    if len(found) != 1:
        raise AssertionError(f'expected one step named {name!r}, found {len(found)}')
    return found[0]


def _cli_steps():
    return [step for step in STEPS if CLI in step.get('run', '')]


def _heredoc(script, opener, terminator):
    start = script.index(opener) + len(opener)
    return script[start:script.index(f'\n{terminator}\n', start) + 1]


PREPARE = _step('Prepare the configuration and the profiles')['run']
OIDC_SOURCE = _heredoc(PREPARE, 'cat > "$base/bin/oidc_token.py" <<\'PY\'\n', 'PY')
CHECK_SOURCE = _heredoc(PREPARE, 'cat > "$base/bin/check_report.py" <<\'PY\'\n', 'PY')
TEMPLATE = _heredoc(PREPARE, 'cat > "$base/config/dev.toml" <<EOF\n', 'EOF')


def _module(source, name):
    namespace = {'__name__': name}
    exec(compile(source, f'<{name} embedded in promote-dev.yml>', 'exec'), namespace)
    return namespace


class TriggerTests(unittest.TestCase):
    """Only a manual dispatch, with the release as an explicit input."""

    def test_top_level_keys(self):
        self.assertEqual(set(DOC), {'name', 'run-name', 'on', 'permissions', 'defaults', 'jobs'})

    def test_the_only_trigger_is_workflow_dispatch(self):
        self.assertEqual(set(DOC['on']), {'workflow_dispatch'})
        for trigger in ('push', 'pull_request', 'pull_request_target', 'schedule', 'workflow_call',
                        'workflow_run', 'repository_dispatch'):
            self.assertNotRegex(TEXT, rf'(?m)^\s*{trigger}:', trigger)

    def test_inputs(self):
        inputs = DOC['on']['workflow_dispatch']['inputs']
        self.assertEqual(set(inputs), {'sha', 'release', 'window', 'config_sha256', 'resume'})
        for name in ('sha', 'release', 'window', 'config_sha256'):
            self.assertIs(inputs[name]['required'], True, name)
            self.assertEqual(inputs[name]['type'], 'string', name)
        self.assertEqual((inputs['resume']['type'], inputs['resume']['required'], inputs['resume']['default']),
                         ('boolean', False, False))

    def test_the_event_and_the_ref_are_checked_before_the_checkout(self):
        script = _step('Check the dispatch inputs')['run']
        self.assertIn('[ "$GITHUB_EVENT_NAME" = workflow_dispatch ]', script)
        self.assertIn('[[ "$GITHUB_REF" =~ ^refs/heads/.+$ ]]', script)
        self.assertIn('[ "$DISPATCH_SHA" = "$GITHUB_SHA" ]', script)
        self.assertLess(STEPS.index(_step('Check the dispatch inputs')), STEPS.index(_step('Check out the authorized commit')))


class PermissionTests(unittest.TestCase):
    """Criterion 1: the job only assumes the operator, with no static credential."""

    def test_workflow_permissions(self):
        self.assertEqual(DOC['permissions'], {'contents': 'read'})

    def test_one_job_asks_for_the_token(self):
        self.assertEqual(list(DOC['jobs']), ['promote-dev'])
        self.assertEqual(JOB['permissions'], {'contents': 'read', 'id-token': 'write'})
        code = [line for line in TEXT.splitlines() if not line.lstrip().startswith('#')]
        self.assertEqual(sum('id-token' in line for line in code), 1)

    def test_no_environment(self):
        self.assertNotIn('environment', JOB)
        self.assertNotRegex(TEXT, r'(?m)^\s*environment:')

    def test_only_masked_config_values_and_no_static_credential(self):
        self.assertEqual(sorted(re.findall(r'\bsecrets\.(\w+)', TEXT)),
                         ['DEV_CONFIG_ACCOUNT'] * 3 + ['DEV_CONFIG_BUCKET'] * 2 + ['DEV_CONFIG_ROLE'] * 2)
        for forbidden in ('AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'AWS_SESSION_TOKEN',
                          'aws-actions/', 'source_profile', 'credential_process', 'GITHUB_TOKEN'):
            self.assertNotIn(forbidden, TEXT, forbidden)

    def test_the_profiles_are_web_identity_profiles(self):
        self.assertIn('"role_arn = ${role_arn}"', PREPARE)
        self.assertIn('"web_identity_token_file = $base/identity/$label/oidc-token"', PREPARE)
        self.assertIn('"role_session_name = github-r${GITHUB_RUN_ID}-a${GITHUB_RUN_ATTEMPT}-${label}"', PREPARE)
        # 2b-prefetch is the option-B pre-fetch identity, between the plan and the promote.
        self.assertIn('for label in 1-inspect 2-plan 2b-prefetch 3-promote 4-close; do', PREPARE)

    def test_no_identifier_of_an_account_a_role_or_a_bucket(self):
        for text in (TEXT, DOCUMENT.read_text(encoding='utf-8')):
            self.assertNotRegex(text, r'\b[0-9]{12}\b')
            self.assertNotRegex(text, r'arn:aws[a-z-]*:[a-z0-9-]*:[a-z0-9-]*:[0-9]')
            self.assertNotRegex(text, r'(?i)records-dev|distroless-v2-records')
            self.assertFalse(legacy_name_in(text))

    def test_the_legacy_name_guard_detects_a_token_by_digest(self):
        digests = ((18, hashlib.sha256(b'sample-legacy-role').hexdigest()),)
        self.assertTrue(legacy_name_in('x: Sample-Legacy-Role-1', digests))
        self.assertFalse(legacy_name_in('x: sample-legacy-rol', digests))

    def test_config_variables_are_compared_before_the_shared_preparation(self):
        # The config variables are only used in a boolean comparison. The actual values come in as
        # masked inputs, including the registry ID used for option-B pre-fetch.
        uses = [(step['name'], name) for step in STEPS for name in step.get('env', {})
                if 'vars.' in str(step['env'][name])]
        self.assertEqual(uses, [('Check the dispatch inputs', 'DEV_CONFIG_MATCHES')])
        guard = _step('Check the dispatch inputs')
        self.assertIn('[ "$DEV_CONFIG_MATCHES" = true ] || fail', guard['run'])
        self.assertNotIn('DEV_CONFIG_MATCHES', PREPARE)
        env = _step('Prepare the configuration and the profiles')['env']
        for variable, secret in (
            ('FACTORY_V2_DEV_ACCOUNT', 'DEV_CONFIG_ACCOUNT'),
            ('FACTORY_V2_DEV_OPERATOR_ROLE_ARN', 'DEV_CONFIG_ROLE'),
            ('FACTORY_V2_DEV_RECORDS_BUCKET', 'DEV_CONFIG_BUCKET'),
        ):
            self.assertEqual(env[variable], '${{ secrets.' + secret + ' }}')
            self.assertIn('secrets.' + secret + ' == vars.' + variable,
                          guard['env']['DEV_CONFIG_MATCHES'])
        prefetch = _step("Option B - pre-fetch each candidate's OCI layout by digest")['env']
        self.assertEqual(prefetch['FACTORY_V2_DEV_ACCOUNT'], '${{ secrets.DEV_CONFIG_ACCOUNT }}')
        self.assertEqual(TEXT.count('vars.FACTORY_V2_DEV_OPTION_B'), 3)
        self.assertEqual(TEXT.count('vars.'), 6)

    def test_the_values_are_masked_only_after_their_formats_are_checked(self):
        mask = PREPARE.index('echo "::add-mask::${value}"')
        for check in ('[[ "$account" =~', '[[ "$role_arn" =~', '[ "${BASH_REMATCH[1]}" = "$account" ]',
                      '[[ "$bucket" =~'):
            self.assertLess(PREPARE.index(check), mask, check)
        self.assertLess(mask, PREPARE.index('cat > "$base/config/dev.toml"'))

    def test_no_expression_inside_a_script(self):
        for step in STEPS:
            self.assertNotIn('${{', step.get('run', ''), step['name'])

    def test_no_token_reaches_the_log(self):
        self.assertNotRegex(TEXT, r'set -[A-Za-z]*x|set -o xtrace|BASH_XTRACEFD')
        for step in STEPS:
            script = step.get('run', '')
            for line in script.splitlines():
                if re.search(r'\b(echo|printf|cat)\b', line):
                    self.assertNotRegex(line, r'oidc-token|ACTIONS_ID_TOKEN_REQUEST', step['name'])
        self.assertEqual(OIDC_SOURCE.count('stdout.write('), 1)
        self.assertIn("stdout.write(f'::add-mask::{value}\\n')", OIDC_SOURCE)
        self.assertNotIn('print(', OIDC_SOURCE)


class ConcurrencyTests(unittest.TestCase):
    """Criterion 2: one literal group per destination, without cancellation."""

    def test_job_group(self):
        self.assertEqual(JOB['concurrency'], {'group': GROUP, 'cancel-in-progress': False})
        self.assertNotIn('concurrency', DOC)
        self.assertNotIn('${{', JOB['concurrency']['group'])

    def test_no_queue_of_many_pending_runs(self):
        self.assertNotRegex(TEXT, r'(?m)^\s*queue:')


class PinTests(unittest.TestCase):
    def test_every_action_is_pinned_by_a_full_commit(self):
        used = {}
        for step in STEPS:
            if 'uses' in step:
                action, _, sha = step['uses'].partition('@')
                self.assertRegex(sha, r'^[0-9a-f]{40}$', step['name'])
                used[action] = sha
        self.assertEqual(used, PINS)
        for action, sha in PINS.items():
            self.assertRegex(TEXT, rf'uses: {re.escape(action)}@{sha} # v[0-9]+\.[0-9]+\.[0-9]+\n')

    def test_the_checkout_does_not_keep_credentials(self):
        checkout = _step('Check out the authorized commit')
        self.assertEqual(checkout['with'], {'ref': '${{ inputs.sha }}', 'persist-credentials': False})


class OrderTests(unittest.TestCase):
    """Criterion 1 and KI-30 P-3: MISMATCH or NO_GO stops the job before the promote."""

    def test_the_cli_steps_and_their_order(self):
        # The SDK-install step references the CLI binary (it reads its shebang to prove the
        # interpreter), so _cli_steps() lists it; it sits after the read-back and before the first
        # step that invokes the CLI (GO/NO_GO 1).
        names = [step['name'] for step in _cli_steps()]
        self.assertEqual(names, ['Read back the CLI identity (CL-17 §3.2.8)',
                                 'Install the pinned AWS SDK into the CLI venv',
                                 'GO/NO_GO 1 of 2 - reconcile --mode inspect',
                                 'GO/NO_GO 2 of 2 - plan with the op_id of the promote',
                                 'Promote to DEV', 'Closing read - reconcile --mode inspect'])

    def test_the_installation_builds_pinned_and_installs_without_an_index(self):
        # KI-16 slice 2 (CL-17 §4.1, §5): the step builds a wheel pinned to this commit and
        # installs it with no package index for the Factory distribution, before any OIDC token.
        install = _step('Install the pinned CLI (KI-16, slice 2)')
        script = install['run']
        self.assertFalse(script.rstrip().endswith('exit 1'))  # no longer the slice-1 unconditional stop
        self.assertNotIn('slice 1 has no pinned', script)
        self.assertIn('DISTROLESS_FACTORY_BUILD_MODE=pinned', script)
        self.assertIn('DISTROLESS_FACTORY_REVISION="$DISPATCH_SHA"', script)
        self.assertIn('--wheel', script)
        self.assertIn('--no-index --no-deps', script)  # the Factory package comes only from the wheel
        first_token = min(STEPS.index(step) for step in STEPS if 'oidc_token.py"' in step.get('run', '')
                          and 'cat >' not in step['run'])
        self.assertLess(STEPS.index(install), first_token)

    def test_the_read_back_checks_the_cl17_comparisons(self):
        # CL-17 §3.2.8: V-a, V-b, R-a and R-c are checked on the installed CLI; R-b is in the
        # report, checked by check_report.py.
        script = _step('Read back the CLI identity (CL-17 §3.2.8)')['run']
        for code in ('V-a', 'V-b', 'R-a', 'R-c'):
            self.assertIn(code, script)
        self.assertIn('_build_info import REVISION', script)
        self.assertIn('"${v1#*+}" = "g${DISPATCH_SHA}"', script)

    def test_only_publication_and_the_option_b_steps_have_a_condition(self):
        option_b = "${{ vars.FACTORY_V2_DEV_OPTION_B == 'true' }}"
        conditions = [(step['name'], step['if']) for step in STEPS if 'if' in step]
        self.assertEqual(conditions, [
            ('Option B - install the pinned cosign and Trivy, the Trivy DB and the trusted root', option_b),
            ('Option B - prove the no-network namespace has only loopback and no route', option_b),
            ("Option B - pre-fetch each candidate's OCI layout by digest", option_b),
            ('Prepare the public reports', 'always()'),
            ('Upload the reports (retention RD-09)', 'always()')])
        self.assertIs(STEPS[-1], _step('Upload the reports (retention RD-09)'))
        self.assertTrue(STEPS[-1]['uses'].startswith('actions/upload-artifact@'))
        for function in ('cancelled()', 'failure()', 'success()'):
            self.assertNotIn(function, TEXT, function)
        self.assertEqual(TEXT.count('always()'), 2)  # the condition and its comment
        self.assertNotIn('continue-on-error', TEXT)

    def test_the_go_no_go_steps_stop_on_a_no_go(self):
        for name in ('GO/NO_GO 1 of 2 - reconcile --mode inspect', 'GO/NO_GO 2 of 2 - plan with the op_id of the promote'):
            script = _step(name)['run']
            check = script[script.index('check_report.py'):]
            self.assertNotIn('||', check, name)  # bash -e: a NO_GO (exit 1) ends the step and the job
        for name in ('Promote to DEV', 'Closing read - reconcile --mode inspect'):
            self.assertIn('|| check=$?', _step(name)['run'], name)

    def test_the_verdict_reads_the_promote_and_the_closing_read(self):
        script = _step('Verdict')['run']
        self.assertIn('for label in 3-promote 4-close; do', script)
        self.assertIn('exit "$status"', script)


class TimeTests(unittest.TestCase):
    """The effective session is 3 600 s: every CLI step ends before its last 10 minutes."""

    def test_every_step_has_a_limit(self):
        for step in STEPS:
            self.assertIsInstance(step.get('timeout-minutes'), int, step['name'])

    def test_cli_steps_end_before_the_last_ten_minutes(self):
        for step in _cli_steps():
            self.assertLessEqual(step['timeout-minutes'], SESSION_TIMEOUT_LIMIT, step['name'])

    def test_the_job_limit_never_ends_a_cli_invocation_first(self):
        self.assertGreaterEqual(JOB['timeout-minutes'], sum(step['timeout-minutes'] for step in STEPS))
        self.assertLessEqual(JOB['timeout-minutes'], 360)

    def test_no_duration_field_in_the_profiles(self):
        self.assertNotIn('duration_seconds', TEXT)


class InvocationTests(unittest.TestCase):
    """CL-09 §3.4, §7.1 and §7.5: arguments, op_id, token file and environment of each call."""

    EXPECTED = {
        'GO/NO_GO 1 of 2 - reconcile --mode inspect':
            ('1-inspect', 'reconcile --config "$base/config/dev.toml" --env DEV \\\n'
                          '  --op-id "$op_id" --mode inspect --window "$DISPATCH_WINDOW" \\\n'),
        'GO/NO_GO 2 of 2 - plan with the op_id of the promote':
            ('2-plan', 'plan --config "$base/config/dev.toml" --env DEV \\\n'
                       '  --op-id "$op_id" --release "$DISPATCH_RELEASE" "${resume_args[@]}" --window "$DISPATCH_WINDOW" \\\n'),
        'Promote to DEV':
            ('3-promote', 'promote --config "$base/config/dev.toml" --env DEV \\\n'
                          '  --op-id "$op_id" --release "$DISPATCH_RELEASE" "${resume_args[@]}" --window "$DISPATCH_WINDOW" \\\n'),
        'Closing read - reconcile --mode inspect':
            ('4-close', 'reconcile --config "$base/config/dev.toml" --env DEV \\\n'
                        '  --op-id "$op_id" --mode inspect --window "$DISPATCH_WINDOW" \\\n'),
    }

    def test_arguments(self):
        for name, (label, arguments) in self.EXPECTED.items():
            script = _step(name)['run']
            self.assertIn(f'label={label}\n', script, name)
            self.assertIn(f'{CLI} {arguments}', script, name)
            self.assertIn(OP_ID, script, name)

    def test_each_invocation_has_its_own_token_and_discards_it(self):
        for name in self.EXPECTED:
            script = _step(name)['run']
            fetch = script.index('python3 -I "$base/bin/oidc_token.py" "$base/identity/$label/oidc-token"')
            umask = script.index('umask 077')
            call = script.index(CLI)
            # P3-02: the trap on EXIT that removes the same file is set before the token exists;
            # the explicit removal right after the CLI stays (the shortest life on disk).
            trap = script.index("trap 'rm -f -- \"$base/identity/$label/oidc-token\"' EXIT")
            discard = script.index('\nrm -f -- "$base/identity/$label/oidc-token"\n') + 1
            self.assertLess(trap, fetch, name)
            check = script.index('check_report.py')
            self.assertLess(umask, fetch, name)
            self.assertLess(fetch, call, name)
            self.assertLess(call, discard, name)
            self.assertLess(discard, check, name)

    def test_the_cli_runs_with_an_empty_environment_outside_the_checkout(self):
        prefix = ('cd "$base/run"\n'
                  'rc=0\n'
                  'env -i PATH=/usr/bin:/bin HOME="$base/identity/$label" LANG=C.UTF-8 \\\n'
                  '  AWS_CONFIG_FILE="$base/identity/$label/aws-config" \\\n'
                  '  AWS_SHARED_CREDENTIALS_FILE="$base/identity/$label/no-credentials" \\\n'
                  f'  {CLI} ')
        for name in self.EXPECTED:
            self.assertIn(prefix, _step(name)['run'], name)

    def test_the_report_and_the_exit_status_are_kept(self):
        for name in self.EXPECTED:
            script = _step(name)['run']
            self.assertIn('> "$base/reports/$label.json" 2> "$base/reports/$label.stderr.txt" || rc=$?\n', script)
            self.assertIn('echo "$rc" > "$base/reports/$label.exit"\n', script)


class ResumeTests(unittest.TestCase):
    """Criterion 5 (LC-41): --resume only with the explicit release and a manual dispatch."""

    GUARD = ('resume_args=()\n'
             'if [ "$DISPATCH_RESUME" = true ]; then\n')
    ATTEST = '[ "$GITHUB_EVENT_NAME" = workflow_dispatch ] || { echo "::error::--resume needs a manual dispatch (LC-41)"; exit 1; }\n'

    def test_resume_appears_only_behind_the_guard(self):
        code = [line for line in TEXT.splitlines() if not line.lstrip().startswith('#')]
        flags = [line.strip() for line in code if re.search(r'(?<![-\w])--resume(?![-\w])', line)]
        self.assertEqual(flags, ['description: Pass --resume to plan and promote (LC-41, manual dispatch only)',
                                 '[ "$GITHUB_EVENT_NAME" = workflow_dispatch ] || { echo "::error::--resume needs a manual dispatch (LC-41)"; exit 1; }',
                                 'resume_args=(--resume)',
                                 '[ "$GITHUB_EVENT_NAME" = workflow_dispatch ] || { echo "::error::--resume needs a manual dispatch (LC-41)"; exit 1; }',
                                 'resume_args=(--resume)'])
        for name in ('GO/NO_GO 2 of 2 - plan with the op_id of the promote', 'Promote to DEV'):
            script = _step(name)['run']
            guard = script.index(self.GUARD)
            self.assertLess(guard, script.index(self.ATTEST), name)
            self.assertLess(script.index(self.ATTEST), script.index('resume_args=(--resume)'), name)
            self.assertIn('--release "$DISPATCH_RELEASE" "${resume_args[@]}"', script, name)

    def test_the_reads_never_resume(self):
        for name in ('GO/NO_GO 1 of 2 - reconcile --mode inspect', 'Closing read - reconcile --mode inspect'):
            self.assertNotIn('resume', _step(name)['run'], name)


class ConfigurationTests(unittest.TestCase):
    def test_the_template_is_the_one_of_the_document(self):
        text = DOCUMENT.read_text(encoding='utf-8')
        marker = '<!-- modelo da configuração operacional: os mesmos bytes do workflow -->\n```toml\n'
        start = text.index(marker) + len(marker)
        self.assertEqual(text[start:text.index('```\n', start)], TEMPLATE)

    def test_the_write_restrictions_of_cl09(self):
        self.assertIn('clock = "system"\n', TEMPLATE)
        self.assertIn('base_prefix = ""\n', TEMPLATE)
        self.assertIn('authorized_window = "${DISPATCH_WINDOW}"\n', TEMPLATE)
        self.assertIn('profile = "factory-v2-dev-operator"\n', TEMPLATE)
        self.assertIn('region = "us-east-1"\n', TEMPLATE)
        self.assertIn('repository_prefix = "image-base-"\n', TEMPLATE)

    def test_the_digest_is_compared_before_any_token(self):
        self.assertIn('[ "$digest" = "$DISPATCH_CONFIG_SHA256" ] || fail', PREPARE)
        self.assertLess(PREPARE.index('[ "$digest" = "$DISPATCH_CONFIG_SHA256" ]'), PREPARE.index('for label in'))

    def test_the_upload_keeps_only_the_reports(self):
        upload = _step('Upload the reports (retention RD-09)')['with']
        self.assertEqual(upload['path'], '${{ steps.public_reports.outputs.path }}')
        self.assertEqual(upload['retention-days'], 90)
        self.assertIs(upload['include-hidden-files'], False)
        self.assertIn('# RD-09 (#36, owner decision D3): 90 days, declared in .github/artifact-retention.json', TEXT)
        self.assertNotIn('PENDING RD-09', TEXT)


def _jwt(seed='a'):
    return f'{seed * 20}.{seed * 30}.{seed * 40}'


class _Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


class OidcTokenTests(unittest.TestCase):
    ENVIRON = {'ACTIONS_ID_TOKEN_REQUEST_URL': 'https://token.example/request?api-version=2.0',
               'ACTIONS_ID_TOKEN_REQUEST_TOKEN': 'request-token-value'}

    def setUp(self):
        self.main = _module(OIDC_SOURCE, 'oidc_token')['main']
        self.directory = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.directory.name, 'oidc-token')
        self.requests = []

    def tearDown(self):
        self.directory.cleanup()

    def _urlopen(self, body):
        def urlopen(request, timeout):
            self.requests.append((request.full_url, dict(request.header_items()), timeout))
            if isinstance(body, BaseException):
                raise body
            return _Response(json.dumps(body).encode())
        return urlopen

    def test_writes_the_token_alone_with_mode_0600(self):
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

    def test_a_missing_request_variable_is_refused(self):
        message = self.main([self.path], {}, self._urlopen({'value': _jwt()}), io.StringIO())
        self.assertEqual(message, 'the OIDC token request failed: KeyError')
        self.assertEqual(self.requests, [])

    def test_a_response_without_a_token_is_refused(self):
        for body in ({}, {'value': ''}, {'value': 'not a jwt'}, {'value': _jwt() + '\n'}, {'value': 7}, ['x']):
            out = io.StringIO()
            message = self.main([self.path], self.ENVIRON, self._urlopen(body), out)
            self.assertIn(message, ('the OIDC token response has no usable token',
                                    'the OIDC token request failed: AttributeError'), body)
            self.assertEqual(out.getvalue(), '', body)
            self.assertFalse(os.path.exists(self.path), body)

    def test_an_existing_file_is_never_overwritten(self):
        Path(self.path).write_text('old')
        message = self.main([self.path], self.ENVIRON, self._urlopen({'value': _jwt()}), io.StringIO())
        self.assertEqual(message, 'cannot create the token file: FileExistsError')
        self.assertEqual(Path(self.path).read_text(), 'old')

    def test_usage(self):
        self.assertEqual(self.main([], self.ENVIRON, self._urlopen({'value': _jwt()}), io.StringIO()),
                         'usage: oidc_token.py <token file>')


def _http_error(code, headers=None, body=b''):
    message = email.message.Message()
    for name, value in (headers or {}).items():
        message[name] = value
    return urllib.error.HTTPError('https://token.example/request?api-version=2.0', code, 'reason', message, io.BytesIO(body))


class OidcTokenRetryTests(unittest.TestCase):
    """#138: a transient failure of the token request is retried, anything else fails closed."""
    ENVIRON = OidcTokenTests.ENVIRON
    TRANSIENT = (408, 425, 429, 500, 502, 503, 504)
    URL = 'https://token.example/request?api-version=2.0&audience=sts.amazonaws.com'

    def setUp(self):
        self.main = _module(OIDC_SOURCE, 'oidc_token')['main']
        self.directory = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.directory.name, 'oidc-token')
        self.requests = []
        self.sleeps = []
        self.out = io.StringIO()
        self.err = io.StringIO()

    def tearDown(self):
        self.directory.cleanup()

    def _urlopen(self, *steps):
        """The steps in order; the last one repeats. An exception is raised, a dict is the JSON body."""
        pending = list(steps)

        def urlopen(request, timeout):
            self.requests.append((request, request.full_url, dict(request.header_items()), timeout))
            step = pending.pop(0) if len(pending) > 1 else pending[0]
            if isinstance(step, BaseException):
                raise step
            return _Response(json.dumps(step).encode())
        return urlopen

    def _run(self, *steps, environ=None):
        return self.main([self.path], self.ENVIRON if environ is None else environ, self._urlopen(*steps), self.out, self.err,
                         self.sleeps.append)

    def test_a_first_success_is_one_request_without_pause_or_stderr(self):
        self.assertIsNone(self._run({'value': _jwt()}))
        self.assertEqual(len(self.requests), 1)
        self.assertEqual((self.sleeps, self.err.getvalue()), ([], ''))
        self.assertEqual(self.out.getvalue(), f'::add-mask::{_jwt()}\n')

    def test_each_transient_status_is_retried_with_a_new_request(self):
        for code in self.TRANSIENT:
            with self.subTest(code=code):
                self.requests.clear()
                self.sleeps.clear()
                self.out, self.err = io.StringIO(), io.StringIO()
                Path(self.path).unlink(missing_ok=True)
                self.assertIsNone(self._run(_http_error(code), {'value': _jwt()}))
                self.assertEqual(len(self.requests), 2)
                self.assertIsNot(self.requests[0][0], self.requests[1][0])
                for _, url, headers, timeout in self.requests:
                    self.assertEqual((url, headers, timeout), (self.URL, {'Authorization': 'bearer request-token-value'}, 30))
                self.assertEqual(self.sleeps, [2])
                self.assertEqual(self.err.getvalue(), f'OIDC token request attempt 1 of 3 failed: HTTPError {code}; retrying\n')
                self.assertEqual(self.out.getvalue(), f'::add-mask::{_jwt()}\n')
                self.assertEqual(Path(self.path).read_bytes(), _jwt().encode())
                self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)

    def test_two_transient_failures_then_success_use_the_two_pauses(self):
        self.assertIsNone(self._run(_http_error(503), _http_error(502), {'value': _jwt()}))
        self.assertEqual(len(self.requests), 3)
        self.assertEqual(self.sleeps, [2, 6])
        self.assertEqual(self.err.getvalue().count('retrying'), 2)

    def test_exhausting_the_three_attempts_fails_closed_with_the_status(self):
        message = self._run(_http_error(503))
        self.assertEqual(message, 'the OIDC token request failed: HTTPError 503 after 3 attempts')
        self.assertEqual(len(self.requests), 3)
        self.assertEqual(self.sleeps, [2, 6])
        self.assertEqual(self.out.getvalue(), '')
        self.assertFalse(os.path.exists(self.path))
        self.assertEqual(self.err.getvalue().count('retrying'), 2)

    def test_a_definitive_status_is_one_request_without_pause(self):
        for code in (400, 401, 403, 404, 410, 422):
            with self.subTest(code=code):
                self.requests.clear()
                self.err = io.StringIO()
                self.assertEqual(self._run(_http_error(code)), f'the OIDC token request failed: HTTPError {code}')
                self.assertEqual(len(self.requests), 1)
                self.assertEqual((self.sleeps, self.err.getvalue(), self.out.getvalue()), ([], '', ''))
                self.assertFalse(os.path.exists(self.path))

    def test_a_definitive_status_after_a_transient_one_stops_there(self):
        self.assertEqual(self._run(_http_error(503), _http_error(403)),
                         'the OIDC token request failed: HTTPError 403 after 2 attempts')
        self.assertEqual((len(self.requests), self.sleeps), (2, [2]))

    def test_network_errors_and_timeouts_are_retried(self):
        for error in (urllib.error.URLError('connection refused'), TimeoutError(), ConnectionResetError(),
                      BrokenPipeError(), ConnectionAbortedError()):
            with self.subTest(error=type(error).__name__):
                self.requests.clear()
                self.sleeps.clear()
                self.out, self.err = io.StringIO(), io.StringIO()
                Path(self.path).unlink(missing_ok=True)
                self.assertIsNone(self._run(error, {'value': _jwt()}))
                self.assertEqual((len(self.requests), self.sleeps), (2, [2]))
                self.assertIn(f'failed: {type(error).__name__}; retrying', self.err.getvalue())

    def test_a_network_error_that_persists_fails_closed_with_its_type(self):
        self.assertEqual(self._run(urllib.error.URLError('connection refused')),
                         'the OIDC token request failed: URLError after 3 attempts')
        self.assertEqual(len(self.requests), 3)
        self.assertEqual(self._run(TimeoutError()), 'the OIDC token request failed: TimeoutError after 3 attempts')

    def test_other_failures_are_not_retried(self):
        for error in (OSError('x'), ValueError('x'), FileExistsError('x'), RuntimeError('x'), KeyError('x')):
            with self.subTest(error=type(error).__name__):
                self.requests.clear()
                self.assertEqual(self._run(error), f'the OIDC token request failed: {type(error).__name__}')
                self.assertEqual((len(self.requests), self.sleeps, self.err.getvalue()), (1, [], ''))

    def test_a_missing_variable_makes_no_request(self):
        self.assertEqual(self._run({'value': _jwt()}, environ={}), 'the OIDC token request failed: KeyError')
        self.assertEqual((self.requests, self.sleeps), ([], []))

    def test_a_200_without_a_usable_token_is_not_retried(self):
        for body in ({}, {'value': ''}, {'value': 'not a jwt'}, {'value': 7}):
            with self.subTest(body=body):
                self.requests.clear()
                self.out = io.StringIO()
                self.assertEqual(self._run(body), 'the OIDC token response has no usable token')
                self.assertEqual((len(self.requests), self.sleeps, self.out.getvalue()), (1, [], ''))
                self.assertFalse(os.path.exists(self.path))

    def test_a_broken_json_body_is_not_retried(self):
        def urlopen(request, timeout):
            self.requests.append(request)
            return _Response(b'<html>')
        message = self.main([self.path], self.ENVIRON, urlopen, self.out, self.err, self.sleeps.append)
        self.assertEqual(message, 'the OIDC token request failed: JSONDecodeError')
        self.assertEqual((len(self.requests), self.sleeps), (1, []))

    def test_retry_after_in_whole_seconds_is_honoured_up_to_ten(self):
        for header, pause in (('3', 3), ('0', 0), ('10', 10), ('60', 10), (' 5 ', 5), ('999999', 10)):
            with self.subTest(header=header):
                self.sleeps.clear()
                self.requests.clear()
                Path(self.path).unlink(missing_ok=True)
                self.assertIsNone(self._run(_http_error(429, {'Retry-After': header}), {'value': _jwt()}))
                self.assertEqual(self.sleeps, [pause])

    def test_a_retry_after_that_is_not_whole_seconds_is_ignored(self):
        for header in ('abc', '-1', '1.5', 'Wed, 21 Oct 2026 07:28:00 GMT', '', '1234567', '١٢'):
            with self.subTest(header=header):
                self.sleeps.clear()
                Path(self.path).unlink(missing_ok=True)
                self.assertIsNone(self._run(_http_error(503, {'Retry-After': header}), {'value': _jwt()}))
                self.assertEqual(self.sleeps, [2])

    def test_the_total_wait_and_the_request_count_are_bounded(self):
        self._run(_http_error(503, {'Retry-After': '999'}))
        self.assertEqual(len(self.requests), 3)
        self.assertEqual(self.sleeps, [10, 10])
        # At most 3 requests of 30 s and 2 pauses of 10 s.
        self.assertLessEqual(sum(request[3] for request in self.requests) + sum(self.sleeps), 110)

    def test_no_message_carries_the_token_the_url_or_a_header(self):
        secrets = ('request-token-value', _jwt(), 'token.example', 'api-version', 'Authorization')
        leaking = _http_error(503, {'X-Echo': _jwt(), 'Authorization': 'bearer request-token-value'},
                              json.dumps({'value': _jwt(), 'url': self.URL}).encode())
        for steps in ((leaking, {'value': _jwt('b')}), (leaking,), (_http_error(403, {'X-Echo': _jwt()}),),
                      (urllib.error.URLError(f'{self.URL} {_jwt()} request-token-value'),),
                      (OSError('request-token-value leaked'),)):
            with self.subTest(steps=[type(step).__name__ for step in steps]):
                self.out, self.err = io.StringIO(), io.StringIO()
                Path(self.path).unlink(missing_ok=True)
                message = self._run(*steps)
                everything = (message or '') + self.err.getvalue()
                for secret in secrets:
                    self.assertNotIn(secret, everything)
                self.assertNotIn(_jwt(), self.out.getvalue().replace(f'::add-mask::{_jwt("b")}', ''))

    def test_the_mask_is_written_once_and_only_for_the_token_that_is_kept(self):
        self.assertIsNone(self._run(_http_error(503), {'value': _jwt('c')}))
        self.assertEqual(self.out.getvalue(), f'::add-mask::{_jwt("c")}\n')
        self.assertEqual(Path(self.path).read_bytes(), _jwt('c').encode())

    def test_the_default_stderr_is_the_process_stderr(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertIsNone(self.main([self.path], self.ENVIRON, self._urlopen(_http_error(503), {'value': _jwt()}),
                                        self.out, sleep=self.sleeps.append))
        self.assertIn('attempt 1 of 3 failed: HTTPError 503; retrying', err.getvalue())

    def test_against_a_local_server_a_503_is_retried_and_three_503_fail_closed(self):
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({})).open
        for statuses, expected in (((503, 200), None),
                                   ((503, 503, 503), 'the OIDC token request failed: HTTPError 503 after 3 attempts'),
                                   ((403,), 'the OIDC token request failed: HTTPError 403')):
            with self.subTest(statuses=statuses):
                hits = []
                pending = list(statuses)

                class Handler(http.server.BaseHTTPRequestHandler):
                    def do_GET(handler):
                        hits.append((handler.path, handler.headers.get('Authorization')))
                        status = pending.pop(0)
                        body = json.dumps({'value': _jwt()}).encode() if status == 200 else b'{}'
                        handler.send_response(status)
                        handler.send_header('Content-Length', str(len(body)))
                        handler.end_headers()
                        handler.wfile.write(body)

                    def log_message(handler, *args):
                        pass

                server = http.server.HTTPServer(('127.0.0.1', 0), Handler)
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    environ = {'ACTIONS_ID_TOKEN_REQUEST_URL': f'http://127.0.0.1:{server.server_port}/token?api-version=2.0',
                               'ACTIONS_ID_TOKEN_REQUEST_TOKEN': 'request-token-value'}
                    Path(self.path).unlink(missing_ok=True)
                    self.sleeps.clear()
                    self.out, self.err = io.StringIO(), io.StringIO()
                    message = self.main([self.path], environ, opener, self.out, self.err, self.sleeps.append)
                finally:
                    server.shutdown()
                    server.server_close()
                    thread.join()
                self.assertEqual(message, expected)
                self.assertEqual(len(hits), len(statuses))
                for path, authorization in hits:
                    self.assertEqual((path, authorization),
                                     ('/token?api-version=2.0&audience=sts.amazonaws.com', 'bearer request-token-value'))


class OidcTokenCallSiteTests(unittest.TestCase):
    """#138: the five invocations still fail the step when the token cannot be had."""

    def test_no_invocation_masks_the_exit_status(self):
        fetches = 0
        for step in STEPS:
            script = step.get('run', '')
            for line in script.split('\n'):
                if 'oidc_token.py"' in line and 'cat >' not in line:
                    fetches += 1
                    self.assertEqual(line.strip(), 'python3 -I "$base/bin/oidc_token.py" "$base/identity/$label/oidc-token"')
            if 'oidc_token.py"' in script:
                for forbidden in ('set +e', '|| true', '|| :'):
                    self.assertNotIn(forbidden, script, step['name'])
        self.assertEqual(fetches, 6)  # the S3 records preflight (#237) is the sixth

    def test_the_embedded_client_keeps_the_limits(self):
        self.assertIn('ATTEMPTS = 3\n', OIDC_SOURCE)
        self.assertIn('PAUSES = (2, 6)\n', OIDC_SOURCE)
        self.assertIn('MAX_RETRY_AFTER = 10\n', OIDC_SOURCE)
        self.assertIn('RETRYABLE_STATUS = frozenset({408, 425, 429, 500, 502, 503, 504})\n', OIDC_SOURCE)
        self.assertIn('timeout=30', OIDC_SOURCE)


SHA = '0123456789abcdef0123456789abcdef01234567'
OP = 'op-promote-r4100-a2'
WINDOW = 'dev-2026110401'
DIGEST = 'c' * 64
VERSION = f'0.1.0.dev0+g{SHA}'
POLICY_FILES = {'producers.json': b'{"producers": []}\n', 'promotion/DEV.json': b'{"dev": true}\n',
                'promotion/HOM.json': b'{"hom": true}\n', 'quarantine.json': b'{"quarantine": []}\n'}
# A ReleaseRef of CL-09 §9.4: str(ReleaseRef) is factory/v2@r100-a1, the long form of --release (§7.1).
REF = {'producer': {'owner_id': 10, 'repository': 'factory/v2', 'repository_id': 100}, 'release_id': 'r100-a1'}
RELEASE_FAILS = 'plan.release is the release of the window record'
# The (mode, command, label) of the two modes that compare the release.
RELEASE_MODES = (('plan-go', 'plan', '2-plan'), ('promote', 'promote', '3-promote'))
# The (mode, command, label) of the four modes.
MODES = (('inspect-go', 'reconcile', '1-inspect'), ('plan-go', 'plan', '2-plan'), ('promote', 'promote', '3-promote'),
         ('close', 'reconcile', '4-close'))
# CL-09 §8.1: the outcome of each exit code.
OUTCOME = {0: 'DONE', 1: 'DECLINED', 2: 'INVALID_INVOCATION', 3: 'NOT_CONCLUDED', 70: 'DEFECT'}
# The names of the coherence checks (L01, L01-R01 and §8.4), in the order of the checker.
COHERENCE = (KEYS_FAILS, OUTCOME_FAILS, ERROR_FAILS, PLAN_FAILS, EXECUTION_FAILS, GATES_FAILS, AGGREGATE_FAILS,
             RECONCILE_FAILS) = (
    'the report has every key that these checks read', 'outcome is the outcome of exit_code',
    'error agrees with exit_code', 'plan.status, gates.passed and execution agree with exit_code',
    'execution agrees with exit_code', 'gates.passed agrees with the execution',
    'gates.passed is the aggregate of gates.checks', 'the reconciliation classes agree with exit_code')
# CL-09 §8.4 in inspect: the code that each reconciliation class asks for.
CLASS_CODES = {'COMPLETE': 0, 'NOT_STARTED': 0, 'FAILED': 1, 'PROMOTED_UNVERIFIED': 3, 'PROMOTED_INCOMPLETE': 3,
               'INCOMPLETE': 3, 'INDETERMINATE': 3, 'CONFLICT': 3, 'V1_HOLD': 3}
# Slice 6a (#85), CL-09 at 879b339: the top-level keys of §9.2 (L699-L717) without verifier, the schema 1;
# the schema 2 is the same plus verifier (L719, §9.10 L917).
REPORT_KEYS = {'record', 'schema_version', 'command', 'environment', 'op_id', 'window', 'exit_code', 'outcome',
               'provenance', 'configuration', 'preflight', 'gates', 'plan', 'execution', 'reconciliation', 'error'}
# The results of a call of §9.8 (L869).
CALL_RESULTS = ('PASSED', 'FAILED', 'INDETERMINATE', 'ACCESS_DENIED', 'STOPPED', 'DEFECT')
# The names of the checks of the schema 2, in the order of the checker.
VERSION_FAILS, TOP_FAILS = 'schema_version is 1 or 2', 'the top-level keys are those of its schema_version'
VERIFIER_CHECKS = (NULL_FAILS, OBJECT_FAILS, FORM_FAILS, CHANNEL_FAILS, REFUSED_FAILS) = (
    'verifier is null where no composition calls verify',
    'verifier is an object in a promote with the composition created',
    'verifier has the closed form of its calls and channel', 'verifier.channel is not NOT_PROVIDED in a promote',
    'verifier.channel REFUSED only with exit 70, execution null and the refused call last')
# The names of the increment of the 6c (owner's block 9): the type both ways and the gates of the refused call.
REFUSAL_CHECKS = (TYPE_ONLY_FAILS, REFUSED_TYPE_FAILS, REFUSED_GATES_FAILS) = (
    'error.type VerifierEvidenceError only with verifier.channel REFUSED',
    'verifier.channel REFUSED only with error.type VerifierEvidenceError',
    'verifier.channel REFUSED with no gates on the refused call')
VERIFIER_CHECKS += REFUSAL_CHECKS
# The error of the refusal of §9.9, item 6 (L908).
REFUSAL = {'kind': 'DEFECT', 'type': 'VerifierEvidenceError', 'detail': 'C-4'}


def _release(ref=REF):
    """A Release of CL-09 §9.4, {"images", "ref", "source_sha", "units"}: producer and release_id live in ref."""
    return {'images': [{'artifact': 'go1-26', 'build_tag': '041126-1200-r100-a1', 'digest': 'sha256:' + '1' * 64},
                       {'artifact': 'go1-26-dev', 'build_tag': '041126-1200-r100-a1', 'digest': 'sha256:' + '2' * 64}],
            'ref': copy.deepcopy(ref), 'source_sha': 'a' * 40, 'units': ['go1-26']}


def _execution(outcomes=('PROMOTED',), attempt='CONCLUDED', cause=None):
    """An execution block of CL-09 §9.5. The checker reads attempt, cause and the outcome of each unit; it does
    not compare the units with those of the release (L02), so a second unit only serves the rows of §8.3."""
    names = ('go1-26', 'python3-14')[:len(outcomes)]
    return {'aggregate_ready': False, 'attempt': attempt, 'cause': cause, 'detail': '',
            'promoted': [name for name, outcome in zip(names, outcomes) if outcome == 'PROMOTED'], 'replan': None,
            'units': [{'confirmed': [], 'effects': 'NONE', 'holds': [], 'outcome': outcome, 'phase': None,
                       'reasons': [], 'receipt': None, 'unit': name, 'unknown': []}
                      for name, outcome in zip(names, outcomes)]}


def _gates(passed=True):
    """A gates block of CL-09 §9.2 whose passed is the aggregate of its checks (§6.2): the three checks of DEV,
    all PASSED for true, the first FAILED for false and the first NOT_CONCLUDED for null."""
    first = 'PASSED' if passed is True else 'FAILED' if passed is False else 'NOT_CONCLUDED'
    assert passed is True or passed is False or passed is None
    return {'passed': passed, 'checks': [
        {'check': 'records-bucket-versioning', 'detail': 'synthetic', 'permission': 's3:GetBucketVersioning',
         'result': first},
        {'check': 'records-bucket-policy', 'detail': 'synthetic', 'permission': 's3:GetBucketPolicy', 'result': 'PASSED'},
        {'check': 'registry-repositories', 'detail': 'synthetic', 'permission': 'ecr:DescribeRepositories',
         'result': 'PASSED'}]}


def _reconciliation(*operations):
    """A reconciliation block of CL-09 §9.5 in inspect, one operation per tuple of classes."""
    return {'mode': 'inspect', 'operation': None, 'operations': [
        {'op_id': OP, 'release': copy.deepcopy(REF), 'units': [
            {'classification': classification, 'detail': '', 'evidence': None, 'repaired': [], 'unconfirmed': [],
             'unit': unit} for unit, classification in zip(('go1-26', 'python3-14'), classes)]}
        for classes in operations]}


def _error(kind='DEFECT'):
    """An error block of CL-09 §9.2."""
    return {'kind': kind, 'type': None, 'detail': 'synthetic'}


def _call(sequence=1, result='PASSED', channel='PROVIDED'):
    """One call of CL-09 §9.8 (L863-L871), in the shape of the example of §9.7: an image of the release,
    TRUST and SCAN as returned for PASSED and FAILED (detail only in FAILED), no gates otherwise (an
    exception or a refusal, L870), and evidence only with PROVIDED (L871). The values are synthetic: the
    checker reads the form, not the evidence (§9.9, item 5, stays with the composition)."""
    image = _release()['images'][(sequence - 1) % 2]
    gates = {'PASSED': [{'detail': None, 'gate': 'TRUST', 'status': 'PASSED'},
                        {'detail': None, 'gate': 'SCAN', 'status': 'PASSED'}],
             'FAILED': [{'detail': 'TRUST refused.', 'gate': 'TRUST', 'status': 'FAILED'},
                        {'detail': None, 'gate': 'SCAN', 'status': 'PASSED'}]}.get(result, [])
    tool = {'cosign': '2.4.1', 'trivy': '0.58.0'}
    evidence = None if channel != 'PROVIDED' else {
        'cause': 'INFRASTRUCTURE' if result == 'INDETERMINATE' else None,
        **{name: {'executed': version, 'pinned': version, 'source': 'RUNNING_TOOL'} for name, version in tool.items()},
        'vulnerability_db': {'digest': None, 'downloaded_at': '2026-11-04T11:00:00.000000Z', 'source': 'RUNNING_TOOL',
                             'updated_at': '2026-11-04T08:00:00.000000Z', 'version': '2'}}
    return {'environment': 'DEV', 'evidence': evidence, 'gates': gates, 'image': image, 'op_id': OP, 'result': result,
            'sequence': sequence}


def _verifier(channel='PROVIDED', results=('PASSED', 'PASSED')):
    """A verifier section of CL-09 §9.8 (L855): one call per result, in order."""
    return {'calls': [_call(sequence, result, channel) for sequence, result in enumerate(results, start=1)],
            'channel': channel}


def _schema_2(report, verifier=None):
    """The schema 2 of a schema 1 report (CL-09 §9.2, L719): the same keys plus verifier, nothing else."""
    report = copy.deepcopy(report)
    report.update(schema_version=2, verifier=copy.deepcopy(verifier))
    return report


class CheckReportTests(unittest.TestCase):
    def setUp(self):
        self.main = _module(CHECK_SOURCE, 'check_report')['main']
        self.directory = tempfile.TemporaryDirectory()
        base = Path(self.directory.name)
        self.policies = base / 'policies'
        for name, data in POLICY_FILES.items():
            (self.policies / name).parent.mkdir(parents=True, exist_ok=True)
            (self.policies / name).write_bytes(data)
        self.report = base / 'report.json'
        self.record = base / 'checks.jsonl'

    def tearDown(self):
        self.directory.cleanup()

    def _report(self, command='plan', label='2-plan', exit_code=0):
        """A report of CL-09 §9.2, with the outcome of its exit code (§8.1) and, in the promote, an execution
        that gives 0 (§8.3)."""
        return {
            'record': 'operation-report', 'schema_version': 1, 'command': command, 'environment': 'DEV',
            'op_id': OP, 'window': WINDOW, 'exit_code': exit_code, 'outcome': OUTCOME.get(exit_code), 'error': None,
            'configuration': {'account': 'synthetic', 'role_arn': 'synthetic'},
            'preflight': {'result': 'MATCH', 'detail': ''},
            'provenance': {
                'operator': f'github-r4100-a2-{label}', 'config_sha256': DIGEST, 'caller_arn': 'synthetic',
                'executor': {'package': 'distroless-factory', 'version': VERSION, 'revision': SHA},
                'policies': [{'path': name, 'sha256': hashlib.sha256(data).hexdigest()}
                             for name, data in sorted(POLICY_FILES.items())]},
            'plan': {'op_id': OP, 'environment': 'DEV', 'resume': False, 'status': 'EXECUTABLE',
                     'release': _release()},
            'gates': _gates(),
            'execution': _execution() if command == 'promote' else None,
            'reconciliation': None,
        }

    def _inspect(self, label='1-inspect', exit_code=0):
        """A report of reconcile --mode inspect whose classes give its code by §8.4: one FAILED unit for 1, one
        INCOMPLETE unit for 3, no operation otherwise."""
        report = self._report('reconcile', label, exit_code)
        classes = {1: [('FAILED',)], 3: [('INCOMPLETE',)]}.get(exit_code, [])
        report.update(plan=None, gates=None, reconciliation=_reconciliation(*classes))
        return report

    def _run(self, mode, report, process_exit=0, label='2-plan', release='r100-a1', resume='false', **changes):
        if isinstance(report, (dict, list)):
            self.report.write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
        elif isinstance(report, bytes):
            self.report.write_bytes(report)
        command = {'inspect-go': 'reconcile', 'close': 'reconcile', 'plan-go': 'plan', 'promote': 'promote'}[mode]
        keys = {'command': command, 'op_id': OP, 'window': WINDOW, 'session': f'github-r4100-a2-{label}',
                'config_sha256': DIGEST, 'sha': SHA, 'version': VERSION, 'policies': str(self.policies)}
        if mode in ('plan-go', 'promote'):
            keys.update(release=release, resume=resume)
        keys.update(changes)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = self.main([mode, str(self.report), str(process_exit), str(self.record),
                              *(f'{key}={value}' for key, value in keys.items())])
        return code, json.loads(self.record.read_text().splitlines()[-1]), out.getvalue()

    def test_go(self):
        code, summary, out = self._run('plan-go', self._report())
        self.assertEqual((code, summary['failed'], summary['holds']), (0, [], True))
        self.assertEqual(set(summary), {'mode', 'process_exit', 'report_sha256', 'outcome', 'preflight',
                                        'plan_status', 'gates_passed', 'failed', 'holds'})
        self.assertNotIn('synthetic', out)
        self.assertNotIn('factory/v2', out)
        self.assertEqual(summary['report_sha256'], hashlib.sha256(self.report.read_bytes()).hexdigest())

    def test_only_closed_values_reach_the_log(self):
        report = self._report()
        report.update(outcome='leak-outcome\n::warning::x')
        report['preflight']['result'] = 'leak-preflight'
        report['plan']['status'] = 'leak-status'
        report['gates']['passed'] = 'leak-gates'
        code, summary, out = self._run('plan-go', report)
        self.assertEqual(code, 1)
        self.assertEqual((summary['outcome'], summary['preflight'], summary['plan_status'], summary['gates_passed']),
                         ('other', 'other', 'other', 'other'))
        self.assertNotIn('leak', out)
        self.assertNotIn('leak', self.record.read_text())
        report['gates']['passed'] = 1
        self.assertEqual(self._run('plan-go', report)[1]['gates_passed'], 'other')

    def test_each_deviation_is_a_no_go(self):
        def change(path, value):
            report = self._report()
            target = report
            for key in path[:-1]:
                target = target[key]
            target[path[-1]] = value
            return report

        cases = [
            (change(('plan', 'status'), 'BLOCKED'), 'plan.status is EXECUTABLE'),
            (change(('plan', 'status'), 'NOTHING_TO_DO'), 'plan.status is EXECUTABLE'),
            (change(('gates', 'passed'), False), 'gates.passed is true'),
            (change(('gates', 'passed'), None), 'gates.passed is true'),
            (change(('gates', 'passed'), 1), 'gates.passed is true'),
            (change(('preflight', 'result'), 'MISMATCH'), 'preflight.result is MATCH'),
            (change(('preflight', 'result'), 'NOT_CONCLUDED'), 'preflight.result is MATCH'),
            (change(('plan', 'release', 'ref', 'release_id'), 'r100-a2'), RELEASE_FAILS),
            (change(('plan', 'release', 'ref'), None), RELEASE_FAILS),
            (change(('plan', 'release'), None), RELEASE_FAILS),
            (change(('plan', 'resume'), True), 'plan.resume is the resume of the dispatch'),
            (change(('plan', 'resume'), 'false'), 'plan.resume is the resume of the dispatch'),
            (change(('plan', 'op_id'), 'op-promote-r4100-a1'), 'plan.op_id is the op_id of this run'),
            (change(('plan', 'environment'), 'HOM'), 'plan.environment is DEV'),
            (change(('op_id',), 'op-promote-r4100-a1'), 'op_id is the op_id of this run'),
            (change(('window',), 'dev-2026110402'), 'window is the window of the dispatch'),
            (change(('environment',), 'HOM'), 'environment is DEV'),
            (change(('command',), 'promote'), 'command is the command of this step'),
            (change(('record',), 'other'), 'record is operation-report'),
            (change(('schema_version',), True), 'schema_version is 1 or 2'),
            (change(('exit_code',), 1), 'exit_code is the exit status of the process'),
            (change(('exit_code',), False), 'exit_code is the exit status of the process'),
            (change(('provenance', 'operator'), 'github-r4100-a2-3-promote'),
             'provenance.operator is the session of this invocation'),
            (change(('provenance', 'config_sha256'), 'd' * 64), 'provenance.config_sha256 is the recorded digest'),
            (change(('provenance', 'executor', 'revision'), None), 'provenance.executor.revision is the authorized commit'),
            (change(('provenance', 'executor', 'revision'), 'f' * 40), 'provenance.executor.revision is the authorized commit'),
            (change(('provenance', 'executor', 'version'), '0.1.0.dev0'), 'provenance.executor.version is the expected version'),
            (change(('provenance', 'executor', 'package'), 'other'), 'provenance.executor.package is distroless-factory'),
            (change(('provenance', 'policies'), []), 'provenance.policies are the policy files of the authorized commit'),
        ]
        for report, name in cases:
            code, summary, out = self._run('plan-go', report)
            self.assertEqual(code, 1, name)
            self.assertIn(name, summary['failed'])
            self.assertIn(f'::error::NO_GO: {name}', out)

    def test_a_policy_digest_or_set_that_differs_is_a_no_go(self):
        name = 'provenance.policies are the policy files of the authorized commit'
        report = self._report()
        report['provenance']['policies'][0]['sha256'] = 'e' * 64
        self.assertIn(name, self._run('plan-go', report)[1]['failed'])
        (self.policies / 'extra.json').write_bytes(b'{}\n')
        self.assertIn(name, self._run('plan-go', self._report())[1]['failed'])
        (self.policies / 'extra.json').unlink()
        (self.policies / 'quarantine.json').unlink()
        self.assertIn(name, self._run('plan-go', self._report())[1]['failed'])

    def test_a_symbolic_link_among_the_policies_is_a_no_go(self):
        (self.policies / 'link.json').symlink_to(self.policies / 'producers.json')
        code, summary, _ = self._run('plan-go', self._report())
        self.assertEqual(code, 1)
        self.assertIn('the policies of the authorized checkout are readable and not empty', summary['failed'])

    def test_the_exit_status_of_the_plan(self):
        for process_exit in (1, 2, 3, 70):
            code, summary, _ = self._run('plan-go', self._report(exit_code=process_exit), process_exit)
            self.assertEqual(code, 1, process_exit)
            self.assertIn('plan ended with 0', summary['failed'])

    def test_the_long_release_form(self):
        self.assertEqual(self._run('plan-go', self._report(), release='factory/v2@r100-a1')[0], 0)
        code, summary, _ = self._run('plan-go', self._report(), release='factory/v3@r100-a1')
        self.assertEqual(code, 1)
        self.assertIn('plan.release is the release of the window record', summary['failed'])

    def test_the_release_of_cl09_in_both_forms_and_both_modes(self):
        """The Release of CL-09 §9.4 is the release of the record, in the short and the long form."""
        for mode, command, label in RELEASE_MODES:
            for requested in ('r100-a1', 'factory/v2@r100-a1'):
                with self.subTest(mode=mode, requested=requested):
                    code, summary, out = self._run(mode, self._report(command, label), label=label, release=requested)
                    self.assertEqual((code, summary['failed'], summary['holds']), (0, [], True))
                    self.assertNotIn('::error::', out)

    def test_a_divergent_release_is_refused_in_both_modes(self):
        """Another release_id in either form, or, in the long form, another repository of the producer."""
        for mode, command, label in RELEASE_MODES:
            verdict = 'NO_GO' if mode == 'plan-go' else 'inconsistent report'
            for requested in ('r100-a2', 'r101-a1', 'factory/v2@r100-a2', 'factory/v3@r100-a1', 'other/v2@r100-a1'):
                with self.subTest(mode=mode, requested=requested):
                    code, summary, out = self._run(mode, self._report(command, label), label=label, release=requested)
                    self.assertEqual((code, summary['failed']), (1, [RELEASE_FAILS]))
                    self.assertIn(f'::error::{verdict}: {RELEASE_FAILS}', out)
            report = self._report(command, label)
            report['plan']['release']['ref']['producer']['repository'] = 'factory/v3'
            with self.subTest(mode=mode, producer='factory/v3'):
                self.assertEqual(self._run(mode, report, label=label, release='factory/v2@r100-a1')[1]['failed'],
                                 [RELEASE_FAILS])
                # The short form names no producer: CL-09 §7.3 resolves it to the only accepted one.
                self.assertEqual(self._run(mode, report, label=label, release='r100-a1')[0], 0)

    def test_the_flat_release_read_by_slice_1_is_refused(self):
        """KI21-D-F01: a ReleaseRef in the place of the Release is not the release of the record."""
        mixed = _release(dict(REF, release_id='r100-a2'))
        mixed.update(copy.deepcopy(REF))
        for mode, command, label in RELEASE_MODES:
            for release in (copy.deepcopy(REF), mixed):
                for requested in ('r100-a1', 'factory/v2@r100-a1'):
                    with self.subTest(mode=mode, release=sorted(release), requested=requested):
                        report = self._report(command, label)
                        report['plan']['release'] = release
                        code, summary, _ = self._run(mode, report, label=label, release=requested)
                        self.assertEqual((code, summary['failed']), (1, [RELEASE_FAILS]))

    def test_a_release_without_a_ref_or_a_producer_object_is_refused(self):
        def without(key):
            release = _release()
            del release[key]
            return release

        def ref(**changes):
            value = copy.deepcopy(REF)
            for key, item in changes.items():
                if item is KeyError:
                    del value[key]
                else:
                    value[key] = item
            return _release(value)

        variants = {
            'no ref': without('ref'), 'ref null': _release(None), 'ref text': _release('factory/v2@r100-a1'),
            'ref list': _release([REF]), 'no producer': ref(producer=KeyError), 'producer null': ref(producer=None),
            'producer text': ref(producer='factory/v2'), 'producer list': ref(producer=[REF['producer']]),
            'no release_id': ref(release_id=KeyError), 'release_id number': ref(release_id=100),
            'release text': 'factory/v2@r100-a1', 'release list': [_release()],
        }
        for mode, command, label in RELEASE_MODES:
            for name, release in variants.items():
                for requested in ('r100-a1', 'factory/v2@r100-a1'):
                    with self.subTest(mode=mode, variant=name, requested=requested):
                        report = self._report(command, label)
                        report['plan']['release'] = release
                        code, summary, _ = self._run(mode, report, label=label, release=requested)
                        self.assertEqual((code, summary['failed']), (1, [RELEASE_FAILS]))

    def test_resume_requested(self):
        report = self._report()
        report['plan']['resume'] = True
        self.assertEqual(self._run('plan-go', report, resume='true')[0], 0)
        self.assertEqual(self._run('plan-go', self._report(), resume='true')[0], 1)

    def test_a_missing_or_unreadable_report_is_a_no_go(self):
        for content in (None, b'', b'not json', b'{"a": 1}\n{"b": 2}\n', b'\xff\xfe', b'[]\n'):
            if self.report.exists():
                self.report.unlink()
            if content is not None:
                self.report.write_bytes(content)
            code, summary, _ = self._run('plan-go', content if content is not None else None, 70)
            self.assertEqual(code, 1, content)
            self.assertTrue(summary['failed'], content)

    def test_inspect_go(self):
        self.assertEqual(self._run('inspect-go', self._inspect(), label='1-inspect')[0], 0)
        for process_exit in (1, 3):
            code, summary, _ = self._run('inspect-go', self._inspect(exit_code=process_exit), process_exit, label='1-inspect')
            self.assertEqual(code, 1)
            self.assertIn('reconcile --mode inspect ended with 0', summary['failed'])
        report = self._inspect(exit_code=2)
        report['preflight']['result'] = 'MISMATCH'
        code, summary, _ = self._run('inspect-go', report, 2, label='1-inspect')
        self.assertIn('preflight.result is MATCH', summary['failed'])
        report = self._inspect()
        report['reconciliation']['mode'] = 'repair'
        self.assertIn('reconciliation.mode is inspect', self._run('inspect-go', report, label='1-inspect')[1]['failed'])

    def test_promote_and_close_record_without_requiring_success(self):
        report = self._report('promote', '3-promote', 1)
        report['execution'] = _execution(('PROMOTED', 'REFUSED'))
        code, summary, out = self._run('promote', report, 1, label='3-promote')
        self.assertEqual((code, summary['failed']), (0, []))
        self.assertEqual(self._run('close', self._inspect('4-close', 3), 3, label='4-close')[0], 0)
        report = self._report('promote', '3-promote')
        report['plan']['release']['ref']['release_id'] = 'r100-a9'
        code, summary, out = self._run('promote', report, label='3-promote')
        self.assertEqual(code, 1)
        self.assertIn('::error::inconsistent report: plan.release is the release of the window record', out)

    # L01: the coherence of the report by CL-09 (§6.2, §8.1 to §8.3, §8.5 and §9.2), whatever the exit status.

    def _mode(self, mode, command, label, exit_code=0):
        return self._inspect(label, exit_code) if command == 'reconcile' else self._report(command, label, exit_code)

    def test_l01_outcome_and_error_that_exit_code_0_never_has_in_the_four_modes(self):
        """With the process and exit_code at 0, an outcome other than DONE (§8.1), an error (§8.5, §9.2) or one
        of the two keys missing (§9.2) is refused in each mode: in f99ffde, every one held."""
        def change(report, values):
            report = copy.deepcopy(report)
            for key, value in values.items():
                if value is KeyError:
                    del report[key]
                else:
                    report[key] = value
            return report

        cases = [({'outcome': outcome}, [OUTCOME_FAILS])
                 for outcome in ('DEFECT', 'NOT_CONCLUDED', 'DECLINED', 'INVALID_INVOCATION', 'unexpected', None, 0)]
        cases += [({'error': error}, [ERROR_FAILS]) for error in (
            {'kind': 'DEFECT', 'type': 'TypeError', 'detail': 'synthetic'}, _error('PLAN'), _error('GATES'),
            _error('unexpected'), {}, 'null', 'DEFECT', [])]
        cases += [({'outcome': KeyError}, [TOP_FAILS, KEYS_FAILS, OUTCOME_FAILS]), ({'error': KeyError}, [TOP_FAILS, KEYS_FAILS]),
                  ({'outcome': 'DEFECT', 'error': _error()}, [OUTCOME_FAILS, ERROR_FAILS])]
        for mode, command, label in MODES:
            verdict = 'NO_GO' if mode.endswith('-go') else 'inconsistent report'
            report = self._mode(mode, command, label)
            code, summary, _ = self._run(mode, report, label=label)
            self.assertEqual((code, summary['failed']), (0, []))
            for values, names in cases:
                with self.subTest(mode=mode, change=repr(values)):
                    code, summary, out = self._run(mode, change(report, values), label=label)
                    self.assertEqual((code, summary['failed']), (1, names))
                    for name in names:
                        self.assertIn(f'::error::{verdict}: {name}', out)

    def test_l01_a_promote_at_0_whose_execution_or_gates_do_not_give_0(self):
        """With the process and exit_code at 0, a promote of an EXECUTABLE plan whose execution does not give 0
        by the total table of §8.3, or whose gates contradict the execution by §6.2, is an inconsistent report;
        in f99ffde, every one held, and the step Verdict only reads the exit status and the checker."""
        P, F, R, N, U = 'PROMOTED', 'FAILED', 'REFUSED', 'NOT_STARTED', 'UNRESOLVED'
        cases = {
            'execution null': (None, True, [EXECUTION_FAILS, GATES_FAILS]),
            'execution empty': ({}, True, [EXECUTION_FAILS]),
            'ENDED without a cause (70 by the table)': (_execution((P,), 'ENDED'), True, [EXECUTION_FAILS]),
            'CONCLUDED with a cause (70 by the table)': (_execution((P,), 'CONCLUDED', 'PORT_ERROR'), True,
                                                         [EXECUTION_FAILS]),
            'ENDED by STALE_PLAN': (_execution((N,), 'ENDED', 'STALE_PLAN'), True, [EXECUTION_FAILS]),
            'ENDED by PORT_ERROR': (_execution((U, N), 'ENDED', 'PORT_ERROR'), True, [EXECUTION_FAILS]),
            'ENDED by INVALID_CONTEXT with gates true': (_execution((N,), 'ENDED', 'INVALID_CONTEXT'), True,
                                                         [EXECUTION_FAILS, GATES_FAILS]),
            'an attempt outside the contract': (_execution((P,), 'unexpected'), True, [EXECUTION_FAILS]),
            'a cause outside the contract': (_execution((P,), 'ENDED', 'unexpected'), True, [EXECUTION_FAILS]),
            'a unit outcome outside the contract': (_execution(('unexpected',)), True, [EXECUTION_FAILS]),
            'no unit': (_execution(()), True, [EXECUTION_FAILS]),
            'units that are not a list': (dict(_execution(), units='go1-26'), True, [EXECUTION_FAILS]),
            'a unit that is not an object': (dict(_execution(), units=[P]), True, [EXECUTION_FAILS]),
            'one unit REFUSED': (_execution((R,)), True, [EXECUTION_FAILS]),
            'one unit FAILED': (_execution((F,)), True, [EXECUTION_FAILS]),
            'PROMOTED and REFUSED': (_execution((P, R)), True, [EXECUTION_FAILS]),
            'PROMOTED and UNRESOLVED': (_execution((P, U)), True, [EXECUTION_FAILS]),
            'PROMOTED and NOT_STARTED': (_execution((P, N)), True, [EXECUTION_FAILS]),
            'gates false': (_execution((P,)), False, [GATES_FAILS]),
            'gates false, two units PROMOTED': (_execution((P, P)), False, [GATES_FAILS]),
            'gates false, PROMOTED and REFUSED': (_execution((P, R)), False, [EXECUTION_FAILS, GATES_FAILS]),
            'gates null': (_execution((P,)), None, [GATES_FAILS]),
            'gates.passed 1': (_execution((P,)), 1, [GATES_FAILS, AGGREGATE_FAILS]),
            'gates.passed text': (_execution((P,)), 'true', [GATES_FAILS, AGGREGATE_FAILS]),
        }
        for name, (execution, passed, failures) in cases.items():
            with self.subTest(case=name):
                report = self._report('promote', '3-promote')
                report['execution'] = execution
                if passed is True or passed is False or passed is None:
                    report['gates'] = _gates(passed)
                else:
                    report['gates']['passed'] = passed
                code, summary, out = self._run('promote', report, label='3-promote')
                self.assertEqual((code, summary['failed']), (1, failures))
                for failure in failures:
                    self.assertIn(f'::error::inconsistent report: {failure}', out)
        for key, failures in (('execution', [TOP_FAILS, KEYS_FAILS, EXECUTION_FAILS, GATES_FAILS]),
                              ('gates', [TOP_FAILS, KEYS_FAILS, GATES_FAILS, AGGREGATE_FAILS])):
            report = self._report('promote', '3-promote')
            del report[key]
            with self.subTest(missing=key):
                self.assertEqual(self._run('promote', report, label='3-promote')[1]['failed'], failures)
        report = self._report('promote', '3-promote')
        report['gates'] = {'checks': []}
        self.assertEqual(self._run('promote', report, label='3-promote')[1]['failed'], [GATES_FAILS, AGGREGATE_FAILS])
        report['gates'] = None
        self.assertEqual(self._run('promote', report, label='3-promote')[1]['failed'], [GATES_FAILS, AGGREGATE_FAILS])

    def test_coherent_promote_reports_hold_and_only_0_passes_the_verdict(self):
        """The rows of §8.3 with the gates of §6.2, in the shapes of the CO-07 fixtures promote-*.json: each
        coherent report holds. The step Verdict refuses every exit status other than 0 (OrderTests)."""
        P, F, R, N, U = 'PROMOTED', 'FAILED', 'REFUSED', 'NOT_STARTED', 'UNRESOLVED'
        rows = [
            (0, True, _execution((P,))), (0, True, _execution((P, P))),
            (1, True, _execution((P, R))), (1, True, _execution((R,))), (1, True, _execution((F, R))),
            (1, True, _execution((P, F))), (1, False, _execution((R, R))),
            (3, True, _execution((P, U))), (3, True, _execution((N, P))),
            (3, None, _execution((N, N), 'ENDED', 'INVALID_CONTEXT')),
            # False with an attempt that ends before the gates, as the use case orders them: NOT_STARTED.
            (3, False, _execution((N, N), 'ENDED', 'STALE_PLAN')), (3, False, _execution((N,), 'ENDED', 'PORT_ERROR')),
        ]
        rows += [(3, True, _execution(outcomes, 'ENDED', cause)) for cause in (
            'OPERATION_INCOMPLETE', 'OPERATION_REUSED', 'STALE_PLAN', 'PORT_ERROR', 'INVALID_RECORD')
            for outcomes in ((N, N), (U, N), (P, P))]
        for code, passed, execution in rows:
            with self.subTest(code=code, passed=passed, execution=(execution['attempt'], execution['cause'],
                                                                   [unit['outcome'] for unit in execution['units']])):
                report = self._report('promote', '3-promote', code)
                report['execution'], report['gates'] = execution, _gates(passed)
                checker, summary, _ = self._run('promote', report, code, label='3-promote')
                self.assertEqual((checker, summary['failed'], summary['process_exit']), (0, [], code))
        # 70 is DEFECT, never success: the blocks already computed, whatever they hold, and the error (§8.5).
        for execution in (None, _execution((P, P), 'CONCLUDED', 'PORT_ERROR'), _execution((P, P), 'ENDED'), {}):
            with self.subTest(code=70, execution=repr(execution)[:40]):
                report = self._report('promote', '3-promote', 70)
                report.update(execution=execution, error=_error())
                self.assertEqual(self._run('promote', report, 70, label='3-promote')[1]['failed'], [])
                report['outcome'] = 'DONE'
                self.assertEqual(self._run('promote', report, 70, label='3-promote')[1]['failed'], [OUTCOME_FAILS])
                report.update(outcome='DEFECT', error=None)
                self.assertEqual(self._run('promote', report, 70, label='3-promote')[1]['failed'], [ERROR_FAILS])

    def test_a_promote_whose_code_other_than_0_is_not_the_one_of_its_execution(self):
        """§8.3 also binds the codes other than 0: an incoherent execution is 70 (DEFECT), never 3, and a unit
        outcome outside the table gives no code."""
        P, R, N, U = 'PROMOTED', 'REFUSED', 'NOT_STARTED', 'UNRESOLVED'
        cases = [
            (3, True, _execution((P, P), 'CONCLUDED', 'PORT_ERROR'), [EXECUTION_FAILS]),
            (3, True, _execution((P, P), 'ENDED'), [EXECUTION_FAILS]),
            (1, True, _execution(('unexpected',)), [EXECUTION_FAILS]),
            (1, True, dict(_execution(), units=[R]), [EXECUTION_FAILS]),
            (1, True, _execution((P,)), [EXECUTION_FAILS]),
            (3, True, _execution((P, R)), [EXECUTION_FAILS]),
            (1, True, _execution((P, U)), [EXECUTION_FAILS]),
            (1, True, _execution((N,), 'ENDED', 'STALE_PLAN'), [EXECUTION_FAILS]),
            (1, False, _execution((N, N), 'ENDED', 'STALE_PLAN'), [EXECUTION_FAILS]),
            (3, None, _execution((R,)), [EXECUTION_FAILS, GATES_FAILS]),
            (1, None, _execution((N,), 'ENDED', 'INVALID_CONTEXT'), [EXECUTION_FAILS]),
            (3, False, _execution((N,), 'ENDED', 'INVALID_CONTEXT'), [GATES_FAILS]),
        ]
        for code, passed, execution, failures in cases:
            with self.subTest(code=code, passed=passed, execution=(execution['attempt'], execution['cause'],
                                                                   execution['units'])):
                report = self._report('promote', '3-promote', code)
                report['execution'], report['gates'] = execution, _gates(passed)
                self.assertEqual(self._run('promote', report, code, label='3-promote')[1]['failed'], failures)
        report = self._report('promote', '3-promote', 2)
        report['error'] = _error('CONFIGURATION')
        self.assertEqual(self._run('promote', report, 2, label='3-promote')[1]['failed'], [EXECUTION_FAILS])

    def test_coherent_plan_reports_by_the_gates(self):
        """§8.2 for the plan: EXECUTABLE gives 0 with gates true (GO), 1 with false and 3 with null; these two
        are NO_GO by the rules of the GO alone, never by the coherence. A code that the gates do not give is
        refused."""
        for passed, exit_code, failed in ((True, 0, []), (False, 1, ['plan ended with 0', 'gates.passed is true']),
                                          (None, 3, ['plan ended with 0', 'gates.passed is true'])):
            with self.subTest(passed=passed):
                report = self._report(exit_code=exit_code)
                report['gates'] = _gates(passed)
                code, summary, _ = self._run('plan-go', report, exit_code)
                self.assertEqual((code, summary['failed']), (1 if failed else 0, failed))
        for passed, exit_code in ((True, 1), (True, 3), (False, 0), (False, 3), (None, 0), (None, 1)):
            with self.subTest(passed=passed, exit_code=exit_code):
                report = self._report(exit_code=exit_code)
                report['gates'] = _gates(passed)
                self.assertIn(PLAN_FAILS, self._run('plan-go', report, exit_code)[1]['failed'])
        for gates in (None, {'checks': []}, {'passed': 1, 'checks': []}):
            with self.subTest(gates=gates):
                report = self._report()
                report['gates'] = gates
                self.assertIn(PLAN_FAILS, self._run('plan-go', report)[1]['failed'])

    def test_without_a_plan(self):
        """§8.2 and §8.5: without a plan, 3 with the error PLAN or 2 with the kinds of §8.5; never 0 or 1."""
        for mode, command, label in RELEASE_MODES:
            for exit_code, error, coherent in ((3, _error('PLAN'), True), (2, _error('CONFIGURATION'), True),
                                               (2, _error('RELEASE'), True), (2, _error('PREFLIGHT'), True),
                                               (0, None, False), (1, None, False)):
                with self.subTest(mode=mode, exit_code=exit_code, kind=error and error['kind']):
                    report = self._report(command, label, exit_code)
                    report.update(plan=None, gates=None, execution=None, error=error)
                    failed = self._run(mode, report, exit_code, label=label)[1]['failed']
                    self.assertEqual([name for name in failed if name in COHERENCE], [] if coherent else [PLAN_FAILS])

    def test_the_statuses_without_execution_keep_the_result_of_f99ffde(self):
        """A coherent report of a plan that never executes (§8.2: NOTHING_TO_DO with 0, the others with 1, no
        execution and no checks) has the result of f99ffde in both modes; with the release null, as the CLI
        emits a no-op without --release, it is still refused by the release alone. The policy of the workflow
        for NOTHING_TO_DO (success, neutral or failure) is not part of L01."""
        for status, exit_code in (('NOTHING_TO_DO', 0), ('BLOCKED', 1), ('DISABLED', 1), ('AMBIGUOUS', 1)):
            for mode, command, label in RELEASE_MODES:
                report = self._report(command, label, exit_code)
                report['plan']['status'] = status
                report.update(gates=None, execution=None)
                expected = [] if mode == 'promote' else (['plan ended with 0'] if exit_code else []) + [
                    'plan.status is EXECUTABLE', 'gates.passed is true']
                with self.subTest(status=status, mode=mode):
                    self.assertEqual(self._run(mode, report, exit_code, label=label)[1]['failed'], expected)
                    report['plan']['release'] = None
                    self.assertEqual(self._run(mode, report, exit_code, label=label)[1]['failed'],
                                     [RELEASE_FAILS] + expected)
                    # A plan that never executes, but a report with an execution: inconsistent (§8.2).
                    report['plan']['release'] = _release()
                    report['execution'] = _execution()
                    if mode == 'promote':
                        self.assertEqual(self._run(mode, report, exit_code, label=label)[1]['failed'], [PLAN_FAILS])
                    else:
                        self.assertEqual(self._run(mode, report, exit_code, label=label)[1]['failed'], expected)
                    report['plan']['status'] = 'unexpected'
                    self.assertIn(PLAN_FAILS, self._run(mode, report, exit_code, label=label)[1]['failed'])

    def test_each_error_kind_with_its_exit_codes(self):
        """§8.5 and §9.2, with the flows of §6.2 and §7.4: no error only with 0, 1 and 3; each kind with its
        codes; anything else is refused."""
        codes = {None: (0, 1, 3), 'CONFIGURATION': (2,), 'RELEASE': (2,), 'PREFLIGHT': (2,), 'PLAN': (3,),
                 'GATES': (1, 3), 'RECONCILE': (3,), 'DEFECT': (70,), 'unexpected': (), 'DONE': ()}
        for kind, allowed in codes.items():
            for exit_code in OUTCOME:
                with self.subTest(kind=kind, exit_code=exit_code):
                    report = self._inspect('4-close', exit_code)
                    report['error'] = None if kind is None else _error(kind)
                    failed = self._run('close', report, exit_code, label='4-close')[1]['failed']
                    # A read that ends with 2 has no classes in the CLI; the classes are not the subject here.
                    failed = [name for name in failed if name != RECONCILE_FAILS or exit_code != 2]
                    self.assertEqual(failed, [] if exit_code in allowed else [ERROR_FAILS])
        for error in ({'kind': None}, {'kind': ['DEFECT']}, {'type': 'TypeError'}, 'DEFECT', ['DEFECT'], 70):
            with self.subTest(error=repr(error)):
                report = self._inspect('4-close', 70)
                report['error'] = error
                self.assertEqual(self._run('close', report, 70, label='4-close')[1]['failed'], [ERROR_FAILS])

    def test_an_exit_code_outside_the_table_of_8_1(self):
        """A report with a code that §8.1 does not have has no coherent outcome (130 is a signal, without
        report; §8.1)."""
        for exit_code in (4, 64, 130, -1, 255):
            for outcome in ('DONE', 'DEFECT', None):
                with self.subTest(exit_code=exit_code, outcome=outcome):
                    report = self._inspect('4-close', exit_code)
                    report['outcome'] = outcome
                    self.assertIn(OUTCOME_FAILS, self._run('close', report, exit_code, label='4-close')[1]['failed'])

    # L01-R01: gates.passed against gates.checks (§6.2); §8.4: the classes of the reads against the code.

    def test_r01_gates_passed_true_with_no_check_or_a_failed_check(self):
        """The two counterproofs of the review of 78a2640: an EXECUTABLE plan with gates.checks empty, or with
        one check FAILED, and gates.passed true was a GO in plan-go and a Verdict 0 in the promote. The
        aggregate of §6.2 is null and false: inconsistent in both modes."""
        for mode, command, label in RELEASE_MODES:
            verdict = 'NO_GO' if mode == 'plan-go' else 'inconsistent report'
            code, summary, _ = self._run(mode, self._report(command, label), label=label)
            self.assertEqual((code, summary['failed']), (0, []))
            for name, change in (('no check', lambda checks: checks.clear()),
                                 ('one FAILED', lambda checks: checks[0].update(result='FAILED')),
                                 ('the last one FAILED', lambda checks: checks[-1].update(result='FAILED'))):
                report = self._report(command, label)
                change(report['gates']['checks'])
                with self.subTest(mode=mode, case=name):
                    code, summary, out = self._run(mode, report, label=label)
                    self.assertEqual((code, summary['failed']), (1, [AGGREGATE_FAILS]))
                    self.assertIn(f'::error::{verdict}: {AGGREGATE_FAILS}', out)

    def test_r01_the_aggregate_at_its_borders(self):
        """Every list of up to three results of §6.2 with each of the three declared values: only the aggregate
        (no check, null; any FAILED, false; else any NOT_CONCLUDED, null; else true) holds."""
        def aggregate(results):
            if not results:
                return None
            if 'FAILED' in results:
                return False
            return None if 'NOT_CONCLUDED' in results else True

        lists = [()] + [combination for size in (1, 2, 3)
                        for combination in itertools.product(('PASSED', 'FAILED', 'NOT_CONCLUDED'), repeat=size)]
        self.assertEqual(len(lists), 40)
        for mode, command, label in RELEASE_MODES:
            for results in lists:
                for declared in (True, False, None):
                    report = self._report(command, label)
                    report['gates'] = {'passed': declared, 'checks': [
                        {'check': f'check-{index}', 'detail': '', 'permission': '', 'result': result}
                        for index, result in enumerate(results)]}
                    with self.subTest(mode=mode, results=results, declared=declared):
                        failed = self._run(mode, report, label=label)[1]['failed']
                        self.assertEqual(AGGREGATE_FAILS in failed, declared is not aggregate(results))

    def test_r01_checks_outside_the_contract(self):
        """A check result outside §6.2, a check that is not an object, checks that are not a list, no checks
        key and no gates object give no aggregate: refused whatever gates.passed says."""
        variants = {'result PASS': [{'result': 'PASS'}], 'result null': [{'result': None}],
                    'result true': [{'result': True}], 'no result': [{'check': 'records-bucket-versioning'}],
                    'a text': ['PASSED'], 'a list': [['PASSED']], 'checks text': 'PASSED', 'checks object': {},
                    'checks null': None}
        for mode, command, label in RELEASE_MODES:
            for name, checks in variants.items():
                for declared in (True, False, None):
                    report = self._report(command, label)
                    report['gates'] = {'passed': declared, 'checks': checks}
                    with self.subTest(mode=mode, variant=name, declared=declared):
                        self.assertIn(AGGREGATE_FAILS, self._run(mode, report, label=label)[1]['failed'])
            report = self._report(command, label)
            del report['gates']['checks']
            self.assertIn(AGGREGATE_FAILS, self._run(mode, report, label=label)[1]['failed'])

    def test_r01_the_three_states_where_the_contract_has_them(self):
        """The three states of the aggregate stay: false with a FAILED check and null with a NOT_CONCLUDED one or
        with no check are coherent (a plan gives 1 or 3, NO_GO by the rules of the GO alone; a promote gives
        1 or 3, refused by the Verdict). A DEFECT (70) and a plan that is not EXECUTABLE are not judged here."""
        R, N = 'REFUSED', 'NOT_STARTED'
        no_check = {'passed': None, 'checks': []}
        for gates, exit_code in ((_gates(False), 1), (_gates(None), 3), (no_check, 3)):
            report = self._report(exit_code=exit_code)
            report['gates'] = copy.deepcopy(gates)
            with self.subTest(mode='plan-go', gates=gates['passed'], checks=len(gates['checks'])):
                self.assertEqual(self._run('plan-go', report, exit_code)[1]['failed'],
                                 ['plan ended with 0', 'gates.passed is true'])
        for gates, exit_code, execution in ((_gates(False), 1, _execution((R, R))),
                                            (_gates(None), 3, _execution((N, N), 'ENDED', 'INVALID_CONTEXT')),
                                            (no_check, 3, _execution((N, N), 'ENDED', 'INVALID_CONTEXT'))):
            report = self._report('promote', '3-promote', exit_code)
            report.update(gates=copy.deepcopy(gates), execution=execution)
            with self.subTest(mode='promote', gates=gates['passed'], checks=len(gates['checks'])):
                self.assertEqual(self._run('promote', report, exit_code, label='3-promote')[1]['failed'], [])
        report = self._report('promote', '3-promote', 70)
        report.update(error=_error(), gates={'passed': True, 'checks': []})
        self.assertEqual(self._run('promote', report, 70, label='3-promote')[1]['failed'], [])
        for mode, command, label in RELEASE_MODES:
            report = self._report(command, label, 1)
            report['plan']['status'] = 'BLOCKED'
            report.update(gates={'passed': True, 'checks': []}, execution=None)
            self.assertNotIn(AGGREGATE_FAILS, self._run(mode, report, 1, label=label)[1]['failed'])

    def test_8_4_each_class_with_each_code_in_the_reads(self):
        """§8.4 in inspect-go and close: FAILED asks for 1; PROMOTED_UNVERIFIED, PROMOTED_INCOMPLETE,
        INCOMPLETE, INDETERMINATE, CONFLICT and V1_HOLD ask for 3; COMPLETE and NOT_STARTED for 0. Any other
        code below 70 is refused."""
        self.assertEqual(len(CLASS_CODES), 9)
        for mode, _, label in (MODES[0], MODES[3]):
            for classification, expected in CLASS_CODES.items():
                for exit_code in (0, 1, 3):
                    report = self._inspect(label, exit_code)
                    report['reconciliation'] = _reconciliation((classification,))
                    with self.subTest(mode=mode, classification=classification, exit_code=exit_code):
                        failed = self._run(mode, report, exit_code, label=label)[1]['failed']
                        self.assertEqual(RECONCILE_FAILS in failed, exit_code != expected)
                report = self._inspect(label, 70)
                report.update(error=_error(), reconciliation=_reconciliation((classification,)))
                self.assertNotIn(RECONCILE_FAILS, self._run(mode, report, 70, label=label)[1]['failed'])

    def test_8_4_a_class_that_asks_for_1_or_3_declared_with_0(self):
        """The counterproofs of §8.4 measured in the review: each class that asks for 1 or 3, declared with 0 and
        DONE, passed inspect-go and close; now refused. The controls COMPLETE, NOT_STARTED and no operation stay
        a GO and a closing read that holds."""
        for mode, _, label in (MODES[0], MODES[3]):
            verdict = 'NO_GO' if mode == 'inspect-go' else 'inconsistent report'
            for classification, expected in CLASS_CODES.items():
                report = self._inspect(label)
                report['reconciliation'] = _reconciliation((classification,))
                with self.subTest(mode=mode, classification=classification):
                    code, summary, out = self._run(mode, report, label=label)
                    if expected:
                        self.assertEqual((code, summary['failed']), (1, [RECONCILE_FAILS]))
                        self.assertIn(f'::error::{verdict}: {RECONCILE_FAILS}', out)
                    else:
                        self.assertEqual((code, summary['failed']), (0, []))
            for operations in ((), ((),), (('COMPLETE', 'NOT_STARTED'),), (('COMPLETE',), ('NOT_STARTED',))):
                report = self._inspect(label)
                report['reconciliation'] = _reconciliation(*operations)
                with self.subTest(mode=mode, operations=operations):
                    code, summary, _ = self._run(mode, report, label=label)
                    self.assertEqual((code, summary['failed']), (0, []))

    def test_8_4_the_rules_in_order(self):
        """§8.4, over every unit of every operation: a class of rule 1 gives 3 before FAILED gives 1 (CONFLICT
        over FAILED, in either order and across operations), and FAILED gives 1 before COMPLETE gives 0."""
        cases = [((('FAILED', 'CONFLICT'),), 3), ((('CONFLICT', 'FAILED'),), 3), ((('FAILED',), ('CONFLICT',)), 3),
                 ((('FAILED',), ('V1_HOLD',)), 3), ((('COMPLETE', 'INCOMPLETE'),), 3), ((('FAILED', 'COMPLETE'),), 1),
                 ((('COMPLETE',), ('FAILED',)), 1), ((('NOT_STARTED', 'FAILED'),), 1), ((('COMPLETE', 'COMPLETE'),), 0)]
        for operations, expected in cases:
            for exit_code in (0, 1, 3):
                report = self._inspect('4-close', exit_code)
                report['reconciliation'] = _reconciliation(*operations)
                with self.subTest(operations=operations, exit_code=exit_code):
                    failed = self._run('close', report, exit_code, label='4-close')[1]['failed']
                    self.assertEqual(failed, [] if exit_code == expected else [RECONCILE_FAILS])

    def test_8_4_classes_outside_the_contract(self):
        """A class outside §8.4 (or not a text), a unit that is not an object, units that are not a list, an
        operation that is not an object and operations that are not a list give no code: refused."""
        good = _reconciliation(('COMPLETE',))
        variants = {
            'unknown class': _reconciliation(('DONE',)), 'class null': _reconciliation((None,)),
            'class number': _reconciliation((0,)), 'class list': _reconciliation((['FAILED'],)),
            'unit text': dict(good, operations=[dict(good['operations'][0], units=['COMPLETE'])]),
            'units text': dict(good, operations=[dict(good['operations'][0], units='COMPLETE')]),
            'no units': dict(good, operations=[{'op_id': OP, 'release': None}]),
            'operation text': dict(good, operations=['op']), 'operations object': dict(good, operations={}),
            'operations null': dict(good, operations=None), 'no operations': {'mode': 'inspect', 'operation': None},
        }
        for mode, _, label in (MODES[0], MODES[3]):
            for name, reconciliation in variants.items():
                for exit_code in (0, 1, 3):
                    report = self._inspect(label, exit_code)
                    report['reconciliation'] = reconciliation
                    with self.subTest(mode=mode, variant=name, exit_code=exit_code):
                        self.assertIn(RECONCILE_FAILS, self._run(mode, report, exit_code, label=label)[1]['failed'])
            # A repair, whose rule 2 the reads never use, is refused by reconciliation.mode, not by the classes.
            report = self._inspect(label, 3)
            report['reconciliation'] = dict(_reconciliation(('COMPLETE',)), mode='repair')
            report['reconciliation']['operations'][0]['units'][0]['repaired'] = ['event']
            failed = self._run(mode, report, 3, label=label)[1]['failed']
            self.assertIn('reconciliation.mode is inspect', failed)
            self.assertNotIn(RECONCILE_FAILS, failed)

    def test_usage_errors(self):
        out = io.StringIO()
        with contextlib.redirect_stderr(out):
            self.assertEqual(self.main(['plan-go']), 2)
            self.assertEqual(self.main(['other', 'r', '0', str(self.record)]), 2)
            self.assertEqual(self.main(['close', 'r', 'x', str(self.record)]), 2)
            self.assertEqual(self.main(['close', 'r', '0', str(self.record), 'command=reconcile']), 2)
            self.assertEqual(self.main(['inspect-go', 'r', '0', str(self.record), *[f'{k}=v' for k in (
                'command', 'op_id', 'window', 'session', 'config_sha256', 'sha', 'version', 'policies', 'release')]]), 2)
        self.assertFalse(self.record.exists())

    # Slice 6a (#85): the schema 2 of CL-09 at 879b339 (§9.2, §9.8 and §9.10), on synthetic reports built from
    # the schema 1 reports above, as the variant B of the KI-34 reader; no fixture file.

    def _modes_2(self):
        """(mode, label, report) of a coherent schema 2 report of each mode at 0: verifier null in the reads and
        in plan-go, an object with PROVIDED in the promote (§9.8, L857)."""
        return [(mode, label, _schema_2(self._mode(mode, command, label), _verifier() if mode == 'promote' else None))
                for mode, command, label in MODES]

    def _promote_2(self, exit_code, verifier, error=None, plan=True, execution=None):
        """A schema 2 promote with the blocks that its code has by §8.2, §8.3 and §8.5: with plan False, no plan,
        no gates and no execution (2, or 3 with PLAN); else the EXECUTABLE plan and the execution given."""
        report = _schema_2(self._report('promote', '3-promote', exit_code), verifier)
        report.update(error=error, execution=execution)
        if not plan:
            report.update(plan=None, gates=None)
        return report

    def test_6a_both_schemas_hold_in_the_four_modes(self):
        """§9.10 (L917): a reader dispatches by schema_version; a coherent 1 and a coherent 2 hold, each with
        exactly its keys (§9.2, L697-L719)."""
        for mode, label, schema_2 in self._modes_2():
            schema_1 = self._mode(mode, *[(command, label) for name, command, label in MODES if name == mode][0])
            for version, report, keys in ((1, schema_1, REPORT_KEYS), (2, schema_2, REPORT_KEYS | {'verifier'})):
                with self.subTest(mode=mode, schema_version=version):
                    self.assertEqual(set(report), keys)
                    code, summary, out = self._run(mode, report, label=label)
                    self.assertEqual((code, summary['failed'], summary['holds']), (0, [], True))

    def test_6a_an_unknown_version_is_refused_by_the_version_alone(self):
        """§9.10 (L917) and §9.2 (L702): an int, 1 or 2; 0, 3, a text, a float, a boolean, null or no version is
        refused, in each mode and with either key set; the keys are not judged without a version."""
        for mode, label, schema_2 in self._modes_2():
            schema_1 = copy.deepcopy(schema_2)
            del schema_1['verifier']
            schema_1['schema_version'] = 1
            for value in (0, 3, -1, 10, '2', '1', 2.0, 1.0, True, False, None, [2], {'v': 2}, KeyError):
                for shape, report in (('keys of 1', schema_1), ('keys of 2', schema_2)):
                    with self.subTest(mode=mode, schema_version=repr(value), shape=shape):
                        report = copy.deepcopy(report)
                        if value is KeyError:
                            del report['schema_version']
                        else:
                            report['schema_version'] = value
                        verdict = 'NO_GO' if mode.endswith('-go') else 'inconsistent report'
                        code, summary, out = self._run(mode, report, label=label)
                        self.assertEqual((code, summary['failed']), (1, [VERSION_FAILS]))
                        self.assertIn(f'::error::{verdict}: {VERSION_FAILS}', out)

    def test_6a_no_version_is_taken_for_the_other(self):
        """§9.10 (L917) and §9.2 (L719): a 1 with verifier, null or an object, and a 2 without verifier are refused
        by their keys; so is a key that neither version has, or a key of both that is missing."""
        for mode, label, schema_2 in self._modes_2():
            schema_1 = copy.deepcopy(schema_2)
            del schema_1['verifier']
            schema_1['schema_version'] = 1
            without_configuration = (copy.deepcopy(schema_1), copy.deepcopy(schema_2))
            for report in without_configuration:
                del report['configuration']
            cases = {
                'a 1 with verifier null': dict(schema_1, verifier=None),
                'a 1 with a verifier': dict(schema_1, verifier=_verifier()),
                'a 1 with NOT_PROVIDED': dict(schema_1, verifier=_verifier('NOT_PROVIDED')),
                'a 2 without verifier': dict(schema_2, verifier=KeyError),
                'a 1 with another key': dict(schema_1, extra=None),
                'a 2 with another key': dict(schema_2, extra=None),
                'a 1 without configuration': without_configuration[0],
                'a 2 without configuration': without_configuration[1],
            }
            for name, report in cases.items():
                with self.subTest(mode=mode, case=name):
                    report = {key: value for key, value in report.items() if value is not KeyError}
                    self.assertEqual(self._run(mode, report, label=label)[1]['failed'], [TOP_FAILS])

    def test_6a_verifier_is_null_in_plan_and_reconcile(self):
        """§9.8 (L857): plan and reconcile never call verify. An object there, NOT_PROVIDED included, or any other
        value, is refused by the null rule alone: neither its form nor its channel is judged."""
        for mode, label, report in self._modes_2():
            if mode == 'promote':
                continue
            for verifier in (_verifier(), _verifier('NOT_PROVIDED'), _verifier('REFUSED', ('PASSED', 'DEFECT')),
                             _verifier('PROVIDED', ()), {'calls': [], 'channel': 'UNKNOWN'}, {}, [], 'null', 0, False):
                with self.subTest(mode=mode, verifier=repr(verifier)[:60]):
                    code, summary, out = self._run(mode, dict(report, verifier=verifier), label=label)
                    self.assertEqual((code, summary['failed']), (1, [NULL_FAILS]))

    def test_6a_null_or_object_in_a_promote_by_exit_code_and_error_kind(self):
        """§9.8 (L857), with §4.2, §7.3, §7.4 and §8.5: null when the invocation ended before the composition
        existed (2 with CONFIGURATION or PREFLIGHT), an object with the composition created (0, 1 and 3, and 2
        with RELEASE), either with 70. Only the verifier checks are compared here; a promote without a plan
        fails the plan checks of the GO by itself (the Verdict refuses any code other than 0)."""
        P, R, U = 'PROMOTED', 'REFUSED', 'UNRESOLVED'
        blocked = dict(plan=True, execution=None)
        rows = [
            # (name, code, error, blocks, verifier when it is an object, failures with null, with the object)
            ('0, executed', 0, None, dict(execution=_execution((P,))), _verifier(), [OBJECT_FAILS], []),
            ('1, executed', 1, None, dict(execution=_execution((P, R))), _verifier('PROVIDED', ('PASSED', 'FAILED')),
             [OBJECT_FAILS], []),
            ('3, executed', 3, None, dict(execution=_execution((P, U))), _verifier(), [OBJECT_FAILS], []),
            ('1, BLOCKED', 1, None, blocked, _verifier('PROVIDED', ()), [OBJECT_FAILS], []),
            ('3, PLAN', 3, _error('PLAN'), dict(plan=False), _verifier('PROVIDED', ()), [OBJECT_FAILS], []),
            ('2, RELEASE', 2, _error('RELEASE'), dict(plan=False), _verifier('PROVIDED', ()), [OBJECT_FAILS], []),
            ('2, CONFIGURATION', 2, _error('CONFIGURATION'), dict(plan=False), _verifier('PROVIDED', ()), [],
             [NULL_FAILS]),
            ('2, PREFLIGHT', 2, _error('PREFLIGHT'), dict(plan=False), _verifier('PROVIDED', ()), [], [NULL_FAILS]),
            ('70, before or after', 70, _error(), dict(plan=False), _verifier('PROVIDED', ()), [], []),
            ('70, the refusal of §9.9 item 6', 70,
             {'kind': 'DEFECT', 'type': 'VerifierEvidenceError', 'detail': 'C-4'}, dict(execution=None),
             _verifier('REFUSED', ('PASSED', 'DEFECT')), [TYPE_ONLY_FAILS], []),
        ]
        for name, code, error, blocks, verifier, with_null, with_object in rows:
            for value, expected in ((None, with_null), (verifier, with_object)):
                with self.subTest(case=name, verifier='object' if value else 'null'):
                    report = self._promote_2(code, value, error, **blocks)
                    if blocks is blocked:
                        report['plan']['status'] = 'BLOCKED'
                        report['gates'] = None
                    failed = self._run('promote', report, code, label='3-promote')[1]['failed']
                    self.assertEqual([item for item in failed if item in VERIFIER_CHECKS], expected)
                    if blocks.get('plan', True):
                        self.assertEqual(failed, expected)

    def test_6a_not_provided_is_refused_in_a_promote(self):
        """§9.8 (L858) and §9.9, item 7 (L911): NOT_PROVIDED is only the injected double, never the real backend in
        promote, the only path of the CLI. A well-formed NOT_PROVIDED is refused by its channel alone, with or
        without calls, at each code that carries the object and in a 70."""
        P, R = 'PROMOTED', 'REFUSED'
        for code, execution, error in ((0, _execution((P,)), None), (1, _execution((P, R)), None),
                                       (70, None, _error())):
            for results in ((), ('PASSED',), ('PASSED', 'FAILED', 'INDETERMINATE')):
                with self.subTest(code=code, calls=results):
                    report = self._promote_2(code, _verifier('NOT_PROVIDED', results), error, execution=execution)
                    code_, summary, out = self._run('promote', report, code, label='3-promote')
                    self.assertEqual((code_, summary['failed']), (1, [CHANNEL_FAILS]))
                    self.assertIn(f'::error::inconsistent report: {CHANNEL_FAILS}', out)

    def test_6a_provided_and_refused_well_formed_hold_in_a_promote(self):
        """§9.8 (L855-L871): PROVIDED with an evidence object per call, as in §9.7, and REFUSED with evidence null,
        as §9.9, item 6, orders it, hold. Every result of L869 holds: what each one requires of the gates and of
        the evidence is the barrier's (C-4, C-6, C-7), not read here."""
        P, N = 'PROMOTED', 'NOT_STARTED'
        cases = [
            (0, _execution((P, P)), None, _verifier()),
            (0, _execution((P,)), None, _verifier('PROVIDED', ())),
            (3, _execution((N, N), 'ENDED', 'PORT_ERROR'), None, _verifier('PROVIDED', CALL_RESULTS)),
            (70, None, {'kind': 'DEFECT', 'type': 'VerifierEvidenceError', 'detail': 'C-7'},
             _verifier('REFUSED', ('DEFECT',))),
            (70, None, {'kind': 'DEFECT', 'type': 'VerifierEvidenceError', 'detail': 'C-6'},
             _verifier('REFUSED', ('PASSED', 'FAILED', 'DEFECT'))),
            (70, None, REFUSAL, _verifier('REFUSED', CALL_RESULTS)),
        ]
        for code, execution, error, verifier in cases:
            with self.subTest(code=code, channel=verifier['channel'], calls=len(verifier['calls'])):
                report = self._promote_2(code, verifier, error, execution=execution)
                checker, summary, _ = self._run('promote', report, code, label='3-promote')
                self.assertEqual((checker, summary['failed']), (0, []))

    def test_6a_a_verifier_out_of_its_form_in_a_promote(self):
        """§9.8 (L855 and L863-L871): each deviation from the form of the section or of a call is refused by the
        form alone, at its borders."""
        def changed(verifier=None, call=None, value=KeyError, key=None, gate=None):
            section = _verifier()
            target = section if call is None else section['calls'][call]
            if gate is not None:
                target = target['gates'][gate]
            if key is None:
                return value
            if value is KeyError:
                del target[key]
            else:
                target[key] = value
            return section

        def calls(*sequences):
            section = _verifier('PROVIDED', ('PASSED',) * len(sequences))
            for item, sequence in zip(section['calls'], sequences):
                item['sequence'] = sequence
            return section

        cases = {'not an object': [], 'a text': 'PROVIDED', 'zero': 0, 'true': True, 'empty': {},
                 'calls missing': changed(key='calls'), 'channel missing': changed(key='channel'),
                 'another key': changed(key='extra', value=None)}
        cases.update({f'channel {value!r}': changed(key='channel', value=value)
                      for value in ('provided', 'UNKNOWN', '', None, 1, ['PROVIDED'])})
        # A channel outside the set whose calls are otherwise in form (evidence null, as outside PROVIDED), so that
        # the closed set of L855 is the only rule that refuses it.
        for value in ('provided', 'UNKNOWN', '', 'NOT PROVIDED'):
            section = _verifier('PROVIDED', ('PASSED',))
            section['channel'] = value
            section['calls'][0]['evidence'] = None
            cases[f'channel {value!r}, evidence null'] = section
            cases[f'channel {value!r}, no call'] = {'calls': [], 'channel': value}
        cases.update({f'calls {value!r}': changed(key='calls', value=value) for value in (None, {}, 'calls', 0)})
        cases.update({f'call {value!r}': changed(key='calls', value=[value]) for value in ('call', None, [], 1)})
        cases.update({f'call without {key}': changed(call=0, key=key) for key in (
            'sequence', 'environment', 'op_id', 'image', 'result', 'gates', 'evidence')})
        cases['call with another key'] = changed(call=0, key='extra', value=None)
        cases.update({f'sequence {value!r}': changed(call=0, key='sequence', value=value)
                      for value in (0, 2, -1, True, '1', 1.0, None)})
        cases.update({f'sequences {sequences}': calls(*sequences) for sequences in ((2, 1), (1, 1), (1, 3), (0, 1))})
        cases.update({f'{key} {value!r}': changed(call=1, key=key, value=value)
                      for key in ('environment', 'op_id') for value in (None, 1, ['DEV'])})
        cases.update({f'image {value!r}': changed(call=0, key='image', value=value) for value in (
            None, [], 'go1-26', {'artifact': 'go1-26', 'build_tag': '041126-1200-r100-a1'},
            {'artifact': 'go1-26', 'build_tag': '041126-1200-r100-a1', 'digest': 'sha256:' + '1' * 64, 'uri': 'x'},
            {'artifact': 'go1-26', 'build_tag': '041126-1200-r100-a1', 'digest': None})})
        cases.update({f'result {value!r}': changed(call=0, key='result', value=value)
                      for value in ('PASS', 'passed', 'NOT_PROVIDED', '', None, 1)})
        cases.update({f'gates {value!r}': changed(call=0, key='gates', value=value) for value in (None, {}, 'TRUST', 0)})
        cases.update({f'gate {value!r}': changed(call=0, key='gates', value=[value]) for value in ('TRUST', None, [])})
        cases.update({f'gate without {key}': changed(call=0, gate=1, key=key) for key in ('gate', 'status', 'detail')})
        cases['gate with another key'] = changed(call=0, gate=0, key='extra', value=None)
        cases.update({f'gate {key} {value!r}': changed(call=1, gate=0, key=key, value=value)
                      for key, value in (('gate', None), ('gate', 1), ('status', None), ('status', True),
                                         ('detail', 0), ('detail', ['x']))})
        cases.update({f'PROVIDED, evidence {value!r}': changed(call=1, key='evidence', value=value)
                      for value in (None, 'evidence', [], 0)})
        for channel in ('REFUSED', 'NOT_PROVIDED'):
            section = _verifier(channel, ('PASSED',))
            section['calls'][0]['evidence'] = _call()['evidence']
            cases[f'{channel}, evidence an object'] = section
        for name, verifier in cases.items():
            with self.subTest(case=name):
                expected = ([FORM_FAILS] + ([CHANNEL_FAILS] if name.startswith('NOT_PROVIDED') else [])
                            + ([REFUSED_FAILS, REFUSED_TYPE_FAILS, REFUSED_GATES_FAILS] if name.startswith('REFUSED') else []))
                report = self._promote_2(0, verifier, execution=_execution(('PROMOTED',)))
                code, summary, out = self._run('promote', report, label='3-promote')
                self.assertEqual((code, summary['failed']), (1, expected))
                self.assertIn(f'::error::inconsistent report: {FORM_FAILS}', out)

    def test_6a_the_barrier_is_not_repeated(self):
        """§9.9, item 5 (L895-L907), stays with the composition, which applies it to each call before the use case
        receives the gates: a section in the form of §9.8 holds even when a call breaks C-2, C-3, C-5, C-6 or C-7,
        or does not match the execution or the invocation. The checker binds the report to the run, not the
        evidence to the backend."""
        def provided(change, results=('PASSED', 'PASSED')):
            section = _verifier('PROVIDED', results)
            change(section['calls'])
            return section

        def set_(index, *path_value):
            def change(calls):
                *path, key, value = path_value
                target = calls[index]
                for step in path:
                    target = target[step]
                target[key] = value
            return change

        other_image = {'artifact': 'python3-14', 'build_tag': '041126-1200-r100-a1', 'digest': 'sha256:' + '9' * 64}
        cases = {
            'C-2, a call in another environment': provided(set_(0, 'environment', 'HOM')),
            'a call with another op_id': provided(set_(1, 'op_id', 'op-promote-r1-a1')),
            'C-3, an image outside the release': provided(set_(0, 'image', other_image)),
            'C-7, PASSED without gates': provided(set_(0, 'gates', [])),
            'C-7, PASSED with TRUST twice': provided(set_(0, 'gates', [
                {'detail': None, 'gate': 'TRUST', 'status': 'PASSED'}] * 2)),
            'the result against the gates': provided(set_(0, 'result', 'FAILED')),
            'C-5, evidence with another key': provided(set_(0, 'evidence', 'extra', None)),
            'C-5, evidence empty': provided(set_(1, 'evidence', {})),
            'C-5, a version outside its text': provided(set_(0, 'evidence', 'trivy', 'executed', 'x' * 65)),
            'C-6 (a), TRUST PASSED without cosign read': provided(set_(0, 'evidence', 'cosign', {
                'executed': None, 'pinned': '2.4.1', 'source': 'NOT_DETERMINED'})),
            'C-6 (b), SCAN PASSED without a base version': provided(set_(1, 'evidence', 'vulnerability_db', 'version',
                                                                        None)),
            'C-6 (c), a cause with PASSED': provided(set_(0, 'evidence', 'cause', 'INFRASTRUCTURE')),
            'more calls than the units executed': _verifier('PROVIDED', ('PASSED',) * 5),
        }
        for name, verifier in cases.items():
            with self.subTest(case=name):
                report = self._promote_2(0, verifier, execution=_execution(('PROMOTED',)))
                checker, summary, _ = self._run('promote', report, label='3-promote')
                self.assertEqual((checker, summary['failed']), (0, []))
        # A promote that never executed (BLOCKED, §8.2) whose section has calls: the relation is not read either.
        report = self._promote_2(1, _verifier(), execution=None)
        report['plan']['status'], report['gates'] = 'BLOCKED', None
        self.assertEqual(self._run('promote', report, 1, label='3-promote')[1]['failed'], [])
        # The refusal of a C-2 call, recorded with the environment it received (§9.9, items 1 and 6).
        refused = _verifier('REFUSED', ('PASSED', 'DEFECT'))
        refused['calls'][1]['environment'] = 'HOM'
        report = self._promote_2(70, refused, {'kind': 'DEFECT', 'type': 'VerifierEvidenceError', 'detail': 'C-2'})
        self.assertEqual(self._run('promote', report, 70, label='3-promote')[1]['failed'], [])

    def test_6a_no_value_of_the_verifier_reaches_the_log(self):
        """Only the names of the checks reach the log and the record, never a value of the section."""
        verifier = _verifier('leak-channel\n::warning::x', ('PASSED',))
        verifier['calls'][0].update(environment='leak-environment', result='leak-result')
        report = self._promote_2(0, verifier, execution=_execution(('PROMOTED',)))
        code, summary, out = self._run('promote', report, label='3-promote')
        self.assertEqual((code, summary['failed']), (1, [FORM_FAILS]))
        self.assertNotIn('leak', out)
        self.assertNotIn('leak', self.record.read_text())


    def _gates_case(self, gates, code=0, channel='PROVIDED'):
        """A promote of code 0 (PROVIDED) or 70 (REFUSED) whose first call has the gates given."""
        if channel == 'PROVIDED':
            verifier = _verifier('PROVIDED', ('PASSED', 'FAILED'))
            report_args = dict(execution=_execution(('PROMOTED',)))
        else:
            verifier = _verifier('REFUSED', ('PASSED', 'DEFECT'))
            report_args = dict(error={'kind': 'DEFECT', 'type': 'VerifierEvidenceError', 'detail': 'C-7'})
        verifier['calls'][0]['gates'] = gates
        report = self._promote_2(code, verifier, **report_args)
        return self._run('promote', report, code, label='3-promote')

    def test_6c_gate_and_status_have_closed_values(self):
        """CL-09 at 879b339, §9.8 (L870), with Gate and GateStatus of model.py (L454-L463): gate is TRUST or SCAN,
        status PASSED or FAILED, in every call and channel. Only the values: the coverage is C-7 of the barrier."""
        for gate, status in itertools.product(('TRUST', 'SCAN'), ('PASSED', 'FAILED')):
            detail = None if status == 'PASSED' else 'refused.'
            for code, channel in ((0, 'PROVIDED'), (70, 'REFUSED')):
                with self.subTest(gate=gate, status=status, channel=channel):
                    checker, summary, _ = self._gates_case([{'detail': detail, 'gate': gate, 'status': status}],
                                                           code, channel)
                    self.assertEqual((checker, summary['failed']), (0, []))
        bad = [('OTHER', 'UNKNOWN')]
        bad += [(value, 'PASSED') for value in ('OTHER', 'trust', 'TRUST ', '', None, 1, True, ['TRUST'], {'TRUST': 1})]
        bad += [('SCAN', value) for value in ('UNKNOWN', 'passed', 'PASSED ', '', None, 1, False, ['PASSED'], 'DEFECT')]
        for gate, status in bad:
            # Each status out of the set, also with a detail text, so that the detail rule cannot refuse it first.
            for detail in (None, 'refused.'):
                for code, channel in ((0, 'PROVIDED'), (70, 'REFUSED')):
                    with self.subTest(gate=gate, status=status, detail=detail, channel=channel):
                        checker, summary, out = self._gates_case([{'detail': detail, 'gate': gate, 'status': status}],
                                                                 code, channel)
                        self.assertEqual((checker, summary['failed']), (1, [FORM_FAILS]))
                        self.assertIn(f'::error::inconsistent report: {FORM_FAILS}', out)

    def test_6c_detail_only_in_failed(self):
        """§9.8 (L870): detail only in FAILED, the same text the use case receives; GateResult (model.py L481-L482)
        requires it non-blank (_text, L63-L64). With PASSED it is null."""
        holds = [('PASSED', None), ('FAILED', 'TRUST refused.'), ('FAILED', 'x'), ('FAILED', ' x ')]
        refused = [('PASSED', ''), ('PASSED', 'ok'), ('PASSED', ' '), ('FAILED', None), ('FAILED', ''),
                   ('FAILED', '   '), ('FAILED', '\n\t'), ('FAILED', 0), ('FAILED', ['x']), ('FAILED', {'text': 'x'})]
        expectations = [(case, (0, [])) for case in holds] + [(case, (1, [FORM_FAILS])) for case in refused]
        for (status, detail), expected in expectations:
            for code, channel in ((0, 'PROVIDED'), (70, 'REFUSED')):
                with self.subTest(status=status, detail=detail, channel=channel):
                    checker, summary, _ = self._gates_case([{'detail': detail, 'gate': 'TRUST', 'status': status}],
                                                           code, channel)
                    self.assertEqual((checker, summary['failed']), expected)

    def test_6c_refused_only_as_the_refusal_of_item_6(self):
        """§9.9, item 6 (L908): a refusal reaches the CLI as a 70 (§8.5) with execution null, and the section lists
        the calls up to the refused one, which is last and DEFECT. REFUSED in any other place is refused."""
        P, R, U = 'PROMOTED', 'REFUSED', 'UNRESOLVED'
        error = REFUSAL
        # At 0, 1 and 3 the error is null (§8.5), so the type of the refusal is missing too (the increment, block 9);
        # a last call PASSED or FAILED carries gates, which the refused call cannot (block 9).
        no_type, gates = [REFUSED_FAILS, REFUSED_TYPE_FAILS], [REFUSED_FAILS, REFUSED_GATES_FAILS]
        cases = [
            ('exit 0', 0, None, dict(execution=_execution((P,))), ('PASSED', 'DEFECT'), no_type),
            ('exit 1', 1, None, dict(execution=_execution((P, R))), ('PASSED', 'DEFECT'), no_type),
            ('exit 3', 3, None, dict(execution=_execution((P, U))), ('DEFECT',), no_type),
            ('exit 70 with an execution', 70, error, dict(execution=_execution((P,))), ('PASSED', 'DEFECT'),
             [REFUSED_FAILS]),
            ('exit 70 with no call', 70, error, {}, (), gates),
        ]
        cases += [(f'exit 70, the last call {result}', 70, error, {}, ('PASSED', result),
                   gates if result in ('PASSED', 'FAILED') else [REFUSED_FAILS])
                  for result in CALL_RESULTS if result != 'DEFECT']
        cases.append(('exit 70, DEFECT before the last', 70, error, {}, ('DEFECT', 'PASSED'), gates))
        # The exit alone: coherent reports with no execution and the last call DEFECT, at a code other than 70.
        cases += [('exit 1, BLOCKED, no execution', 1, None, dict(execution=None), ('PASSED', 'DEFECT'), no_type),
                  ('exit 3, PLAN, no plan', 3, _error('PLAN'), dict(plan=False), ('DEFECT',), no_type),
                  ('exit 2, RELEASE, no plan', 2, _error('RELEASE'), dict(plan=False), ('PASSED', 'DEFECT'), no_type)]
        for name, code, error_, blocks, results, expected in cases:
            with self.subTest(case=name):
                report = self._promote_2(code, _verifier('REFUSED', results), error_, **blocks)
                if name.startswith('exit 1, BLOCKED'):
                    report['plan']['status'], report['gates'] = 'BLOCKED', None
                checker, summary, out = self._run('promote', report, code, label='3-promote')
                if blocks.get('plan', True):
                    self.assertEqual((checker, summary['failed']), (1, expected))
                else:  # a promote without a plan also fails the plan checks of the GO (see the 6a test above)
                    self.assertEqual([item for item in summary['failed'] if item in VERIFIER_CHECKS], expected)
                self.assertIn(f'::error::inconsistent report: {REFUSED_FAILS}', out)
        report = self._promote_2(70, _verifier('REFUSED', ('PASSED', 'FAILED', 'DEFECT')), error)
        self.assertEqual(self._run('promote', report, 70, label='3-promote')[1]['failed'], [])

    def test_6c_what_the_item_6_rule_does_not_read(self):
        """The owner's rule (round 83, item 12, and block 9) is the exit, the execution, the last call, the type of the
        error both ways and the gates of the refused call. It does not read the results before the refused call, their
        gates, nor the detail of the error: those hold here."""
        P = 'PROMOTED'
        sections = {
            'a DEFECT before the refused one': (REFUSAL, ('DEFECT', 'DEFECT')),
            'every result before the refused one': (REFUSAL, CALL_RESULTS),
            'any detail of the error': (dict(REFUSAL, detail='another rule'), ('PASSED', 'DEFECT')),
            'a null detail of the error': (dict(REFUSAL, detail=None), ('DEFECT',)),
        }
        for name, (error, results) in sections.items():
            with self.subTest(case=name):
                report = self._promote_2(70, _verifier('REFUSED', results), error)
                self.assertEqual(self._run('promote', report, 70, label='3-promote')[1]['failed'], [])
        # PROVIDED with a last call DEFECT, at exit 0, is the barrier's matter, not this rule's.
        report = self._promote_2(0, _verifier('PROVIDED', ('PASSED', 'DEFECT')), execution=_execution((P,)))
        self.assertEqual(self._run('promote', report, label='3-promote')[1]['failed'], [])

    def test_6c_refused_requires_the_type_of_the_refusal(self):
        """Block 9, the first way: §9.9, item 6 (L908) records the refusal with error.type VerifierEvidenceError. A
        REFUSED section with any other error at 70 is refused: a null type, another type, another case, spaces, a
        type that is not a text, or a null error (which also breaks the error of a 70, §8.5)."""
        types = [None, 'OtherError', 'verifierevidenceerror', 'VerifierEvidenceError ', ' VerifierEvidenceError',
                 'VerifierEvidence', 1, True, ['VerifierEvidenceError'], {'name': 'VerifierEvidenceError'}]
        for value in types:
            with self.subTest(type=value):
                report = self._promote_2(70, _verifier('REFUSED', ('PASSED', 'DEFECT')), dict(REFUSAL, type=value))
                checker, summary, out = self._run('promote', report, 70, label='3-promote')
                self.assertEqual((checker, summary['failed']), (1, [REFUSED_TYPE_FAILS]))
                self.assertIn(f'::error::inconsistent report: {REFUSED_TYPE_FAILS}', out)
        report = self._promote_2(70, _verifier('REFUSED', ('PASSED', 'DEFECT')), None)
        failed = self._run('promote', report, 70, label='3-promote')[1]['failed']
        self.assertEqual([item for item in failed if item in VERIFIER_CHECKS], [REFUSED_TYPE_FAILS])
        self.assertIn('error agrees with exit_code', failed)

    def test_6c_the_type_of_the_refusal_requires_refused(self):
        """Block 9, the other way: error.type VerifierEvidenceError only with a REFUSED section, in a schema 2 report of
        any mode. With PROVIDED, NOT_PROVIDED or a null verifier it is refused; a schema 1 report has no verifier and
        is not read by this check."""
        P = 'PROMOTED'
        sections = {'PROVIDED': (_verifier('PROVIDED', ('PASSED', 'DEFECT')), [TYPE_ONLY_FAILS]),
                    'NOT_PROVIDED': (_verifier('NOT_PROVIDED', ('DEFECT',)), [TYPE_ONLY_FAILS, CHANNEL_FAILS]),
                    'a null verifier': (None, [TYPE_ONLY_FAILS])}
        for name, (section, expected) in sections.items():
            with self.subTest(promote=name):
                report = self._promote_2(70, section, REFUSAL)
                checker, summary, out = self._run('promote', report, 70, label='3-promote')
                self.assertEqual((checker, summary['failed']), (1, expected))
                self.assertIn(f'::error::inconsistent report: {TYPE_ONLY_FAILS}', out)
        # The same with an execution: PROVIDED at 0 with the type of the refusal (an error at 0 also breaks §8.5).
        report = self._promote_2(0, _verifier(), REFUSAL, execution=_execution((P,)))
        failed = self._run('promote', report, label='3-promote')[1]['failed']
        self.assertEqual([item for item in failed if item in VERIFIER_CHECKS], [TYPE_ONLY_FAILS])
        # Every mode of a schema 2 report: the verifier is null there (the 6a), and the type of the refusal is refused.
        for mode, label, report in self._modes_2():
            with self.subTest(mode=mode):
                report = copy.deepcopy(report)
                report['error'] = dict(REFUSAL)
                code = report['exit_code']
                failed = self._run(mode, report, code, label=label)[1]['failed']
                self.assertEqual([item for item in failed if item in VERIFIER_CHECKS], [TYPE_ONLY_FAILS])
        # A schema 1 report is not read by the check: the type adds no failure of it.
        report = self._promote_2(70, None, REFUSAL)
        del report['verifier']
        report['schema_version'] = 1
        failed = self._run('promote', report, 70, label='3-promote')[1]['failed']
        self.assertNotIn(TYPE_ONLY_FAILS, failed)
        self.assertEqual(failed, [])

    def test_6c_the_refused_call_has_no_gates(self):
        """Block 9, and §9.9, item 6 (L908) and §9.8 (L870): the refused call, the last one, has gates []. The calls
        before it keep the gates the use case received, or none after an exception."""
        TRUST = {'detail': None, 'gate': 'TRUST', 'status': 'PASSED'}
        refused_gates = [[TRUST], [TRUST, dict(TRUST, gate='SCAN')], [{'detail': 'x', 'gate': 'TRUST', 'status': 'FAILED'}]]
        for gates in refused_gates:
            with self.subTest(gates=gates):
                section = _verifier('REFUSED', ('PASSED', 'DEFECT'))
                section['calls'][1]['gates'] = gates
                report = self._promote_2(70, section, REFUSAL)
                checker, summary, out = self._run('promote', report, 70, label='3-promote')
                self.assertEqual((checker, summary['failed']), (1, [REFUSED_GATES_FAILS]))
                self.assertIn(f'::error::inconsistent report: {REFUSED_GATES_FAILS}', out)
        for results in (('DEFECT',), ('PASSED', 'FAILED', 'DEFECT'), ('INDETERMINATE', 'STOPPED', 'DEFECT')):
            with self.subTest(results=results):
                report = self._promote_2(70, _verifier('REFUSED', results), REFUSAL)
                self.assertEqual(self._run('promote', report, 70, label='3-promote')[1]['failed'], [])

    def test_6c_the_kind_of_the_refusal_comes_from_the_exit(self):
        """The reader of KI-34 also asks error.kind DEFECT. Here it needs no rule of its own: a 70 only agrees with the
        kind DEFECT (ERROR_CODES, error_agrees, §8.5), and REFUSED needs a 70, so any other kind fails that check."""
        for kind in ('PLAN', 'GATES', 'CONFIGURATION', None):
            with self.subTest(kind=kind):
                report = self._promote_2(70, _verifier('REFUSED', ('PASSED', 'DEFECT')), dict(REFUSAL, kind=kind))
                failed = self._run('promote', report, 70, label='3-promote')[1]['failed']
                self.assertEqual(failed, ['error agrees with exit_code'])

class OptionBWorkflowTests(unittest.TestCase):
    """Static checks of the option-B steps: least-privilege layouts, trusted root, DB origin, netns."""

    INSTALL = _step('Option B - install the pinned cosign and Trivy, the Trivy DB and the trusted root')['run']
    PROVE = _step('Option B - prove the no-network namespace has only loopback and no route')['run']
    PREFETCH = _step("Option B - pre-fetch each candidate's OCI layout by digest")['run']

    def test_the_layouts_are_owned_by_the_runner_not_root(self):
        # Defect 2: bin and trivy-db stay root 0755 (read-only to the tools); layouts is created for
        # the runner uid so the pre-fetch runs without sudo and the CLI reads it; the CLI writes its
        # views in an area of its own outside it (X-15 of #74).
        self.assertIn('sudo install -d -m 0755 /opt/factory-v2/bin /opt/factory-v2/trivy-db', self.INSTALL)
        self.assertIn('sudo install -d -o "$(id -u)" -g "$(id -g)" -m 0755 /opt/factory-v2/layouts', self.INSTALL)

    def test_the_prefetch_runs_as_the_runner_with_explicit_read_modes(self):
        # Least privilege: the pre-fetch (which carries the role credential) runs no sudo command,
        # and it sets 0755 dirs / 0644 files independent of the umask so the uid-dropped tools read.
        code = [line for line in self.PREFETCH.splitlines() if not line.lstrip().startswith('#')]
        self.assertFalse(any(re.search(r'(?<![-\w])sudo(?![-\w])', line) for line in code),
                         'the pre-fetch must run no sudo command')
        self.assertIn('umask 022', self.PREFETCH)
        self.assertIn('find "$out" -type d -exec chmod 0755 {} +', self.PREFETCH)
        self.assertIn('find "$out" -type f -exec chmod 0644 {} +', self.PREFETCH)

    def test_the_trusted_root_uses_default_services_and_is_checked(self):
        # Defect 1: without --with-default-services the root is empty; the step fails closed unless
        # it holds a CA, a tlog and a ctlog.
        self.assertIn('cosign trusted-root create --with-default-services', self.INSTALL)
        self.assertIn('certificateAuthorities', self.INSTALL)
        self.assertIn('tlogs', self.INSTALL)
        self.assertIn('ctlogs', self.INSTALL)

    def test_the_db_repository_is_explicit_and_recorded(self):
        # Defect 4: Trivy tries mirror.gcr.io first; pin the ghcr.io repository and record metadata.
        install_step = _step('Option B - install the pinned cosign and Trivy, the Trivy DB and the trusted root')
        self.assertEqual(install_step['env']['TRIVY_DB_REPOSITORY'], 'ghcr.io/aquasecurity/trivy-db:2')
        self.assertIn('--db-repository "$TRIVY_DB_REPOSITORY"', self.INSTALL)
        self.assertIn('metadata.json', self.INSTALL)

    def test_the_java_db_is_fetched_outside_the_confinement_into_the_scanner_cache(self):
        # Run 43024307652 (java25): the scan runs with --skip-java-db-update, so an image with a jar
        # and no Java DB in the cache ended with exit 1 (INDETERMINATE). The Java DB is fetched here,
        # from an explicit origin, into the same cache-dir as the Trivy DB.
        install_step = _step('Option B - install the pinned cosign and Trivy, the Trivy DB and the trusted root')
        self.assertEqual(install_step['env']['TRIVY_JAVA_DB_REPOSITORY'], 'ghcr.io/aquasecurity/trivy-java-db:1')
        self.assertIn('--download-java-db-only \\\n  --cache-dir /opt/factory-v2/trivy-db '
                      '--java-db-repository "$TRIVY_JAVA_DB_REPOSITORY"', self.INSTALL)
        self.assertIn('|| fail "the Trivy Java database could not be fetched"', self.INSTALL)
        self.assertIn('Trivy Java DB origin ${TRIVY_JAVA_DB_REPOSITORY} (fetched now), java db sha256 ${java_sha}',
                      self.INSTALL)

    def test_the_java_db_precondition_fails_closed_on_a_missing_or_corrupt_database(self):
        # Trivy ends with exit 0, with no jar coverage, on a corrupt Java DB: the guard is ours.
        for message in ('the Trivy Java database is not a SQLite file', 'the Trivy Java database is truncated',
                        'the Trivy Java database metadata is unreadable or not Version 1'):
            with self.subTest(message=message):
                self.assertIn(f'fail "{message}"', self.INSTALL)
        self.assertIn('[ "$(sudo head -c 15 "$jdb/trivy-java.db")" = "SQLite format 3" ] '
                      '|| fail "the Trivy Java database is not a SQLite file"\n', self.INSTALL)
        self.assertIn('-ge 1048576 ] || fail "the Trivy Java database is truncated"\n', self.INSTALL)
        self.assertIn('assert d.get("Version") == 1', self.INSTALL)
        self.assertIn('echo "$java_sha" > "$work/java-db.sha256"', self.INSTALL)

    GUARD_OPENER = ('python3 -I - "$jdb/trivy-java.db" <<\'PY\' '
                    '|| fail "the Trivy Java database is incomplete or damaged"\n')

    def _java_db_guard(self, path):
        """Run the workflow's own Java DB guard (the heredoc of the install step) on ``path``."""
        import subprocess
        import sys
        code = _heredoc(self.INSTALL, self.GUARD_OPENER, 'PY')
        return subprocess.run([sys.executable, '-I', '-c', code, str(path)], capture_output=True, text=True)

    @staticmethod
    def _java_db(path, tables=('artifacts', 'indices')):
        """A valid SQLite file of about 3 MiB with the tables Trivy reads (stand-in for trivy-java.db)."""
        import sqlite3
        connection = sqlite3.connect(path)
        for table in tables:
            connection.execute(f'create table {table} (id integer primary key, body blob)')
            connection.executemany(f'insert into {table} (body) values (?)',
                                   ((bytes([n % 251]) * 4000,) for n in range(400)))
        connection.commit()
        connection.close()

    def test_the_java_db_guard_runs_on_a_valid_truncated_zeroed_damaged_or_empty_database(self):
        # P2 of the review of a228635b: a base cut at 100 MiB of 1.5 GB, or with its body zeroed,
        # passed the 1 MiB floor and Trivy still ended with exit 0. The guard now runs here on
        # small stand-ins; the real 1.5 GB base also passes it (about 10 s), see the R97 package.
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            good = root / 'good.db'
            self._java_db(good)
            self.assertGreater(good.stat().st_size, 1048576)
            data = good.read_bytes()
            page = 4096 * 4
            # Each case names the check that must reject it, so dropping any one check fails here.
            cases = {
                'truncated above 1 MiB': (data[:len(data) // 2], 'pages x'),
                'truncated on a page boundary': (data[:len(data) // 2 // page * page], 'pages x'),
                'padded past the header size': (data + bytes(page), 'pages x'),
                'header only': (data[:100], 'pages x'),
                'body zeroed after the first pages': (data[:8192] + bytes(len(data) - 8192), 'quick_check'),
                'damaged in the middle': (data[:len(data) // 2] + b'\xff' * 65536 + data[len(data) // 2 + 65536:],
                                          'quick_check'),
                'not SQLite at all': (b'x' * len(data), 'not a SQLite header'),
                'empty': (b'', 'not a SQLite header'),
            }
            for name, (content, reason) in cases.items():
                with self.subTest(case=name):
                    bad = root / 'bad.db'
                    bad.write_bytes(content)
                    result = self._java_db_guard(bad)
                    self.assertNotEqual(result.returncode, 0, name)
                    self.assertIn(reason, result.stderr)
            other = root / 'other.db'
            self._java_db(other, tables=('other',))
            with self.subTest(case='without the tables Trivy reads'):
                result = self._java_db_guard(other)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('missing tables', result.stderr)
            with self.subTest(case='valid'):
                result = self._java_db_guard(good)
                self.assertEqual((result.returncode, result.stderr), (0, ''))

    def test_the_cache_is_made_readable_and_read_only_for_the_dropped_uid(self):
        # P3-1: the chmod is what lets the uid-dropped scanner read the root-owned cache.
        self.assertIn('sudo chmod -R go+rX,go-w /opt/factory-v2/trivy-db\n', self.INSTALL)

    def test_the_comment_says_where_the_hash_is_rechecked(self):
        # P3-2: the re-check is in the namespace proof (next step), not "right before the confined runs".
        self.assertIn('re-checked by the unprivileged uid in the next step', self.INSTALL)
        self.assertNotIn('right before the confined runs', self.INSTALL)

    def test_the_namespace_proof_reads_the_java_db_as_the_dropped_uid_and_rechecks_its_hash(self):
        for line in ('wrap test -r "$jdb/trivy-java.db"', 'wrap test -r "$jdb/metadata.json"',
                     '[ "$(wrap head -c 15 "$jdb/trivy-java.db")" = "SQLite format 3" ]',
                     '[ "$(wrap sha256sum "$jdb/trivy-java.db" | cut -d\' \' -f1)" = '
                     '"$(cat "$RUNNER_TEMP/option-b/java-db.sha256")" ]',
                     'the Trivy Java DB changed since it was fetched'):
            with self.subTest(line=line):
                self.assertIn(line, self.PROVE)

    def test_no_confined_step_downloads_a_database(self):
        # No download during the confined scan: only the install step fetches; every scan flag
        # that forbids a fetch stays in the verifier (adapters/verifier.py, _scan_arguments).
        for step in STEPS:
            run = step.get('run', '')
            if step.get('name') == 'Option B - install the pinned cosign and Trivy, the Trivy DB and the trusted root':
                continue
            with self.subTest(step=step.get('name')):
                self.assertNotIn('--download-java-db-only', run)
                self.assertNotIn('--download-db-only', run)

    def test_both_binaries_are_pinned_by_literal_sha256(self):
        self.assertIn(self.READ_PINS, self.INSTALL)
        self.assertEqual(self._pin_copies(TEXT), [], 'a pin or a SHA-256 of the source is written in the workflow')
        self.assertIn('echo "${TRIVY_SHA256}  ${work}/${trivy_tgz}" | sha256sum -c -', self.INSTALL)
        self.assertIn('echo "${COSIGN_SHA256}  ${work}/cosign" | sha256sum -c -', self.INSTALL)

    def test_the_namespace_proof_creates_the_netns_as_root_and_drops_privilege(self):
        # Defect 3: sudo unshare creates the netns (AppArmor blocks it unprivileged), setpriv drops
        # to the runner uid; the check requires empty routes, only lo, and a non-root inner uid.
        self.assertIn('sudo unshare --net -- setpriv --reuid="$uid" --regid="$gid" --init-groups --', self.PROVE)
        code = [line for line in self.PROVE.splitlines() if not line.lstrip().startswith('#')]
        self.assertFalse(any('|| true' in line for line in code), 'no "|| true" may hide a failure')
        self.assertIn('the no-network namespace shows a route', self.PROVE)
        self.assertIn('setpriv did not drop privilege', self.PROVE)

    # X-4 (CL-14 §4.2, item 4, and §12; #88, owner decision 6768698817): the four pins come from
    # their single source, drivers/verifier_tools.py, imported from the CLI the job installed from
    # the wheel of this commit, and are checked before anything is created or downloaded.
    PIN_CODE = ('import distroless_factory.drivers.verifier_tools as v; '
                'print(v.COSIGN_PIN, v.COSIGN_SHA256, v.TRIVY_PIN, v.TRIVY_SHA256)')
    READ_PINS = ('pins="$(env -i PATH=/usr/bin:/bin HOME="$base/run" LANG=C.UTF-8 "$base/venv/bin/python" -I -c \\\n'
                 f"  '{PIN_CODE}')\" \\\n"
                 '  || fail "the pins could not be read from the installed CLI"\n')
    UNREAD = 'the pins could not be read from the installed CLI'
    NOT_FOUR = 'the installed CLI did not give exactly four pins on one line'
    BAD_COSIGN_PIN = 'the cosign pin is not v<major>.<minor>.<patch>'
    BAD_TRIVY_PIN = 'the Trivy pin is not <major>.<minor>.<patch>'
    BAD_COSIGN_SHA256 = 'the cosign SHA-256 is not 64 lowercase hex digits'
    BAD_TRIVY_SHA256 = 'the Trivy SHA-256 is not 64 lowercase hex digits'
    PIN_CHECKS = (
        'read -r COSIGN_PIN COSIGN_SHA256 TRIVY_PIN TRIVY_SHA256 _ <<< "$pins"\n',
        '[ "$pins" = "${COSIGN_PIN} ${COSIGN_SHA256} ${TRIVY_PIN} ${TRIVY_SHA256}" ] \\\n'
        f'  || fail "{NOT_FOUR}"\n',
        f'[[ "$COSIGN_PIN" =~ ^v[0-9]+\\.[0-9]+\\.[0-9]+$ ]] || fail "{BAD_COSIGN_PIN}"\n',
        f'[[ "$TRIVY_PIN" =~ ^[0-9]+\\.[0-9]+\\.[0-9]+$ ]] || fail "{BAD_TRIVY_PIN}"\n',
        f'[[ "$COSIGN_SHA256" =~ ^[0-9a-f]{{64}}$ ]] || fail "{BAD_COSIGN_SHA256}"\n',
        f'[[ "$TRIVY_SHA256" =~ ^[0-9a-f]{{64}}$ ]] || fail "{BAD_TRIVY_SHA256}"\n',
    )

    @staticmethod
    def _source():
        from distroless_factory.drivers import verifier_tools
        return verifier_tools

    @classmethod
    def _pin_copies(cls, text):
        """``(line, text)`` for each line of ``text``, outside a whole-line comment, with a copy.

        A copy is one of the four values of drivers/verifier_tools.py, as the driver's own scan
        counts it: each pin with or without its ``v`` but not inside a longer version, each
        SHA-256 in any letter case.
        """
        source = cls._source()
        patterns = [re.compile(rf'(?<![0-9.])v?{re.escape(getattr(source, name).removeprefix("v"))}(?![0-9]|\.[0-9])')
                    for name in ('COSIGN_PIN', 'TRIVY_PIN')]
        patterns += [re.compile(re.escape(getattr(source, name)), re.IGNORECASE)
                     for name in ('COSIGN_SHA256', 'TRIVY_SHA256')]
        return [(number, line.strip()) for number, line in enumerate(text.split('\n'), 1)
                if not line.lstrip().startswith('#') and any(pattern.search(line) for pattern in patterns)]

    def _run_install(self, reading, code=0):
        """Run the whole install step with stand-ins for the CLI's python, sudo and curl.

        The stand-in python records its arguments and environment, prints ``reading`` and exits
        with ``code``. sudo and curl only record their arguments, and curl then fails, so a step
        that gets past the pins stops at its first download.
        """
        import subprocess
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            stubs, venv_bin = root / 'stubs', root / 'runner' / 'factory-v2' / 'venv' / 'bin'
            stubs.mkdir()
            venv_bin.mkdir(parents=True)
            (root / 'reading').write_text(reading, encoding='utf-8')
            programs = {
                venv_bin / 'python': (f'#!/bin/sh\nprintf "%s\\n" "$*" > "{root}/python-args"\n'
                                      f'env > "{root}/python-env"\ncat "{root}/reading"\nexit {code}\n'),
                stubs / 'sudo': f'#!/bin/sh\necho "sudo $*" >> "{root}/actions"\n',
                stubs / 'curl': f'#!/bin/sh\necho "curl $*" >> "{root}/actions"\nexit 22\n',
            }
            for program, text in programs.items():
                program.write_text(text, encoding='utf-8')
                program.chmod(0o755)
            env = {'PATH': f'{stubs}:/usr/bin:/bin', 'HOME': str(root), 'LANG': 'C.UTF-8',
                   'RUNNER_TEMP': str(root / 'runner'), 'FACTORY_TEST_OUTER': 'outer'}
            done = subprocess.run(['bash', '-c', self.INSTALL], env=env, cwd=root, capture_output=True, text=True)
            recorded = {name: (root / name).read_text(encoding='utf-8') if (root / name).exists() else None
                        for name in ('actions', 'python-args', 'python-env')}
            recorded['work'] = (root / 'runner' / 'option-b').exists()
            return done, recorded

    def test_x4_the_step_env_holds_no_pin(self):
        install_step = _step('Option B - install the pinned cosign and Trivy, the Trivy DB and the trusted root')
        self.assertEqual(list(install_step['env']), ['TRIVY_DB_REPOSITORY', 'TRIVY_JAVA_DB_REPOSITORY'])

    def test_x4_the_pins_are_read_and_checked_before_anything_is_created_or_downloaded(self):
        lines = self.INSTALL.split('\n')
        actions = [number for number, line in enumerate(lines)
                   if not line.lstrip().startswith('#') and re.search(r'(?<![-\w])(sudo|mkdir|curl)(?![-\w])', line)]
        self.assertTrue(actions)
        first_action = sum(len(line) + 1 for line in lines[:actions[0]])
        for text in (self.READ_PINS,) + self.PIN_CHECKS:
            with self.subTest(text=text):
                self.assertEqual(self.INSTALL.count(text), 1)
                self.assertLessEqual(self.INSTALL.index(text) + len(text), first_action)

    def test_x4_the_code_the_step_runs_prints_the_four_pins_of_the_source(self):
        import subprocess
        import sys
        source = self._source()
        with tempfile.TemporaryDirectory() as home:
            done = subprocess.run([sys.executable, '-I', '-c', self.PIN_CODE], cwd=home, capture_output=True,
                                  text=True, env={'PATH': '/usr/bin:/bin', 'HOME': home, 'LANG': 'C.UTF-8'})
        self.assertEqual((done.returncode, done.stderr), (0, ''))
        self.assertEqual(done.stdout, f'{source.COSIGN_PIN} {source.COSIGN_SHA256} {source.TRIVY_PIN} {source.TRIVY_SHA256}\n')

    def test_x4_the_step_downloads_with_the_values_it_read(self):
        source = self._source()
        readings = {
            'the source': (source.COSIGN_PIN, source.COSIGN_SHA256, source.TRIVY_PIN, source.TRIVY_SHA256),
            'other well-formed values': ('v10.20.30', 'a' * 64, '1.2.3', '0123456789abcdef' * 4),
        }
        for label, (cosign, cosign_sha256, trivy, trivy_sha256) in readings.items():
            with self.subTest(label):
                done, recorded = self._run_install(f'{cosign} {cosign_sha256} {trivy} {trivy_sha256}\n')
                self.assertEqual(done.returncode, 22, done.stdout + done.stderr)
                self.assertIn(f'pins read from the installed CLI: cosign {cosign}, Trivy {trivy}\n', done.stdout)
                self.assertEqual(recorded['python-args'], f'-I -c {self.PIN_CODE}\n')
                self.assertNotIn('FACTORY_TEST_OUTER', recorded['python-env'])
                self.assertIn('PATH=/usr/bin:/bin\n', recorded['python-env'])
                last = recorded['actions'].splitlines()[-1]
                self.assertTrue(last.startswith('curl ') and last.endswith(
                    f' https://github.com/sigstore/cosign/releases/download/{cosign}/cosign-linux-amd64'), last)
                self.assertTrue(recorded['work'])

    def test_x4_a_bad_reading_fails_closed_before_anything_is_created_or_downloaded(self):
        source = self._source()
        c, cs, t, ts = source.COSIGN_PIN, source.COSIGN_SHA256, source.TRIVY_PIN, source.TRIVY_SHA256
        cases = {
            'the import fails after printing the pins': (f'{c} {cs} {t} {ts}\n', 1, self.UNREAD),
            'the import fails with nothing printed': ('', 1, self.UNREAD),
            'nothing is printed': ('', 0, self.NOT_FOUR),
            'a value is missing': (f'{c} {cs} {t}\n', 0, self.NOT_FOUR),
            'a value too many': (f'{c} {cs} {t} {ts} {ts}\n', 0, self.NOT_FOUR),
            'a second line': (f'{c} {cs} {t} {ts}\n{c}\n', 0, self.NOT_FOUR),
            'a leading space': (f' {c} {cs} {t} {ts}\n', 0, self.NOT_FOUR),
            'two spaces between values': (f'{c}  {cs} {t} {ts}\n', 0, self.NOT_FOUR),
            'a tab between values': (f'{c}\t{cs} {t} {ts}\n', 0, self.NOT_FOUR),
            'the values in another order': (f'{cs} {c} {t} {ts}\n', 0, self.BAD_COSIGN_PIN),
            'None for the cosign pin': (f'None {cs} {t} {ts}\n', 0, self.BAD_COSIGN_PIN),
            'the cosign pin without its v': (f'{c.removeprefix("v")} {cs} {t} {ts}\n', 0, self.BAD_COSIGN_PIN),
            'the cosign pin with two parts': (f'v1.2 {cs} {t} {ts}\n', 0, self.BAD_COSIGN_PIN),
            'the cosign pin with a suffix': (f'{c}-rc.1 {cs} {t} {ts}\n', 0, self.BAD_COSIGN_PIN),
            'the Trivy pin with a v': (f'{c} {cs} v{t} {ts}\n', 0, self.BAD_TRIVY_PIN),
            'the Trivy pin with four parts': (f'{c} {cs} {t}.1 {ts}\n', 0, self.BAD_TRIVY_PIN),
            'the cosign SHA-256 one digit short': (f'{c} {cs[:-1]} {t} {ts}\n', 0, self.BAD_COSIGN_SHA256),
            'the cosign SHA-256 one digit long': (f'{c} {cs}0 {t} {ts}\n', 0, self.BAD_COSIGN_SHA256),
            'the cosign SHA-256 in upper case': (f'{c} {cs.upper()} {t} {ts}\n', 0, self.BAD_COSIGN_SHA256),
            'the cosign SHA-256 as a digest': (f'{c} sha256:{cs} {t} {ts}\n', 0, self.BAD_COSIGN_SHA256),
            'the Trivy SHA-256 one digit short': (f'{c} {cs} {t} {ts[:-1]}\n', 0, self.BAD_TRIVY_SHA256),
            'the Trivy SHA-256 one digit long': (f'{c} {cs} {t} {ts}0\n', 0, self.BAD_TRIVY_SHA256),
            'the Trivy SHA-256 with a non-hex digit': (f'{c} {cs} {t} g{ts[1:]}\n', 0, self.BAD_TRIVY_SHA256),
            'the Trivy SHA-256 in upper case': (f'{c} {cs} {t} {ts.upper()}\n', 0, self.BAD_TRIVY_SHA256),
        }
        for label, (reading, code, message) in cases.items():
            with self.subTest(label):
                done, recorded = self._run_install(reading, code)
                self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
                self.assertEqual(done.stdout.splitlines()[-1:], [f'::error::{message}'])
                self.assertEqual((recorded['actions'], recorded['work']), (None, False))

    def test_x4_the_sha256_and_version_checks_stay_around_each_install(self):
        for check, install, version in (
                ('echo "${COSIGN_SHA256}  ${work}/cosign" | sha256sum -c - || fail',
                 'sudo install -m 0755 "$work/cosign" /opt/factory-v2/bin/cosign',
                 '[ "$cosign_got" = "$COSIGN_PIN" ] || fail'),
                ('echo "${TRIVY_SHA256}  ${work}/${trivy_tgz}" | sha256sum -c - || fail',
                 'sudo install -m 0755 "$work/trivy" /opt/factory-v2/bin/trivy',
                 '[ "$trivy_got" = "$TRIVY_PIN" ] || fail')):
            with self.subTest(install=install):
                for text in (check, install, version):
                    self.assertEqual(self.INSTALL.count(text), 1, text)
                order = [self.INSTALL.index(text) for text in (check, install, version)]
                self.assertEqual(order, sorted(order))


class AwsSdkDependencyTests(unittest.TestCase):
    """Regression (Owner 2026-11-08): the promote CLI venv must carry the AWS SDK. The wheel is
    installed --no-index --no-deps and the SDK lives only in the `aws` extra, so without a
    dedicated install every CLI command that composes an AWS path (reconcile, plan, promote)
    imports boto3 and fails (exit 70, "No module named 'boto3'") — GO/NO_GO 1 would hit it, the
    same gap fixed in approve-dev at 44bcd0c. These checks fail against the promote-dev.yml of
    44bcd0c and pass on the fix. Stdlib only; the pins are read from the pyproject `aws` extra."""

    SDK_STEP = 'Install the pinned AWS SDK into the CLI venv'
    WHEEL_STEP = 'Install the pinned CLI (KI-16, slice 2)'
    FIRST_CLI_STEP = 'GO/NO_GO 1 of 2 - reconcile --mode inspect'

    @staticmethod
    def _aws_pins():
        import tomllib
        with open(ROOT / 'pyproject.toml', 'rb') as handle:
            data = tomllib.load(handle)
        return data['project']['optional-dependencies']['aws']

    @staticmethod
    def _index(step_name):
        return next(i for i, item in enumerate(STEPS) if item['name'] == step_name)

    def test_the_wheel_stays_no_index_no_deps(self):
        self.assertIn('--no-index --no-deps', _step(self.WHEEL_STEP)['run'])

    def test_the_sdk_is_installed_into_the_cli_venv_after_the_wheel_and_before_the_first_cli_call(self):
        names = [item['name'] for item in STEPS]
        self.assertIn(self.SDK_STEP, names)
        self.assertLess(self._index(self.WHEEL_STEP), self._index(self.SDK_STEP))
        self.assertLess(self._index(self.SDK_STEP), self._index(self.FIRST_CLI_STEP))
        script = _step(self.SDK_STEP)['run']
        self.assertIn('"$base/venv/bin/python" -I -m pip install', script)
        # P2-02: the pins live only in the versioned, hash-locked file, compared with the `aws`
        # extra by tests/contracts/test_workflow_dependencies.py; the step installs from that file.
        self.assertIn('--require-hashes --only-binary :all: --no-deps', script)
        self.assertIn('-r "$GITHUB_WORKSPACE/pipeline/requirements/aws-sdk.txt"', script)
        for pin in self._aws_pins():
            self.assertNotIn(f"'{pin}'", script)

    def test_pip_check_and_import_version_run_in_the_cli_venv(self):
        script = _step(self.SDK_STEP)['run']
        self.assertIn('"$base/venv/bin/python" -I -m pip check', script)
        self.assertIn('"$base/venv/bin/distroless-factory"', script)   # shebang read
        self.assertIn('#!$base/venv/bin/python', script)
        self.assertIn('env -i PATH=/usr/bin:/bin', script)
        self.assertIn('"$base/venv/bin/python" -I', script)
        self.assertIn('import boto3, botocore, urllib3', script)
        self.assertIn('expected', script)

    def test_the_sdk_step_names_what_it_does_not_cover_and_has_a_limit(self):
        item = _step(self.SDK_STEP)
        self.assertIsInstance(item.get('timeout-minutes'), int)
        script = item['run']
        self.assertIn('transitive deps', script)
        self.assertIn('PyPI', script)
        self.assertIn('not that', script)  # the hashes prove the bytes, not that the release is benign


if __name__ == '__main__':
    unittest.main()
