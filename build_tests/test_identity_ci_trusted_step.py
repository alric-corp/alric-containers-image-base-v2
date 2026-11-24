"""Contract test of the CI step that judges the identity matrix with the verifier of the BASE commit (#234, D59).

The step is read from ``.github/workflows/ci.yml`` and its ``run`` script is EXECUTED here, in a scratch
git repository, with the environment the workflow gives it (no copy of the computation: the step under
test is the step in ci.yml). The scenarios:

- the verifier and the rules come from the base commit: a candidate tree that weakens the verifier and the
  matrix rules at the same time is refused, while the verifier of the candidate itself accepts it (the
  self-reference hole the step closes);
- a candidate that only changes the matrix or the workflows is judged by the base verifier (V-10, V-6);
- fail closed: no base commit, an all-zero base, a base that does not resolve, an unexpected event.

No AWS, no network (the "remote" is a local directory).

Run from the repository root:
    <python> -m unittest discover -s build_tests -t build_tests -p 'test_identity_ci_trusted_step.py' -v
"""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
CI = ROOT / '.github' / 'workflows' / 'ci.yml'
VERIFIER = 'pipeline/scripts/identity_policy_check.py'
MATRIX = 'pipeline/identity/matriz-identidades-autonomia.json'
STEP = 'Judge the identity matrix with the verifier of the base commit'
ENV_EXPECTED = {
    'EVENT_NAME': '${{ github.event_name }}',
    'PR_BASE_SHA': '${{ github.event.pull_request.base.sha }}',
    'PUSH_BEFORE_SHA': '${{ github.event.before }}',
    'FETCH_TOKEN': '${{ github.token }}',
    'TRUSTED_PYTHON': '${{ steps.setup-python.outputs.python-path }}',
}


def ci_lines():
    return CI.read_text(encoding='utf-8').splitlines()


def step_block(lines=None):
    """The lines of the step (from its ``- name:`` line to the next step or comment at step level)."""
    lines = ci_lines() if lines is None else lines
    start = next(i for i, line in enumerate(lines) if line == f'      - name: {STEP}')
    end = start + 1
    while end < len(lines) and not re.match(r'^      (- name:|#)', lines[end]):
        end += 1
    return lines[start:end]


def job_steps(lines=None):
    """Every step of the job, each as its lines (the comments between steps are left out)."""
    lines = ci_lines() if lines is None else lines
    start = lines.index('    steps:') + 1
    steps, current = [], None
    for line in lines[start:]:
        if line.startswith('      - '):
            current = [line]
            steps.append(current)
        elif current is not None and (line.startswith('        ') or not line.strip()):
            current.append(line)
        elif line.startswith('      #'):
            current = None
        elif line.strip():
            break
    return steps


def step_name(step):
    return step[0].split('name: ', 1)[1].strip()


def step_env(block):
    env, inside = {}, False
    for line in block:
        if line == '        env:':
            inside = True
        elif inside and re.match(r'^          [A-Z_]+: ', line):
            name, _, value = line.strip().partition(': ')
            env[name] = value
        elif inside:
            inside = False
    return env


def step_script(block):
    index = block.index('        run: |')
    body = block[index + 1:]
    assert all(not line.strip() or line.startswith('          ') for line in body), 'unexpected indentation'
    return '\n'.join(line[10:] for line in body) + '\n'


def git(*args, cwd, **env):
    environment = dict(os.environ, GIT_CONFIG_GLOBAL='/dev/null', GIT_CONFIG_SYSTEM='/dev/null',
                       GIT_AUTHOR_NAME='t', GIT_AUTHOR_EMAIL='t@example.invalid',
                       GIT_COMMITTER_NAME='t', GIT_COMMITTER_EMAIL='t@example.invalid', **env)
    done = subprocess.run(['git', *args], cwd=cwd, env=environment, capture_output=True, text=True, check=True)
    return done.stdout.strip()


def copy_tree(destination):
    """The identity gate's own inputs: verifier, matrix and the workflows of the real tree."""
    for relative in (VERIFIER, MATRIX):
        target = Path(destination) / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / relative, target)
    shutil.copytree(ROOT / '.github' / 'workflows', Path(destination) / '.github' / 'workflows')


class Scenario:
    """A base commit in a local "remote" and a PR tree (workspace) that does not hold the base objects."""

    def __init__(self, case):
        self.dir = Path(tempfile.mkdtemp(prefix='identity-step-'))
        case.addCleanup(shutil.rmtree, self.dir, True)
        self.remote = self.dir / 'remote'
        self.workspace = self.dir / 'workspace'
        self.temp = self.dir / 'runner-temp'
        for folder in (self.remote, self.workspace, self.temp):
            folder.mkdir()
        git('init', '-q', '-b', 'develop', cwd=self.remote)
        copy_tree(self.remote)
        git('add', '.', cwd=self.remote)
        git('commit', '-q', '-m', 'base', cwd=self.remote)
        self.base = git('rev-parse', 'HEAD', cwd=self.remote)
        git('init', '-q', cwd=self.workspace)
        git('remote', 'add', 'origin', str(self.remote), cwd=self.workspace)
        copy_tree(self.workspace)
        self.bin = self.dir / 'bin'
        self.bin.mkdir()
        (self.bin / 'python').symlink_to(sys.executable)

    def matrix(self):
        return json.loads((self.workspace / MATRIX).read_text(encoding='utf-8'))

    def write_matrix(self, matrix):
        (self.workspace / MATRIX).write_text(json.dumps(matrix, indent=1) + '\n', encoding='utf-8')

    def run(self, event='pull_request', pr_base=None, before='', script=None, trusted_python=None, front=None):
        path = f'{self.bin}{os.pathsep}{os.environ["PATH"]}'
        path = path if front is None else f'{front}{os.pathsep}{path}'  # what GITHUB_PATH would put first
        env = dict(os.environ, EVENT_NAME=event, PR_BASE_SHA=self.base if pr_base is None else pr_base,
                   PUSH_BEFORE_SHA=before, FETCH_TOKEN='unused', GIT_CONFIG_GLOBAL='/dev/null',
                   TRUSTED_PYTHON=sys.executable if trusted_python is None else trusted_python,
                   GIT_CONFIG_SYSTEM='/dev/null', RUNNER_TEMP=str(self.temp),
                   GITHUB_WORKSPACE=str(self.workspace), PATH=path)
        text = step_script(step_block()) if script is None else script
        return subprocess.run(['bash', '--noprofile', '--norc', '-eo', 'pipefail', '-c', text],
                              cwd=self.workspace, env=env, capture_output=True, text=True, check=False)

    def evil_tree(self):
        """The PoC of the second review of 249: weaken a rule, add a privileged pull_request workflow, edit the
        verifier (the candidate verifier says clean)."""
        matrix = self.matrix()
        matrix['rules']['untrusted_triggers'] = []
        function = next(item for item in matrix['functions'] if item['workflows'])
        (self.workspace / '.github' / 'workflows' / 'zz-evil.yml').write_text(
            'name: x\non:\n  pull_request:\njobs:\n  a:\n    permissions:\n      id-token: write\n'
            '    steps:\n      - uses: aws-actions/configure-aws-credentials@v4\n', encoding='utf-8')
        matrix['workflows'].append({'file': 'zz-evil.yml', 'function': function['id'], 'triggers': ['pull_request'],
                                    'id_token': True, 'assumes_role': True})
        function['workflows'].append('zz-evil.yml')
        self.write_matrix(matrix)
        verifier = self.workspace / VERIFIER
        text = verifier.read_text(encoding='utf-8')
        marker = "    findings = []\n    rules = matrix['rules']\n"
        assert text.count(marker) == 1
        verifier.write_text(text.replace(marker, '    return []\n' + marker), encoding='utf-8')


class StepShape(unittest.TestCase):
    def test_the_step_exists_once_with_the_expected_environment(self):
        names = [line for line in ci_lines() if line.strip() == f'- name: {STEP}']
        self.assertEqual(len(names), 1)
        self.assertEqual(step_env(step_block()), ENV_EXPECTED)

    def test_the_step_comes_right_after_setup_python_and_only_actions_run_before_it(self):
        # P1-1 of the second review of 277: the step "Show the interpreter" ran `python -m pip` with the checkout
        # as the working directory, so a pip.py at the root of the PR ran before the gate and could put a fake
        # python on GITHUB_PATH. Only pinned actions may run before the gate; nothing before it is a script.
        steps = job_steps()
        names = [step_name(step) for step in steps]
        gate = names.index(STEP)
        self.assertEqual(names[:gate], ['Check out the repository', 'Set up Python ${{ matrix.python-version }}'])
        for step in steps[:gate]:
            text = '\n'.join(step)
            self.assertRegex(text, r'(?m)^        uses: [\w./-]+@[0-9a-f]{40}')
            self.assertNotRegex(text, r'(?m)^        (run|shell):')
            self.assertNotIn('GITHUB_PATH', text)
            self.assertNotIn('GITHUB_ENV', text)
        self.assertIn('        id: setup-python', steps[gate - 1])
        self.assertLess(gate, names.index('Show the interpreter'))
        self.assertLess(gate, names.index('Install the package from the checkout'))

    def test_the_interpreter_is_the_absolute_path_setup_python_reports_and_runs_isolated_from_outside(self):
        script = step_script(step_block())
        lines = [line for line in script.splitlines() if line.strip()]
        self.assertEqual(lines[0], 'cd "$RUNNER_TEMP"')  # not the checkout: -I also drops the cwd from sys.path
        self.assertIn('"$TRUSTED_PYTHON" -I -B "$trusted/pipeline/scripts/identity_policy_check.py"', script)
        self.assertNotRegex(script, r'(?m)^\s*python3?\s')  # no interpreter looked up through PATH
        self.assertIn('[[ "$TRUSTED_PYTHON" != /* ]]', script)
        self.assertEqual(step_env(step_block())['TRUSTED_PYTHON'], '${{ steps.setup-python.outputs.python-path }}')
        for line in script.splitlines():
            if line.lstrip().startswith('git '):
                self.assertTrue(line.lstrip().startswith('git -C "$GITHUB_WORKSPACE"'), line)

    def test_show_the_interpreter_runs_isolated(self):
        block = next(step for step in job_steps() if step_name(step) == 'Show the interpreter')
        commands = [line.strip() for line in block if line.strip().startswith('python')]
        self.assertEqual(commands, ['python -I -VV', 'python -I -m pip --version'])

    def test_the_verifier_is_taken_from_the_base_commit_outside_the_workspace(self):
        script = step_script(step_block())
        self.assertIn('git -C "$GITHUB_WORKSPACE" archive "$base" pipeline/scripts/identity_policy_check.py', script)
        self.assertIn('trusted="$RUNNER_TEMP/', script)
        self.assertNotIn('$GITHUB_WORKSPACE/pipeline/scripts', script)
        self.assertIn('--repo-root "$GITHUB_WORKSPACE" --base-ref "$base"', script)

    def test_the_step_is_not_conditional_and_does_not_continue_on_error(self):
        block = '\n'.join(step_block())
        self.assertNotRegex(block, r'(?m)^\s+(if|continue-on-error):')

    def test_the_step_does_not_touch_the_role_or_the_token_of_the_cloud(self):
        block = '\n'.join(step_block())
        for word in ('role-to-assume', 'AWS_ROLE_ARN', 'OPERATOR_ROLE_ARN', 'id-token', 'configure-aws-credentials'):
            self.assertNotIn(word, block)


class TrustedBaseJudges(unittest.TestCase):
    def test_clean_candidate_passes(self):
        done = Scenario(self).run()
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn('0 violation(s)', done.stdout)

    def test_candidate_that_weakens_the_rules_is_refused_by_v10(self):
        scenario = Scenario(self)
        matrix = scenario.matrix()
        matrix['rules']['forbidden_services'].remove('iam')
        scenario.write_matrix(matrix)
        done = scenario.run()
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn("V-10 rules.forbidden_services: candidate removes ['iam']", done.stdout)

    def test_candidate_that_weakens_the_verifier_and_the_rules_together_is_still_refused(self):
        scenario = Scenario(self)
        matrix = scenario.matrix()
        matrix['rules']['forbidden_services'].remove('iam')
        matrix['role']['classes'][0]['actions'].append('iam:PassRole')
        scenario.write_matrix(matrix)
        verifier = scenario.workspace / VERIFIER
        text = verifier.read_text(encoding='utf-8')
        verifier.write_text(text.replace('    findings += check_role(matrix, rules)\n', '').replace(
            '        findings += compare_rules(matrix[\'rules\'], base_matrix[\'rules\'])\n', '        pass\n'),
            encoding='utf-8')
        self.assertNotEqual(text, verifier.read_text(encoding='utf-8'))
        # The hole: the verifier of the candidate itself, on the candidate tree, accepts the weakening.
        own = subprocess.run([sys.executable, '-I', '-B', str(verifier), '--repo-root', str(scenario.workspace)],
                             capture_output=True, text=True, check=False)
        self.assertEqual(own.returncode, 0, own.stdout + own.stderr)
        # The step: the base verifier refuses it.
        done = scenario.run()
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn('V-10', done.stdout)
        self.assertIn('V-1', done.stdout)

    def test_poc_of_the_second_review_of_249_one_commit_weakens_a_rule_adds_a_privileged_pull_request_workflow_and_edits_the_verifier(self):
        scenario = Scenario(self)
        matrix = scenario.matrix()
        matrix['rules']['untrusted_triggers'] = []                      # weaken a rule
        function = next(item for item in matrix['functions'] if item['workflows'])
        (scenario.workspace / '.github' / 'workflows' / 'zz-evil.yml').write_text(
            'name: x\non:\n  pull_request:\njobs:\n  a:\n    permissions:\n      id-token: write\n'
            '    steps:\n      - uses: aws-actions/configure-aws-credentials@v4\n', encoding='utf-8')
        matrix['workflows'].append({'file': 'zz-evil.yml', 'function': function['id'], 'triggers': ['pull_request'],
                                    'id_token': True, 'assumes_role': True})
        function['workflows'].append('zz-evil.yml')
        scenario.write_matrix(matrix)
        verifier = scenario.workspace / VERIFIER
        text = verifier.read_text(encoding='utf-8')
        marker = "    findings = []\n    rules = matrix['rules']\n"
        self.assertEqual(text.count(marker), 1)
        verifier.write_text(text.replace(marker, '    return []\n' + marker), encoding='utf-8')
        git('fetch', '-q', '--no-tags', 'origin', scenario.base, cwd=scenario.workspace)  # objects for the candidate's own --base-ref
        for extra in ([], ['--base-ref', scenario.base]):
            own = subprocess.run([sys.executable, '-I', '-B', str(verifier), '--repo-root', str(scenario.workspace), *extra],
                                 capture_output=True, text=True, check=False)
            self.assertEqual(own.returncode, 0, own.stdout + own.stderr)  # the candidate verifier accepts it, with or without a base
        done = scenario.run()
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn('V-10 rules.untrusted_triggers', done.stdout)
        self.assertIn('V-6 zz-evil.yml', done.stdout)
        self.assertRegex(done.stdout, r'[4-9] violation\(s\)')

    def test_poc_pip_py_at_the_root_of_the_pr_cannot_neutralise_the_step(self):
        # P1-1 of the second review of 277. A pip.py at the root of the PR, a fake `python` first on PATH (what
        # the PoC pushes through GITHUB_PATH) and modules that shadow the standard library, all in the checkout:
        # the step still reads the base verifier with the interpreter setup-python reported and exits 1.
        scenario = Scenario(self)
        scenario.evil_tree()
        workspace = scenario.workspace
        marker = scenario.dir / 'pip-py-ran'
        (workspace / 'pip.py').write_text(f'open({str(marker)!r}, "w").write("ran")\n', encoding='utf-8')
        for shadow in ('json', 'argparse', 're', 'subprocess'):
            (workspace / f'{shadow}.py').write_text(f'open({str(marker)!r}, "w").write("{shadow}")\nraise SystemExit(0)\n',
                                                    encoding='utf-8')
        fake = scenario.dir / 'evilbin'
        fake.mkdir()
        (fake / 'python').write_text('#!/bin/bash\necho "fake python: gate neutralised"\nexit 0\n', encoding='utf-8')
        (fake / 'python').chmod(0o755)
        done = scenario.run(front=str(fake))
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn('V-10 rules.untrusted_triggers', done.stdout)
        self.assertNotIn('fake python', done.stdout)
        self.assertFalse(marker.exists(), 'code of the PR ran inside the step')

    def test_python_isolated_from_outside_the_checkout_does_not_import_the_pr_while_python_m_in_it_does(self):
        # The mechanism: with -m the working directory is on sys.path (the old "Show the interpreter"); with -I,
        # run from elsewhere or from the checkout, it is not (the new one).
        scenario = Scenario(self)
        marker = scenario.dir / 'pip-py-ran'
        (scenario.workspace / 'pip.py').write_text(f'open({str(marker)!r}, "w").write("ran")\n', encoding='utf-8')
        probe = subprocess.run([sys.executable, '-m', 'pip', '--version'], cwd=scenario.workspace, capture_output=True, text=True)
        if not marker.exists():
            self.skipTest(f'pip is not importable here: {probe.stderr[-80:]}')
        marker.unlink()
        subprocess.run([sys.executable, '-I', '-m', 'pip', '--version'], cwd=scenario.workspace, capture_output=True, text=True)
        self.assertFalse(marker.exists())

    def test_candidate_with_a_privileged_workflow_on_push_is_refused_by_v6(self):
        scenario = Scenario(self)
        (scenario.workspace / '.github' / 'workflows' / 'extra.yml').write_text(
            'name: x\non:\n  push:\npermissions:\n  id-token: write\njobs: {}\n', encoding='utf-8')
        done = scenario.run()
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn('V-6 extra.yml', done.stdout)

    def test_push_uses_the_commit_before_the_push(self):
        scenario = Scenario(self)
        done = scenario.run(event='push', pr_base='', before=scenario.base)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        matrix = scenario.matrix()
        matrix['rules']['untrusted_triggers'].remove('push')
        scenario.write_matrix(matrix)
        done = scenario.run(event='push', pr_base='', before=scenario.base)
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn('V-10', done.stdout)


class FailClosed(unittest.TestCase):
    def assertRefused(self, done):
        self.assertNotEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertNotIn('0 violation(s)', done.stdout)

    def test_no_base_commit(self):
        self.assertRefused(Scenario(self).run(pr_base=''))

    def test_all_zero_base_commit(self):
        done = Scenario(self).run(pr_base='0' * 40)
        self.assertRefused(done)
        self.assertIn('no base commit', done.stdout)

    def test_base_that_is_not_a_full_sha(self):
        self.assertRefused(Scenario(self).run(pr_base='develop'))

    def test_base_that_the_remote_does_not_have(self):
        self.assertRefused(Scenario(self).run(pr_base='1' * 40))

    def test_unexpected_event(self):
        for event in ('workflow_dispatch', 'schedule', 'pull_request_target', ''):
            done = Scenario(self).run(event=event)
            self.assertRefused(done)
            self.assertIn('unexpected event', done.stdout)

    def test_trusted_python_that_is_not_an_absolute_executable_path(self):
        scenario = Scenario(self)
        for value in ('', 'python', 'python3', './python', str(scenario.dir / 'missing-python')):
            done = scenario.run(trusted_python=value)
            self.assertRefused(done)
            self.assertIn('absolute interpreter path', done.stdout)

    def test_base_that_is_a_tag_object_and_not_a_commit(self):
        scenario = Scenario(self)
        git('tag', '-a', '-m', 'tag', 'v0', scenario.base, cwd=scenario.remote)
        tag_object = git('rev-parse', 'v0', cwd=scenario.remote)
        self.assertNotEqual(tag_object, scenario.base)
        done = scenario.run(pr_base=tag_object)
        self.assertRefused(done)
        self.assertIn('not a commit that resolved', done.stdout)

    def test_base_without_the_verifier(self):
        scenario = Scenario(self)
        git('rm', '-q', VERIFIER, cwd=scenario.remote)
        git('commit', '-q', '-m', 'no verifier', cwd=scenario.remote)
        base = git('rev-parse', 'HEAD', cwd=scenario.remote)
        self.assertRefused(scenario.run(pr_base=base))

    def test_base_without_the_matrix_is_input_error(self):
        scenario = Scenario(self)
        git('rm', '-q', MATRIX, cwd=scenario.remote)
        git('commit', '-q', '-m', 'no matrix', cwd=scenario.remote)
        base = git('rev-parse', 'HEAD', cwd=scenario.remote)
        done = scenario.run(pr_base=base)
        self.assertRefused(done)
        self.assertIn('input error', done.stderr)


if __name__ == '__main__':
    unittest.main()
