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

    def run(self, event='pull_request', pr_base=None, before='', script=None):
        env = dict(os.environ, EVENT_NAME=event, PR_BASE_SHA=self.base if pr_base is None else pr_base,
                   PUSH_BEFORE_SHA=before, FETCH_TOKEN='unused', GIT_CONFIG_GLOBAL='/dev/null',
                   GIT_CONFIG_SYSTEM='/dev/null', RUNNER_TEMP=str(self.temp),
                   GITHUB_WORKSPACE=str(self.workspace), PATH=f'{self.bin}{os.pathsep}{os.environ["PATH"]}')
        text = step_script(step_block()) if script is None else script
        return subprocess.run(['bash', '--noprofile', '--norc', '-eo', 'pipefail', '-c', text],
                              cwd=self.workspace, env=env, capture_output=True, text=True, check=False)


class StepShape(unittest.TestCase):
    def test_the_step_exists_once_with_the_expected_environment(self):
        names = [line for line in ci_lines() if line.strip() == f'- name: {STEP}']
        self.assertEqual(len(names), 1)
        self.assertEqual(step_env(step_block()), ENV_EXPECTED)

    def test_the_step_runs_before_any_step_that_executes_code_of_the_pull_request(self):
        names = [line.strip()[len('- name: '):] for line in ci_lines() if line.startswith('      - name: ')]
        self.assertEqual(names.index(STEP), names.index('Show the interpreter') + 1)
        self.assertLess(names.index(STEP), names.index('Install the package from the checkout'))

    def test_the_verifier_is_taken_from_the_base_commit_outside_the_workspace(self):
        script = step_script(step_block())
        self.assertIn('git archive "$base" pipeline/scripts/identity_policy_check.py', script)
        self.assertIn('trusted="$RUNNER_TEMP/', script)
        self.assertIn('python -I -B "$trusted/pipeline/scripts/identity_policy_check.py"', script)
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
