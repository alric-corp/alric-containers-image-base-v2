"""Contract of the protected identity gate (#234, D60 5): the workflow, the script and the CODEOWNERS.

The workflow runs on ``pull_request_target``: its definition comes from the default branch and its token and
cache belong to the base, so it must never execute code of the pull request. This test pins, on the text:

- the one trigger, the minimal permissions, no secret, no cache, no artifact, no cloud token;
- one ``actions/checkout`` and it checks out the BASE: no ``ref``, no ``repository``, no credentials kept;
- no reference to the head of the pull request anywhere (``head_ref``, ``pull_request.head``, ``refs/pull/``);
- one ``run`` step, a single command, no interpolation, the interpreter by the absolute path of setup-python
  with ``-I -B``, and a script of the checkout of the base;
- the gate's own check name is not the name of any job or step, in this workflow or in any other;
- every action pinned by a full commit SHA;
- the CODEOWNERS covers exactly the protected paths of the script;
- the script uses no shell, no ``eval``, no ``exec``, no ``os.system`` and puts nothing on ``sys.path``.

The workflow text is read with a line reader (the YAML subset of the other contract tests has no lists).
Each rule has a mutant of the text that the check must refuse. No network.
"""
import ast
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / '.github' / 'workflows' / 'identity-gate.yml'
SCRIPT = ROOT / 'pipeline' / 'scripts' / 'identity_gate.py'
CODEOWNERS = ROOT / '.github' / 'CODEOWNERS'
PIN = re.compile(r'^[\w.-]+/[\w.-]+(?:/[\w./-]+)?@[0-9a-f]{40}$')
EXPECTED_RUN = '"$GATE_PYTHON" -I -B "$GITHUB_WORKSPACE/pipeline/scripts/identity_gate.py"'
CHECKOUT = 'actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1'
SETUP_PYTHON = 'actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0'


def load_script(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


gate = load_script('identity_gate_contract', SCRIPT)
cycle_facts = load_script('cycle_facts', ROOT / 'pipeline/scripts/cycle_facts.py')


def code_lines(text):
    return [line for line in text.splitlines() if line.strip() and not line.lstrip().startswith('#')]


def steps(text):
    """The steps of the single job, each as the list of its lines."""
    lines = code_lines(text)
    start = next(i for i, line in enumerate(lines) if line == '    steps:') + 1
    out, current = [], None
    for line in lines[start:]:
        if line.startswith('      - '):
            current = [line]
            out.append(current)
        elif current is not None:
            current.append(line)
    return out


def violations(text):
    problems = []
    lines = code_lines(text)
    body = '\n'.join(lines)
    if lines.count('on:') != 1 or not re.search(r'(?m)^on:\n  pull_request_target:\n    branches: \[develop\]\n'
                                                r'    types: \[opened, reopened, synchronize, ready_for_review\]\n', body + '\n'):
        problems.append('the trigger is not exactly pull_request_target on develop with the four types')
    other = re.findall(r'(?m)^  (\w+):', body.split('permissions:')[0])
    if other != ['pull_request_target']:
        problems.append(f'other triggers: {other}')
    perms = re.search(r'(?m)^permissions:\n((?:  [\w-]+: \w+\n)+)', body + '\n')
    if perms is None or perms.group(1) != '  contents: read\n  pull-requests: read\n  checks: write\n':
        problems.append('top-level permissions are not exactly contents read, pull-requests read, checks write')
    if len(re.findall(r'(?m)^\s+permissions:', body)) != 0 or len(re.findall(r'(?m)^permissions:', body)) != 1:
        problems.append('permissions are set in more than one place')
    for pattern, what in ((r'secrets', 'secrets'), (r'actions/cache', 'a cache'), (r'(?m)^\s+cache(-dependency-path)?:', 'a cache key'),
                          (r'id-token', 'an id-token'), (r'write-all', 'write-all'), (r'upload-artifact|download-artifact', 'an artifact'),
                          (r'role-to-assume|AWS_|configure-aws-credentials', 'a cloud credential'),
                          (r'(?i)head_ref|pull_request\.head|head\.sha|head\.ref|refs/pull/|head\.repo', 'the head of the pull request'),
                          (r'python-version-file|pip-version|requirements', 'a file of the pull request read by setup'),
                          (r'(?i)continue-on-error|^\s+if:', 'a condition on a step')):
        if re.search(pattern, body, re.M):
            problems.append(f'uses {what}')
    for match in re.findall(r'\$\{\{\s*([^}]*?)\s*\}\}', body):
        if match not in ('github.event.pull_request.number', 'github.token', 'steps.setup-python.outputs.python-path'):
            problems.append(f'expression not allowed: {match}')
    for line in lines:
        used = re.match(r'\s+uses: (\S+)', line)
        if used and not PIN.match(used.group(1)):
            problems.append(f'action not pinned by a full SHA: {used.group(1)}')
    all_steps = steps(text)
    checkout = [block for block in all_steps if any('actions/checkout@' in line for line in block)]
    if len(checkout) != 1:
        problems.append('there must be exactly one checkout')
    else:
        block = '\n'.join(checkout[0])
        if re.search(r'(?m)^\s+(ref|repository|token|ssh-key|path|submodules|lfs|sparse-checkout):', block):
            problems.append('the checkout names a ref, a repository, a token or something else than the base')
        if 'persist-credentials: false' not in block:
            problems.append('the checkout keeps credentials')
    setups = [block for block in all_steps if any('actions/setup-python@' in line for line in block)]
    if len(setups) != 1 or "python-version: '3.15'" not in '\n'.join(setups[0]) or '        id: setup-python' not in setups[0]:
        problems.append('setup-python is not one step with id setup-python and python-version 3.15')
    runs = [block for block in all_steps if any(re.match(r'\s+run:', line) for line in block)]
    if len(runs) != 1:
        problems.append('there must be exactly one run step')
    else:
        block = runs[0]
        command = [line.strip() for line in block[block.index(next(l for l in block if l.strip() == 'run: |')) + 1:]]
        if command != [EXPECTED_RUN]:
            problems.append(f'the command is not exactly the base script by the absolute interpreter: {command}')
        env = dict(re.findall(r'(?m)^\s{10}(\w+): (.+)$', '\n'.join(block)))
        if env != {'GATE_TOKEN': '${{ github.token }}', 'GATE_PYTHON': '${{ steps.setup-python.outputs.python-path }}'}:
            problems.append(f'the environment of the run step is not exactly the token and the interpreter: {env}')
    if not re.search(r'(?m)^concurrency:\n  group: identity-gate-\$\{\{ github\.event\.pull_request\.number \}\}\n  cancel-in-progress: true\n', body + '\n'):
        problems.append('the concurrency is not per pull request with cancel-in-progress')
    # what the job runs on and with: pinned, not left to an edit (P3 of both reviews of 290)
    if re.findall(r'(?m)^    runs-on: (.+)$', body) != ['ubuntu-24.04'] or len(re.findall(r'runs-on:', body)) != 1:
        problems.append('runs-on is not exactly ubuntu-24.04')
    if re.findall(r'(?m)^    timeout-minutes: (.+)$', body) != ['10']:
        problems.append('timeout-minutes is not exactly 10')
    if re.search(r'(?m)^(    )?env:', body):
        problems.append('an env at workflow or job level')
    if re.search(r'working-directory|container:|services:|strategy:|needs:|outputs:', body):
        problems.append('a working directory, container, service, strategy or dependency')
    if not re.search(r'(?m)^defaults:\n  run:\n    shell: bash\n(?!  )', body + '\n'):
        problems.append('defaults are not exactly the bash shell')
    uses = [match.group(1) for match in re.finditer(r'(?m)^\s+uses: (\S+)', body)]
    if uses != [CHECKOUT, SETUP_PYTHON]:
        problems.append(f'the actions are not exactly the two pinned ones: {uses}')
    names = re.findall(r'(?m)^\s+name: (.+)$', body)
    if any(item.strip() == gate.CHECK_NAME for item in names):
        problems.append('a job or step is named like the check of the gate')
    return problems


class TheWorkflow(unittest.TestCase):
    TEXT = WORKFLOW.read_text(encoding='utf-8')

    def test_the_real_workflow_satisfies_the_contract(self):
        self.assertEqual(violations(self.TEXT), [])

    def test_the_steps_are_the_three_expected(self):
        names = [re.match(r'      - name: (.+)', block[0]).group(1) for block in steps(self.TEXT)]
        self.assertEqual(names, ['Check out the BASE branch (never the head of the pull request)', 'Set up Python 3.15',
                                 'Judge the pull request as data with the code of the base'])

    def mutate(self, old, new, count=1):
        self.assertEqual(self.TEXT.count(old), count, old)
        return violations(self.TEXT.replace(old, new))

    def test_each_rule_has_a_mutant_that_is_refused(self):
        cases = (
            ('    branches: [develop]\n', '    branches: [develop, main]\n', 'trigger'),
            ('on:\n  pull_request_target:\n', 'on:\n  pull_request:\n', 'trigger'),
            ('on:\n  pull_request_target:\n', 'on:\n  workflow_dispatch:\n  pull_request_target:\n', 'other triggers'),
            ('  checks: write\n', '  checks: write\n  statuses: write\n', 'permissions'),
            ('  pull-requests: read\n', '  pull-requests: write\n', 'permissions'),
            ('  contents: read\n', '  contents: write\n', 'permissions'),
            ('  contents: read\n  pull-requests: read\n  checks: write\n', '  contents: read\n  pull-requests: read\n  checks: write\n  id-token: write\n', 'permissions'),
            ('jobs:\n  gate:\n', 'jobs:\n  gate:\n    permissions:\n      contents: write\n', 'more than one place'),
            ('          GATE_TOKEN: ${{ github.token }}\n', '          GATE_TOKEN: ${{ secrets.GITHUB_TOKEN }}\n', 'secrets'),
            ('          fetch-depth: 1\n', '          fetch-depth: 1\n          ref: ${{ github.head_ref }}\n', 'head'),
            ('          fetch-depth: 1\n', '          fetch-depth: 1\n          ref: refs/pull/7/head\n', 'refs/pull/'),
            ('          fetch-depth: 1\n', '          fetch-depth: 1\n          repository: other/repo\n', 'repository'),
            ('          persist-credentials: false\n', '          persist-credentials: true\n', 'credentials'),
            ('          python-version: \'3.15\'\n', '          python-version: \'3.15\'\n          cache: pip\n', 'cache'),
            ('          python-version: \'3.15\'\n', '          python-version-file: .python-version\n', 'setup'),
            ('        id: setup-python\n', '', 'id setup-python'),
            ('"$GATE_PYTHON" -I -B', '"$GATE_PYTHON" -B', 'command'),
            ('"$GATE_PYTHON" -I -B', 'python -I -B', 'command'),
            ('"$GITHUB_WORKSPACE/pipeline/scripts/identity_gate.py"', '"$RUNNER_TEMP/pr/pipeline/scripts/identity_gate.py"', 'command'),
            ('          "$GATE_PYTHON" -I -B "$GITHUB_WORKSPACE/pipeline/scripts/identity_gate.py"\n',
             '          "$GATE_PYTHON" -I -B "$GITHUB_WORKSPACE/pipeline/scripts/identity_gate.py"\n          python pr/run.py\n', 'command'),
            ('          GATE_PYTHON: ${{ steps.setup-python.outputs.python-path }}\n',
             '          GATE_PYTHON: ${{ steps.setup-python.outputs.python-path }}\n          EXTRA: ${{ github.event.pull_request.title }}\n', 'expression'),
            ('      - name: Set up Python 3.15\n', '      - name: Cache\n        uses: actions/cache@3d3c42e5aac5ba805825da76410c181273ba90b1\n        with:\n          path: x\n\n      - name: Set up Python 3.15\n', 'cache'),
            ('actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1', 'actions/checkout@v4', 'pinned'),
            ('actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0', 'actions/setup-python@6d4fd22', 'pinned'),
            ('  cancel-in-progress: true\n', '  cancel-in-progress: false\n', 'concurrency'),
            ('identity-gate-${{ github.event.pull_request.number }}', 'identity-gate', 'concurrency'),
            ('    name: Identity gate runner\n', '    name: identity-gate\n', 'named like'),
            ('      - name: Set up Python 3.15\n', '      - name: identity-gate\n        if: always()\n        run: echo hi\n\n      - name: Set up Python 3.15\n', 'condition'),
            ('    timeout-minutes: 10\n', '    timeout-minutes: 10\n    continue-on-error: true\n', 'condition'),
            ('          GATE_TOKEN: ${{ github.token }}\n', '          GATE_TOKEN: ${{ github.token }}\n          AWS_ROLE_ARN: x\n', 'credential'),
            ('          GATE_TOKEN: ${{ github.token }}\n', '          GATE_TOKEN: ${{ github.token }}\n          HEAD: ${{ github.event.pull_request.head.sha }}\n', 'head'),
            ('    runs-on: ubuntu-24.04\n', '    runs-on: self-hosted\n', 'runs-on'),
            ('    runs-on: ubuntu-24.04\n', '    runs-on: ubuntu-latest\n', 'runs-on'),
            ('    timeout-minutes: 10\n', '    timeout-minutes: 360\n', 'timeout'),
            ('    steps:\n', '    env:\n      PYTHONPATH: x\n    steps:\n', 'job env'),
            ('name: Factory - gate de identidade (base protegida)\n', 'name: Factory - gate de identidade (base protegida)\n\nenv:\n  BASH_ENV: x\n', 'workflow env'),
            ('    steps:\n', '    defaults:\n      run:\n        working-directory: x\n    steps:\n', 'working directory'),
            ('    steps:\n', '    container: x\n    steps:\n', 'container'),
            ('  run:\n    shell: bash\n', '  run:\n    shell: bash\n    working-directory: x\n', 'defaults'),
            ('actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1', 'actions/checkout@' + '0' * 40, 'another action sha'),
            ('actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0', 'actions/setup-python@' + '1' * 40, 'another action sha'),
            ('actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1', 'other/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1', 'another action'),
        )
        for old, new, label in cases:
            found = self.mutate(old, new)
            self.assertTrue(found, (label, old, new))

    def test_no_other_workflow_names_a_job_or_step_like_the_check_of_the_gate(self):
        for path in sorted((ROOT / '.github' / 'workflows').glob('*.yml')):
            if path.name == 'identity-gate.yml':
                continue
            for line in path.read_text(encoding='utf-8').splitlines():
                self.assertNotEqual(re.sub(r'^\s*(-\s+)?name:\s*', '', line).strip().strip('\'"'), gate.CHECK_NAME if 'name:' in line else None,
                                    f'{path.name}: {line}')

    def test_the_gate_is_the_only_pull_request_target_workflow_and_the_only_one_with_checks_write(self):
        for path in sorted((ROOT / '.github' / 'workflows').glob('*.yml')):
            text = path.read_text(encoding='utf-8')
            if path.name == 'identity-gate.yml':
                continue
            self.assertNotIn('pull_request_target', '\n'.join(code_lines(text)), path.name)
            self.assertNotRegex('\n'.join(code_lines(text)), r'checks:\s*write', path.name)


class TheScript(unittest.TestCase):
    TEXT = SCRIPT.read_text(encoding='utf-8')

    def test_no_shell_no_eval_no_exec_and_nothing_on_the_path(self):
        code = '\n'.join(code_lines(self.TEXT))
        for pattern in (r'shell\s*=\s*True', r'\beval\(', r'\bexec\(', r'os\.system', r'os\.popen', r'sys\.path', r'importlib', r'__import__',
                        r'pickle', r'import yaml', r'yaml\.', r'runpy', r'(?<!re\.)\bcompile\('):
            self.assertIsNone(re.search(pattern, code), pattern)

    def test_every_subprocess_takes_a_list_not_a_string(self):
        for match in re.finditer(r'subprocess\.run\(\s*([^,\s][^,]*)', self.TEXT):
            self.assertTrue(match.group(1).startswith(('command', "['git'", '[python', '[')), match.group(1))

    def test_the_token_is_not_put_in_the_environment_of_a_child_process_but_the_fetch(self):
        self.assertNotIn("'GATE_TOKEN'", self.TEXT.split('def main')[0])
        for match in re.finditer(r'env=\{[^}]*\}', self.TEXT):
            self.assertNotIn('token', match.group(0).lower())
        # the only place the token becomes configuration of a child is _git_env, for the process that fetches
        self.assertEqual(len(re.findall(r'x-access-token', self.TEXT)), 1)
        self.assertIn("'GIT_CONFIG_VALUE_0': header", self.TEXT)
        self.assertNotIn("'-c', f'http.extraheader", self.TEXT)

    def test_the_script_judges_neither_the_reviews_nor_the_checks_already_there(self):
        code = '\n'.join(code_lines(self.TEXT))
        for word in ('valid_approval', 'APPROVER', 'api.reviews', '.reviews(', 'check_runs', 'homonymous', 'author_association'):
            self.assertNotIn(word, code, word)

    def test_the_hosts_and_the_branch_are_constants_and_no_variable_of_the_job_names_them(self):
        self.assertEqual((gate.API_URL, gate.SERVER_URL, gate.DEFAULT_BRANCH),
                         ('https://api.github.com', 'https://github.com', 'develop'))
        code = '\n'.join(code_lines(self.TEXT)).split('import base64', 1)[-1]
        for name in ('GITHUB_API_URL', 'GATE_REMOTE', 'GITHUB_SERVER_URL', 'GITHUB_REF_NAME'):
            self.assertNotIn(name, code, name)
        self.assertEqual(sorted(set(re.findall(r"environ(?:\.get)?[\[(]'(\w+)'", code))),
                         ['GATE_PYTHON', 'GATE_TOKEN', 'GITHUB_EVENT_PATH', 'GITHUB_WORKSPACE', 'PATH'])  # PATH only to find git

    def test_the_check_is_written_on_the_head_sha_of_the_event_and_nowhere_else(self):
        # the verdict and the failure of an error: a pull request that is not open gets NO check (a check belongs to the SHA)
        self.assertEqual(len(re.findall(r'api\.create_check\(', self.TEXT)), 2)
        self.assertNotIn("'neutral'", self.TEXT)
        for match in re.finditer(r'api\.create_check\(([^,]+),', self.TEXT):
            self.assertEqual(match.group(1), "event['head_sha']")
        self.assertNotIn('base_sha', ''.join(re.findall(r'create_check\([^)]*\)', self.TEXT)))

    def test_the_check_name_is_the_one_of_the_settings(self):
        self.assertEqual(gate.CHECK_NAME, 'identity-gate')
        text = (ROOT / 'docs' / 'engineering' / 'gate-protegido-identidade-d60.md').read_text(encoding='utf-8')
        self.assertIn('**`identity-gate`**', text)


D19 = ROOT / 'pipeline' / 'mechanical-update' / 'D19.json'
# Read by a privileged workflow (or by a script it runs) and NOT protected, on purpose and declared in the design document
# (section 7): the contract of CL-09 that promote-dev only hashes into a record, and the package the scripts import.
DECLARED_UNPROTECTED = ('src/distroless_factory/', 'docs/engineering/contrato-composicao-cli-cl-09.md')
_PATH = re.compile(r'[A-Za-z0-9_.][A-Za-z0-9_./-]*')


def exact(root, relative):
    """The path exists with exactly this case (the test also runs on a case-insensitive file system)."""
    current = root
    for part in Path(relative).parts:
        if part not in {item.name for item in current.iterdir()}:
            return False
        current = current / part
    return True


PROJECT_FILES = ('setup.py', 'pyproject.toml', 'setup.cfg', 'MANIFEST.in')
# The ways a job builds or installs the checkout, or names its root. The project root (setup.py, the backend named in
# pyproject.toml, setup.cfg, MANIFEST.in) is counted when ANY of them shows, and also when the job checks the repository out
# at all: the spelling of a build or an install is not something a line scan can be complete about (round 6 of the reviews of
# 290: `pip install ./`, `$PWD`, `uv build`, `python setup.py`, `poetry build`, an argument on the next line, a variable),
# and counting too much costs nothing, because the four files are protected whatever reads them. Fail closed.
CHECKOUT_STEP = re.compile(r'\buses:\s*["\']?actions/checkout@')
BUILD_FAMILY = re.compile(
    r'-m\s+(?:build|pip|pipx|uv|poetry|pdm|hatch|flit)\b|\bpip[0-9.]*\s+(?:install|wheel|download)\b|\bsetup\.py\b|'
    r'\buv\s+(?:build|pip|sync|tool|run|lock|export)\b|\b(?:poetry|pdm|hatch|flit|pipx|tox|nox|pyproject-build|setuptools|twine)\b')
WORKSPACE_ROOT = re.compile(
    r'\$GITHUB_WORKSPACE\b|\$\{GITHUB_WORKSPACE\}|github\.workspace|\$PWD\b|\$\{PWD\}|\$\(\s*pwd\s*\)|`\s*pwd\s*`|'
    r'(?:^|\s)["\']?\.\.?/?(?:\[[\w,]*\])?["\']?(?=\s|$)|file://')


def document_forbidden():
    return json.loads(D19.read_text(encoding='utf-8'))['forbidden_prefixes']


def project_roots(text, root):
    """The project files of the checkout that a job may execute or read by building or installing it, in the root and in each
    ``working-directory`` the file sets. A command may span lines (a backslash, a folded ``run: >``), so the test is on the whole
    text of the job file, not on the line that holds the argument."""
    code = '\n'.join(code_lines(text))
    directories = [''] + [item.strip('\'"') for item in re.findall(r'working-directory:\s*(\S+)', code)
                          if re.fullmatch(r'[\w./-]+', item.strip('\'"'))]
    joined = re.sub(r'\\\s*\n\s*', ' ', code)
    runs = [line for line in joined.splitlines() if BUILD_FAMILY.search(line) or WORKSPACE_ROOT.search(line)]
    if not (CHECKOUT_STEP.search(code) or runs):
        return set()
    return {(Path(directory) / name).as_posix() for directory in directories for name in PROJECT_FILES
            if exact(root, (Path(directory) / name).as_posix())}


def referenced(text, root):
    """What a workflow names of the repository: every path-like word, as written, from the working directories it sets
    (relative paths) and as a module (``python -m hosted.x.y``). Directories are expanded to their files."""
    original = text
    text = '\n'.join(code_lines(text)).replace('${{ github.workspace }}/', '').replace('$GITHUB_WORKSPACE/', '')
    directories = [''] + [item.strip('\'"') for item in re.findall(r'working-directory:\s*(\S+)', text)
                          if re.fullmatch(r'[\w./-]+', item.strip('\'"'))]
    found = project_roots(original, root)
    for word in _PATH.findall(text):
        word = word.strip('.,:;')
        word = word[2:] if word.startswith('./') else word
        if '/' not in word and '.' in word and (root / word.split('.')[0]).is_dir():
            for size in range(word.count('.') + 1, 0, -1):
                module = '/'.join(word.split('.')[:size])
                if exact(root, module + '.py'):
                    found.add(module + '.py')
                    break
                if size > 1 and exact(root, module):
                    found.add(module)
                    break
        for directory in directories:
            relative = (Path(directory) / word).as_posix()
            if word and '..' not in relative and not relative.startswith('/') and '/' in relative and exact(root, relative):
                found.add(relative)
    files = set()
    for item in found:
        if (root / item).is_dir():
            files |= {path.relative_to(root).as_posix() for path in (root / item).rglob('*')
                      if path.is_file() and '__pycache__' not in path.parts}
        else:
            files.add(item)
    return files


def local_imports(root, relative):
    """The repository files a script imports (``import``, ``from``, relative) and the repository paths among its string
    constants (resolved from the repository, from ``pipeline`` and from its own folder: ``HERE.parent / 'release/x'``)."""
    try:
        tree = ast.parse((root / relative).read_text(encoding='utf-8'))
    except (SyntaxError, UnicodeDecodeError, OSError):
        return set()
    out, package = set(), Path(relative).parent
    for node in ast.walk(tree):
        names = []
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ''
            if node.level:
                anchor = package
                for _ in range(node.level - 1):
                    anchor = anchor.parent
                base = '.'.join(filter(None, [*anchor.parts, base]))
            names = [base] + [f'{base}.{alias.name}' for alias in node.names]
        for name in names:
            path = name.replace('.', '/')
            for candidate in (f'{path}.py', f'{path}/__init__.py', f'src/{path}.py', f'src/{path}/__init__.py',
                              f'{(package / path).as_posix()}.py'):
                if exact(root, candidate) and (root / candidate).is_file():
                    out.add(candidate)
        # dynamic loading (P3 of rounds 4 and 7: ten scripts use ``spec_from_file_location``): a sibling named by a plain
        # ``name.py`` constant (``Path(__file__).parent / 'x.py'``), and a dotted module given to ``import_module`` or ``__import__``
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and re.fullmatch(r'[\w.-]+\.py', node.value):
            for base in (package.as_posix(), ''):
                candidate = (Path(base) / node.value).as_posix()
                if exact(root, candidate) and (root / candidate).is_file():
                    out.add(candidate)
        if isinstance(node, ast.Call) and getattr(node.func, 'attr', getattr(node.func, 'id', None)) in (
                'import_module', '__import__', 'find_spec', 'run_module'):
            for argument in node.args[:1]:
                if isinstance(argument, ast.Constant) and isinstance(argument.value, str) and re.fullmatch(r'[\w.]+', argument.value):
                    path = argument.value.replace('.', '/')
                    for candidate in (f'{path}.py', f'{path}/__init__.py', f'src/{path}.py', f'src/{path}/__init__.py',
                                      f'{(package / path).as_posix()}.py'):
                        if exact(root, candidate) and (root / candidate).is_file():
                            out.add(candidate)
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and re.fullmatch(r'[\w./-]{3,120}', node.value) \
                and '/' in node.value.strip('/'):
            for base in ('', 'pipeline', package.as_posix()):
                candidate = (Path(base) / node.value.strip('/')).as_posix()
                if exact(root, candidate):
                    out |= {path.relative_to(root).as_posix() for path in ((root / candidate).rglob('*') if (root / candidate).is_dir()
                                                                         else [root / candidate])
                            if path.is_file() and '__pycache__' not in path.parts}
    return out


def closure(root, files):
    """``files`` and everything the Python ones import or name (a path constant), transitively."""
    seen, queue = set(files), [item for item in files if item.endswith('.py')]
    while queue:
        for item in local_imports(root, queue.pop()):
            if item not in seen:
                seen.add(item)
                # a TEST file reached only because a script names it (the gate lists its own protected test files) is not run by the
                # job: it is reached, but what IT imports is not followed. A test the workflow itself names is a seed, and is followed.
                if item.endswith('.py') and not Path(item).name.startswith('test_'):
                    queue.append(item)
    return seen


def privileged_files(root=ROOT):
    matrix = json.loads((root / 'pipeline' / 'identity' / 'matriz-identidades-autonomia.json').read_text(encoding='utf-8'))
    names = sorted(item['file'] for item in matrix['workflows'] if item['id_token'])
    files = set()
    for name in names:
        files |= referenced((root / '.github' / 'workflows' / name).read_text(encoding='utf-8'), root)
    return names, closure(root, files)


def unprotected(root=ROOT, protected=None):
    """What the privileged workflows of ``root`` run or read that is neither protected, the mechanical exception nor declared."""
    protected = protected or gate.is_protected
    names, files = privileged_files(root)
    return names, sorted(path for path in files if not (protected(path) or path in gate.MECHANICAL_PATHS
                                                       or path.startswith(DECLARED_UNPROTECTED)))


class TheCodeowners(unittest.TestCase):
    TEXT = CODEOWNERS.read_text(encoding='utf-8')

    def rows(self):
        rows = [line.split() for line in code_lines(self.TEXT)]
        # an owner is a TEAM (@organization/team), never an individual login; a row with NO owner is the mechanical exception
        self.assertTrue(all(len(row) == 1 or (len(row) == 2 and re.fullmatch(r'@[\w.-]+/[\w.-]+', row[1])) for row in rows), rows)
        self.assertEqual(len({row[1] for row in rows if len(row) == 2}), 1)
        return rows

    def patterns(self):
        return [row[0] for row in self.rows() if len(row) == 2]

    def test_the_codeowners_covers_exactly_the_protected_paths_of_the_gate(self):
        expected = {'/' + item.rstrip('/') + ('/' if item.endswith('/') else '') for item in gate.PROTECTED_FILES + gate.PROTECTED_PREFIXES}
        expected = {item + '*' if item.endswith('_') else item for item in expected}
        self.assertEqual(set(self.patterns()), expected)

    def test_the_rows_without_an_owner_are_exactly_the_mechanical_paths_and_come_last(self):
        rows = self.rows()
        ownerless = [row[0] for row in rows if len(row) == 1]
        self.assertEqual(ownerless, ['/' + item for item in gate.MECHANICAL_PATHS])
        self.assertTrue(all(len(row) == 1 for row in rows[len(rows) - len(ownerless):]))          # the last match wins

    def owned(self, path):
        """Whether the LAST matching row of the file gives it an owner (the rule of GitHub)."""
        owner = False
        for row in self.rows():
            rule = row[0].lstrip('/')
            if (rule.endswith('/') and path.startswith(rule)) or (rule.endswith('*') and path.startswith(rule[:-1])) or path == rule:
                owner = len(row) == 2
        return owner

    def test_every_protected_path_matches_some_pattern_and_nothing_else_does(self):
        for path in ('.github/workflows/ci.yml', '.github/actions/a/action.yml', '.github/CODEOWNERS', 'pipeline/identity/m.json',
                     'pipeline/recipe_generator/cli.py', 'pipeline/hom/runtime.py', 'pipeline/hom/foundation.sha256',
                     'pipeline/requirements/aws-sdk.txt', 'policies/p.json', 'pipeline/scripts/identity_policy_check.py',
                     'pipeline/scripts/identity_gate.py', 'pipeline/scripts/prefetch_candidate.py', 'pipeline/scripts/oci_artifact.py',
                     'pipeline/scripts/anything_new.py', 'pipeline/melange/keys/k.rsa.pub', 'pipeline/melange/image-base-nodejs-26.yaml',
                     'pipeline/melange/image-base-java-21.yaml', 'pipeline/frameworks/go1-26.yaml', 'pipeline/release/nodejs22/verify-release.sh',
                     'hosted/ecr_conformance/run_conformance.py', 'hosted/ecr_model_conformance/oidc_token.py', 'hosted/s3_conformance/x.py',
                     'tools/smoke/go1-26/main.go', 'tools/catalog_support/schema.py', 'tools/wolfi_monitor/observations.py',
                     'setup.py', 'pyproject.toml', 'pipeline/mechanical-update/D19.json', 'pipeline/route-origins.json',
                     'tests/contracts/test_node_release_no_rollback.py',
                     'tests/contracts/test_apko_pair_closed_model.py',
                     'pipeline/s3-records-foundation-dev.json',
                     'pipeline/cycle-baselines.json',
                     'pipeline/route-origins-evidence.json', 'tests/architecture/test_boundaries.py',
                     'build_tests/test_identity_gate.py', 'tests/contracts/test_identity_gate_workflow.py'):
            self.assertTrue(self.owned(path) and gate.is_protected(path), path)
        for path in ('docs/a.md', '.github/artifact-retention.json', 'build_tests/test_other.py', 'src/a.py',
                     'src/distroless_factory/lifecycle/model.py', 'tools/projects_sync/x.py', 'pipeline/hom-old/x.py',
                     'pipeline/recipe_generator_old/cli.py', 'catalog/units/a.json', 'setup.cfg2', 'README.md', 'pipeline/mechanical-updates/D19.json'):
            self.assertFalse(self.owned(path) or gate.is_protected(path), path)

    def test_generator_trust_inputs_and_their_apko_includes_have_owners(self):
        policy = json.loads((ROOT / 'pipeline/recipe_generator/origins.json').read_text(encoding='utf-8'))
        for unit in policy['families']['nodejs']['units'].values():
            keys = ROOT / unit['trust_anchors']['keys_dir']
            paths = [item.relative_to(ROOT).as_posix() for item in keys.iterdir() if item.is_file()]
            paths.append(unit['signature_verifier']['path'])
            paths.extend(unit['approved_evidence'].values())
            templates = unit['approved_templates']
            paths.extend(templates[name]['path'] for name in ('melange', 'apko_run', 'apko_dev'))
            path = 'pipeline/' + unit['apko_include']
            seen = set()
            while True:
                self.assertNotIn(path, seen, 'cyclic apko include')
                seen.add(path)
                paths.append(path)
                include, _ = cycle_facts.recipe((ROOT / path).read_bytes(), path)
                if include is None:
                    break
                path = 'pipeline/' + include
            for path in paths:
                with self.subTest(path=path):
                    self.assertEqual(Path(path).as_posix(), path)
                    self.assertNotIn('..', Path(path).parts)
                    self.assertTrue(self.owned(path) and gate.is_protected(path), path)

    def test_the_file_says_it_has_no_effect_by_itself(self):
        self.assertIn('NO EFFECT BY ITSELF', self.TEXT)
        self.assertIn('Require review from Code', self.TEXT)

    def test_what_the_privileged_workflows_run_or_read_from_the_repository_is_protected_or_declared(self):
        # Recomputed from the workflows with an OIDC token: the paths they name (relative ones too, with the working
        # directory), the folders they read, and the closure of the imports and path constants of the scripts. A file that
        # is none of protected, the D19 exception or declared (section 7) makes this test fail.
        names, files = privileged_files()
        self.assertGreaterEqual(len(names), 13)
        self.assertGreaterEqual(len(files), 150)          # not vacuous
        for must in ('pipeline/scripts/oci_artifact.py', 'pipeline/scripts/publish_ecr.py', 'pipeline/scripts/scan_counts.py',
                     'hosted/ecr_conformance/run_conformance.py', 'hosted/ecr_model_conformance/harness.py',
                     'hosted/ecr_model_conformance/oidc_token.py', 'tools/smoke/go1-26', 'pipeline/frameworks/go1-26.yaml',
                     'pipeline/melange/image-base-ca-certificates.yaml', 'pipeline/release/nodejs22/verify-release.sh',
                     'tools/catalog_support/schema.py', 'src/distroless_factory/cli.py', 'setup.py', 'pyproject.toml',
                     'pipeline/route-origins.json', 'pipeline/route-origins-evidence.json', 'tests/architecture/test_boundaries.py'):
            self.assertTrue(any(item == must or item.startswith(must.rstrip('/') + '/') for item in files), must)
        for path in sorted(files):
            self.assertTrue(gate.is_protected(path) or path in gate.MECHANICAL_PATHS or path.startswith(DECLARED_UNPROTECTED),
                            f'{path} is run or read by a privileged workflow and is neither protected nor declared')

    def test_the_declared_unprotected_list_is_exact_and_every_entry_is_really_reached(self):
        # section 7 of the design document: what the privileged workflows read and the gate does NOT protect. Widening the list
        # would hide an unprotected file; an entry nothing reaches any more is stale.
        self.assertEqual(DECLARED_UNPROTECTED, ('src/distroless_factory/', 'docs/engineering/contrato-composicao-cli-cl-09.md'))
        _names, files = privileged_files()
        for entry in DECLARED_UNPROTECTED:
            reached = [item for item in files if item.startswith(entry)]
            self.assertTrue(reached, entry)
            self.assertFalse(any(gate.is_protected(item) for item in reached), entry)

    def test_the_recompute_resolves_relative_paths_with_the_working_directory_and_follows_imports(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            for relative, body in (('pipeline/scripts/a.py', 'import b\nfrom c import d\nX = "release/x"\n'),
                                   ('pipeline/scripts/b.py', ''), ('c/__init__.py', ''), ('c/d.py', 'from . import e\n'), ('c/e.py', ''),
                                   ('pipeline/release/x/verify.sh', ''), ('hosted/m/run.py', ''), ('tools/smoke/t/main.go', ''),
                                   ('pipeline/data/v.json', '')):
                (root / relative).parent.mkdir(parents=True, exist_ok=True)
                (root / relative).write_text(body, encoding='utf-8')
            workflow = ('jobs:\n  j:\n    steps:\n      - working-directory: pipeline\n        run: python3 scripts/a.py\n'
                        '      - run: python3 -m hosted.m.run\n      - run: docker build tools/smoke/t\n'
                        '      - run: echo "# not code"\n')
            files = closure(root, referenced(workflow, root))
            self.assertEqual(files, {'pipeline/scripts/a.py', 'pipeline/scripts/b.py', 'c/d.py', 'c/__init__.py', 'c/e.py',
                                     'pipeline/release/x/verify.sh', 'hosted/m/run.py', 'tools/smoke/t/main.go'})
            self.assertEqual(referenced('      - run: echo hi\n', root), set())

    def test_the_recompute_counts_the_project_root_when_the_checkout_is_built_or_installed_in_any_spelling(self):
        # P2 of the review of 290, round 3, and P3-3 of rounds 4 and 7: the spelling of a build or an install is not something
        # a line scan is complete about, so the root is counted for every one that shows, and for a job that checks out.
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            for name in ('setup.py', 'pyproject.toml', 'setup.cfg', 'MANIFEST.in', 'pipeline/setup.py'):
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                (root / name).write_text('', encoding='utf-8')
            everything = {'setup.py', 'pyproject.toml', 'setup.cfg', 'MANIFEST.in'}
            spellings = (
                '"$base/buildenv/bin/python" -m build --wheel --no-isolation --outdir "$base/wheel" "$GITHUB_WORKSPACE" \\\n'
                '            || fail "the build failed"',
                'python -m build --wheel ${GITHUB_WORKSPACE}', 'python -m pip install --no-deps "$GITHUB_WORKSPACE"',
                'python -m pip install .', "python -m pip install '.[aws]'", 'pip install .', 'pip install ./', 'pip install ./.',
                'pip install --editable=.', 'pip install -e .', 'pip install "$GITHUB_WORKSPACE/"', 'pip install "$PWD"',
                'pip install "$(pwd)"', 'pip install `pwd`', 'pip install file://$GITHUB_WORKSPACE', 'pip wheel --no-deps $GITHUB_WORKSPACE',
                'pip download .', 'python3 -m build', 'python setup.py bdist_wheel', 'python setup.py install', 'python3 ./setup.py develop',
                'uv build', 'uv pip install .', 'uv sync', 'poetry build', 'poetry install', 'hatch build', 'flit build', 'pdm build',
                'pipx run build', 'pipx install .', 'tox', 'nox', 'pyproject-build', 'python -m uv build', 'python -m pip install $SOME_VARIABLE',
                'x="$GITHUB_WORKSPACE"; pip install "$x"', 'python -m build \\\n            .', 'pip install \\\n            ${{ github.workspace }}',
                # the workspace root named WITHOUT any build family (mutant W04: `$PWD` is one of the ways), and a family word split
                # from its subcommand by a continuation (mutant W07: the lines are joined before the family is looked up)
                './tool --root "$PWD"', './tool --root "$(pwd)"', './tool --root ${PWD}', './tool .', './tool ./',
                'python -m \\\n            build "$out_dir"', 'pip \\\n            install "$wheel_dir"')
            for command in spellings:
                self.assertEqual(project_roots(f'      - run: |\n          {command}\n', root), everything, command)
            # the folded form of a step, and a continuation BEFORE the argument (mutant X05: the lines are not joined)
            self.assertEqual(project_roots('      - run: >\n          pip install\n          .\n', root), everything)
            self.assertEqual(project_roots('      - run: pip install \\\n            .\n', root), everything)
            # a job that checks the repository out has the root on disk, whatever the spelling of what it runs
            self.assertEqual(project_roots('    steps:\n      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n'
                                           '      - run: ./tool --go\n', root), everything)
            self.assertEqual(project_roots("    steps:\n      - uses: 'actions/checkout@abc'\n", root), everything)
            # nothing that touches the checkout: no build, no install, no workspace, no checkout, a comment
            for text in ('      - run: echo hi\n', '      - run: curl -fsS https://example.invalid/x -o "$RUNNER_TEMP/x"\n',
                         '      - run: echo\n      # python -m build "$GITHUB_WORKSPACE" and uses: actions/checkout@x\n', ''):
                self.assertEqual(project_roots(text, root), set(), text)
            # the working directory of the step makes `.` that directory too
            found = project_roots('      - working-directory: pipeline\n        run: pip install .\n', root)
            self.assertEqual(found, everything | {'pipeline/setup.py'})
            self.assertEqual(referenced('      - run: python -m build "$GITHUB_WORKSPACE"\n', root), everything)
            self.assertEqual(referenced('      - run: uv build\n', root), everything)

    def test_the_policy_of_the_mechanical_update_is_protected_and_has_an_owner(self):
        # P3-1 of both reviews of 290 (decision of the coordination): D19.json defines what is merged without a human, so a PR
        # that widens it needs a code owner. The two recipes it names are another path, and stay outside.
        for path in ('pipeline/mechanical-update/D19.json', 'pipeline/mechanical-update/anything.json'):
            self.assertTrue(gate.is_protected(path) and self.owned(path), path)
        self.assertIn('pipeline/mechanical-update/', document_forbidden())
        for path in gate.MECHANICAL_PATHS:
            self.assertFalse(gate.is_protected(path) or self.owned(path), path)

    def test_the_recompute_follows_dynamic_loading_and_does_not_follow_a_test_file_only_named_by_a_script(self):
        # P3 of rounds 4 and 7: ten scripts load a sibling with ``spec_from_file_location`` or ``import_module``
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            files = {
                'pipeline/scripts/a.py': ('import importlib.util\nfrom pathlib import Path\n'
                                          'spec = importlib.util.spec_from_file_location("b", Path(__file__).parent / "b.py")\n'
                                          'import importlib\nm = importlib.import_module("pkg.mod")\nn = __import__("pkg.other")\n'
                                          'LIST = ("build_tests/test_named.py",)\n'),
                'pipeline/scripts/b.py': '', 'pkg/__init__.py': '', 'pkg/mod.py': '', 'pkg/other.py': '',
                'build_tests/test_named.py': 'import helper_of_the_test\n', 'build_tests/helper_of_the_test.py': '',
                'build_tests/test_run.py': 'import helper_run\n', 'build_tests/helper_run.py': ''}
            for relative, body in files.items():
                (root / relative).parent.mkdir(parents=True, exist_ok=True)
                (root / relative).write_text(body, encoding='utf-8')
            found = closure(root, {'pipeline/scripts/a.py'})
            self.assertEqual(found, {'pipeline/scripts/a.py', 'pipeline/scripts/b.py', 'pkg/mod.py', 'pkg/other.py',
                                     'build_tests/test_named.py'})        # the test is reached, the helper IT imports is not
            # a test the workflow itself names is a seed, and what it imports is followed
            self.assertIn('build_tests/helper_run.py', closure(root, {'build_tests/test_run.py'}))

    def test_when_a_hom_workflow_gets_an_id_token_the_recompute_reaches_the_folder_and_the_contract_fails_until_it_is_protected(self):
        # P3 of the reviews of 290: pipeline/hom/ is protected when the HOM workflows are privileged, and a test shows it. CODEOWNERS
        # is a static file, so the guarantee is that CI fails until the folder is in the gate AND in CODEOWNERS (the equality test).
        def tree(root, id_token):
            matrix = {'workflows': [{'file': 'promote-hom.yml', 'function': 'promote_hom', 'triggers': ['workflow_dispatch'],
                                     'id_token': id_token, 'assumes_role': id_token}]}
            for relative, body in (
                    ('pipeline/identity/matriz-identidades-autonomia.json', json.dumps(matrix)),
                    ('.github/workflows/promote-hom.yml', 'jobs:\n  j:\n    steps:\n      - run: python3 pipeline/hom/hom_approval.py\n'),
                    ('pipeline/hom/hom_approval.py', 'import runtime\n'), ('pipeline/hom/runtime.py', ''), ('pipeline/hom/identity.py', '')):
                (root / relative).parent.mkdir(parents=True, exist_ok=True)
                (root / relative).write_text(body, encoding='utf-8')
        not_hom = lambda path: gate.is_protected(path) and not path.startswith('pipeline/hom/')
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            tree(root, id_token=False)
            self.assertEqual(unprotected(root, not_hom), ([], []))                     # not privileged yet: nothing to protect
            tree(root, id_token=True)
            names, found = unprotected(root, not_hom)
            self.assertEqual(names, ['promote-hom.yml'])
            self.assertEqual(found, ['pipeline/hom/hom_approval.py', 'pipeline/hom/runtime.py'])    # reached, by the call and by the import
            self.assertEqual(unprotected(root)[1], [])

    def test_the_project_files_and_the_baseline_fixtures_with_the_test_that_reads_them_are_protected(self):
        # P3 of the reviews of 289, 290 and 299: setup.cfg and MANIFEST.in (counted by the recompute when they exist), the real
        # fixtures that prove the entries of cycle-baselines.json and every test that reads them
        for name in PROJECT_FILES:
            self.assertTrue(gate.is_protected(name) and self.owned(name), name)
        fixtures = ROOT / 'build_tests' / 'baseline_real'
        self.assertTrue(list(fixtures.glob('*')))
        for path in fixtures.rglob('*'):
            if path.is_file():
                self.assertTrue(gate.is_protected(path.relative_to(ROOT).as_posix()) and self.owned(path.relative_to(ROOT).as_posix()), path)
        readers = [path for folder in (ROOT / 'build_tests', ROOT / 'tests') for path in folder.rglob('test_*.py')
                   if 'baseline_real' in path.read_text(encoding='utf-8')]
        self.assertTrue(readers)
        for path in readers:
            relative = path.relative_to(ROOT).as_posix()
            self.assertTrue(gate.is_protected(relative) and self.owned(relative), relative)

    def test_the_mechanical_paths_are_exactly_the_expansion_of_the_d19_paths_and_are_not_protected(self):
        # D60 5: the files the mechanical update rewrites (pipeline/mechanical-update/D19.json, ``paths`` per unit) are
        # covered by the mechanical contract of #218, not by a code owner. If D19 gets another path, this fails: the new
        # path must be looked at (is it executed with the role?) before it is added to MECHANICAL_PATHS.
        document = json.loads(D19.read_text(encoding='utf-8'))
        expanded = set()
        for pattern, entry in document['paths'].items():
            self.assertEqual(set(re.findall(r'\{(\w+)\}', pattern)), {'major'}, pattern)
            expanded |= {pattern.replace('{major}', major) for major in entry['units'].values()}
        self.assertEqual(sorted(expanded), sorted(gate.MECHANICAL_PATHS))
        for path in expanded:
            self.assertTrue((ROOT / path).is_file(), path)
            self.assertFalse(gate.is_protected(path), path)
            self.assertFalse(self.owned(path), path)
            self.assertEqual(Path(path).suffix, '.yaml')        # a recipe (data), not a script
            self.assertFalse(any(path.startswith(prefix) for prefix in document['forbidden_prefixes']), path)

    def test_the_real_d19_is_inside_the_ceiling_and_a_widened_one_voids_the_exception(self):
        # P2 of the review of 290, round 5: the ceiling of the exception is in the gate, not in the document it is derived from
        document = json.loads(D19.read_text(encoding='utf-8'))
        self.assertIsNone(gate.MECHANICAL_NOTE)
        self.assertTrue(gate.MECHANICAL_PATHS)
        for path in gate.MECHANICAL_PATHS:
            self.assertTrue(gate.MECHANICAL_CEILING.fullmatch(path), path)
        for target in ('setup.py', 'pyproject.toml', 'pipeline/scripts/identity_gate.py', 'pipeline/identity/matriz-identidades-autonomia.json',
                       'policies/p.json', 'hosted/s3_conformance/x.py', 'pipeline/melange/keys/k.pub', 'pipeline/mechanical-update/D19.json',
                       '.github/workflows/ci.yml'):
            widened = json.loads(json.dumps(document))
            widened['paths'][target] = {'units': {'u': '1'}}
            self.assertEqual(gate.mechanical_exception(widened)[0], (), target)

    def test_every_other_file_of_the_directories_the_privileged_workflows_read_is_protected(self):
        names, files = privileged_files()
        read_folders = {'/'.join(item.split('/')[:2]) for item in files if item.startswith(('pipeline/melange/', 'pipeline/frameworks/'))}
        self.assertEqual(read_folders, {'pipeline/melange', 'pipeline/frameworks'})
        for folder in sorted(read_folders):
            for path in (ROOT / folder).rglob('*'):
                relative = path.relative_to(ROOT).as_posix()
                if path.is_file() and relative not in gate.MECHANICAL_PATHS:
                    self.assertTrue(gate.is_protected(relative) and self.owned(relative), relative)

    def test_the_real_matrix_pins_the_real_gate_workflow_byte_for_byte(self):
        matrix = json.loads((ROOT / 'pipeline' / 'identity' / 'matriz-identidades-autonomia.json').read_text(encoding='utf-8'))
        pinned = matrix['rules']['pull_request_target_allowed']
        self.assertEqual(list(pinned), ['identity-gate.yml'])
        # First PR of the rotation. The protected workflow must still have the old
        # content. The only additional digest admits removing its per-PR cancellation.
        current = WORKFLOW.read_bytes()
        cancel_group = (b'concurrency:\n'
                        b'  group: identity-gate-${{ github.event.pull_request.number }}\n'
                        b'  cancel-in-progress: true\n\n')
        self.assertEqual(current.count(cancel_group), 1)
        self.assertEqual(hashlib.sha256(current).hexdigest(),
                         '92937ff6073ae1c296e01b02587de9466a49e25c4239fd7f0ea54566ea078aca')
        successor = current.replace(cancel_group, b'')
        self.assertEqual(pinned['identity-gate.yml'],
                         sorted(hashlib.sha256(data).hexdigest() for data in (current, successor)))

    def test_every_real_protected_file_on_disk_is_covered(self):
        for folder in (item.rstrip('/') for item in gate.PROTECTED_PREFIXES if (ROOT / item).is_dir()):
            for path in (ROOT / folder).rglob('*'):
                relative = path.relative_to(ROOT).as_posix()
                if path.is_file() and '__pycache__' not in path.parts and relative not in gate.MECHANICAL_PATHS:
                    self.assertTrue(gate.is_protected(relative) and self.owned(relative), path)
        for path in list((ROOT / 'build_tests').glob('test_identity_*.py')) + list((ROOT / 'tests' / 'contracts').glob('test_identity_*.py')):
            self.assertTrue(gate.is_protected(path.relative_to(ROOT).as_posix()), path)


if __name__ == '__main__':
    unittest.main()
