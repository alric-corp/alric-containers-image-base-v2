"""Static contract of the dependencies and the OIDC token in every workflow (KI-21, J2 debt).

P2-02 (Owner D3, #36 6729725289): every ``pip install`` in a job with ``id-token: write`` is
either ``--no-index`` (nothing from a package index) or ``--require-hashes --only-binary :all:
--no-deps -r <versioned file>``, the versioned files being ``pipeline/requirements/*.txt`` with
every distribution pinned by an exact version and a sha256. The direct pins of the SDK file are
the ``aws`` extra of ``pyproject.toml``.

P3-02: every step that writes an OIDC token to disk sets, before the write, a trap on EXIT that
removes that same file, so the token leaves the disk on any exit of the step's shell, not only
after the CLI. A SIGKILL (the last stage of a cancellation) cannot run a trap: not covered.

Every workflow file is enumerated, never a fixed list. A file the YAML-subset reader cannot read
is accepted only if its text never mentions ``id-token`` nor ``write-all`` (fail closed). The
workflows never run here: no network, no AWS. Standard library only.
"""
import re
import shlex
import tomllib
import unittest
from pathlib import Path

from tests.contracts.test_promote_dev_workflow import load

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / '.github' / 'workflows'
REQUIREMENTS = ROOT / 'pipeline' / 'requirements'
SDK_FILE = 'pipeline/requirements/aws-sdk.txt'
BUILD_FILE = 'pipeline/requirements/build-tooling.txt'

_PIP = re.compile(r'pip(3(\.[0-9]+)?)?')
_INSTALLERS = {'install', 'download', 'wheel'}
_READ_ONLY = {'check', 'list', 'show', 'freeze', 'hash', 'debug', 'inspect', 'help', 'cache', 'config'}
_ENTER = re.compile(r'\s*cd\s+"?(?:\$GITHUB_WORKSPACE|\$\{GITHUB_WORKSPACE\})"?\s*(?:\|\|.*)?')
_OTHER_INSTALLERS = {'uv', 'pipx', 'easy_install', 'poetry', 'pdm', 'conda', 'pip-sync'}
_VALUE_OPTIONS = {'-r', '--requirement', '-c', '--constraint', '-i', '--index-url', '--extra-index-url',
                  '-f', '--find-links', '--only-binary', '--no-binary', '--trusted-host', '-t', '--target',
                  '--prefix', '--root', '--src', '-e', '--editable', '--platform', '--python-version',
                  '--implementation', '--abi', '--progress-bar', '--report', '-d', '--dest', '-w',
                  '--wheel-dir', '--log', '--cache-dir', '-C', '--config-settings', '--global-option',
                  '--build-option'}
_FORBIDDEN = {'-i', '--index-url', '--extra-index-url', '-f', '--find-links', '--trusted-host', '-e',
              '--editable', '-c', '--constraint'}
_VERSIONED = re.compile(r'(?:\$GITHUB_WORKSPACE/|\$\{GITHUB_WORKSPACE\}/)?(pipeline/requirements/[A-Za-z0-9._-]+\.txt)')
_LINE = re.compile(r'([A-Za-z0-9][A-Za-z0-9._-]*)==([0-9A-Za-z.!+_-]+)((?: --hash=sha256:[0-9a-f]{64})+)')
_FETCH = re.compile(r'\s*python3?\s+(?:-[A-Za-z]+\s+)*("?[^"\s]*oidc_token\.py"?)\s+("?[^"\s]+"?)\s*')
_TRAP = re.compile(r"\s*trap 'rm -f -- (\"[^\"]+\")' EXIT\s*")
_RUNNER_VARIABLES = {'RUNNER_TEMP', 'GITHUB_WORKSPACE'}


def _name(text):
    return re.sub(r'[-_.]+', '-', text).lower()  # PEP 503 normalization


def _code_lines(script):
    """The shell lines of a run: block, without heredoc bodies and without comment lines."""
    lines, terminator = [], None
    for line in script.split('\n'):
        if terminator is not None:
            if line.strip() == terminator:
                terminator = None
            continue
        opener = re.search(r"<<-?\s*'?\"?([A-Za-z_][A-Za-z0-9_]*)'?\"?", line)
        if opener and '<<<' not in line:
            terminator = opener.group(1)
        if line.strip().startswith('#'):
            continue
        lines.append(line)
    return lines


def _logical_lines(script):
    """Code lines with backslash continuations joined."""
    result, pending = [], ''
    for line in _code_lines(script):
        if line.rstrip().endswith('\\'):
            pending += line.rstrip()[:-1] + ' '
            continue
        result.append(pending + line)
        pending = ''
    if pending:
        result.append(pending)
    return result


def _commands(line):
    lexer = shlex.shlex(line, posix=True, punctuation_chars=';&|()')
    lexer.whitespace_split = True
    command = []
    for token in lexer:
        if token and set(token) <= set(';&|()'):
            if command:
                yield command
            command = []
        else:
            command.append(token)
    if command:
        yield command


def _parse_options(arguments):
    options, positionals, at = [], [], 0
    while at < len(arguments):
        token = arguments[at]
        if token.startswith('--') and '=' in token:
            name, value = token.split('=', 1)
            options.append((name, value))
        elif token in _VALUE_OPTIONS:
            options.append((token, arguments[at + 1] if at + 1 < len(arguments) else None))
            at += 1
        elif token.startswith('-'):
            options.append((token, None))
        else:
            positionals.append(token)
        at += 1
    return options, positionals


def requirement_violations(relative):
    """Each line of a versioned requirements file: name==version and one or more sha256."""
    path = ROOT / relative
    if not path.is_file():
        return [f'{relative}: not a file in the repository']
    problems, seen = [], set()
    for number, line in enumerate(path.read_text(encoding='utf-8').split('\n'), 1):
        if not line.strip() or line.startswith('#'):
            continue
        match = _LINE.fullmatch(line)
        if match is None:
            problems.append(f'{relative}:{number}: not "name==version --hash=sha256:<64 hex>"')
            continue
        if _name(match.group(1)) in seen:
            problems.append(f'{relative}:{number}: {match.group(1)} appears twice')
        seen.add(_name(match.group(1)))
    if not seen:
        problems.append(f'{relative}: no requirement')
    return problems


def pins(relative):
    pinned = {}
    for line in (ROOT / relative).read_text(encoding='utf-8').split('\n'):
        match = _LINE.fullmatch(line)
        if match:
            pinned[_name(match.group(1))] = match.group(2)
    return pinned


def install_violations(script, where):
    """P2-02 for the run: block of one step of a job with id-token: write."""
    problems = []
    entered_workspace = False
    for line in _logical_lines(script):
        if _ENTER.fullmatch(line):
            entered_workspace = True
            continue
        if not re.search(r'\bpip|\b(uv|pipx|easy_install|poetry|pdm|conda)\b|-m\s+build\b', line):
            continue
        try:
            commands = list(_commands(line))
        except ValueError:
            problems.append(f'{where}: a line that installs cannot be read: {line.strip()!r}')
            continue
        for command in commands:
            names = [token.rsplit('/', 1)[-1] for token in command]
            if _OTHER_INSTALLERS & set(names):
                problems.append(f'{where}: an installer other than pip: {" ".join(command)}')
            for at, token in enumerate(command[:-1]):
                if token == '-m' and command[at + 1] == 'build' and not {'--no-isolation', '-n'} & set(command):
                    problems.append(f'{where}: python -m build without --no-isolation fetches its backend')
            at = next((i for i, name in enumerate(names) if _PIP.fullmatch(name)), None)
            if at is None:
                continue
            rest = command[at + 1:]
            subcommand = next((token for token in rest if not token.startswith('-')), None)
            if subcommand is None or subcommand in _READ_ONLY:
                continue
            if subcommand not in _INSTALLERS:
                problems.append(f'{where}: a pip command this contract does not know: {" ".join(command)}')
                continue
            options, positionals = _parse_options(rest[rest.index(subcommand) + 1:])
            names_given = {name for name, _ in options}
            text = ' '.join(command)
            for name in sorted(names_given & _FORBIDDEN):
                problems.append(f'{where}: {name} is not allowed in a job with id-token: write: {text}')
            if '--no-index' in names_given:
                continue
            if '--require-hashes' not in names_given:
                problems.append(f'{where}: pip {subcommand} from an index without --require-hashes: {text}')
            if ('--only-binary', ':all:') not in options:
                problems.append(f'{where}: pip {subcommand} from an index without --only-binary :all:: {text}')
            if '--no-deps' not in names_given:
                problems.append(f'{where}: pip {subcommand} from an index without --no-deps: {text}')
            if positionals:
                problems.append(f'{where}: requirements outside the versioned file: {positionals}')
            files = [value for name, value in options if name in ('-r', '--requirement')]
            if not files:
                problems.append(f'{where}: pip {subcommand} from an index without -r <versioned file>: {text}')
            for value in files:
                match = _VERSIONED.fullmatch(value or '')
                if match is None:
                    problems.append(f'{where}: -r {value} is not a versioned pipeline/requirements file')
                    continue
                if not value.startswith(('$GITHUB_WORKSPACE/', '${GITHUB_WORKSPACE}/')) and not entered_workspace:
                    problems.append(f'{where}: -r {value} is relative, but the step never enters the checkout')
                problems.extend(f'{where}: {problem}' for problem in requirement_violations(match.group(1)))
    return problems


def token_violations(script, where):
    """P3-02 for the run: block of one step: a trap on EXIT removes the token before it is written."""
    lines = _code_lines(script)
    problems = []
    if any('ACTIONS_ID_TOKEN_REQUEST' in line for line in lines):
        problems.append(f'{where}: the token is requested inline, outside oidc_token.py')
    fetches = [(at, _FETCH.fullmatch(line).group(2)) for at, line in enumerate(lines) if _FETCH.fullmatch(line)]
    if not fetches:
        return problems
    traps = [at for at, line in enumerate(lines) if re.match(r'\s*trap\b', line)]
    if len(traps) != 1:
        return problems + [f'{where}: expected exactly one trap command, found {len(traps)}']
    trap = _TRAP.fullmatch(lines[traps[0]])
    if trap is None:
        return problems + [f'{where}: the trap is not "trap \'rm -f -- <token file>\' EXIT"']
    for at, path in fetches:
        if path != trap.group(1):
            problems.append(f'{where}: the trap removes {trap.group(1)}, the token is written to {path}')
        if traps[0] > at:
            problems.append(f'{where}: the trap is set after the token is written')
    for variable in re.findall(r'\$\{?([A-Za-z_][A-Za-z0-9_]*)', trap.group(1)):
        if variable in _RUNNER_VARIABLES:
            continue
        if not any(re.match(rf'\s*{variable}=', line) for line in lines[:traps[0]]):
            problems.append(f'{where}: ${variable} is not assigned before the trap')
    return problems


def _id_token_write(permissions):
    return permissions == 'write-all' or (isinstance(permissions, dict) and permissions.get('id-token') == 'write')


def workflow_violations(name, text, check_installs=True, check_tokens=True):
    try:
        document = load(text)
    except ValueError as error:
        if 'id-token' in text or 'write-all' in text:
            return [f'{name}: unreadable by the subset reader ({error}) and mentions id-token or write-all']
        return []
    problems = []
    for job_name, job in document['jobs'].items():
        permissions = job['permissions'] if 'permissions' in job else document.get('permissions', 'write-all')
        token_job = _id_token_write(permissions)
        if token_job and 'steps' not in job:
            problems.append(f'{name}/{job_name}: an id-token job without steps cannot be checked')
            continue
        for step in job.get('steps', []):
            script = step.get('run')
            if not isinstance(script, str):
                continue
            where = f'{name}/{job_name}/{step.get("name")}'
            if token_job and check_installs:
                problems.extend(install_violations(script, where))
            if check_tokens:
                problems.extend(token_violations(script, where))
    return problems


def _all_workflows():
    files = sorted(WORKFLOWS.glob('*.yml')) + sorted(WORKFLOWS.glob('*.yaml'))
    return [(path.name, path.read_text(encoding='utf-8')) for path in files]


class DependencyContractTests(unittest.TestCase):
    """P2-02 on the workflows of this commit."""

    def test_every_workflow_is_enumerated(self):
        names = [name for name, _ in _all_workflows()]
        self.assertIn('promote-dev.yml', names)
        self.assertGreaterEqual(len(names), 9)

    def test_every_pip_install_in_an_id_token_job_is_no_index_or_hash_locked(self):
        for name, text in _all_workflows():
            with self.subTest(workflow=name):
                self.assertEqual(workflow_violations(name, text, check_tokens=False), [])

    def test_the_hash_locked_installs_are_present_where_expected(self):
        # The contract above passes vacuously on a workflow with no install at all, so the jobs
        # that build the CLI or need the SDK are named here (lesson 3: the example is not the limit).
        expected = {'promote-dev.yml': {BUILD_FILE, SDK_FILE},
                    'release-register-dev.yml': {BUILD_FILE, SDK_FILE},
                    # #123: the build job and sign-dev install the pinned CLI to read the catalog.
                    'build-scan-publish-dev.yml': {BUILD_FILE, SDK_FILE}, 'sign-dev.yml': {BUILD_FILE},
                    'ki08-s3-conformance.yml': {BUILD_FILE, SDK_FILE},
                    'ki10-ecr-conformance.yml': {BUILD_FILE, SDK_FILE},
                    'ki11-ecr-model-conformance.yml': {BUILD_FILE, SDK_FILE}}
        texts = dict(_all_workflows())
        for name, files in expected.items():
            for relative in files:
                with self.subTest(workflow=name, file=relative):
                    self.assertIn(relative, texts[name])

    def test_every_versioned_requirements_file_is_well_formed_and_used(self):
        files = sorted(path.relative_to(ROOT).as_posix() for path in REQUIREMENTS.glob('*'))
        self.assertEqual(files, sorted([SDK_FILE, BUILD_FILE]))
        everything = '\n'.join(text for _, text in _all_workflows())
        for relative in files:
            with self.subTest(file=relative):
                self.assertEqual(requirement_violations(relative), [])
                self.assertIn(relative, everything)


class PinTests(unittest.TestCase):
    """The direct pins of the versioned files against pyproject.toml."""

    @classmethod
    def setUpClass(cls):
        with open(ROOT / 'pyproject.toml', 'rb') as handle:
            cls.project = tomllib.load(handle)

    def test_the_sdk_file_pins_exactly_the_aws_extra(self):
        sdk = pins(SDK_FILE)
        extra = self.project['project']['optional-dependencies']['aws']
        self.assertTrue(extra)
        for requirement in extra:
            name, _, version = requirement.partition('==')
            with self.subTest(requirement=requirement):
                self.assertTrue(version, 'the aws extra must pin an exact version')
                self.assertEqual(sdk.get(_name(name)), version)

    def test_the_sdk_file_carries_the_closure_of_botocore_and_boto3(self):
        # The transitive deps of boto3 1.43.114 and botocore 1.43.114 on CPython >= 3.10 (their
        # Requires-Dist, read from the wheels in the evidence package): pip check enforces it in CI.
        self.assertEqual(set(pins(SDK_FILE)), {'boto3', 'botocore', 'jmespath', 'python-dateutil', 's3transfer',
                                               'six', 'urllib3'})

    def test_the_build_file_satisfies_the_build_system(self):
        build = pins(BUILD_FILE)
        self.assertIn('build', build)  # the steps run python -m build
        requires = self.project['build-system']['requires']
        for requirement in requires:
            match = re.fullmatch(r'([A-Za-z0-9._-]+)>=([0-9.]+)', requirement)
            self.assertIsNotNone(match, requirement)
            pinned = build.get(_name(match.group(1)))
            self.assertIsNotNone(pinned, requirement)
            as_tuple = lambda text: tuple(int(part) for part in text.split('.'))  # noqa: E731
            self.assertGreaterEqual(as_tuple(pinned), as_tuple(match.group(2)), requirement)
        self.assertEqual(set(build), {'build', 'packaging', 'pyproject-hooks', 'setuptools', 'wheel'})

    def test_the_build_file_pins_build_1_6_1_by_the_sha256_of_its_wheel(self):
        # #93 (Owner, round 87 point 4): `python -m build` of build 1.3.0 fails on Python 3.15 (argparse
        # passes color= to its HelpFormatter); 1.6.1 declares Python 3.15 on PyPI, and the sha256 is the
        # one of its only wheel, build-1.6.1-py3-none-any.whl.
        found = [line for line in (ROOT / BUILD_FILE).read_text(encoding='utf-8').split('\n')
                 if _LINE.fullmatch(line) and _name(_LINE.fullmatch(line).group(1)) == 'build']
        self.assertEqual(found, ['build==1.6.1 --hash=sha256:'
                                 'ecd351a4be9d35a9eaaba244a7687143c9c7d4aea6ac964e7e7ddab20cbcf4e7'])


class TokenContractTests(unittest.TestCase):
    """P3-02 on the workflows of this commit."""

    def test_every_token_write_is_preceded_by_its_trap(self):
        for name, text in _all_workflows():
            with self.subTest(workflow=name):
                self.assertEqual(workflow_violations(name, text, check_installs=False), [])

    def test_the_steps_that_write_a_token_are_found(self):
        # Not vacuous: the count of steps that write a token, per workflow, at this commit.
        # inspect-dev.yml (#124): one token per read (directed, discovery, independent reads).
        # health-collect-dev.yml (#158): one fresh token per reading (plan, inspect, catalog).
        # consumer-smoke-dev.yml (#210): one token, for the resolution and the registry password; and one more in the
        # job of mode verify (#55), for its restricted session and the registry password.
        # approve-policy-dev.yml (#219): one token per invocation of approve-by-policy (ready, approve); the
        # token of the pre-fetch is written by the step shared with promote-dev, counted there.
        # approve-dev.yml (one token) was retired by #219, slice 1b-2: a name of the map must be a file.
        # #237: the S3 records preflight writes one more token in each of promote-dev, release-register-dev
        # and approve-policy-dev (its own profile, before any other AWS call of the job).
        expected = {'promote-dev.yml': 6, 'release-register-dev.yml': 3, 'inspect-dev.yml': 3,
                    'approve-policy-dev.yml': 3,
                    'health-collect-dev.yml': 3, 'independent-read-dev.yml': 1, 'cycle-observe-dev.yml': 1,
                    'consumer-smoke-dev.yml': 2, 'aws-readonly-proof.yml': 1, 'verifier-conformance-dev.yml': 3,
                    'ki08-s3-conformance.yml': 1, 'ki10-ecr-conformance.yml': 1, 'ki11-ecr-model-conformance.yml': 1}
        self.assertLessEqual(set(expected), {name for name, _ in _all_workflows()})
        for name, text in _all_workflows():
            try:
                document = load(text)
            except ValueError:  # unreadable: accepted above only without id-token, so no token step
                document = {'jobs': {}}
            count = sum(1 for job in document['jobs'].values() for step in job.get('steps', [])
                        if any(_FETCH.fullmatch(line) for line in _code_lines(step.get('run') or '')))
            with self.subTest(workflow=name):
                self.assertEqual(count, expected.get(name, 0))


class RuleTests(unittest.TestCase):
    """Each rule rejects its counterexample (synthetic run: blocks, not workflow files)."""

    HASHED = ('"$base/venv/bin/python" -m pip install --no-input --require-hashes --only-binary :all: --no-deps '
              '-r "$GITHUB_WORKSPACE/pipeline/requirements/aws-sdk.txt"\n')

    def _install(self, script):
        return install_violations(script, 'x')

    def test_the_accepted_forms(self):
        self.assertEqual(self._install(self.HASHED), [])
        self.assertEqual(self._install('"$base/venv/bin/python" -m pip install --no-index --no-deps "$wheel"\n'), [])
        self.assertEqual(self._install('cd "$GITHUB_WORKSPACE"\npython -m pip install --require-hashes '
                                       '--only-binary=:all: --no-deps -r pipeline/requirements/aws-sdk.txt\n'), [])
        self.assertEqual(self._install('python -m pip check\npython -m pip --version\n'), [])
        self.assertNotEqual(self._install('python -m pip --log x install boto3\n'), [])  # unknown: refused

    def test_each_missing_flag_is_refused(self):
        for flag in ('--require-hashes ', '--only-binary :all: ', '--no-deps '):
            with self.subTest(flag=flag):
                self.assertNotEqual(self._install(self.HASHED.replace(flag, '')), [])

    def test_a_pin_on_the_command_line_is_refused(self):
        self.assertNotEqual(self._install("pip install 'boto3==1.43.114'\n"), [])
        self.assertNotEqual(self._install(self.HASHED.rstrip('\n') + " 'boto3==1.43.114'\n"), [])
        self.assertNotEqual(self._install("python -m pip install '.[aws]'\n"), [])

    def test_an_unversioned_or_missing_file_is_refused(self):
        self.assertNotEqual(self._install(self.HASHED.replace('$GITHUB_WORKSPACE/pipeline/requirements',
                                                              '$RUNNER_TEMP')), [])
        self.assertNotEqual(self._install(self.HASHED.replace('aws-sdk.txt', 'missing.txt')), [])
        self.assertNotEqual(self._install('python -m pip install --require-hashes --only-binary :all: --no-deps '
                                          '-r pipeline/requirements/aws-sdk.txt\n'), [])  # never cd'd

    def test_index_options_and_other_installers_are_refused(self):
        self.assertNotEqual(self._install(self.HASHED.rstrip('\n') + ' --extra-index-url https://example.invalid\n'), [])
        self.assertNotEqual(self._install('pip install --no-index -f https://example.invalid/x x\n'), [])
        self.assertNotEqual(self._install('uv pip install boto3\n'), [])
        self.assertNotEqual(self._install('pip3 download boto3\n'), [])
        self.assertNotEqual(self._install('"$base/venv/bin/pip" wheel boto3\n'), [])

    def test_a_continued_line_and_a_heredoc_are_read(self):
        self.assertNotEqual(self._install('"$py" -m pip install --no-input \\\n  boto3\n'), [])
        self.assertEqual(self._install("cat > x <<'PY'\npip install boto3\nPY\n"), [])  # a heredoc is not run here

    def test_build_isolation_is_refused(self):
        self.assertNotEqual(self._install('"$py" -m build --wheel --outdir "$out" "$GITHUB_WORKSPACE"\n'), [])
        self.assertEqual(self._install('"$py" -m build --wheel --no-isolation --outdir "$out" .\n'), [])

    def test_the_requirements_line_format(self):
        good = 'boto3==1.43.114 --hash=sha256:' + 'a' * 64
        self.assertIsNotNone(_LINE.fullmatch(good))
        for bad in ('boto3>=1.43.114 --hash=sha256:' + 'a' * 64, 'boto3==1.43.114',
                    'boto3==1.43.114 --hash=sha256:' + 'a' * 63, 'boto3==1.43.114 --hash=md5:' + 'a' * 32,
                    '-r other.txt', '--index-url https://example.invalid', 'https://example.invalid/x.whl'):
            with self.subTest(line=bad):
                self.assertIsNone(_LINE.fullmatch(bad))

    def test_permissions(self):
        self.assertTrue(_id_token_write({'id-token': 'write'}))
        self.assertTrue(_id_token_write('write-all'))
        self.assertFalse(_id_token_write({'id-token': 'none', 'contents': 'read'}))
        self.assertFalse(_id_token_write('read-all'))
        inherited = ("on:\n  workflow_dispatch:\n    inputs:\n      x:\n        type: string\npermissions:\n"
                     "  id-token: write\njobs:\n  j:\n    runs-on: ubuntu-24.04\n    steps:\n"
                     "      - name: s\n        run: |\n          pip install boto3\n")
        self.assertNotEqual(workflow_violations('w.yml', inherited, check_tokens=False), [])
        self.assertNotEqual(workflow_violations('w.yml', 'on: [push]\npermissions: write-all\n'), [])
        self.assertEqual(workflow_violations('w.yml', 'on: [push]\n'), [])

    def test_the_token_trap(self):
        good = ('base="$RUNNER_TEMP/x"\nlabel=1\numask 077\n'
                "trap 'rm -f -- \"$base/identity/$label/oidc-token\"' EXIT\n"
                'python3 -I "$base/bin/oidc_token.py" "$base/identity/$label/oidc-token"\n')
        self.assertEqual(token_violations(good, 'x'), [])
        cases = {
            'no trap': good.replace("trap 'rm -f -- \"$base/identity/$label/oidc-token\"' EXIT\n", ''),
            'trap after the write': good.replace("trap 'rm -f -- \"$base/identity/$label/oidc-token\"' EXIT\n", '')
            + "trap 'rm -f -- \"$base/identity/$label/oidc-token\"' EXIT\n",
            'another path': good.replace("trap 'rm -f -- \"$base/identity/$label", "trap 'rm -f -- \"$base/identity/z"),
            'a second trap replaces it': good + "trap 'echo done' EXIT\n",
            'label after the trap': good.replace('label=1\n', '') + 'label=1\n',
            'inline request': good + 'curl -H "$ACTIONS_ID_TOKEN_REQUEST_TOKEN" "$ACTIONS_ID_TOKEN_REQUEST_URL"\n',
        }
        for case, script in cases.items():
            with self.subTest(case=case):
                self.assertNotEqual(token_violations(script, 'x'), [])


class PythonVersionTests(unittest.TestCase):
    """#93 (Owner 2026-11-09, #28 6746714783, items 1 and 2): one Python, 3.15, in every workflow.

    The operational workflows (fourteen since #219, slice 1b-2) set up '3.15', and every job of
    ci.yml does too, so its required check is the aggregator named with 3.15 (D59 section 10: the
    single job became shard jobs and an aggregator). ci.yml is outside the YAML subset of load():
    it is read as text, as the hosted/ tests read it.
    """

    VERSION = '3.15'
    OPERATIONAL = ('approve-policy-dev.yml', 'approve-policy-hom.yml', 'aws-readonly-proof.yml',
                   'build-scan-publish-dev.yml', 'health-collect-dev.yml',
                   'consumer-smoke-dev.yml', 'coverage-capture-proof.yml', 'coverage-capture.yml', 'cycle-dev.yml', 'cycle-facts.yml', 'cycle-observe-dev.yml', 'cycle-schedule.yml',
                   'hom-d57-readback.yml', 'independent-read-dev.yml', 'inspect-dev.yml',
                   'ki08-s3-conformance.yml',
                   'ki10-ecr-conformance.yml', 'ki11-ecr-model-conformance.yml', 'promote-dev.yml',
                   'promote-hom.yml', 'recover-hom.yml', 'release-register-dev.yml', 'resumo-diario.yml',
                   'self-healing-detection-dev.yml', 'sign-dev.yml', 'verifier-conformance-dev.yml')
    # One setup-python per job that needs Python. The build workflow has two since #123: its build
    # job installs the pinned CLI to read the catalog, and its publish job already had one.
    # consumer-smoke-dev (#210) has two too: the job of each platform and the job of the summary; three since #55,
    # with the job of mode verify. cycle-schedule has three since #215: evaluate, dispatch and the self-healing step.
    SETUPS = {'approve-policy-hom.yml': 2, 'build-scan-publish-dev.yml': 2, 'consumer-smoke-dev.yml': 3,
              'cycle-dev.yml': 2, 'cycle-schedule.yml': 3, 'promote-hom.yml': 3, 'recover-hom.yml': 2}

    def test_each_operational_workflow_sets_up_python_3_15(self):
        texts = dict(_all_workflows())
        for name in self.OPERATIONAL:
            with self.subTest(workflow=name):
                document = load(texts[name])
                setups = [step.get('with') for job in document['jobs'].values() for step in job.get('steps', [])
                          if str(step.get('uses', '')).partition('@')[0] == 'actions/setup-python']
                self.assertEqual(setups, [{'python-version': self.VERSION}] * self.SETUPS.get(name, 1))

    def test_no_workflow_sets_up_another_python(self):
        allowed = {f"'{self.VERSION}'", f"['{self.VERSION}']", '${{ matrix.python-version }}'}
        with_python = []
        for name, text in _all_workflows():
            values = re.findall(r'^\s+python-version: (.+?)\s*$', text, re.M)
            if values:
                with_python.append(name)
            with self.subTest(workflow=name):
                self.assertLessEqual(set(values), allowed)
                self.assertNotIn('3.12', text)
        # ci.yml and identity-gate.yml use lists the subset reader of this module cannot read: each has its own contract
        self.assertEqual(with_python, sorted(self.OPERATIONAL + ('ci.yml', 'identity-gate.yml')))  # not vacuous

    def test_the_ci_matrix_is_3_15_only_and_the_job_keeps_its_name(self):
        text = (WORKFLOWS / 'ci.yml').read_text(encoding='utf-8')
        # No matrix over Python: the version is the literal of each setup-python, one per job.
        self.assertNotIn('python-version: [', text)
        # Four jobs of the required check and, since D36 (#217), the three jobs of the alternative routes.
        self.assertEqual(re.findall(r'^\s+python-version: (.+?)\s*$', text, re.M), [f"'{self.VERSION}'"] * (4 + 3))
        self.assertEqual(re.findall(r'^  ([A-Za-z0-9_-]+):$', text.split('\njobs:\n', 1)[1], re.M),
                         ['light', 'unit', 'build', 'tests', 'route-plan', 'route-build', 'route-summary'])
        self.assertEqual(re.findall(r'^    name: (.+)$', text, re.M),
                         ['Shard plan, architecture and hosted suites', 'Tests, shard ${{ matrix.shard }} of 3',
                          'build_tests, shard ${{ matrix.shard }} of 3', 'Suite and architecture tests (Python 3.15)',
                          'Alternative routes, plan', 'Alternative route ${{ matrix.unit }} on ${{ matrix.arch }}',
                          'Alternative routes, summary by family'])


class ActionPinTests(unittest.TestCase):
    """#210 (D8): every action of every workflow is pinned by the full SHA of a commit, never a tag or branch.

    A tag or a branch can move; a full commit SHA cannot. The comment after the SHA names the version for a
    reader and is not checked. What it does not cover: that the commit is the one of that version upstream,
    and the actions those actions call.
    """

    USES = re.compile(r'^\s*(?:-\s+)?uses:\s*(\S+)', re.M)
    PINNED = re.compile(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_./-]+)?@[0-9a-f]{40}')

    def test_every_action_is_pinned_by_a_full_commit_sha(self):
        for name, text in _all_workflows():
            for reference in self.USES.findall(text):
                with self.subTest(workflow=name, uses=reference):
                    self.assertRegex(reference, rf'^{self.PINNED.pattern}$')

    def test_the_consumer_smoke_uses_only_actions_the_other_workflows_already_pin(self):
        texts = dict(_all_workflows())
        mine = set(self.USES.findall(texts['consumer-smoke-dev.yml']))
        others = {reference for name, text in texts.items() if name != 'consumer-smoke-dev.yml'
                  for reference in self.USES.findall(text)}
        self.assertEqual(sorted(mine), ['actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1',
                                        'actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093',
                                        'actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0',
                                        'actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9'])
        self.assertLessEqual(mine, others)

    def test_a_tag_a_branch_or_a_short_sha_is_refused(self):
        for reference in ('actions/checkout@v7', 'actions/checkout@main', 'actions/checkout@3d3c42e',
                          'actions/checkout@3D3C42E5AAC5BA805825DA76410C181273BA90B1', 'actions/checkout'):
            with self.subTest(uses=reference):
                self.assertIsNone(re.fullmatch(self.PINNED.pattern, reference))


class CiHostedStepsTests(unittest.TestCase):
    """#93 (Owner 2026-11-10, round 84 block 13): the CI also runs the hosted/ packages that have tests.

    One step per hosted/<package>/tests directory, in the job `light` of ci.yml, right after
    tests/architecture. Since D59 section 10 each step is the step of the architecture suite with only
    its name, id, suite and receipt changed: it runs that suite through pipeline/scripts/ci_shard.py,
    which decides from the TestResult counters and leaves its receipt only after an accepted result
    (tests/contracts/test_ci_shards.py proves that mechanism), and publishes the receipt with `emit`.
    No new action and no condition besides the `if: always()` of the aggregator. hosted/s3_conformance
    has no tests/ directory and no step.
    """

    ARCHITECTURE = 'Run tests/architecture on its own'
    ACTIONS = ['actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1',
               'actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0']

    @classmethod
    def setUpClass(cls):
        # The jobs of the required check: the route jobs of D36 (#217) after them have their own actions and
        # conditions, in their own contract (tests/contracts/test_route_ci_job.py).
        cls.text = (WORKFLOWS / 'ci.yml').read_text(encoding='utf-8').split('\n  route-plan:\n', 1)[0]
        light = cls.text.split('\njobs:\n', 1)[1].split('\n  unit:\n', 1)[0]
        chunks = re.split(r'\n      - name: ', '\n' + light.split('\n    steps:\n', 1)[1])
        cls.steps = [(chunk.split('\n', 1)[0], chunk.rstrip('\n')) for chunk in chunks[1:]]
        cls.packages = sorted(path.parent.name for path in (ROOT / 'hosted').glob('*/tests') if path.is_dir())

    @staticmethod
    def _step_name(package):
        return f'Run hosted/{package}/tests on its own'

    @staticmethod
    def _suite(package):
        return {'ecr_conformance': 'hosted_ecr', 'ecr_model_conformance': 'hosted_model'}[package]

    def test_the_hosted_packages_with_tests(self):
        self.assertEqual(self.packages, ['ecr_conformance', 'ecr_model_conformance'])
        self.assertTrue((ROOT / 'hosted' / 's3_conformance').is_dir())
        self.assertFalse((ROOT / 'hosted' / 's3_conformance' / 'tests').exists())

    def test_one_step_per_hosted_package_right_after_tests_architecture(self):
        names = [name for name, _ in self.steps]
        self.assertEqual(names[names.index(self.ARCHITECTURE) + 1:], [self._step_name(p) for p in self.packages])
        for package in self.packages:
            with self.subTest(package=package):
                suites = [name for name, body in self.steps if f'--suite {self._suite(package)} --shard 1/1 ' in body]
                self.assertEqual(suites, [self._step_name(package)])

    def test_each_hosted_step_is_the_architecture_program_with_its_own_start(self):
        steps = dict(self.steps)
        architecture = steps[self.ARCHITECTURE]
        self.assertIn('ci_shard.py" run', architecture)
        self.assertIn('--suite architecture --shard 1/1 --result "$receipt"', architecture)
        self.assertIn('ci_shard.py" emit --result "$receipt" --output "$GITHUB_OUTPUT"', architecture)
        for package in self.packages:
            name = self._step_name(package)
            suite = self._suite(package)
            with self.subTest(package=package):
                back = steps[name].replace(name, self.ARCHITECTURE).replace(suite, 'architecture')
                self.assertEqual(back, architecture)

    def test_no_new_action_and_nothing_that_lets_a_step_fail_quietly(self):
        self.assertEqual(sorted(set(re.findall(r'uses: (\S+)', self.text))), self.ACTIONS)
        self.assertNotIn('continue-on-error', self.text)
        # The one condition is the `if: always()` of the aggregator: without it a failed shard would skip
        # the required check, and a skipped check does not block a merge.
        self.assertEqual(re.findall(r'^\s+if:.*$', self.text, re.M), ['    if: always()'])
        for package in self.packages:
            with self.subTest(package=package):
                self.assertNotIn('uses:', dict(self.steps)[self._step_name(package)])


# #94 (KI-21 J2 debt): in the publish job of build-scan-publish-dev.yml, the SDK install reads
# pipeline/requirements/aws-sdk.txt before the build-scan artifact is extracted into pipeline/, and the
# download still comes before the OIDC step. The mechanism is the order of the steps, read from the text.
PUBLISH_WORKFLOW = 'build-scan-publish-dev.yml'
PUBLISH_JOB = 'publish'
DOWNLOAD_STEP = 'Download the OCI layouts from the build job'
PUBLISH_ORDER = ('Set up Python', 'Install the pinned AWS SDK', DOWNLOAD_STEP,
                 'Configure AWS credentials by OIDC (external operator role)',
                 'Publish each image by digest and read it back (signed ECR API)')
DOWNLOAD_WITH = {'name': 'oci-layouts-${{ github.run_attempt }}', 'path': 'pipeline'}
# The step keys that let steps run concurrently (GitHub docs, workflow syntax, jobs.<job_id>.steps[*].background
# and .parallel, with .wait, .wait-all and .cancel): with any of them the order no longer means "finished before".
CONCURRENT_STEP_KEYS = ('background', 'parallel', 'wait', 'wait-all', 'cancel')


def _is_download(step):
    uses = step.get('uses')
    return isinstance(uses, str) and uses.split('@', 1)[0].endswith('/download-artifact')


def _installs_or_reads_requirements(script):
    """A run: block that installs (any installer) or names a requirements/ path, comments aside."""
    if 'requirements/' in '\n'.join(_code_lines(script)):
        return True
    for line in _logical_lines(script):
        if not re.search(r'\bpip(3(\.[0-9]+)?)?\b|\b(uv|pipx|easy_install|poetry|pdm|conda)\b', line):
            continue
        try:
            commands = list(_commands(line))
        except ValueError:
            return True  # an installing line that cannot be read: fail closed
        for command in commands:
            names = [token.rsplit('/', 1)[-1] for token in command]
            if _OTHER_INSTALLERS & set(names):
                return True
            at = next((i for i, name in enumerate(names) if _PIP.fullmatch(name)), None)
            if at is not None and next((t for t in command[at + 1:] if not t.startswith('-')), None) in _INSTALLERS:
                return True
    return False


def publish_order_violations(text):
    """#94 on the publish job only: the five steps once each and in order, exactly one download-artifact
    step (the named one, with the base inputs), no install or requirements read after it, and no step
    that runs concurrently with the others."""
    try:
        job = load(text)['jobs'].get(PUBLISH_JOB)
    except ValueError as error:
        return [f'unreadable by the subset reader: {error}']
    if not isinstance(job, dict) or not isinstance(job.get('steps'), list):
        return [f'{PUBLISH_JOB}: no job with steps']
    steps = job['steps']
    names = [step.get('name') for step in steps]
    problems, at = [], {}
    for step in steps:
        for key in CONCURRENT_STEP_KEYS:
            if key in step:
                problems.append(f'{PUBLISH_JOB}: a step uses {key}: the order would not mean finished before')
    for name in PUBLISH_ORDER:
        found = [index for index, value in enumerate(names) if value == name]
        if len(found) == 1:
            at[name] = found[0]
        else:
            problems.append(f'{PUBLISH_JOB}: expected one step named {name!r}, found {len(found)}')
    present = [name for name in PUBLISH_ORDER if name in at]
    for first, second in zip(present, present[1:]):
        if at[first] > at[second]:
            problems.append(f'{PUBLISH_JOB}: {first!r} comes after {second!r}')
    downloads = [index for index, step in enumerate(steps) if _is_download(step)]
    if len(downloads) != 1:
        problems.append(f'{PUBLISH_JOB}: expected exactly one download-artifact step, found {len(downloads)}')
    elif names[downloads[0]] != DOWNLOAD_STEP:
        problems.append(f'{PUBLISH_JOB}: the download-artifact step is {names[downloads[0]]!r}')
    if DOWNLOAD_STEP in at and steps[at[DOWNLOAD_STEP]].get('with') != DOWNLOAD_WITH:
        problems.append(f'{PUBLISH_JOB}: {DOWNLOAD_STEP!r} takes {steps[at[DOWNLOAD_STEP]].get("with")!r}')
    for step in steps[min(downloads):] if downloads else []:
        if isinstance(step.get('run'), str) and _installs_or_reads_requirements(step['run']):
            problems.append(f'{PUBLISH_JOB}: {step.get("name")!r} installs or reads requirements/ after the download')
    return problems


_STEP = {
    'checkout': '      - name: Check out the authorized commit\n        uses: actions/checkout@x\n',
    'python': '      - name: Set up Python\n        uses: actions/setup-python@x\n',
    'install': ('      - name: Install the pinned AWS SDK\n        run: |\n'
                '          python3 -m pip install --require-hashes --only-binary :all: --no-deps \\\n'
                '            -r "$GITHUB_WORKSPACE/pipeline/requirements/aws-sdk.txt"\n'
                '          python3 -m pip check\n'),
    'download': ('      - name: Download the OCI layouts from the build job\n'
                 '        uses: actions/download-artifact@x\n        with:\n'
                 '          name: oci-layouts-${{ github.run_attempt }}\n          path: pipeline\n'),
    'oidc': ('      - name: Configure AWS credentials by OIDC (external operator role)\n'
             '        uses: aws-actions/configure-aws-credentials@x\n'),
    'confirm': ('      - name: Confirm the assumed identity and the registry account\n        run: |\n'
                '          aws sts get-caller-identity\n'),
    'publish': ('      - name: Publish each image by digest and read it back (signed ECR API)\n'
                '        working-directory: pipeline\n        run: |\n'
                '          python3 -B scripts/publish_ecr.py "$REGISTRY_ID" us-east-1 x go1-26.oci "$D" r.json\n'),
}
_GOOD = ('checkout', 'python', 'install', 'download', 'oidc', 'confirm', 'publish')


def _synthetic(publish=_GOOD, build_scan=('checkout',)):
    """A two-job workflow; a key of _STEP is that step, any other string is a step written out."""
    steps = lambda keys: ''.join(_STEP.get(key, key) for key in keys)  # noqa: E731
    text = 'jobs:\n  build-scan:\n    runs-on: ubuntu-24.04\n    steps:\n' + steps(build_scan)
    if publish is not None:
        text += '  publish:\n    needs: build-scan\n    runs-on: ubuntu-24.04\n    steps:\n' + steps(publish)
    return text


class PublishDownloadOrderTests(unittest.TestCase):
    """#94: the artifact is extracted into pipeline/ only after the install has read its requirements file."""

    def test_the_publish_job_installs_before_it_downloads(self):
        self.assertEqual(publish_order_violations(dict(_all_workflows())[PUBLISH_WORKFLOW]), [])

    def test_the_synthetic_good_order_is_accepted(self):
        self.assertEqual(publish_order_violations(_synthetic()), [])
        after = '      - name: Read back\n        run: |\n          python3 -m pip check\n          pip list\n'
        self.assertEqual(publish_order_violations(_synthetic(_GOOD + (after,))), [])

    def test_each_violation_is_refused(self):
        download = _STEP['download']
        without = tuple(key for key in _GOOD if key != 'download')
        second = download.replace('Download the OCI layouts from the build job', 'Download more')
        forked = download.replace('actions/download-artifact@', 'someone/download-artifact@')
        reinstall = _STEP['install'].replace('Install the pinned AWS SDK', 'Install again')
        cases = {
            'the download before Set up Python (the base order)':
                (('checkout', 'download', 'python', 'install', 'oidc', 'confirm', 'publish'), 'comes after'),
            'the download between Set up Python and the install':
                (('checkout', 'python', 'download', 'install', 'oidc', 'confirm', 'publish'), 'comes after'),
            'the download after the OIDC step':
                (('checkout', 'python', 'install', 'oidc', 'download', 'confirm', 'publish'), 'comes after'),
            'the download after the publish step': (without + ('download',), 'comes after'),
            'Set up Python after the install':
                (('checkout', 'install', 'python', 'download', 'oidc', 'confirm', 'publish'), 'comes after'),
            'no download': (without, 'found 0'),
            'the download step twice': (_GOOD[:4] + ('download',) + _GOOD[4:], 'found 2'),
            'a second download under another name': (_GOOD[:4] + (second,) + _GOOD[4:], 'found 2'),
            'a second download from another action': (_GOOD + (forked.replace(
                'Download the OCI layouts from the build job', 'Fetch'),), 'found 2'),
            'the named step is not a download': (tuple(
                key if key != 'download' else '      - name: Download the OCI layouts from the build job\n'
                '        run: |\n          gh run download "$GITHUB_RUN_ID" -D pipeline\n'
                for key in _GOOD), 'found 0'),
            'the only download is under another name': (tuple(
                second if key == 'download' else key for key in _GOOD), 'the download-artifact step is'),
            'path is not pipeline': (tuple(download.replace('path: pipeline', 'path: pipeline/scripts')
                                           if key == 'download' else key for key in _GOOD), 'takes'),
            'path is the workspace': (tuple(download.replace('path: pipeline', 'path: .')
                                            if key == 'download' else key for key in _GOOD), 'takes'),
            'another artifact': (tuple(download.replace('oci-layouts-', 'other-') if key == 'download' else key
                                       for key in _GOOD), 'takes'),
            'another run': (tuple(download + '          run-id: 1\n          github-token: x\n'
                                  if key == 'download' else key for key in _GOOD), 'takes'),
            'a missing step': (tuple(key for key in _GOOD if key != 'python'), "named 'Set up Python', found 0"),
            'a step twice': (_GOOD[:3] + ('install',) + _GOOD[3:], 'found 2'),
            'a reinstall after the download': (_GOOD + (reinstall,), 'after the download'),
            'a requirements read in pipeline/ after the download':
                (_GOOD + ('      - name: Look\n        working-directory: pipeline\n        run: |\n'
                          '          cat requirements/aws-sdk.txt\n',), 'after the download'),
            'another installer after the download':
                (_GOOD + ('      - name: Other\n        run: |\n          uv pip install boto3\n',),
                 'after the download'),
            'no publish job': (None, 'no job with steps'),
            'the install in the background': (tuple(_STEP['install'].replace(
                'AWS SDK\n', 'AWS SDK\n        background: true\n', 1) if key == 'install' else key for key in _GOOD),
                'uses background'),
            'the download in the background': (tuple(download.replace(
                'build job\n', 'build job\n        background: true\n', 1) if key == 'download' else key
                for key in _GOOD), 'uses background'),
            'the install and the download in a parallel group': (_GOOD[:2] + ('      - parallel:\n' + ''.join(
                '    ' + line if line else line for line in (_STEP['install'] + download).splitlines(True)),)
                + _GOOD[4:], 'uses parallel'),
            'a wait step': (_GOOD[:4] + ('      - name: Wait\n        wait: install\n',) + _GOOD[4:], 'uses wait'),
            'a cancel step': (_GOOD[:4] + ('      - name: Stop\n        cancel: install\n',) + _GOOD[4:],
                              'uses cancel'),
            'a wait-all step (no value: unreadable, fail closed)':
                (_GOOD[:4] + ('      - wait-all:\n',) + _GOOD[4:], 'unreadable by the subset reader'),
        }
        for case, (publish, expected) in cases.items():
            with self.subTest(case=case):
                problems = publish_order_violations(_synthetic(publish))
                self.assertTrue(any(expected in problem for problem in problems), problems)

    def test_the_reading_is_limited_to_the_publish_job(self):
        without = tuple(key for key in _GOOD if key != 'download')
        # A homonymous download in build-scan does not satisfy the publish job...
        problems = publish_order_violations(_synthetic(without, build_scan=('checkout', 'download')))
        self.assertTrue(any('found 0' in problem for problem in problems), problems)
        # ...and the order of the build-scan job is not read.
        disorder = ('download', 'install', 'python', 'download')
        self.assertEqual(publish_order_violations(_synthetic(build_scan=disorder)), [])


if __name__ == '__main__':
    unittest.main()
