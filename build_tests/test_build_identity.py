"""Build tests of the package identity (CL-17 §3.2 and §4; KI-16, slice 1), outside the CI discovery.

Each test builds the package with pip from a disposable checkout of a known commit, installs the
wheel in a new venv and reads the identity back. The builds need git and the setuptools wheel
from a local directory, with no package index; the CI suite has neither, so these tests live
outside ``tests/``. Run them, without network, with:

    BUILD_TESTS_REPOSITORY=<git repository holding the commit> \\
    BUILD_TESTS_COMMIT=<full SHA of the commit under test> \\
    BUILD_TESTS_WHEELS=<directory with the setuptools wheel> \\
    <python> -I -B -m unittest discover -s build_tests -t build_tests -v

from the repository root, with a <python> that has pip (a venv). The tests never skip: a
missing input is an error. Every build runs ``pip wheel --no-index --find-links`` with build
isolation, so setuptools comes only from that directory.

The tests are numbered as the verifications of the KI-16 request. Tests 1 to 7 are the first
reading of CL-17 §3.2.8 (the installed metadata). Tests 8 to 12 (slice 2) run the installed CLI,
outside any git tree, in a minimal environment: the second reading (``--version``), the third
(``executor.revision`` of an operation report), the six comparisons of §3.2.8 as a pure
function, and the absence of git at runtime.
"""
import hashlib
import itertools
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

MODE = 'DISTROLESS_FACTORY_BUILD_MODE'
REVISION = 'DISTROLESS_FACTORY_REVISION'
PUBLIC = '0.1.0.dev0'
REFUSED = 'distroless-factory build refused: '
INPUTS = ('BUILD_TESTS_REPOSITORY', 'BUILD_TESTS_COMMIT', 'BUILD_TESTS_WHEELS')

READ = r'''
import importlib.metadata, json, sys
import distroless_factory, distroless_factory._build_info as info
dist = importlib.metadata.distribution('distroless-factory')
needle = sys.argv[1].encode()
holding = sorted(str(f) for f in dist.files if f.locate().is_file() and needle in f.locate().read_bytes())
print(json.dumps({'metadata_version': dist.version, 'revision': info.REVISION,
                  'build_info_version': info.VERSION, 'package_version': distroless_factory.__version__,
                  'build_info_file': info.__file__, 'files_holding_sha': holding}))
'''
# Audit hook (PEP 578) around the identity read: any process, and any path with a .git part.
PROBE = r'''
import json, os, sys
seen = []
PROCESS = ('subprocess.Popen', 'os.system', 'os.posix_spawn', 'os.fork', 'os.forkpty', 'pty.spawn')
PATHS = ('open', 'os.listdir', 'os.scandir', 'os.chdir', 'glob.glob', 'os.walk')

def git_path(value):
    try:
        text = os.fsdecode(value)
    except TypeError:
        return False
    return '.git' in text.replace(os.sep, '/').split('/')

def hook(event, args):
    if event in PROCESS or event.startswith(('os.exec', 'os.spawn')):
        seen.append(f'{event} {args[:2]!r}')
    elif event in PATHS and args and git_path(args[0]):
        seen.append(f'{event} {os.fsdecode(args[0])}')

sys.addaudithook(hook)
import distroless_factory, distroless_factory._build_info as info
identity = [distroless_factory.__version__, info.VERSION, info.REVISION]
if sys.argv[1] == 'control':
    import subprocess
    subprocess.run(['git', 'rev-parse', 'HEAD'], capture_output=True)
    with open(os.path.join('.git', 'HEAD')) as head:
        head.read()
print(json.dumps({'identity': identity, 'seen': seen}))
'''


def setUpModule():
    global REPOSITORY, COMMIT, WHEELS, WORK
    missing = [name for name in INPUTS if not os.environ.get(name)]
    if missing:
        raise RuntimeError(f'set {", ".join(missing)} (see the module docstring)')
    REPOSITORY = os.environ['BUILD_TESTS_REPOSITORY']
    WHEELS = os.environ['BUILD_TESTS_WHEELS']
    COMMIT = git('-C', REPOSITORY, 'rev-parse', '--verify', os.environ['BUILD_TESTS_COMMIT'] + '^{commit}')
    if COMMIT != os.environ['BUILD_TESTS_COMMIT']:
        raise RuntimeError(f'BUILD_TESTS_COMMIT must be the full SHA, {COMMIT}')
    WORK = Path(tempfile.mkdtemp(prefix='build-identity-')).resolve()
    if any((parent / '.git').exists() for parent in (WORK, *WORK.parents)):
        raise RuntimeError(f'{WORK} is inside a git checkout')


def tearDownModule():
    shutil.rmtree(WORK, ignore_errors=True)


def clean_env(**extra):
    """The build environment: no git, pip or package variables from the caller, then ``extra``."""
    env = {key: value for key, value in os.environ.items()
           if not key.startswith(('GIT_', 'PIP_', 'DISTROLESS_FACTORY_', 'PYTHON'))}
    env.update(PIP_CONFIG_FILE=os.devnull, PIP_DISABLE_PIP_VERSION_CHECK='1')
    env.update({key: value for key, value in extra.items() if value is not None})
    return env


def run(command, cwd=None, env=None):
    done = subprocess.run([str(part) for part in command], cwd=cwd, env=env or clean_env(),
                          capture_output=True, text=True)
    return done.returncode, done.stdout + done.stderr


def git(*args, cwd=None):
    code, output = run(['git', '-c', 'user.name=build-tests', '-c', 'user.email=build-tests@invalid',
                        '-c', 'commit.gpgsign=false', *args], cwd=cwd)
    if code:
        raise RuntimeError(f'git {args} failed: {output}')
    return output.strip()


def new_dir(name):
    path = WORK / name
    if path.exists():
        raise RuntimeError(f'{path} already exists')
    path.mkdir(parents=True)
    return path


def checkout(name, commit=None):
    """A disposable checkout of ``commit`` (COMMIT by default), detached, in a new directory."""
    path = WORK / name
    git('clone', '--quiet', '--no-checkout', REPOSITORY, path)
    git('-C', path, 'checkout', '--quiet', '--detach', commit or COMMIT)
    return path


def commit_change(path, relative, old, new):
    """Commits one text change in a checkout and returns the new SHA."""
    target = path / relative
    text = target.read_text(encoding='utf-8')
    if text.count(old) != 1:
        raise RuntimeError(f'{relative} must hold {old!r} once')
    target.write_text(text.replace(old, new), encoding='utf-8')
    git('-C', path, 'commit', '--quiet', '-am', f'build tests: {new.strip()}')
    return git('-C', path, 'rev-parse', 'HEAD')


OUTPUTS = itertools.count()


def build(source, mode=None, revision=None, **extra):
    """pip wheel of ``source`` into a new directory: (exit code, output, files left in it, directory)."""
    out = new_dir(f'out-{next(OUTPUTS)}')
    code, output = run([sys.executable, '-m', 'pip', 'wheel', '--no-index', '--find-links', WHEELS,
                        '--no-deps', '--no-cache-dir', '-w', out, source],
                       env=clean_env(**{MODE: mode, REVISION: revision}, **extra))
    return code, output, sorted(p.name for p in out.rglob('*') if p.is_file()), out


def venv(name):
    path = WORK / 'venvs' / name
    code, output = run([sys.executable, '-m', 'venv', path])
    if code:
        raise RuntimeError(output)
    return path / 'bin' / 'python'


def install(wheel, name):
    python = venv(name)
    code, output = run([python, '-m', 'pip', 'install', '--no-index', '--no-deps', '--no-cache-dir', wheel])
    if code:
        raise RuntimeError(output)
    return python


def read_identity(python, cwd, sha):
    code, output = run([python, '-I', '-B', '-c', READ, sha], cwd=cwd)
    if code:
        raise RuntimeError(output)
    return json.loads(output)


def wheel_of(name, **build_args):
    """A wheel that must build: its path, kept for later tests of the module."""
    if name not in WHEELS_BUILT:
        code, output, files, out = build(**build_args)
        if code or len(files) != 1:
            raise AssertionError(f'the build of {name} failed:\n{output}')
        WHEELS_BUILT[name] = out / files[0]
    return WHEELS_BUILT[name]


WHEELS_BUILT = {}


def pinned_wheel():
    """The wheel of a pinned build of COMMIT, built once for the module."""
    if 'pinned' not in WHEELS_BUILT:
        wheel_of('pinned', source=checkout('co-pinned'), mode='pinned', revision=COMMIT)
    return WHEELS_BUILT['pinned']


def version_matches(read_back, expected):
    """CL-17 §3.2.8: the version is compared as normalized text, never by version equality."""
    return read_back == expected


class BuildIdentityTests(unittest.TestCase):
    maxDiff = None

    def assertRefused(self, result, reason):
        code, output, files, _ = result
        self.assertNotEqual(code, 0, output)
        self.assertIn(REFUSED + reason, output)
        self.assertEqual(files, [], 'a refused build leaves no artifact')

    def test_1_pinned_build_with_a_valid_sha(self):
        # Reading 1 of §3.2.8: V-a, R-a with S1 equal to S, and R-c.
        python = install(pinned_wheel(), 'pinned')
        identity = read_identity(python, new_dir('outside-1'), COMMIT)
        expected = f'{PUBLIC}+g{COMMIT}'
        self.assertTrue(version_matches(identity['metadata_version'], expected), identity)     # V-a
        self.assertEqual(identity['revision'], COMMIT)                                          # R-a
        self.assertEqual(identity['metadata_version'].partition('+')[2], f'g{COMMIT}')          # R-c
        self.assertEqual((identity['build_info_version'], identity['package_version']), (expected, expected))

    def test_2_development_build_without_a_sha(self):
        # A-a, reading 1: no "+", no revision and no SHA anywhere; git never runs.
        source = checkout('co-development')
        trap = new_dir('trap-2')
        (trap / 'git').write_text(f'#!/bin/sh\necho "$@" >> {trap / "ran"}\nexit 1\n')
        (trap / 'git').chmod(0o755)
        path = f'{trap}{os.pathsep}{os.environ["PATH"]}'
        for mode in (None, 'development'):
            with self.subTest(mode=mode):
                code, output, files, out = build(source, mode=mode, PATH=path)
                self.assertEqual((code, files), (0, [f'distroless_factory-{PUBLIC}-py3-none-any.whl']), output)
                python = install(out / files[0], f'development-{mode}')
                identity = read_identity(python, new_dir(f'outside-2-{mode}'), COMMIT)
                self.assertEqual(identity['metadata_version'], PUBLIC)
                self.assertNotIn('+', identity['metadata_version'])
                self.assertIsNone(identity['revision'])
                self.assertEqual((identity['build_info_version'], identity['package_version']), (PUBLIC, PUBLIC))
                self.assertEqual(identity['files_holding_sha'], [])
        self.assertFalse((trap / 'ran').exists(), 'a development build ran git')

    def test_3_pinned_build_refuses_an_absent_malformed_or_different_sha(self):
        source = checkout('co-refusals')
        parent = git('-C', source, 'rev-parse', 'HEAD^')
        cases = {
            'unset': (None, 'a pinned build needs'),
            'empty': ('', 'a pinned build needs'),
            'blank': ('   ', 'a pinned build needs'),
            'short': (COMMIT[:7], 'DISTROLESS_FACTORY_REVISION must be the full commit SHA'),
            '39 digits': (COMMIT[:39], 'DISTROLESS_FACTORY_REVISION must be the full commit SHA'),
            'uppercase': (COMMIT.upper(), 'DISTROLESS_FACTORY_REVISION must be the full commit SHA'),
            '41 digits': (COMMIT + '0', 'DISTROLESS_FACTORY_REVISION must be the full commit SHA'),
            '64 digits': (hashlib.sha256(COMMIT.encode()).hexdigest(), 'DISTROLESS_FACTORY_REVISION must be the full commit SHA'),
            'not hexadecimal': ('g' + COMMIT[1:], 'DISTROLESS_FACTORY_REVISION must be the full commit SHA'),
            'trailing newline': (COMMIT + '\n', 'DISTROLESS_FACTORY_REVISION must be the full commit SHA'),
            'leading space': (' ' + COMMIT, 'DISTROLESS_FACTORY_REVISION must be the full commit SHA'),
            'another commit': (parent, f'DISTROLESS_FACTORY_REVISION {parent} is not the checkout HEAD'),
        }
        for name, (revision, reason) in cases.items():
            with self.subTest(case=name):
                self.assertRefused(build(source, mode='pinned', revision=revision), reason)

    def test_3b_the_build_mode_is_explicit(self):
        source = checkout('co-modes')
        for mode in ('', 'Pinned', 'release'):
            with self.subTest(mode=mode):
                self.assertRefused(build(source, mode=mode, revision=COMMIT),
                                   'DISTROLESS_FACTORY_BUILD_MODE must be "pinned" or "development"')
        for mode in (None, 'development'):
            with self.subTest(mode=mode, revision='set'):
                self.assertRefused(build(source, mode=mode, revision=COMMIT),
                                   'DISTROLESS_FACTORY_REVISION is set, but only a pinned build')

    def test_3c_pinned_build_refuses_a_source_that_is_not_the_commit(self):
        # §4.1, equality with the commit used as the source of the build.
        dirty = checkout('co-dirty')
        (dirty / 'README.md').write_text('changed\n')
        self.assertRefused(build(dirty, mode='pinned', revision=COMMIT), 'the checkout differs from its HEAD')
        untracked = checkout('co-untracked')
        (untracked / 'src' / 'distroless_factory' / 'extra.py').write_text('')
        self.assertRefused(build(untracked, mode='pinned', revision=COMMIT), 'the checkout differs from its HEAD')
        stale = checkout('co-stale')     # build/ is ignored by git, so the status is clean
        (stale / 'build' / 'lib' / 'distroless_factory').mkdir(parents=True)
        (stale / 'build' / 'lib' / 'distroless_factory' / 'stale.py').write_text('')
        self.assertRefused(build(stale, mode='pinned', revision=COMMIT),
                           "the wheel and the commit hold different files: only in the wheel ['stale.py']")
        snapshot = new_dir('snapshot')   # git archive: the files of the commit, no .git
        archive = subprocess.run(['git', '-C', REPOSITORY, 'archive', COMMIT], capture_output=True, check=True)
        subprocess.run(['tar', '-x', '-C', snapshot], input=archive.stdout, check=True)
        self.assertRefused(build(snapshot, mode='pinned', revision=COMMIT), 'git rev-parse --show-toplevel failed')
        outer = checkout('co-outer')     # the snapshot inside another checkout: git sees the outer one
        nested = outer / 'nested'
        shutil.copytree(snapshot, nested)
        self.assertRefused(build(nested, mode='pinned', revision=COMMIT), 'the source is not the root of a git checkout')

    def test_3d_git_variables_cannot_point_the_build_at_another_repository(self):
        # Environment binding: GIT_DIR names another repository, with the same files, whose HEAD
        # is the given SHA. Git would then report that HEAD for this checkout, and a clean status.
        source = checkout('co-git-dir')
        other = checkout('co-other')
        git('-C', other, 'commit', '--quiet', '--allow-empty', '-m', 'build tests: other repository')
        moved = git('-C', other, 'rev-parse', 'HEAD')
        self.assertRefused(build(source, mode='pinned', revision=moved, GIT_DIR=str(other / '.git')),
                           f'DISTROLESS_FACTORY_REVISION {moved} is not the checkout HEAD {COMMIT}')

    def test_3e_pinned_build_makes_only_a_wheel(self):
        source = checkout('co-editable')
        python = venv('editable')
        code, output = run([python, '-m', 'pip', 'install', '--no-index', '--find-links', WHEELS, '--no-deps',
                            '--no-cache-dir', '-e', source], env=clean_env(**{MODE: 'pinned', REVISION: COMMIT}))
        self.assertNotEqual(code, 0, output)
        self.assertIn(REFUSED + 'a pinned build makes only a wheel: an editable install', output)
        self.assertNotEqual(run([python, '-m', 'pip', 'show', 'distroless-factory'])[0], 0, 'nothing is installed')
        backend = venv('backend')
        code, output = run([backend, '-m', 'pip', 'install', '--no-index', '--find-links', WHEELS, 'setuptools'])
        self.assertEqual(code, 0, output)
        out = new_dir('out-sdist')
        code, output = run([backend, '-c', 'import sys, setuptools.build_meta as b; b.build_sdist(sys.argv[1])', out],
                           cwd=checkout('co-sdist'), env=clean_env(**{MODE: 'pinned', REVISION: COMMIT}))
        self.assertNotEqual(code, 0, output)
        self.assertIn(REFUSED + 'a pinned build makes only a wheel: an sdist', output)
        self.assertEqual([p for p in out.rglob('*') if p.is_file()], [])

    def test_4_same_commit_same_identity_and_two_commits_two_versions(self):
        # §3.2.5, items 1 and 2.
        first = pinned_wheel()
        again = wheel_of('pinned-again', source=checkout('co-pinned-again'), mode='pinned', revision=COMMIT)
        identities = [read_identity(install(wheel, f'twice-{n}'), new_dir(f'outside-4-{n}'), COMMIT)
                      for n, wheel in enumerate((first, again))]
        for identity in identities:
            identity.pop('build_info_file')
        self.assertEqual(identities[0], identities[1])
        self.assertEqual(first.name, again.name)
        next_source = checkout('co-next')
        git('-C', next_source, 'commit', '--quiet', '--allow-empty', '-m', 'build tests: same content, new commit')
        following = git('-C', next_source, 'rev-parse', 'HEAD')
        other = read_identity(install(wheel_of('next', source=next_source, mode='pinned', revision=following),
                                      'next'), new_dir('outside-4-next'), following)
        self.assertEqual((other['metadata_version'], other['revision']), (f'{PUBLIC}+g{following}', following))
        self.assertNotEqual(other['metadata_version'], identities[0]['metadata_version'])

    def test_5_installed_bytes_carry_the_revision_without_git(self):
        source = checkout('co-no-git')
        wheel = wheel_of('no-git', source=source, mode='pinned', revision=COMMIT)
        shutil.rmtree(source)            # the checkout of the build no longer exists
        python = install(wheel, 'no-git')
        outside = new_dir('outside-5')
        for place in (python.parents[1], outside):
            self.assertFalse(any((parent / '.git').exists() for parent in (place, *place.parents)), place)
        self.assertEqual(list(python.parents[1].rglob('.git')), [])
        identity = read_identity(python, outside, COMMIT)
        self.assertEqual((identity['revision'], identity['metadata_version']), (COMMIT, f'{PUBLIC}+g{COMMIT}'))
        self.assertTrue(identity['build_info_file'].startswith(str(python.parents[1])), identity)

    def test_6_reading_the_identity_runs_no_git_and_reads_no_git_directory(self):
        python = install(pinned_wheel(), 'probe')
        cwd = checkout('co-probe')       # a checkout with .git as the working directory
        trap = new_dir('trap-6')
        (trap / 'git').write_text(f'#!/bin/sh\necho "$@" >> {trap / "ran"}\nexit 1\n')
        (trap / 'git').chmod(0o755)
        env = clean_env(PATH=f'{trap}{os.pathsep}{os.environ["PATH"]}')
        code, output = run([python, '-I', '-B', '-c', PROBE, 'read'], cwd=cwd, env=env)
        self.assertEqual(code, 0, output)
        report = json.loads(output)
        self.assertEqual(report, {'identity': [f'{PUBLIC}+g{COMMIT}'] * 2 + [COMMIT], 'seen': []})
        self.assertFalse((trap / 'ran').exists())
        # The probe and the trap detect what they look for.
        code, output = run([python, '-I', '-B', '-c', PROBE, 'control'], cwd=cwd, env=env)
        self.assertEqual(code, 0, output)
        seen = json.loads(output)['seen']
        self.assertTrue(any(event.startswith(('subprocess.Popen', 'os.posix_spawn')) for event in seen), seen)
        self.assertIn('open .git/HEAD', seen)
        self.assertTrue((trap / 'ran').exists())
        # And statically: the installed build-info holds only literals; __init__ imports only it.
        code, output = run([python, '-I', '-B', '-c', STATIC])
        self.assertEqual((code, json.loads(output) if not code else output),
                         (0, {'_build_info': [], '__init__': ['distroless_factory._build_info']}))

    def test_7_the_version_is_compared_as_normalized_text(self):
        # §3.2.8: version equality pads the release with zeros and ignores case, so it would
        # accept texts the owner did not authorize; the comparison is by text.
        python = install(pinned_wheel(), 'compare')
        version = vendored_version(python)
        expected = f'{PUBLIC}+g{COMMIT}'
        identity = read_identity(python, new_dir('outside-7'), COMMIT)
        self.assertTrue(version_matches(identity['metadata_version'], expected))
        self.assertEqual(version(identity['metadata_version']), [identity['metadata_version'], True])
        for text in (f'0.1.dev0+g{COMMIT}', f'0.1.0.0.dev0+g{COMMIT}', f'{PUBLIC}+g{COMMIT.upper()}',
                     f'0.1.0dev0+g{COMMIT}'):
            with self.subTest(text=text):
                self.assertTrue(version(text, expected)[1], 'version equality accepts it')
                self.assertFalse(version_matches(text, expected), 'the text comparison refuses it')
        self.assertFalse(version_matches(f'{expected}.1', expected))
        # End to end: a commit whose public literal is "0.1.dev0" builds (it is in normal form),
        # and its read-back is refused against the requested 0.1.0.dev0, although the versions are equal.
        source = checkout('co-short-release')
        short = commit_change(source, 'src/distroless_factory/_build_info.py',
                              "PUBLIC_VERSION = '0.1.0.dev0'", "PUBLIC_VERSION = '0.1.dev0'")
        read = read_identity(install(wheel_of('short', source=source, mode='pinned', revision=short), 'short'),
                             new_dir('outside-7-short'), short)
        self.assertEqual(read['metadata_version'], f'0.1.dev0+g{short}')
        self.assertTrue(version(read['metadata_version'], f'{PUBLIC}+g{short}')[1])
        self.assertFalse(version_matches(read['metadata_version'], f'{PUBLIC}+g{short}'))
        # A literal not in normal form fails the build, so metadata and build-info cannot differ.
        source = checkout('co-not-normal')
        odd = commit_change(source, 'src/distroless_factory/_build_info.py',
                            "PUBLIC_VERSION = '0.1.0.dev0'", "PUBLIC_VERSION = '0.1.0-dev0'")
        self.assertRefused(build(source, mode='pinned', revision=odd),
                           f"the version '0.1.0-dev0+g{odd}' is not in normal form")


# --- slice 2 (KI-16, #27): the installed CLI, the readings 2 and 3, and the comparisons of §3.2.8 ---

OPERATION = 'op-promote-r201-a1'
SHA = re.compile(r'[0-9a-f]{40}')
LINE = re.compile(r'distroless-factory (\S+) (?:\(git (\S+)\)|(revision unavailable))')
MINIMAL = {'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8'}
CLI_PROBE = PROBE.partition('import distroless_factory,')[0] + r'''
import contextlib, io
argv = json.loads(sys.argv[2])
sink, code = io.StringIO(), None
with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(io.StringIO()):
    from distroless_factory import cli
    try:
        code = cli.main(argv)
    except SystemExit as stop:
        code = stop.code
if sys.argv[1] == 'control':
    import subprocess
    subprocess.run(['git', 'rev-parse', 'HEAD'], capture_output=True)
    with open(os.path.join('.git', 'HEAD')) as head:
        head.read()
sys.__stdout__.write(json.dumps({'code': code, 'out': sink.getvalue(), 'seen': seen}))
'''


def same_version(read, expected):
    """CL-17 §3.2.8: versions are compared as normalized text, never by version equality."""
    return read == expected


def parse_version_line(text):
    """``--version`` output as (version, revision or None), or None when it is not the §4.2 form."""
    found = LINE.fullmatch(text)
    return None if found is None else (found[1], found[2])


def readback_failure(public, labelled, sha, v1, s1, line, s3):
    """The first comparison of CL-17 §3.2.8 that fails, or None when all hold.

    Request: ``public`` (P), ``labelled`` (L) and ``sha`` (S, None when the build has no revision).
    Readings: ``v1``/``s1`` (installed metadata and build info), ``line`` (the ``--version`` text,
    no newline) and ``s3`` (``executor.revision`` as read from the JSON report).
    """
    expected = f'{public}+g{sha}' if labelled else public
    v2, s2 = parse_version_line(line) or (None, None)
    if not (isinstance(v1, str) and same_version(v1, expected) and ('+' in v1) == labelled):
        return 'V-a'
    if v2 is None or not same_version(v2, v1):
        return 'V-b'
    if sha is None:
        shown = ' '.join(str(part) for part in (v1, s1, line, s3))
        clean = s1 is None and s2 is None and s3 is None and SHA.search(shown) is None
        return None if clean else 'A-a'
    if not (isinstance(s1, str) and s1 == sha and isinstance(s2, str) and s2 == s1):
        return 'R-a'
    if not (isinstance(s3, str) and s3 == s2):
        return 'R-b'
    if labelled and v1.partition('+')[2] != f'g{sha}':
        return 'R-c'
    return None


def installed(command, argv, cwd, **env):
    """The installed CLI, as a runner would call it: no inherited environment, outside any tree."""
    command = command if isinstance(command, list) else [command]
    return subprocess.run([str(part) for part in (*command, *argv)], cwd=cwd,
                          env={**MINIMAL, 'HOME': str(cwd), **env}, capture_output=True, text=True)


def installed_case(wheel, name):
    """(python, cli, outside directory, the --version text without the newline, the JSON report)."""
    python = install(wheel, name)
    outside = new_dir(f'outside-{name}')
    cli = python.parent / 'distroless-factory'
    shown = installed(cli, ['--version'], outside)
    assert (shown.returncode, shown.stderr) == (0, ''), shown
    assert shown.stdout.endswith('\n') and shown.stdout.count('\n') == 1, repr(shown.stdout)
    done = installed(cli, ['plan', '--config', str(outside / 'absent.yaml'), '--env', 'DEV', '--op-id', OPERATION],
                     outside)
    assert done.returncode == 2, done
    return python, cli, outside, shown.stdout[:-1], json.loads(done.stdout)


class InstalledCliTests(unittest.TestCase):
    maxDiff = None
    SHA_S = 'a' * 40
    SHA_T = 'b' * 40

    def test_8_installed_version_of_a_pinned_build_is_one_stable_line(self):
        python, cli, outside, line, _ = installed_case(pinned_wheel(), 'cli-pinned')
        self.assertEqual(line, f'distroless-factory {PUBLIC}+g{COMMIT} (git {COMMIT})')
        expected = line + '\n'
        runs = {
            'narrow columns': installed(cli, ['--version'], outside, COLUMNS='20'),
            'module': installed([python, '-I', '-B', '-m', 'distroless_factory'], ['--version'], outside),
            'wide columns': installed(cli, ['--version'], outside, COLUMNS='400'),
        }
        for name, done in runs.items():
            with self.subTest(run=name):
                self.assertEqual((done.returncode, done.stdout, done.stderr), (0, expected, ''))
        target = outside / 'redirected'
        with target.open('w') as handle:
            done = subprocess.run([str(cli), '--version'], cwd=outside, env={**MINIMAL, 'HOME': str(outside)},
                                  stdout=handle, stderr=subprocess.PIPE, text=True)
        self.assertEqual((done.returncode, target.read_text(), done.stderr), (0, expected, ''))

    def test_9_installed_version_of_a_development_build_names_no_revision(self):
        code, output, files, out = build(checkout('co-cli-development'))
        self.assertEqual((code, len(files)), (0, 1), output)
        python, cli, outside, line, _ = installed_case(out / files[0], 'cli-development')
        self.assertEqual(line, f'distroless-factory {PUBLIC} revision unavailable')
        self.assertNotIn('+', line)
        self.assertIsNone(SHA.search(line))
        narrow = installed(cli, ['--version'], outside, COLUMNS='20')
        module = installed([python, '-I', '-B', '-m', 'distroless_factory'], ['--version'], outside)
        self.assertEqual([narrow.stdout, module.stdout], [line + '\n'] * 2)

    def test_10_executor_of_a_real_report_matches_the_version_and_the_revision(self):
        # Reading 3, from a plan that stops at the missing configuration: exit 2, no network, no AWS.
        _, _, _, line, report = installed_case(pinned_wheel(), 'report-pinned')
        self.assertEqual(report['outcome'], 'INVALID_INVOCATION')
        self.assertEqual(report['error']['kind'], 'CONFIGURATION')
        executor = report['provenance']['executor']
        self.assertEqual(sorted(executor), ['package', 'revision', 'version'])
        self.assertEqual(executor, {'package': 'distroless-factory', 'revision': COMMIT,
                                    'version': f'{PUBLIC}+g{COMMIT}'})
        self.assertEqual(f"distroless-factory {executor['version']} (git {executor['revision']})", line)
        code, output, files, out = build(checkout('co-report-development'))
        self.assertEqual((code, len(files)), (0, 1), output)
        python, _, _, line, report = installed_case(out / files[0], 'report-development')
        executor = report['provenance']['executor']
        self.assertEqual(executor, {'package': 'distroless-factory', 'revision': None, 'version': PUBLIC})
        self.assertIsNone(executor['revision'])           # the JSON null, not the string "null"
        self.assertIn('"revision": null', json.dumps(report['provenance']['executor']))
        self.assertEqual(line, f'distroless-factory {PUBLIC} revision unavailable')
        # The three readings of both real cases against the request, by the comparisons of §3.2.8.
        for name, wheel, labelled, sha in (('pinned', pinned_wheel(), True, COMMIT),
                                          ('development', out / files[0], False, None)):
            with self.subTest(case=name):
                python, _, outside, line, report = installed_case(wheel, f'readback-{name}')
                identity = read_identity(python, outside, COMMIT)
                self.assertIsNone(readback_failure(PUBLIC, labelled, sha, identity['metadata_version'],
                                                   identity['revision'], line,
                                                   report['provenance']['executor']['revision']))

    def test_11_the_six_comparisons_fail_by_any_difference(self):
        S, T = self.SHA_S, self.SHA_T
        one = (PUBLIC, True, S, f'{PUBLIC}+g{S}', S, f'distroless-factory {PUBLIC}+g{S} (git {S})', S)
        two = (PUBLIC, False, None, PUBLIC, None, f'distroless-factory {PUBLIC} revision unavailable', None)

        def altered(base, **changes):
            names = ('public', 'labelled', 'sha', 'v1', 's1', 'line', 's3')
            return [changes.get(name, value) for name, value in zip(names, base)]

        # The six cases of the table (readings of cases 1 and 2 are the real ones in test 10).
        self.assertIsNone(readback_failure(*one))                                                         # 1
        self.assertIsNone(readback_failure(*two))                                                         # 2
        self.assertIsNone(readback_failure(*altered(one, public='0.1.0', v1=f'0.1.0+g{S}',               # 3
                                                    line=f'distroless-factory 0.1.0+g{S} (git {S})')))
        self.assertIsNone(readback_failure('0.1.0', False, S, '0.1.0', S,                                 # 4
                                           f'distroless-factory 0.1.0 (git {S})', S))
        self.assertEqual(readback_failure(*altered(one, line=f'distroless-factory 9.9.9 (git {S})')), 'V-b')  # 5
        self.assertEqual(readback_failure(*altered(one, line=f'distroless-factory {PUBLIC}+g{S} (git {T})',
                                                   s3=T)), 'R-a')                                         # 6
        # Edges of the contract: each one fails on its own comparison and no other.
        v = f'distroless-factory {PUBLIC}+g{S} (git {S})'
        cases = {
            'V-a': [altered(one, v1=f'{PUBLIC}+g{T}'),                 # another label
                    altered(one, v1=PUBLIC),                           # no label where there is one
                    altered(one, v1=f'{PUBLIC}+{S}'),                  # label without g
                    altered(one, v1=f'{PUBLIC}+g{S}.1'),               # more after the label
                    altered(one, v1='0.1.dev0+g' + S),                 # equal as a version, other text
                    altered(one, v1=f'{PUBLIC}+g{S.upper()}'),
                    altered(one, v1=None),
                    altered(two, v1=f'{PUBLIC}+g{S}'),                 # label where there is none
                    altered(two, v1='0.1.dev0')],
            'V-b': [altered(one, line=f'distroless-factory 0.1.dev0+g{S} (git {S})'),
                    altered(one, line=v + '\n'), altered(one, line='distroless-factory'),
                    altered(one, line=f'distroless-factory {PUBLIC} (git {S})'),
                    altered(two, line=f'distroless-factory 0.1.dev0 revision unavailable')],
            'R-a': [altered(one, s1=T), altered(one, s1=S[:7]), altered(one, s1=None),
                    altered(one, line=f'distroless-factory {PUBLIC}+g{S} revision unavailable'),
                    altered(one, line=f'distroless-factory {PUBLIC}+g{S} (git {S[:7]})')],
            'R-b': [altered(one, s3=T), altered(one, s3=None), altered(one, s3='null'), altered(one, s3=S[:7])],
            'R-c': [],     # shortcut: R-c is implied by V-a (text equality with P+g<S>); only the order is tested
            'A-a': [altered(two, s3='null'), altered(two, s3=S), altered(two, s1=S),
                    altered(two, line=f'distroless-factory {PUBLIC} (git {S})')],
        }
        for code, rows in cases.items():
            for row in rows:
                with self.subTest(code=code, row=row):
                    self.assertEqual(readback_failure(*row), code)
        # R-c alone: the label is the whole text after "+", with S, S1, S2 and S3 all equal.
        self.assertEqual(readback_failure(PUBLIC, True, S, f'{PUBLIC}+g{S}', S, v, S), None)
        # A version where the text comparison and version equality disagree is refused by V-a.
        self.assertEqual(readback_failure('0.1.0', True, S, f'0.1+g{S}', S, f'distroless-factory 0.1+g{S} (git {S})', S),
                         'V-a')
        # The order is the table's: V-a before V-b before R-a before R-b.
        self.assertEqual(readback_failure(*altered(one, v1=f'{PUBLIC}+g{T}', s1=T, s3=T)), 'V-a')
        self.assertEqual(readback_failure(*altered(one, line=f'distroless-factory 9.9.9 (git {T})', s3=T)), 'V-b')
        self.assertEqual(readback_failure(*altered(one, s1=T, s3=T)), 'R-a')
        self.assertEqual(readback_failure(*altered(one, s3=T)), 'R-b')

    def test_12_the_installed_cli_runs_no_git_and_reads_no_git_directory(self):
        # The SHA comes only from the module written at build time: the checkout of the build is gone.
        source = checkout('co-cli-no-git')
        wheel = wheel_of('cli-no-git', source=source, mode='pinned', revision=COMMIT)
        shutil.rmtree(source)
        python = install(wheel, 'cli-no-git')
        cwd = checkout('co-cli-probe')       # a checkout with .git as the working directory
        trap = new_dir('trap-12')
        (trap / 'git').write_text(f'#!/bin/sh\necho "$@" >> {trap / "ran"}\nexit 1\n')
        (trap / 'git').chmod(0o755)
        env = clean_env(PATH=f'{trap}{os.pathsep}{os.environ["PATH"]}')
        config = str(new_dir('config-12') / 'absent.yaml')
        for name, argv in (('--version', ['--version']),
                           ('report', ['plan', '--config', config, '--env', 'DEV', '--op-id', OPERATION])):
            with self.subTest(argv=name):
                code, output = run([python, '-I', '-B', '-c', CLI_PROBE, 'read', json.dumps(argv)], cwd=cwd, env=env)
                self.assertEqual(code, 0, output)
                probed = json.loads(output)
                self.assertEqual(probed['seen'], [])
                if name == '--version':
                    self.assertEqual((probed['code'], probed['out']),
                                     (0, f'distroless-factory {PUBLIC}+g{COMMIT} (git {COMMIT})\n'))
                else:
                    report = json.loads(probed['out'])
                    self.assertEqual(probed['code'], 2)
                    self.assertEqual(report['provenance']['executor']['revision'], COMMIT)
                # The probe and the trap detect what they look for, around the same two paths.
                code, output = run([python, '-I', '-B', '-c', CLI_PROBE, 'control', json.dumps(argv)], cwd=cwd, env=env)
                self.assertEqual(code, 0, output)
                seen = json.loads(output)['seen']
                self.assertTrue(any(event.startswith(('subprocess.Popen', 'os.posix_spawn')) for event in seen), seen)
                self.assertIn('open .git/HEAD', seen)
        self.assertTrue((trap / 'ran').exists())


STATIC = r'''
import ast, json
import distroless_factory, distroless_factory._build_info as info
def imports(path):
    tree = ast.parse(open(path).read())
    return [getattr(node, 'module', None) or node.names[0].name for node in ast.walk(tree)
            if isinstance(node, (ast.Import, ast.ImportFrom))]
calls = [ast.unparse(node) for node in ast.walk(ast.parse(open(info.__file__).read())) if isinstance(node, ast.Call)]
print(json.dumps({'_build_info': imports(info.__file__) + calls, '__init__': imports(distroless_factory.__file__)}))
'''


def vendored_version(python):
    """Version equality and normal form from the ``packaging`` that pip vendors, for reproduction only."""
    def version(text, other=None):
        code, output = run([python, '-I', '-c', 'import json, sys; from pip._vendor.packaging.version import Version; '
                            'a = Version(sys.argv[1]); b = Version(sys.argv[2] or sys.argv[1]); '
                            'print(json.dumps([str(a), a == b]))', text, other or ''])
        if code:
            raise RuntimeError(output)
        return json.loads(output)
    return version


if __name__ == '__main__':
    unittest.main()
