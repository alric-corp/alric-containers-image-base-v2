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

The tests are numbered as the verifications of the KI-16 request. The read-backs are the first
reading of CL-17 §3.2.8 (the installed metadata); ``--version`` and ``executor.revision`` are
slice 2.
"""
import hashlib
import itertools
import json
import os
from pathlib import Path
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
