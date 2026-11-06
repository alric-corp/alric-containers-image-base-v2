"""Build hook for the identity of the package (CL-17 §3.2 and §4.1; KI-16, slice 1).

pyproject.toml holds the static metadata. This file adds the version and the build-info of the
wheel, both from src/distroless_factory/_build_info.py (the one source) and the build mode:

- DISTROLESS_FACTORY_BUILD_MODE unset or ``development``: the version is PUBLIC_VERSION
  (``0.1.0.dev0``), with no local label and no revision, and git never runs.
  DISTROLESS_FACTORY_REVISION must be unset.
- ``pinned``: DISTROLESS_FACTORY_REVISION must be the full commit SHA, 40 lowercase hexadecimal
  digits, equal to HEAD of the clean git checkout whose root holds this file. The version is
  ``<PUBLIC_VERSION>+g<SHA>``, and the wheel's _build_info.py carries the SHA. Once the wheel
  is made, its package files are checked against the commit. Only a wheel is made: an sdist
  or an editable build is refused, because neither carries the revision.

Anything else fails the build, and a failed build leaves no artifact. Nothing falls back to a
branch, a tag, a date or a short SHA.

Why this mechanism: setuptools is already the backend, and its own commands (egg_info, build_py,
bdist_wheel, sdist, editable_wheel) are the places where the version is written and the wheel
is made, so a setup.py hook needs no other backend file. setuptools.build_meta passes PEP 517
config settings to the commands only as command-line options, so the mode and the SHA come
from the environment, which pip passes to the backend hooks, build isolation included.
"""
import ast
import email.parser
import hashlib
import os
from pathlib import Path
import re
import subprocess
import zipfile

from setuptools import setup
from setuptools.command.bdist_wheel import bdist_wheel
from setuptools.command.build_py import build_py
from setuptools.command.editable_wheel import editable_wheel
from setuptools.command.egg_info import egg_info
from setuptools.command.sdist import sdist

ROOT = Path(__file__).resolve().parent
PACKAGE = 'distroless_factory'
SOURCE = f'src/{PACKAGE}'
BUILD_INFO = '_build_info.py'
MODE = 'DISTROLESS_FACTORY_BUILD_MODE'
REVISION = 'DISTROLESS_FACTORY_REVISION'
FULL_SHA = re.compile('[0-9a-f]{40}')
UNPINNED = 'REVISION = None\n'


def refuse(message):
    raise SystemExit(f'distroless-factory build refused: {message}')


def git(*args):
    """git on this checkout only: GIT_* variables could point it at another repository."""
    env = {key: value for key, value in os.environ.items() if not key.startswith('GIT_')}
    try:
        done = subprocess.run(['git', '-C', str(ROOT), *args], env=env, capture_output=True, check=False)
    except OSError as error:
        refuse(f'a pinned build needs git: {error}')
    if done.returncode:
        refuse(f'git {" ".join(args)} failed: {done.stderr.decode(errors="replace").strip()}')
    return done.stdout


def pinned_revision():
    """The validated SHA of a pinned build, or None for a development build."""
    mode = os.environ.get(MODE, 'development')
    revision = os.environ.get(REVISION)
    if mode == 'development':
        if revision is not None:
            refuse(f'{REVISION} is set, but only a pinned build ({MODE}=pinned) takes a revision')
        return None
    if mode != 'pinned':
        refuse(f'{MODE} must be "pinned" or "development", not {mode!r}')
    if revision is None or not revision.strip():
        refuse(f'a pinned build needs {REVISION}, the full commit SHA, and it is absent')
    if not FULL_SHA.fullmatch(revision):
        refuse(f'{REVISION} must be the full commit SHA, 40 lowercase hexadecimal digits, not {revision!r}')
    top = Path(os.fsdecode(git('rev-parse', '--show-toplevel').rstrip(b'\n'))).resolve()
    if top != ROOT:
        refuse(f'the source is not the root of a git checkout (git found {top})')
    head = git('rev-parse', '--verify', 'HEAD^{commit}').decode().strip()
    if head != revision:
        refuse(f'{REVISION} {revision} is not the checkout HEAD {head}')
    changes = git('-c', 'core.fsmonitor=false', 'status', '--porcelain=v1', '--untracked-files=all',
                  '--ignore-submodules=none')
    if changes:
        refuse('the checkout differs from its HEAD commit:\n' + changes.decode(errors='replace'))
    return revision


def public_version(text):
    """PUBLIC_VERSION of the build-info source: one assignment of a string literal, read without import."""
    assigned = [node.value for node in ast.parse(text).body if isinstance(node, ast.Assign)
                and any(isinstance(target, ast.Name) and target.id == 'PUBLIC_VERSION' for target in node.targets)]
    if len(assigned) != 1 or not isinstance(assigned[0], ast.Constant) or not isinstance(assigned[0].value, str):
        refuse(f'{SOURCE}/{BUILD_INFO} must assign PUBLIC_VERSION once, to a string literal')
    return assigned[0].value


def wheel_build_info(text, revision):
    """The build-info for the wheel: the source text, with the SHA of a pinned build in its one line."""
    lines = text.splitlines(keepends=True)
    if lines.count(UNPINNED) != 1:
        refuse(f'{SOURCE}/{BUILD_INFO} must have exactly one line {UNPINNED.strip()!r}')
    if revision is None:
        return text
    return ''.join(f"REVISION = '{revision}'\n" if line == UNPINNED else line for line in lines)


TEXT = (ROOT / SOURCE / BUILD_INFO).read_bytes().decode('utf-8')
PINNED = pinned_revision()
PUBLIC = public_version(TEXT)
VERSION = PUBLIC if PINNED is None else f'{PUBLIC}+g{PINNED}'
WHEEL_BUILD_INFO = wheel_build_info(TEXT, PINNED)


def check_against_commit(packaged):
    """Each package file of the wheel is the commit's; the build-info differs only in its revision."""
    committed = {}
    for record in filter(None, git('ls-tree', '-r', '-z', PINNED, '--', SOURCE).split(b'\0')):
        meta, _, name = record.partition(b'\t')
        mode, kind, oid = meta.decode().split()
        committed[os.fsdecode(name).removeprefix(f'{SOURCE}/')] = (mode, kind, oid)
    if packaged.keys() != committed.keys():
        refuse(f'the wheel and the commit hold different files: only in the wheel '
               f'{sorted(packaged.keys() - committed.keys())}, only in the commit '
               f'{sorted(committed.keys() - packaged.keys())}')
    for name, data in sorted(packaged.items()):
        mode, kind, oid = committed[name]
        if kind != 'blob' or mode not in ('100644', '100755'):
            refuse(f'{SOURCE}/{name} is not a regular file in the commit')
        if name == BUILD_INFO:
            expected = wheel_build_info(git('cat-file', 'blob', oid).decode('utf-8'), PINNED).encode('utf-8')
            if data != expected:
                refuse('the wheel build-info is not the commit file with the revision')
        elif hashlib.sha1(b'blob %d\0' % len(data) + data).hexdigest() != oid:
            refuse(f'{PACKAGE}/{name} in the wheel differs from the commit')


def check_wheel(wheel):
    """The wheel just made carries the version and the revision of this build, from one source."""
    with zipfile.ZipFile(wheel) as archive:
        files = {name: archive.read(name) for name in archive.namelist() if not name.endswith('/')}
    metadata = [name for name in files if name.endswith('.dist-info/METADATA')]
    if len(metadata) != 1 or f'{PACKAGE}/{BUILD_INFO}' not in files:
        refuse('the wheel lacks its metadata or its build-info')
    written = email.parser.BytesParser().parsebytes(files[metadata[0]], headersonly=True)['Version']
    namespace = {}
    exec(compile(files[f'{PACKAGE}/{BUILD_INFO}'], BUILD_INFO, 'exec'), namespace)
    found = (written, namespace.get('VERSION'), namespace.get('REVISION'))
    if found != (VERSION, VERSION, PINNED):
        refuse(f'the wheel carries (metadata version, build-info version, revision) {found}, '
               f'not {(VERSION, VERSION, PINNED)}')
    if PINNED is not None:
        check_against_commit({name.removeprefix(f'{PACKAGE}/'): data for name, data in files.items()
                              if name.startswith(f'{PACKAGE}/')})


class EggInfo(egg_info):
    """Every metadata path: setuptools must write the version exactly as the build-info gives it."""

    def run(self):
        if self.distribution.get_version() != VERSION:
            refuse(f'the version {VERSION!r} is not in normal form; setuptools would write '
                   f'{self.distribution.get_version()!r}')
        super().run()


class BuildPy(build_py):
    """The wheel's build-info is always written from the source, never left as a stale copy."""

    def run(self):
        super().run()
        if not self.editable_mode:
            Path(self.build_lib, PACKAGE, BUILD_INFO).write_bytes(WHEEL_BUILD_INFO.encode('utf-8'))


class BdistWheel(bdist_wheel):
    """The wheel is checked once made; a wheel that fails the check is deleted."""

    def run(self):
        super().run()
        wheel = Path(next(path for command, _, path in reversed(self.distribution.dist_files)
                          if command == 'bdist_wheel'))
        try:
            check_wheel(wheel)
        except SystemExit:
            wheel.unlink(missing_ok=True)
            raise


class Sdist(sdist):
    def run(self):
        if PINNED is not None:
            refuse('a pinned build makes only a wheel: an sdist does not carry the revision')
        super().run()


class EditableWheel(editable_wheel):
    def run(self):
        if PINNED is not None:
            refuse('a pinned build makes only a wheel: an editable install reads the checkout, '
                   'not the build-info')
        super().run()


setup(version=VERSION, cmdclass={'egg_info': EggInfo, 'build_py': BuildPy, 'bdist_wheel': BdistWheel,
                                 'sdist': Sdist, 'editable_wheel': EditableWheel})
