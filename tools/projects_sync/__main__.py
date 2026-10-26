"""Command line of the dry-run planner.

    python -m projects_sync plan (--live | --github-snapshot FILE) --git-dir DIR [options]

Exit status: 0, the plan was written from complete inputs; 2, usage error or a
refused output destination; 3, the plan was written from a partial read; 4, an
input does not follow its format or the Git directory is not a clone. Nothing
is ever written to GitHub, and files are written only inside --output-dir.
Usage errors never repeat the values typed on the command line.
"""

import argparse
import contextlib
import os
import pathlib
import re
import stat
import sys
import tempfile

from . import ORG, PROJECT_NUMBER, REPO, TARGET_BRANCH, __version__
from .planner import build_plan
from .sources import (GitOracle, InputError, SourceError, check_text, dump_json, fetch_github, gh_runner,
                      load_github_snapshot, load_ledger, load_publication_manifest, load_state, redact)

_PIN_RE = re.compile(r'[0-9a-f]{64}')
_QUOTED_RE = re.compile(r"'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"")


class OutputError(Exception):
    """An output destination was refused before anything was written."""


class UsageError(Exception):
    """The command line is invalid. The message still holds the values typed; see ``_usage_message``."""


class _Parser(argparse.ArgumentParser):
    """An ArgumentParser that prints nothing on error, so no value reaches stderr before it is masked."""

    def error(self, message):
        raise UsageError(message)


def _usage_message(message):
    """Keep only the parser's own words: quoted values become '…' and lists of typed arguments are dropped."""
    head = message.split(':', 1)[0]
    if head in ('unrecognized arguments', 'ambiguous option'):
        return head
    return redact(_QUOTED_RE.sub("'…'", message))


def build_parser():
    parser = _Parser(
        prog='projects_sync',
        description='Dry-run reconciliation planner for the GitHub Project of the Factory Distroless V2. '
                    'It reads and plans; it never writes to GitHub.')
    parser.add_argument('--version', action='version', version='%(prog)s ' + __version__)
    commands = parser.add_subparsers(dest='command', required=True)
    plan = commands.add_parser('plan', help='print the plan of operations')
    source = plan.add_mutually_exclusive_group(required=True)
    source.add_argument('--live', action='store_true', help='read GitHub now with gh api graphql queries')
    source.add_argument('--github-snapshot', type=pathlib.Path, help='read a snapshot written by --save-snapshot')
    plan.add_argument('--org', default=ORG)
    plan.add_argument('--repo', default=REPO)
    plan.add_argument('--project', type=int, default=PROJECT_NUMBER)
    plan.add_argument('--ledger', type=pathlib.Path, help='Work Ledger export (ledger-snapshot.v1)')
    plan.add_argument('--ledger-update', type=pathlib.Path, action='append', default=[],
                      help='partial update applied after the export, in order; repeatable')
    plan.add_argument('--ledger-sha256', action='append', default=[],
                      help='SHA-256 of a Ledger file as announced by the Conductor; repeatable')
    plan.add_argument('--manifest', type=pathlib.Path, help='publication manifest of the approved drafts')
    plan.add_argument('--state', type=pathlib.Path, help="the writer's local state (sync-state.v1)")
    plan.add_argument('--git-dir', type=pathlib.Path, required=True, help='a worktree of the local clone')
    plan.add_argument('--target-branch', default=TARGET_BRANCH, help='branch used to verify integration')
    plan.add_argument('--output-dir', type=pathlib.Path,
                      help='the only directory where files are written; it must be outside any Git working tree')
    plan.add_argument('--save-snapshot', type=pathlib.Path,
                      help='also write the normalized GitHub snapshot, inside --output-dir')
    plan.add_argument('--out', type=pathlib.Path, help='write the plan to this file inside --output-dir')
    return parser


def _git_metadata(directory):
    """Return the nearest directory, from this one upwards, that is or holds Git metadata."""
    for candidate in (directory, *directory.parents):
        if candidate.name == '.git' or os.path.lexists(candidate / '.git'):
            return candidate
        if (candidate / 'HEAD').is_file() and (candidate / 'objects').is_dir() and (candidate / 'refs').is_dir():
            return candidate
    return None


def _output_area(directory):
    try:
        area = directory.resolve(strict=True)
    except (OSError, RuntimeError):
        raise OutputError('--output-dir does not exist') from None
    if not area.is_dir():
        raise OutputError('--output-dir is not a directory')
    return area


def _destination(area, name, option):
    """Resolve a destination inside the output area without following links."""
    path = name if name.is_absolute() else area / name
    if path.name in ('', '.', '..'):
        raise OutputError('%s must name a file' % option)
    try:
        parent = path.parent.resolve(strict=True)
    except (OSError, RuntimeError):
        raise OutputError('%s: the directory does not exist' % option) from None
    if parent != area and area not in parent.parents:
        raise OutputError('%s must be inside --output-dir' % option)
    if _git_metadata(parent):
        raise OutputError('%s is inside a Git working tree or a Git directory' % option)
    target = parent / path.name
    try:
        mode = os.lstat(target).st_mode
    except FileNotFoundError:
        return target
    if not stat.S_ISREG(mode):
        raise OutputError('%s exists and is not a regular file; links are never followed' % option)
    return target


def _protected(paths):
    """Identities of the input files, which an output must never replace."""
    found = set()
    for path in paths:
        with contextlib.suppress(OSError):
            info = os.stat(path)
            found.add((info.st_dev, info.st_ino))
            found.add(str(pathlib.Path(path).resolve()))
    return found


def _check_targets(targets, protected):
    for option, target in targets.items():
        identities = {str(target)}
        with contextlib.suppress(FileNotFoundError):
            info = os.lstat(target)
            identities.add((info.st_dev, info.st_ino))
        if identities & protected:
            raise OutputError('%s would replace an input file' % option)


def _write(target, text):
    """Write a new file next to the target and rename it over the target, which replaces a link instead of following it."""
    descriptor, temporary = tempfile.mkstemp(dir=target.parent, prefix='.%s.' % target.name, suffix='.tmp')
    try:
        with os.fdopen(descriptor, 'w', encoding='utf-8') as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, target)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(temporary)
        raise


def _usage(stderr, message):
    stderr.write('projects_sync: %s\n' % redact(message))
    return 2


def main(argv=None, gh=None, git=None, stdout=None, stderr=None):
    stdout = stdout or sys.stdout
    stderr = stderr or sys.stderr
    try:
        args = build_parser().parse_args(argv)
    except UsageError as error:
        return _usage(stderr, _usage_message(str(error)))
    except SystemExit as stop:
        return stop.code if isinstance(stop.code, int) else 2
    values = [value for value in vars(args).values() if value is not None]
    if any('\x00' in str(item) for value in values for item in (value if isinstance(value, list) else [value])):
        return _usage(stderr, 'an argument contains a NUL character')
    if args.ledger_update and not args.ledger:
        return _usage(stderr, '--ledger-update needs --ledger')
    if args.ledger_sha256 and not args.ledger:
        return _usage(stderr, '--ledger-sha256 needs --ledger')
    if not all(_PIN_RE.fullmatch(pin) for pin in args.ledger_sha256):
        return _usage(stderr, '--ledger-sha256 takes 64 lowercase hex characters')
    if (args.out or args.save_snapshot) and not args.output_dir:
        return _usage(stderr, '--out and --save-snapshot need --output-dir')
    targets = {}
    try:
        if args.output_dir:
            area = _output_area(args.output_dir)
            for option, value in (('--out', args.out), ('--save-snapshot', args.save_snapshot)):
                if value is not None:
                    targets[option] = _destination(area, value, option)
            if len(set(targets.values())) < len(targets):
                raise OutputError('--out and --save-snapshot name the same file')
    except OutputError as error:
        return _usage(stderr, str(error))
    oracle = GitOracle(args.git_dir, runner=git)
    try:
        for option, value in (('--org', args.org), ('--repo', args.repo), ('--target-branch', args.target_branch)):
            check_text(value, option)  # before Git, GitHub or the planner see the value
        if oracle.resolve('HEAD') is None:
            raise InputError('%s is not a worktree of a Git clone' % args.git_dir.name)
        if args.live:
            github = fetch_github(gh or gh_runner, args.org, args.repo, args.project)
        else:
            github = load_github_snapshot(args.github_snapshot)
        ledger = load_ledger(args.ledger, args.ledger_update, args.ledger_sha256) if args.ledger else None
        manifest = load_publication_manifest(args.manifest) if args.manifest else None
        state = load_state(args.state)
        inputs = [args.github_snapshot, args.ledger, args.manifest, args.state] + list(args.ledger_update)
        if args.manifest:
            inputs += [args.manifest.parent / entry['file'] for entry in manifest]
        _check_targets(targets, _protected(path for path in inputs if path is not None))
        plan = build_plan(github, oracle, ledger=ledger, manifest=manifest, state=state, org=args.org, repo=args.repo,
                          target_branch=args.target_branch)
    except OutputError as error:
        return _usage(stderr, str(error))
    except (InputError, SourceError, OSError) as error:
        stderr.write('projects_sync: %s\n' % redact(error))
        return 4
    text = dump_json(plan)
    try:
        if '--save-snapshot' in targets:
            _write(targets['--save-snapshot'], dump_json(github))
        if '--out' in targets:
            _write(targets['--out'], text)
        else:
            stdout.write(text)
    except OSError as error:
        stderr.write('projects_sync: %s\n' % redact(error))
        return 4
    stderr.write('projects_sync: %(operations)d operations (%(executable_operations)d executable), %(conflicts)d '
                 'conflicts, %(invalid)d invalid, %(ignored)d ignored, %(signals)d signals' % plan['summary']
                 + ('; partial read\n' if plan['partial'] else '\n'))
    return 3 if plan['partial'] else 0


if __name__ == '__main__':
    sys.exit(main())
