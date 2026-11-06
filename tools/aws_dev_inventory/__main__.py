"""Command line of the KI-09 inventory and read-back.

    PYTHONPATH=<root> python -P -m tools.aws_dev_inventory {inventory,readback,role}
        --profile PROFILE --expected-arn ARN --out DIR [options]

Arguments the owner gives in every phase:
  --profile          the owner's named profile; not empty and never ``default``
  --expected-arn     the identity of the owner's authorization (AUT-1/AUT-4), an ARN of the DEV account
  --out              a directory that does not exist and is not inside any Git worktree
Optional:
  --principal ARN            (inventory) a principal declared for I-07; repeatable
  --accepted-trust NAME=SHA  (inventory, readback) a role of the GitHub provider or with AlricDev that the
                             owner accepted, with the SHA-256 of its trust (cl10-4.10-v2); repeatable
  --expected-trust-sha256 H  (role) the trust hash of a reference read, to detect a change
  --expected-inline-sha256 H (role) the inline policy hash of a reference read, to detect a change

Exit status:
  0  GO (inventory) or PASS (readback, role)
  1  NO_GO or FAIL; the evidence is written
  2  usage error; nothing is read or written
  3  a precondition is refused (environment, worktree not clean, --out); nothing is read or written
  4  the identity is not the expected one, or its read did not conclude; stopped after it, evidence written
  5  credentials or configuration (CLI 253); stopped, evidence written
  6  invalid command (CLI 252), a defect of this tool; stopped, evidence written
  70 internal defect: an operation or host outside the closed list (stopped, evidence written), or an
     unexpected error of this tool (stopped; the evidence is absent or incomplete; the message names
     only the error class and where it happened, never a value read)

Supported invocation (F4 of the KI-09 review), from the root of a clean worktree at the SHA of the run::

    PYTHONPATH=<absolute root of the worktree> python -P -m tools.aws_dev_inventory <phase> ...

``-P`` keeps the current directory out of ``sys.path``, so the root must come from ``PYTHONPATH``.
The literal form without ``PYTHONPATH`` is NOT supported: it ends in "No module named 'tools'"
before this code runs, so the tool cannot say anything about it. Before any read, the tool checks
that ``PYTHONPATH`` is one absolute entry that is, resolved, the Git root of the worktree the package
was imported from; anything else ends in status 3. The check covers the invocation only: it changes no
shell configuration, ``pyproject.toml`` or packaging. It does not prove the interpreter, the
environment or the file system are the owner's; it proves the package comes from the worktree whose
HEAD and cleanliness the evidence records. ``PYTHONPATH`` puts the root before the standard library: a
top-level module in the root with a standard library name would shadow it (the root has none). The
interpreter needs boto3 and botocore, the ``aws`` extra of pyproject.toml.
"""

import argparse
import datetime
import os
import pathlib
import re
import subprocess
import sys
import traceback

from . import ACCOUNT
from . import evidence, phases
from . import requirements as req
from .canonical import sha256_hex
from .reading import Executor
from .session import Clients, EnvironmentRefused, Guard, open_session, refused_environment

ROOT = pathlib.Path(__file__).resolve().parents[2]
_SHA256 = re.compile(r'^[0-9a-f]{64}$')
_EXPECTED_ARN = re.compile(rf'^arn:aws:(iam|sts)::{ACCOUNT}:[A-Za-z0-9+=,.@_/-]+$')
_ROLE_NAME = re.compile(r'^[A-Za-z0-9+=,.@_-]{1,64}$')
EXIT = {'GO': 0, 'PASS': 0, 'NO_GO': 1, 'FAIL': 1, 'usage': 2, 'precondition': 3, 'identity': 4,
        'credentials-or-configuration': 5, 'invalid-command': 6, 'internal-defect': 70}


class UsageError(Exception):
    pass


class PreconditionError(Exception):
    pass


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise UsageError(message)


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%fZ')


def parse(argv):
    parser = _Parser(prog='python -P -m tools.aws_dev_inventory', add_help=True)
    parser.add_argument('phase', choices=phases.PHASES)
    parser.add_argument('--profile', required=True)
    parser.add_argument('--expected-arn', required=True)
    parser.add_argument('--out', required=True)
    parser.add_argument('--principal', action='append', default=[])
    parser.add_argument('--accepted-trust', action='append', default=[])
    parser.add_argument('--expected-trust-sha256')
    parser.add_argument('--expected-inline-sha256')
    args = parser.parse_args(argv)
    if not args.profile.strip() or args.profile == 'default':
        raise UsageError('--profile must be a named profile, not empty and not default')
    if not _EXPECTED_ARN.match(args.expected_arn):
        raise UsageError('--expected-arn must be an IAM or STS ARN of the DEV account')
    if args.principal and args.phase != 'inventory':
        raise UsageError('--principal belongs to the inventory phase')
    if args.accepted_trust and args.phase == 'role':
        raise UsageError('--accepted-trust belongs to the inventory and readback phases')
    if (args.expected_trust_sha256 or args.expected_inline_sha256) and args.phase != 'role':
        raise UsageError('--expected-*-sha256 belong to the role phase')
    for value in (args.expected_trust_sha256, args.expected_inline_sha256):
        if value is not None and not _SHA256.match(value):
            raise UsageError('a SHA-256 must be 64 lower-case hexadecimal characters')
    accepted = {}
    for item in args.accepted_trust:
        name, _, digest = item.partition('=')
        if not _ROLE_NAME.match(name) or not _SHA256.match(digest) or name in accepted:
            raise UsageError('--accepted-trust must be NAME=SHA256, once per name')
        accepted[name] = digest
    for arn in args.principal:
        try:
            phases._principal(arn)
        except ValueError as error:
            raise UsageError(str(error)) from None
    return args, phases.Options(expected_arn=args.expected_arn, principals=tuple(args.principal),
                                accepted_trusts=accepted, expected_trust_sha256=args.expected_trust_sha256,
                                expected_inline_sha256=args.expected_inline_sha256)


def repository_state(root):
    """(HEAD, clean) of the worktree that holds this tool; the evidence is bound to that SHA."""
    def git(*command):
        done = subprocess.run(['git', '-C', str(root), *command], capture_output=True, text=True,
                              env={'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'LC_ALL': 'C'})
        if done.returncode != 0:
            raise PreconditionError('the tool is not inside a Git worktree')
        return done.stdout
    head = git('rev-parse', 'HEAD').strip()
    status = git('status', '--porcelain=v1', '--untracked-files=all')
    return head, status == ''


def check_out(out):
    """The directory the evidence goes to, refused when it exists or when it is inside a Git worktree.

    Both the path as given and its effective destination are checked: a symbolic link among the
    ancestors (``alias/report`` with ``alias`` pointing into a repository) cannot carry the evidence
    into a worktree. The evidence is then written to the effective destination checked here. The
    check is made before the first call; a change of the file system between the check and the
    write (a link created afterwards) is not covered.
    """
    path = pathlib.Path(out).expanduser()
    path = path if path.is_absolute() else pathlib.Path.cwd() / path
    if path.exists() or path.is_symlink():
        raise PreconditionError('--out already exists')
    effective = pathlib.Path(os.path.realpath(path))
    if effective.exists() or effective.is_symlink():
        raise PreconditionError('--out already exists')
    for candidate in (pathlib.Path(os.path.normpath(path)), effective):
        for ancestor in [candidate, *candidate.parents]:
            if os.path.lexists(ancestor / '.git'):
                raise PreconditionError('--out is inside a Git worktree')
    return effective


def internal_defect(error):
    """Exit 70 for an unexpected error: the class and the innermost frame, never the message.

    A message could carry a value read (a key of a document, for instance); the class and the place
    are enough to find the defect, and an uncaught exception would end with status 1, which this
    tool reserves for NO_GO/FAIL with evidence written.
    """
    frames = traceback.extract_tb(error.__traceback__)
    where = f' at {os.path.basename(frames[-1].filename)}:{frames[-1].lineno}' if frames else ''
    print(f'stopped: internal defect ({error.__class__.__name__}{where}); the evidence is absent or incomplete',
          file=sys.stderr)
    return EXIT['internal-defect']


def check_invocation(environ, root):
    """The supported recipe: ``PYTHONPATH`` is one absolute entry, the Git root of the worktree of the package."""
    value = environ.get('PYTHONPATH', '')
    if not value or os.pathsep in value or not os.path.isabs(value):
        raise PreconditionError('PYTHONPATH must be one absolute entry: the root of this worktree')
    done = subprocess.run(['git', '-C', str(root), 'rev-parse', '--show-toplevel'], capture_output=True, text=True,
                          env={'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'LC_ALL': 'C'})
    if done.returncode != 0:
        raise PreconditionError('the tool is not inside a Git worktree')
    top = os.path.realpath(done.stdout.strip())
    if os.path.realpath(value) != top or os.path.realpath(root) != top:
        raise PreconditionError('PYTHONPATH is not the Git root of the worktree this tool was imported from')


def main(argv=None, *, environ=None, session_factory=None, state=None, clock=utc_now, table_path=None, root=ROOT,
         enforce_recipe=False):
    # shortcut: the recipe is enforced only by the real entry point (``enforce_recipe``); the unit tests
    # drive ``main`` with a synthetic environment and cover the check apart. Upgrade if main gets a second caller.
    environ = os.environ if environ is None else environ
    if enforce_recipe:
        try:
            check_invocation(environ, root)
        except PreconditionError as error:
            print(f'refused: {error}', file=sys.stderr)
            return EXIT['precondition']
    try:
        args, options = parse(sys.argv[1:] if argv is None else argv)
    except UsageError as error:
        print(f'usage error: {error}', file=sys.stderr)
        return EXIT['usage']
    try:
        refused = refused_environment(environ)
        if refused:
            raise PreconditionError(f'refused environment variables: {refused}')
        out = check_out(args.out)
        sha, clean = (state or repository_state)(root)
        if not clean:
            raise PreconditionError('the worktree is not clean; the evidence must be bound to HEAD')
        table, raw = req.load(table_path or req.TABLE_PATH)
    except (PreconditionError, req.TableError) as error:
        print(f'refused: {error}', file=sys.stderr)
        return EXIT['precondition']

    guard = Guard(phases.ALLOWED[args.phase])
    started = clock()
    try:
        session = (session_factory or (lambda g, p: open_session(g, profile=p)))(guard, args.profile)
        clients = Clients(session, guard)
        outcome = phases.run(args.phase, Executor(clients, clock), options, table, phases.RepositoryFiles(root), clock)
    except EnvironmentRefused as error:
        print(f'refused: {error}', file=sys.stderr)
        return EXIT['precondition']
    except Exception as error:  # ProfileNotFound and other configuration facts before the first call
        if error.__class__.__module__.startswith('botocore'):
            print(f'stopped: configuration ({error.__class__.__name__})', file=sys.stderr)
            return EXIT['credentials-or-configuration']
        return internal_defect(error)
    try:
        checks, static = phases.load_checks()
        meta = {'sha': sha, 'profile': args.profile, 'identity_arn': evidence.identity_arn(outcome),
                'started_at': started, 'finished_at': clock(),
                'requirements_table': {'rows': len(table['rows']), 'sha256': sha256_hex(raw),
                                       'source': table.get('source')},
                'sends': len(guard.sends)}
        document, final = evidence.build(outcome, checks, static, meta)
        path = evidence.write(out, args.phase, document)
    except Exception as error:  # noqa: BLE001 - any defect here must not look like a NO_GO with evidence
        return internal_defect(error)
    counts = {result: sum(1 for line in outcome.lines if line.result == result)
              for result in (phases.PASS, phases.FAIL, phases.NOT_PROVEN, phases.OBSERVED)}
    print(f'{args.phase}: {final} {counts}; evidence in {path}')
    if outcome.stopped is not None:
        return EXIT[outcome.stopped['reason']]
    return EXIT[final]


if __name__ == '__main__':
    sys.exit(main(enforce_recipe=True))
