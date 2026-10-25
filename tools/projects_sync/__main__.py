"""Command line of the dry-run planner.

    python -m projects_sync plan (--live | --github-snapshot FILE) --git-dir DIR [options]

Exit status: 0, the plan was written from complete inputs; 2, usage error;
3, the plan was written from a partial read; 4, an input does not follow its
format or the Git directory is not a clone. Nothing is ever written to GitHub.
"""

import argparse
import pathlib
import sys

from . import ORG, PROJECT_NUMBER, REPO, TARGET_BRANCH, __version__
from .planner import build_plan
from .sources import (GitOracle, InputError, SourceError, dump_json, fetch_github, gh_runner, load_github_snapshot,
                      load_ledger, load_publication_manifest, load_state, redact)


def build_parser():
    parser = argparse.ArgumentParser(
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
    plan.add_argument('--manifest', type=pathlib.Path, help='publication manifest of the approved drafts')
    plan.add_argument('--state', type=pathlib.Path, help="the writer's local state (sync-state.v1)")
    plan.add_argument('--git-dir', type=pathlib.Path, required=True, help='a worktree of the local clone')
    plan.add_argument('--target-branch', default=TARGET_BRANCH, help='branch used to verify integration')
    plan.add_argument('--save-snapshot', type=pathlib.Path, help='also write the GitHub snapshot that was read')
    plan.add_argument('--out', type=pathlib.Path, help='write the plan to this file instead of stdout')
    return parser


def main(argv=None, gh=None, git=None, stdout=None, stderr=None):
    stdout = stdout or sys.stdout
    stderr = stderr or sys.stderr
    try:
        args = build_parser().parse_args(argv)
    except SystemExit as stop:
        return stop.code if isinstance(stop.code, int) else 2
    if args.ledger_update and not args.ledger:
        stderr.write('projects_sync: --ledger-update needs --ledger\n')
        return 2
    oracle = GitOracle(args.git_dir, runner=git)
    try:
        if oracle.resolve('HEAD') is None:
            raise InputError('%s is not a worktree of a Git clone' % args.git_dir.name)
        if args.live:
            github = fetch_github(gh or gh_runner, args.org, args.repo, args.project)
        else:
            github = load_github_snapshot(args.github_snapshot)
        ledger = load_ledger(args.ledger, args.ledger_update) if args.ledger else None
        manifest = load_publication_manifest(args.manifest) if args.manifest else None
        state = load_state(args.state)
    except (InputError, SourceError, OSError) as error:
        stderr.write('projects_sync: %s\n' % redact(error))
        return 4
    plan = build_plan(github, oracle, ledger=ledger, manifest=manifest, state=state, org=args.org, repo=args.repo,
                      target_branch=args.target_branch)
    if args.save_snapshot:
        args.save_snapshot.write_text(dump_json(github), encoding='utf-8')
    text = dump_json(plan)
    if args.out:
        args.out.write_text(text, encoding='utf-8')
    else:
        stdout.write(text)
    stderr.write('projects_sync: %(operations)d operations (%(executable_operations)d executable), %(conflicts)d '
                 'conflicts, %(invalid)d invalid, %(ignored)d ignored, %(signals)d signals' % plan['summary']
                 + ('; partial read\n' if plan['partial'] else '\n'))
    return 3 if plan['partial'] else 0


if __name__ == '__main__':
    sys.exit(main())
