#!/usr/bin/env python3
"""Approval by policy, DEV (D20, D51; #219): the evidence document of one release, from files.

    approval_evidence_dev.py --repository <owner/name> --release r<run>-a<attempt> --units "<unit> ..."
        --units-document <units.json> --build-run <run.json> --reports <dir>
        --smoke-root <dir> --smoke <unit>=r<run>-a<attempt> [--smoke ...] --out <evidence.json>

It reads only files the workflow put there, and writes one document for ``distroless-factory
approve-by-policy``. It calls nothing: no AWS, no network, no GitHub. The workflow fetches each file
by the exact run and attempt, through the Actions API, before this script runs.

What it reads, and what each must be, or the script ends with 1 and writes no document:

- ``--units-document``: ``distroless-factory units list --format json`` of the installed, pinned
  CLI. Every unit of ``--units`` must be in it; its members come from there, never from a list here.
- ``--build-run``: the Actions API object of the build run of the release, by run and attempt. It
  must be ``build-scan-publish-dev.yml`` of this repository, on ``develop``, completed with
  ``success``, with the id and the attempt the release id names. Its ``head_sha`` is the source commit.
- ``--reports``: the ``reports`` directory of the ``scan-evidence-<attempt>`` artifact of that run.
  A unit a route gate claims (``COVERAGE_GATES``) gets a statement with what each decision of the
  gate says: PASSED only when every decision file exists, parses and has an accepted result. Anything
  else is written as found (MISSING, UNREADABLE, the result itself), never repaired: the CLI refuses
  it. A unit no gate claims gets a statement that requires nothing (owner answer P3 (a) of D51).
- ``--smoke-root/<unit>/``: ``run.json`` (the Actions API object of the consumer smoke run named by
  ``--smoke``), ``summary/consumer-smoke-summary.json`` and ``platforms/**/consumer-smoke-*.json``
  of that run. The run must be ``consumer-smoke-dev.yml`` of this repository, on ``develop``,
  completed, with that id and attempt. The summary and the reports must be of that run. The digests
  written are the index digests every platform report consumed, when they agree; otherwise none.

Mechanism and limits. The route gates are a table here, pinned by a contract test to the gate scripts
the build workflow runs: a gate the workflow gains and this table lacks fails that test. The table
says which members a gate claims; it does not prove a recipe uses the route, and it is replaced by
the single gate of D41 when that lands. A file is trusted as the content of the artifact the workflow
downloaded: this script does not see the download. The document carries no account, role or bucket.

Exit status: 0 document written; 1 a source is not what it must be (no document); 2 usage.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

EVIDENCE_RECORD, EVIDENCE_SCHEMA_VERSION = 'approval-evidence', 1
BUILD_WORKFLOW = '.github/workflows/build-scan-publish-dev.yml'
SMOKE_WORKFLOW = '.github/workflows/consumer-smoke-dev.yml'
BRANCH = 'develop'
PASSED, MISSING, UNREADABLE = 'PASSED', 'MISSING', 'UNREADABLE'
LIMIT = 4_000_000
RELEASE = re.compile(r'r([1-9][0-9]*)-a([1-9][0-9]*)')
SHA = re.compile(r'[0-9a-f]{40}')
NAME = re.compile(r'[a-z0-9][a-z0-9-]{0,62}')
DIGEST = re.compile(r'sha256:[0-9a-f]{64}')
REPOSITORY = re.compile(r'[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+')

# The route gates of build-scan-publish-dev.yml: the members each claims, its decision files under
# ``reports/`` with the results that pass, and where a decision names the members it judged.
COVERAGE_GATES = (
    {'gate': 'node_gate', 'members': ('nodejs22', 'nodejs22-dev'),
     'decisions': (('node-source/decision.json', ('PASS_BUILD',)), ('node-complement/decision.json', ('PASS',))),
     'members_from': ('node-complement/decision.json', 'images')},
    {'gate': 'dotnet_gate', 'members': ('dotnet10', 'dotnet10-dev'),
     'decisions': (('dotnet-source/decision.json', ('PASS_BUILD',)),),
     'members_from': ('dotnet-source/decision.json', 'members')},
)


class Refused(Exception):
    """A source is not what it must be: no document is written."""


def _sha256(data):
    return hashlib.sha256(data).hexdigest()


def _read(path):
    """The bytes of a regular file that is no link, or None when there is no such file."""
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        return None
    data = path.read_bytes()
    if len(data) > LIMIT:
        raise Refused(f'{path.name}: more than {LIMIT} bytes')
    return data


def _object(data):
    """The JSON object of ``data``, or None when it is not one."""
    try:
        value = json.loads(data.decode('utf-8'))
    except (ValueError, UnicodeDecodeError):
        return None
    return value if isinstance(value, dict) else None


def _required_object(path, what):
    data = _read(path)
    if data is None:
        raise Refused(f'{what}: the file is absent')
    value = _object(data)
    if value is None:
        raise Refused(f'{what}: not a JSON object')
    return value, _sha256(data)


def run_identity(run, *, workflow, repository, run_id, attempt, what, conclusions):
    """Check an Actions API run object; returns its head_sha. Anything else is refused."""
    found = (run.get('path'), (run.get('repository') or {}).get('full_name'), run.get('head_branch'),
             str(run.get('id')), str(run.get('run_attempt')), run.get('status'))
    if found != (workflow, repository, BRANCH, run_id, attempt, 'completed'):
        raise Refused(f'{what}: not the completed run {run_id} attempt {attempt} of {workflow} on {BRANCH} '
                      f'of this repository')
    if run.get('conclusion') not in conclusions:
        raise Refused(f'{what}: the conclusion is {run.get("conclusion")}')
    head_sha = run.get('head_sha')
    if not isinstance(head_sha, str) or SHA.fullmatch(head_sha) is None:
        raise Refused(f'{what}: no head_sha')
    return head_sha


def unit_members(document, units):
    """{unit: members} for ``units``, from the units document of the installed CLI."""
    listed = document.get('units') if isinstance(document, dict) else None
    if not isinstance(listed, list):
        raise Refused('the units document has no list of units')
    known = {}
    for item in listed:
        if not (isinstance(item, dict) and isinstance(item.get('unit_id'), str) and isinstance(item.get('members'), list)
                and item['members'] and all(isinstance(name, str) and NAME.fullmatch(name) for name in item['members'])):
            raise Refused('the units document has a unit that is not of its form')
        known[item['unit_id']] = tuple(item['members'])
    absent = [unit for unit in units if unit not in known]
    if absent:
        raise Refused('not units of the catalog of the installed CLI: ' + ', '.join(absent))
    return {unit: known[unit] for unit in units}


def coverage_statement(unit, members, reports):
    """The coverage statement of one unit, from the decisions of the gate that claims its members."""
    claiming = [gate for gate in COVERAGE_GATES if set(gate['members']) & set(members)]
    if not claiming:
        return {'unit': unit, 'required': False, 'gate': None, 'result': None, 'members': []}, {}
    if len(claiming) > 1:
        raise Refused(f'{unit}: more than one route gate claims its members')
    gate = claiming[0]
    sources, problems, parsed = {}, [], {}
    for name, accepted in gate['decisions']:
        data = _read(Path(reports) / name) if reports is not None else None
        if data is None:
            problems.append(f'{name}: {MISSING}')
            continue
        sources[name] = _sha256(data)
        decision = _object(data)
        if decision is None:
            problems.append(f'{name}: {UNREADABLE}')
            continue
        parsed[name] = decision
        if decision.get('result') not in accepted:
            problems.append(f'{name}: {decision.get("result")}')
    source, key = gate['members_from']
    named = parsed.get(source, {}).get(key)
    judged = sorted(str(name) for name in named) if isinstance(named, (list, dict)) else []
    statement = {'unit': unit, 'required': True, 'gate': gate['gate'],
                 'result': PASSED if not problems else '; '.join(problems), 'members': judged}
    return statement, sources


def smoke_summary(unit, members, run_id, attempt, repository, root):
    """The smoke evidence of one unit and the SHA-256 of each file it came from."""
    base = Path(root) / unit
    run, run_sha = _required_object(base / 'run.json', f'{unit}: the consumer smoke run')
    run_identity(run, workflow=SMOKE_WORKFLOW, repository=repository, run_id=run_id, attempt=attempt,
                 what=f'{unit}: the consumer smoke run', conclusions=('success', 'failure'))
    identity = f'r{run_id}-a{attempt}'
    summary, summary_sha = _required_object(base / 'summary' / 'consumer-smoke-summary.json',
                                            f'{unit}: the consumer smoke summary')
    if (summary.get('record'), summary.get('schema_version'), summary.get('environment'), summary.get('run'),
            summary.get('unit')) != ('consumer-smoke-dev-summary', 1, 'DEV', identity, unit):
        raise Refused(f'{unit}: the summary is not the one of run {identity} for this unit')
    platforms = summary.get('platforms')
    if not isinstance(platforms, dict) or not all(isinstance(key, str) and isinstance(value, str)
                                                  for key, value in platforms.items()):
        raise Refused(f'{unit}: the summary has no platforms')
    result = summary.get('result')
    if not isinstance(result, str) or not isinstance(summary.get('release'), str):
        raise Refused(f'{unit}: the summary has no result or release')
    if (run.get('conclusion') == 'success') != (result == PASSED):
        # A green run with a summary that is not PASSED, or the reverse: neither is taken.
        result = f'INCONSISTENT: the run is {run.get("conclusion")} and the summary is {result}'
    sources = {'run': run_sha, 'summary': summary_sha, 'reports': {}}
    consumed = {}
    directory = base / 'platforms'
    for path in sorted(directory.rglob('consumer-smoke-*.json')) if directory.is_dir() else []:
        data = _read(path)
        report = _object(data) if data is not None else None
        if report is None or report.get('record') != 'consumer-smoke-dev':
            continue
        if (report.get('run'), report.get('release'), report.get('unit')) != (identity, summary['release'], unit):
            continue
        platform = report.get('platform')
        if not isinstance(platform, str) or platform in consumed:
            consumed = None    # a platform reported twice: no digest is taken
            break
        found = report.get('members')
        digests = {item.get('artifact'): item.get('index_digest') for item in found
                   if isinstance(item, dict)} if isinstance(found, list) else {}
        consumed[platform] = digests
        sources['reports'][platform] = _sha256(data)
    digests = {}
    if consumed and sorted(consumed) == sorted(platforms):
        first = next(iter(consumed.values()))
        same = all(value == first for value in consumed.values())
        formed = (sorted(first) == sorted(members)
                  and all(isinstance(value, str) and DIGEST.fullmatch(value) for value in first.values()))
        if same and formed:
            digests = {name: first[name] for name in members}
    return ({'unit': unit, 'release': summary['release'], 'result': result, 'platforms': dict(platforms),
             'digests': digests, 'run': run_id, 'attempt': attempt}, sources)


def collect(args):
    if REPOSITORY.fullmatch(args.repository) is None:
        raise Refused('--repository is not owner/name')
    release = RELEASE.fullmatch(args.release)
    if release is None:
        raise Refused('--release is not r<run>-a<attempt>')
    source_run, source_attempt = release.groups()
    units = args.units.split()
    if not units or len(set(units)) != len(units) or not all(NAME.fullmatch(unit) for unit in units):
        raise Refused('--units is not a list of distinct unit ids')
    smoke_runs = {}
    for pair in args.smoke or []:
        unit, separator, run = pair.partition('=')
        named = RELEASE.fullmatch(run)
        if not separator or named is None or unit in smoke_runs:
            raise Refused(f'--smoke {pair}: not one <unit>=r<run>-a<attempt> per unit')
        smoke_runs[unit] = named.groups()
    if sorted(smoke_runs) != sorted(units):
        raise Refused('--smoke names ' + (', '.join(sorted(smoke_runs)) or 'no unit')
                      + ', not exactly the units ' + ', '.join(sorted(units)))
    document, units_sha = _required_object(args.units_document, 'the units document')
    members = unit_members(document, units)
    build, build_sha = _required_object(args.build_run, 'the build run')
    source_sha = run_identity(build, workflow=BUILD_WORKFLOW, repository=args.repository, run_id=source_run,
                              attempt=source_attempt, what='the build run', conclusions=('success',))
    reports = Path(args.reports) if args.reports and Path(args.reports).is_dir() else None
    coverage, smoke = [], []
    sources = {'units_document_sha256': units_sha, 'build_run_sha256': build_sha, 'coverage': {}, 'smoke': {}}
    for unit in units:
        statement, files = coverage_statement(unit, members[unit], reports)
        coverage.append(statement)
        sources['coverage'][unit] = files
        run_id, attempt = smoke_runs[unit]
        summary, files = smoke_summary(unit, members[unit], run_id, attempt, args.repository, args.smoke_root)
        smoke.append(summary)
        sources['smoke'][unit] = files
    return {'record': EVIDENCE_RECORD, 'schema_version': EVIDENCE_SCHEMA_VERSION, 'release': args.release,
            'source_sha': source_sha, 'source_run': source_run, 'source_attempt': source_attempt,
            'coverage': coverage, 'smoke': smoke, 'sources': sources}


def main(argv, stdout, stderr):
    parser = argparse.ArgumentParser(prog='approval_evidence_dev.py')
    for name in ('repository', 'release', 'units', 'units-document', 'build-run', 'smoke-root', 'out'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--reports')
    parser.add_argument('--smoke', action='append')
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        stderr.write('approval evidence refused: usage\n')
        return 2
    try:
        document = collect(args)
    except Refused as refused:
        stderr.write(f'approval evidence refused: {refused}\n')
        return 1
    out = Path(args.out)
    if out.exists() or out.is_symlink():
        stderr.write('approval evidence refused: the output file already exists\n')
        return 1
    body = json.dumps(document, sort_keys=True, indent=2) + '\n'
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(body, encoding='utf-8')
    stdout.write(f'approval evidence of {args.release}: sha256 {_sha256(body.encode())}\n')
    for statement in document['coverage']:
        stdout.write(f'- coverage {statement["unit"]}: '
                     + (f'{statement["gate"]} {statement["result"]}' if statement['required'] else 'not required') + '\n')
    for summary in document['smoke']:
        stdout.write(f'- consumer smoke {summary["unit"]}: {summary["result"]} '
                     + ', '.join(f'{name} {value}' for name, value in summary['platforms'].items()) + '\n')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:], sys.stdout, sys.stderr))
