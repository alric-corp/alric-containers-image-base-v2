#!/usr/bin/env python3
"""The certification of every route unit, read only (#217, task 2 of OP 3; reservation #217/7462869386).

One answer per route unit of every family, with no reading of its own: the view only calls the readers that already decide.

* The alternative routes of the D36 job (``route_ci_build.discover``): ``route_ci_build.route_readiness`` over the artifacts of one
  run, as the caller authenticated it (#415). Without a run, every unit is ``NO_EVIDENCE``.
* The routes in use (the units of ``pipeline/route-origins.json`` whose origin is the route): ``cycle_schedule.load_origins_evidence``
  and ``cycle_schedule.evidence_summary``, called exactly as ``cycle_schedule._selection_origins`` calls them (the declaration read by
  ``route.parse_declaration``, the SHA-256 of its bytes, the route units and their packages). ``route-origins-evidence.json`` is
  read by nothing else here. Their comparison with the Wolfi packages they replaced (D36, #217/7471599173) is
  ``route_ci_build.route_readiness(..., in_use=True)`` over the same run (cut 2, #217/7471787107): this view is its only caller.

"Certified" has one meaning (the Owner: no route is certified without the proofs that go with it): ``VALIDATED`` by the D36 job,
whose proofs are the build, provenance, parity, trust, API and consumer smoke of the route against the current image. A route in
use has no equivalent proof yet, so it is **never** certified here: with its evidence whole and a real release it is
``REAL_RELEASE_CERTIFICATION_INCOMPLETE``, without a real release ``NO_REAL_RELEASE``, with its evidence in HOLD ``EVIDENCE_HOLD``;
each one lists the proofs it lacks.

Every part says what it does not prove. The view writes only the files asked for, never reaches the network and decides nothing: it
is not an approval, a promotion or a switch.
"""
import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

SCHEMA = 'route-certification/v1'
NO_EVIDENCE = 'NO_EVIDENCE'
STOP = 'STOP'
D36_NOT_PROVED = ('TRUST, SCAN and consumer smoke of the promotion, which keep their own gates',
                  'the switch itself, which is the decision of the selector and of its link')
# What a route in use lacks to be certified like a D36 route (the gaps of #217/7453289346).
IN_USE_MISSING = ('a SCAN that sees the route payload: the scanner does not see a package of the Factory (#217/7453289346)',
                  'the HOM promotion of the route',
                  'the parity and API comparison of the route against the Wolfi image (the proofs D36 gives an alternative route)')
REAL_RELEASE_INCOMPLETE = 'REAL_RELEASE_CERTIFICATION_INCOMPLETE'
NO_REAL_RELEASE = 'NO_REAL_RELEASE'
EVIDENCE_HOLD = 'EVIDENCE_HOLD'
IN_USE_NOT_PROVED = ('TRUST, SCAN and consumer smoke of the promotion, which keep their own gates',
                     'the content of the route payload by SCAN: the scanner does not see a package of the Factory (#217/7453289346)')
# The D36 comparison of a route in use with the Wolfi packages it replaced (#217/7471599173). Cut 1 (#217/7471730903) runs
# the legs; cut 2 (#217/7471787107) reads them, bound to the run as route_readiness binds the alternative routes, with
# ``in_use=True``. A unit with no leg says why.
IN_USE_COMPARISON = {
    'no_run': 'no run of the D36 job was given',
    'no_smoke': 'no leg of the D36 job: no tools/smoke/*/units declares the unit, and a route in use is planned only once '
                'one does (#217/7472482699)',
    'other_family': 'no leg of the D36 job yet: the D36 job has no family for this route in use (#217/7471730903)'}
# The proof of IN_USE_MISSING that a VALIDATED comparison gives (and only it): the other two stay missing.
IN_USE_PARITY = IN_USE_MISSING[2]


def _sibling(name, filename):
    """A module of this folder by file, so ``python -I`` needs no import path (as ``cycle_schedule`` loads its own)."""
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(filename))
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        del sys.modules[name]
        raise
    return module


def _route_ci_build():
    return _sibling('route_ci_build', 'route_ci_build.py')


def _cycle_schedule():
    return _sibling('cycle_schedule', 'cycle_schedule.py')


def checkout_reader(root):
    """``read(path)`` of the checkout at ``root``: the bytes of a regular file, None for anything else (the readers decide)."""
    root = Path(root)

    def read(path):
        target = root / path
        return target.read_bytes() if target.is_file() and not target.is_symlink() else None
    return read


def alternative_routes(root, evidence, run, *, max_age, now=None):
    """``{unit: answer of route_readiness}`` for every route of the D36 job, or ``{'state': 'STOP', ...}`` when the routes of the
    tree cannot be read. Without ``evidence`` and ``run`` every unit is ``NO_EVIDENCE``."""
    rcb = _route_ci_build()
    try:
        units = sorted(rcb.discover(Path(root)))
    except rcb.Failure as failure:
        return {'state': STOP, 'reason': failure.reason, 'units': {}}
    found = {}
    for unit in units:
        if evidence is None or run is None:
            found[unit] = {'unit': unit, 'verdict': NO_EVIDENCE, 'validated': False, 'evidence': {},
                           'reasons': ['no run of the D36 job was given']}
        else:
            found[unit] = rcb.route_readiness(Path(evidence), Path(root), unit, run, max_age=max_age, now=now)
    return {'state': 'READ', 'units': found, 'does_not_prove': list(D36_NOT_PROVED)}


def routes_in_use(read):
    """The evidence of the routes in use, as ``cycle_schedule`` reads it to approve them. A problem of the whole file is the Stop of
    the reader, shown as it is; a problem of one unit is that unit's HOLD, with the reader's code."""
    cs = _cycle_schedule()
    raw = read(cs.ORIGINS_PATH)
    try:
        if raw is None:
            raise cs.route.Refused('the declaration of origins is absent')
        declaration = cs.route.parse_declaration(raw)
        digest = hashlib.sha256(raw).hexdigest()
        routes = [unit for unit, (origin, _) in declaration.items() if origin == cs.route.ROTA]
        record, entries = cs.load_origins_evidence(read, digest, routes, {unit: pkgs for unit, (_, pkgs) in declaration.items()})
    except cs.Stop as stop:
        return {'state': STOP, 'code': stop.code, 'reason': stop.data.get('reason'), 'units': {}}
    except (ValueError, TypeError) as error:        # route.Refused is a ValueError: the declaration itself is not valid
        return {'state': STOP, 'code': 'DECLARATION_NOT_READ', 'reason': str(error)[:200], 'units': {}}
    units = {}
    for unit in routes:
        state = record['units'].get(unit, {})
        row = {'unit': unit, 'evidence_state': state.get('state'), 'hold_code': state.get('code'),
               'hold_reason': state.get('reason'), 'real_release': None, 'real_release_absent': None, 'pinned_versions': {}}
        if unit in entries:
            summary = cs.evidence_summary(entries[unit])
            row.update(real_release=summary['real_release'], real_release_absent=summary['real_release_absent'],
                       pinned_versions=summary['pinned_versions'],
                       decisions=[item['id'] for item in summary['decisions']],
                       deliveries=[item['item'] for item in summary['deliveries']])
        if row['evidence_state'] != cs.EVIDENCE_STATE:
            row['status'], missing = EVIDENCE_HOLD, ['an evidence of the origin that holds']
        elif row['real_release'] is None:
            row['status'], missing = NO_REAL_RELEASE, ['a real release of the route']
        else:
            row['status'], missing = REAL_RELEASE_INCOMPLETE, []
        row['missing'] = missing + list(IN_USE_MISSING)
        row['certified'] = False     # no proof equivalent to D36 exists for a route in use: never certified by a real release alone
        units[unit] = row
    return {'state': record['state'], 'evidence_sha256': record['sha256'], 'declaration_sha256': record['declaration_sha256'],
            'units': units, 'proves': list(record['proves']),
            'does_not_prove': list(record['does_not_prove']) + list(IN_USE_NOT_PROVED)}


def in_use_comparison(root, units, evidence=None, run=None, *, max_age, now=None):
    """``{unit: {'verdict', 'validated', 'reason', 'evidence'}}``: the D36 comparison of each route in use against the Wolfi
    packages it replaced, read by ``route_readiness(..., in_use=True)`` over the same run as the alternative routes. A unit
    the job has no leg for, or no run, is ``NO_EVIDENCE`` with the reason."""
    rcb = _route_ci_build()

    def without(reason):
        return {'verdict': NO_EVIDENCE, 'validated': False, 'reason': reason, 'evidence': {}}
    try:
        found = rcb.discover_in_use(Path(root))
    except rcb.Failure as failure:
        return {unit: without(f'the routes in use of the tree cannot be read: {failure.reason}') for unit in units}
    answers = {}
    for unit in units:
        if unit not in found:
            answers[unit] = without(IN_USE_COMPARISON['other_family'])
        elif found[unit]['smoke'] is None:
            answers[unit] = without(IN_USE_COMPARISON['no_smoke'])
        elif evidence is None or run is None:
            answers[unit] = without(IN_USE_COMPARISON['no_run'])
        else:
            answer = rcb.route_readiness(Path(evidence), Path(root), unit, run, max_age=max_age, now=now, in_use=True)
            answers[unit] = {'verdict': answer['verdict'], 'validated': answer['validated'],
                             'reason': '; '.join(answer['reasons']), 'evidence': answer['evidence']}
    return answers


def certification(root, evidence=None, run=None, *, max_age, now=None, read=None):
    """The whole view: the D36 routes and the routes in use. ``read`` is the reader of the checkout (``checkout_reader(root)``
    when not given)."""
    alternative = alternative_routes(root, evidence, run, max_age=max_age, now=now)
    in_use = routes_in_use(read or checkout_reader(root))
    for unit, answer in in_use_comparison(root, list(in_use['units']), evidence, run, max_age=max_age, now=now).items():
        row = in_use['units'][unit]
        row['d36'] = answer
        if answer['verdict'] == 'VALIDATED' and answer['validated'] is True:
            # the comparison with Wolfi is proved; SCAN of the payload and HOM still are not, so the row stays uncertified
            row['missing'] = [item for item in row['missing'] if item != IN_USE_PARITY]
    return {'schema': SCHEMA, 'run': None if run is None else {key: run.get(key) for key in ('id', 'attempt', 'event', 'head_branch',
                                                                                            'head_sha')},
            # the one meaning of certified: VALIDATED by the D36 job; no route in use is in this list
            'certified': sorted(unit for unit, answer in alternative['units'].items()
                                if answer['verdict'] == 'VALIDATED' and answer['validated'] is True),
            'alternative': alternative,
            'in_use': in_use}


def markdown(view):
    lines = ['## Route certification (#217)', '']
    alternative = view['alternative']
    if alternative['state'] == STOP:
        lines += [f'Alternative routes: the routes of the tree cannot be read: {alternative["reason"]}', '']
    else:
        lines += ['| Alternative route | Verdict | Certified | Revision | Reason |', '| --- | --- | --- | --- | --- |']
        for unit, answer in alternative['units'].items():
            reason = (answer['reasons'] or [''])[0].replace('|', '/')[:160]
            revision = (answer['evidence'].get('revision') or '')[:12]
            certified = 'yes' if unit in view['certified'] else 'no'
            lines.append(f'| {unit} | {answer["verdict"]} | {certified} | {revision} | {reason} |')
        lines.append('')
    in_use = view['in_use']
    if in_use['state'] == STOP:
        lines += [f'Routes in use: the evidence of the origins is not read ({in_use["code"]}): {in_use["reason"]}', '']
    else:
        lines += ['| Route in use | Status | Certified | Evidence | Real release | Pinned versions | D36 comparison | Missing proofs |',
                  '| --- | --- | --- | --- | --- | --- | --- | --- |']
        for unit, row in in_use['units'].items():
            evidence = row['evidence_state'] if row['hold_code'] is None else f'{row["evidence_state"]} {row["hold_code"]}'
            release = row['real_release']['release'] if row['real_release'] else (row['real_release_absent'] or '-')
            versions = ', '.join(f'{name} {version}' for name, version in sorted(row['pinned_versions'].items()))
            missing = '; '.join(row['missing']).replace('|', '/')
            d36 = row.get('d36') or {'verdict': NO_EVIDENCE, 'reason': ''}
            comparison = (d36['verdict'] + (f': {d36["reason"]}' if d36['reason'] else '')).replace('|', '/')[:200]
            lines.append(f'| {unit} | {row["status"]} | no | {evidence} | {release} | {versions} | {comparison} | {missing} |')
        lines.append('')
    not_proved = list(dict.fromkeys(alternative.get('does_not_prove', []) + in_use.get('does_not_prove', [])))
    lines += ['Not proved by this view:'] + [f'- {item}' for item in not_proved]
    return '\n'.join(lines) + '\n'


def run_of(document):
    """The ``run`` that ``route_readiness`` takes, from the JSON of the run as the Actions API returns it."""
    if not isinstance(document, dict):
        raise ValueError('the run is not a JSON object')
    completed = document.get('updated_at')
    return {'path': document.get('path'), 'event': document.get('event'), 'head_branch': document.get('head_branch'),
            'head_sha': document.get('head_sha'), 'id': document.get('id'), 'attempt': document.get('run_attempt'),
            'completed_at': datetime.fromisoformat(completed.replace('Z', '+00:00')) if isinstance(completed, str) else None}


def main(argv=None):
    parser = argparse.ArgumentParser(description='The certification of every route unit, read only.')
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--evidence', type=Path, help='the folder of the downloaded artifacts of one run of the D36 job')
    parser.add_argument('--run', type=Path, help='the JSON of that run, as the Actions API returns it')
    parser.add_argument('--max-age-hours', help='the age of the run the caller admits, in hours, or "none"; required with --run')
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--markdown', type=Path)
    args = parser.parse_args(argv)
    if (args.evidence is None) != (args.run is None):
        parser.error('--evidence and --run go together')
    max_age, now = None, None
    run = None
    if args.run is not None:
        if args.max_age_hours is None:
            parser.error('--max-age-hours is required with --run: the age is the caller\'s')
        if args.max_age_hours != 'none':
            try:
                hours = float(args.max_age_hours)
            except ValueError:
                parser.error('--max-age-hours is a number of hours or "none"')
            if not hours > 0:
                parser.error('--max-age-hours is a number of hours or "none"')
            max_age, now = timedelta(hours=hours), datetime.now(timezone.utc)
        run = run_of(json.loads(args.run.read_text(encoding='utf-8')))
    view = certification(args.root.resolve(), args.evidence, run, max_age=max_age, now=now)
    args.out.write_text(json.dumps(view, indent=2, sort_keys=True, default=str) + '\n', encoding='utf-8')
    if args.markdown is not None:
        args.markdown.write_text(markdown(view), encoding='utf-8')
    return 0


if __name__ == '__main__':
    sys.exit(main())
