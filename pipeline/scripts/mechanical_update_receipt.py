#!/usr/bin/env python3
"""The receipt ``mechanical-update-open`` of the #218, written by the one code that knows its closed shape.

The cycle schedule (#179) reads this receipt, one per run of ``mechanical-update-open.yml``, to bind the request key to what
happened: the artifact ``factory-v2-mechanical-update-open-receipt-r<run>-a<attempt>``, member ``open-receipt.json``. Every run
that ends without a pull request of its own must say why, and in the closed vocabulary of the emitter (``cycle_runner.child_result``):

====================  ====  =========================================================================================
result                exit  run
====================  ====  =========================================================================================
OPENED, EXISTING      "0"   success: ``pr``, ``branch``, ``head_sha``, ``base_sha`` and ``package_sha256`` of the opener
NOOP                  "0"   success: the base already has the very bytes; no write, ``pr`` and ``head_sha`` null
HOLD                  "2"   failure: nothing was written (a refusal before the open, or the opener refused)
OPEN_INCOMPLETE       "3"   failure: a write may have happened (the opener ended unsettled, its answer is missing or incoherent)
====================  ====  =========================================================================================

Two moments write it:

- ``refusal`` (the ``produce`` job, trusted code, no secret): a request that was not selected, a production that ended in HOLD, or
  the open that is not enabled for this ref ends in a HOLD receipt and a failed run. ``PRODUCED`` with the open enabled writes none:
  the ``open`` job writes it;
- ``open`` (the ``open`` job): the receipt of the opener's answer. An answer that is missing after the opener ran, or that
  disagrees with its own exit, is ``OPEN_INCOMPLETE``, never a green run; an opener that never ran is a HOLD (nothing could have
  been written).

Both exit 0 when the receipt they wrote is a success and 1 when it is not, after writing it.
"""
import argparse
import json
import re
import sys
from pathlib import Path

RECEIPT = 'mechanical-update-open'
EXIT = {'OPENED': '0', 'EXISTING': '0', 'NOOP': '0', 'HOLD': '2', 'OPEN_INCOMPLETE': '3'}
CODE = re.compile(r'[A-Z0-9_]+')
SHA1 = re.compile(r'[0-9a-f]{40}')
SHA256 = re.compile(r'[0-9a-f]{64}')
DETAIL_LIMIT = 300
MAX_LINE = 256 * 1024
IDENTITIES = ('unit', 'key', 'decision_run', 'decision_attempt', 'decision_artifact_id', 'decision_artifact_sha256', 'request_artifact_id',
              'request_artifact_sha256', 'run_id', 'run_attempt', 'trusted_sha')


def read_line(path):
    """The last non-empty line of a file as a JSON object, or None (missing, empty, over the bound, not an object)."""
    try:
        data = Path(path).read_bytes()
    except OSError:
        return None
    lines = [line for line in data.decode('utf-8', 'replace').splitlines() if line.strip()]
    if not lines or len(lines[-1]) > MAX_LINE:
        return None
    try:
        doc = json.loads(lines[-1])
    except ValueError:
        return None
    return doc if isinstance(doc, dict) else None


def reasons_of(doc, fallback_code, fallback_detail=''):
    """The reasons of an answer in the closed shape; anything that does not fit becomes one reason of the fallback."""
    found = doc.get('reasons') if isinstance(doc, dict) else None
    clean = []
    if isinstance(found, list):
        for reason in found:
            if isinstance(reason, dict) and isinstance(reason.get('code'), str) and CODE.fullmatch(reason['code']):
                detail = reason.get('detail')
                clean.append({'code': reason['code'], 'detail': detail[:DETAIL_LIMIT] if isinstance(detail, str) else ''})
    return clean or [{'code': fallback_code, 'detail': fallback_detail}]


def receipt(ids, result, reasons, **fields):
    doc = {'receipt': RECEIPT, 'schema_version': 1, 'result': result, 'reasons': reasons, 'unit': ids['unit'], 'key': ids['key'], 'version': None,
           'pr': None, 'branch': None, 'head_sha': None, 'base_sha': None, 'package_sha256': None, 'exit': EXIT[result], 'run_id': ids['run_id'],
           'run_attempt': ids['run_attempt'], 'trusted_sha': ids['trusted_sha'],
           'decision': {'run': ids['decision_run'], 'attempt': ids['decision_attempt'], 'artifact_id': ids['decision_artifact_id'],
                        'artifact_sha256': ids['decision_artifact_sha256']},
           'request': {'artifact_id': ids['request_artifact_id'], 'artifact_sha256': ids['request_artifact_sha256']}}
    doc.update(fields)
    return doc


def refusal(ids, *, selection, produced, enabled, ref):
    """The HOLD receipt of a run that must not open, or None when the open may go on."""
    if not isinstance(selection, dict) or selection.get('result') != 'REQUEST':
        return receipt(ids, 'HOLD', reasons_of(selection, 'SELECTION_NOT_READ', 'the request selection left no readable answer'))
    if not isinstance(produced, dict) or produced.get('result') != 'PRODUCED':
        return receipt(ids, 'HOLD', reasons_of(produced, 'PRODUCE_NOT_READ', 'the production left no readable answer'))
    if enabled != 'true' or ref != 'refs/heads/develop':
        return receipt(ids, 'HOLD', [{'code': 'MECHANICAL_UPDATE_DISABLED', 'detail': 'the open is not enabled for this ref'}])
    return None


def whole_pr(value):
    return type(value) is int and value > 0


def expected_branch(ids, version):
    """The branch the opener names for this unit and version (``mechanical/<unit>-<version>``), as the emitter derives it."""
    return f"mechanical/{ids['unit']}-{version}" if isinstance(version, str) and version else None


def of_the_opener(ids, answer, exit_code):
    """The receipt of the opener's answer, with the run's verdict in ``exit``: a missing, unreadable or incoherent answer is never success."""
    if exit_code == '':  # the opener step never ran: nothing could have been written
        return receipt(ids, 'HOLD', [{'code': 'OPENER_NOT_RUN', 'detail': 'a step before the opener ended the job'}])
    if not isinstance(answer, dict):
        return receipt(ids, 'OPEN_INCOMPLETE', [{'code': 'OPEN_RESULT_MISSING', 'detail': f'the opener ended with exit {exit_code[:8]} and left no readable answer'}])
    result = answer.get('result')
    version = answer.get('version') if isinstance(answer.get('version'), str) else None
    branch_ok = answer.get('branch') in (None, expected_branch(ids, version))  # a branch is the one of unit/version, or none
    kept = {'pr': answer.get('pr') if whole_pr(answer.get('pr')) else None, 'branch': answer.get('branch') if branch_ok and isinstance(answer.get('branch'), str) else None}
    if result not in EXIT or exit_code != EXIT[result]:
        return receipt(ids, 'OPEN_INCOMPLETE', [{'code': 'OPEN_RESULT_INCOHERENT', 'detail': 'the answer and the exit of the opener disagree'}], **kept)
    shaped = {'version': version, 'pr': answer.get('pr'), 'branch': answer.get('branch'), 'head_sha': answer.get('head_sha'),
              'base_sha': answer.get('base_sha'), 'package_sha256': answer.get('package_sha256')}
    ok = branch_ok
    if result in ('OPENED', 'EXISTING'):
        ok = ok and whole_pr(shaped['pr']) and isinstance(shaped['branch'], str) and isinstance(shaped['version'], str) and \
            isinstance(shaped['head_sha'], str) and SHA1.fullmatch(shaped['head_sha'])
    elif result == 'NOOP':
        ok = ok and shaped['pr'] is None and shaped['head_sha'] is None and isinstance(shaped['version'], str) and isinstance(shaped['branch'], str)
    if result in ('OPENED', 'EXISTING', 'NOOP'):
        ok = ok and isinstance(shaped['base_sha'], str) and SHA1.fullmatch(shaped['base_sha']) and isinstance(shaped['package_sha256'], str) \
            and SHA256.fullmatch(shaped['package_sha256']) and ids['trusted_sha'] == shaped['base_sha']
    if not ok:
        return receipt(ids, 'OPEN_INCOMPLETE', [{'code': 'OPEN_RESULT_INCOHERENT', 'detail': f'the {result} answer misses or contradicts what it must carry'}], **kept)
    return receipt(ids, result, reasons_of(answer, 'NONE') if result in ('HOLD', 'OPEN_INCOMPLETE') else [], **{**shaped, 'branch': shaped['branch']})


def main(argv=None):
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest='mode', required=True)
    for name in ('refusal', 'open'):
        one = sub.add_parser(name)
        for field in IDENTITIES:
            one.add_argument('--' + field.replace('_', '-'), required=True)
        one.add_argument('--out', type=Path, required=True)
        if name == 'refusal':
            one.add_argument('--selection', type=Path, required=True)
            one.add_argument('--produced', type=Path, required=True)
            one.add_argument('--enabled', required=True)
            one.add_argument('--ref', required=True)
        else:
            one.add_argument('--result', type=Path, required=True)
            one.add_argument('--exit-code', required=True, help='the exit of the opener step; empty when it never ran')
    args = parser.parse_args(argv)
    ids = {field: getattr(args, field) for field in IDENTITIES}
    if args.mode == 'refusal':
        doc = refusal(ids, selection=read_line(args.selection), produced=read_line(args.produced), enabled=args.enabled, ref=args.ref)
        if doc is None:
            print(json.dumps({'refused': False}, sort_keys=True))
            return 0
    else:
        doc = of_the_opener(ids, read_line(args.result), args.exit_code)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(doc, sort_keys=True) + '\n', encoding='utf-8')
    print(json.dumps(doc, sort_keys=True))
    return 0 if doc['exit'] == '0' else 1


if __name__ == '__main__':
    sys.exit(main())
