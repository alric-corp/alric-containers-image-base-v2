#!/usr/bin/env python3
"""The receipt ``mechanical-update-merge`` of the #218, written by the one code that knows its closed shape.

The cycle schedule (#179) dispatches ``mechanical-update.yml`` (verify, then merge) with the number of the pull request its
``mechanical-update-open`` receipt carried, and reads one receipt per run: the artifact
``factory-v2-mechanical-update-merge-receipt-r<run>-a<attempt>``, member ``merge-receipt.json``. The vocabulary is the executor's
(``mechanical_update_merge.EXIT``), in text:

====================  ====  ==============================================================================================
result                exit  run
====================  ====  ==============================================================================================
MERGED, ALREADY_MERGED  "0"  success: ``merge_commit_sha`` is the merge of the decided head on the decided base
HOLD                    "2"  failure: nothing was written (verify refused, the merge is not enabled, or the executor refused)
MERGED_UNVERIFIED       "3"  failure: the merge exists, its read-back did not agree
MERGE_OUTCOME_UNKNOWN   "4"  failure: the write may have happened (the executor's answer is missing or incoherent)
====================  ====  ==============================================================================================

Two moments write it, never a green run without it:

- ``refusal`` (the ``verify`` job, trusted code, no secret): a decision that is not ``ELIGIBLE``, or a merge that is not enabled
  for this ref, is a HOLD receipt and a failed run; an ``ELIGIBLE`` decision with the merge enabled writes none;
- ``merge`` (the ``merge`` job): the receipt of the executor's answer. A missing answer after the executor ran, or one that
  disagrees with its own exit or with the decision, is ``MERGE_OUTCOME_UNKNOWN`` (the write may have happened), never success;
  an executor that never ran is a HOLD.

Both exit 0 when the receipt they wrote is a success and 1 when it is not, after writing it.
"""
import argparse
import json
import re
import sys
from pathlib import Path

RECEIPT = 'mechanical-update-merge'
EXIT = {'MERGED': '0', 'ALREADY_MERGED': '0', 'HOLD': '2', 'MERGED_UNVERIFIED': '3', 'MERGE_OUTCOME_UNKNOWN': '4'}
CODE = re.compile(r'[A-Z0-9_]+')
SHA1 = re.compile(r'[0-9a-f]{40}')
SHA256 = re.compile(r'[0-9a-f]{64}')
VERSION = re.compile(r'(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)')
DETAIL_LIMIT = 300
MAX_LINE = 256 * 1024
NO_EXIT = 'none'  # the workflow's word for an executor that started and recorded no exit
IDENTITIES = ('pr', 'run_id', 'run_attempt', 'trusted_sha')


def read_json(path):
    """The first JSON object of a file (a decision is one document, an answer is its last line), or None."""
    try:
        data = Path(path).read_bytes()
    except OSError:
        return None
    lines = [line for line in data.decode('utf-8', 'replace').splitlines() if line.strip()]
    if not lines:
        return None
    for text in (lines[-1], '\n'.join(lines)):
        if len(text) > MAX_LINE:
            continue
        try:
            doc = json.loads(text)
        except ValueError:
            continue
        if isinstance(doc, dict):
            return doc
    return None


def reasons_of(doc, fallback_code, fallback_detail=''):
    found = doc.get('reasons') if isinstance(doc, dict) else None
    clean = []
    if isinstance(found, list):
        for reason in found:
            if isinstance(reason, dict) and isinstance(reason.get('code'), str) and CODE.fullmatch(reason['code']):
                detail = reason.get('detail')
                clean.append({'code': reason['code'], 'detail': detail[:DETAIL_LIMIT] if isinstance(detail, str) else ''})
    return clean or [{'code': fallback_code, 'detail': fallback_detail}]


def whole_pr(value):
    return type(value) is int and value > 0


def of_the_decision(decision):
    """The facts a receipt may state about the decision, each only when it has the shape (never trusted for anything else)."""
    decision = decision if isinstance(decision, dict) else {}
    version = decision.get('new_version')
    unit = decision.get('unit')
    expected, observed = decision.get('expected_head_sha'), decision.get('observed_head_sha')
    return {'unit': unit if isinstance(unit, str) and re.fullmatch(r'[a-z0-9]+', unit) else None,
            'version': version if isinstance(version, str) and VERSION.fullmatch(version) else None,
            'head_sha': decision.get('head_sha') if isinstance(decision.get('head_sha'), str) and SHA1.fullmatch(decision['head_sha']) else None,
            'base_sha': decision.get('base_sha') if isinstance(decision.get('base_sha'), str) and SHA1.fullmatch(decision['base_sha']) else None,
            'expected_head_sha': expected if isinstance(expected, str) and SHA1.fullmatch(expected) else None,
            'observed_head_sha': observed if isinstance(observed, str) and SHA1.fullmatch(observed) else None}


def receipt(ids, result, reasons, decision=None, decision_sha256=None, **fields):
    doc = {'receipt': RECEIPT, 'schema_version': 2, 'result': result, 'reasons': reasons, 'pr': ids['pr'], **of_the_decision(decision),
           'merge_commit_sha': None, 'decision_sha256': decision_sha256 if isinstance(decision_sha256, str) and SHA256.fullmatch(decision_sha256) else None,
           'exit': EXIT[result], 'run_id': ids['run_id'], 'run_attempt': ids['run_attempt'], 'trusted_sha': ids['trusted_sha']}
    doc.update(fields)
    return doc


def sha_or_none(value):
    return value if isinstance(value, str) and SHA1.fullmatch(value) else None


def refusal(ids, *, decision, decision_sha256, enabled, ref, expected='', observed=''):
    """The HOLD receipt of a run that must not merge, or None when the merge may go on.

    ``expected`` is the head the dispatch carried and ``observed`` the one the run read before the verifier. The receipt names both: a
    dispatch without a full expected sha is refused first, and so is a head other than the expected (also if the decision is ELIGIBLE)."""
    if sha_or_none(expected) is None:
        return receipt(ids, 'HOLD', [{'code': 'EXPECTED_HEAD_INVALID', 'detail': 'the expected head is not a full commit sha'}], None, decision_sha256)
    given = decision if isinstance(decision, dict) else {}
    seen = sha_or_none(given.get('observed_head_sha')) or sha_or_none(observed)
    facts = {**given, 'expected_head_sha': expected, 'observed_head_sha': seen}
    diverged = receipt(ids, 'HOLD', [{'code': 'EXPECTED_HEAD_DIVERGED', 'detail': f'expected {expected[:12]}, observed {str(seen)[:12]}'}],
                       {'expected_head_sha': expected, 'observed_head_sha': seen}, decision_sha256)
    if given.get('decision') != 'ELIGIBLE':
        say = given.get('reasons') if isinstance(given.get('reasons'), list) and given['reasons'] else None
        if say is None and seen is not None and seen != expected:  # the run stopped on the head before the verifier decided
            return diverged
        return receipt(ids, 'HOLD', reasons_of(given, 'DECISION_NOT_READ', 'verify left no readable decision'), facts, decision_sha256)
    if seen != expected:
        return diverged
    if enabled != 'true' or ref != 'refs/heads/develop':
        return receipt(ids, 'HOLD', [{'code': 'MECHANICAL_UPDATE_DISABLED', 'detail': 'the merge is not enabled for this ref'}], facts, decision_sha256)
    return None


def of_the_merger(ids, answer, exit_code, decision, decision_sha256):
    """The receipt of the executor's answer, with the run's verdict in ``exit``: nothing ambiguous is ever success."""
    if exit_code == '':  # the executor step never ran: nothing could have been written
        return receipt(ids, 'HOLD', [{'code': 'MERGER_NOT_RUN', 'detail': 'a step before the executor ended the job'}], decision, decision_sha256)
    if exit_code == NO_EXIT:  # it started and never recorded an exit (timeout, cancel): the write may have happened
        return receipt(ids, 'MERGE_OUTCOME_UNKNOWN', [{'code': 'MERGER_NO_EXIT', 'detail': 'the executor started and left no exit (timeout or cancel)'}],
                       decision, decision_sha256)
    if not isinstance(answer, dict):
        return receipt(ids, 'MERGE_OUTCOME_UNKNOWN', [{'code': 'MERGE_RESULT_MISSING', 'detail': f'the executor ended with exit {exit_code[:8]} and left no readable answer'}],
                       decision, decision_sha256)
    result = answer.get('result')
    expected = {'0': ('MERGED', 'ALREADY_MERGED'), '2': ('HOLD',), '3': ('MERGED_UNVERIFIED',), '4': ('MERGE_OUTCOME_UNKNOWN',)}
    if result not in EXIT or result not in expected.get(exit_code, ()):
        return receipt(ids, 'MERGE_OUTCOME_UNKNOWN', [{'code': 'MERGE_RESULT_INCOHERENT', 'detail': 'the answer and the exit of the executor disagree'}],
                       decision, decision_sha256)
    merged = result in ('MERGED', 'ALREADY_MERGED')
    commit = answer.get('merge_commit_sha')
    ok = (str(answer.get('pr')) == ids['pr'] if answer.get('pr') is not None else not merged)
    if merged:
        known = of_the_decision(decision)  # what the decision itself carries in shape: a null on both sides is no agreement
        ok = ok and whole_pr(answer.get('pr')) and isinstance(commit, str) and SHA1.fullmatch(commit) and bool(known['head_sha']) and bool(known['base_sha']) \
            and isinstance(decision_sha256, str) and bool(SHA256.fullmatch(decision_sha256)) and answer.get('decision_sha256') == decision_sha256 \
            and answer.get('head_sha') == known['head_sha'] and answer.get('base_sha') == known['base_sha'] \
            and known['expected_head_sha'] == known['observed_head_sha'] == known['head_sha']
    if not ok:
        return receipt(ids, 'MERGE_OUTCOME_UNKNOWN', [{'code': 'MERGE_RESULT_INCOHERENT', 'detail': f'the {result} answer misses or contradicts what it must carry'}],
                       decision, decision_sha256)
    reasons = [] if merged else reasons_of(answer, 'NONE')
    return receipt(ids, result, reasons, decision, decision_sha256, merge_commit_sha=commit if merged else None)


def main(argv=None):
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest='mode', required=True)
    for name in ('refusal', 'merge'):
        one = sub.add_parser(name)
        for field in IDENTITIES:
            one.add_argument('--' + field.replace('_', '-'), required=True)
        one.add_argument('--decision', type=Path, required=True)
        one.add_argument('--decision-sha256', default='')
        one.add_argument('--out', type=Path, required=True)
        if name == 'refusal':
            one.add_argument('--enabled', required=True)
            one.add_argument('--ref', required=True)
            one.add_argument('--expected-head-sha', default='')
            one.add_argument('--observed-head-sha', default='')
        else:
            one.add_argument('--result', type=Path, required=True)
            one.add_argument('--exit-code', required=True, help='the exit of the executor step; empty when it never ran')
    args = parser.parse_args(argv)
    ids = {field: getattr(args, field) for field in IDENTITIES}
    decision = read_json(args.decision)
    if args.mode == 'refusal':
        doc = refusal(ids, decision=decision, decision_sha256=args.decision_sha256, enabled=args.enabled, ref=args.ref,
                      expected=args.expected_head_sha, observed=args.observed_head_sha)
        if doc is None:
            print(json.dumps({'refused': False}, sort_keys=True))
            return 0
    else:
        doc = of_the_merger(ids, read_json(args.result), args.exit_code, decision, args.decision_sha256)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(doc, sort_keys=True) + '\n', encoding='utf-8')
    print(json.dumps(doc, sort_keys=True))
    return 0 if doc['exit'] == '0' else 1


if __name__ == '__main__':
    sys.exit(main())
