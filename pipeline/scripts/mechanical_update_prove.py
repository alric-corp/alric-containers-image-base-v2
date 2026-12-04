#!/usr/bin/env python3
"""The functioning proof of the consumer of the class ``coverage_evidence`` (#218), on an authenticated capture: no pull request, no decision, no write.

It answers one question: does the capture the protected producer published reproduce, byte for byte and with no network, the proposal the producer derived
from it? The capture is authenticated exactly as the verify job does (run, attempt, develop commit, artifact name, zip digest, manifest, bulk, records); the
chain is the consumer's own (``mechanical_update_coverage.prove``). The answer is ``REPRODUCED`` with the digest of the files, the literal each step left and the
gate preview as it is: a preview that is REJECT is reported as REJECT, never hidden and never a positive proof of an update. Anything else is a ``HOLD`` with its
code and exit 2. It needs only a read token (``actions: read``) and leaves a ``proof.json`` for the checks that follow; it never decides and never writes to GitHub.
"""
import argparse
import json
import os
import sys
from pathlib import Path

import mechanical_update_capture as cap
import mechanical_update_coverage as cov
from mechanical_update_eligibility import Hold
from mechanical_update_verify import ReadApi


def prove(api, args, environ, *, fetch_runner=None, tool_runner=None, make_candidate=cov.candidate_tree, ready=cov.CANDIDATE_READY, state=None):
    state = {} if state is None else state
    work = Path(args.work_dir)
    work.mkdir(parents=True, exist_ok=True)
    if not all(isinstance(v, str) and v.isascii() and v.isdigit() for v in (args.capture_run, args.capture_attempt)) or not args.capture_digest:
        raise Hold('CAPTURE_INPUT_MISSING', 'o run, a tentativa e o digest da captura são obrigatórios')
    fetch = {} if fetch_runner is None else {'runner': fetch_runner}
    tools = {} if tool_runner is None else {'runner': tool_runner}
    identity = cov.capture_identity(int(args.capture_run), int(args.capture_attempt), args.capture_digest, args.trusted_sha)
    state['named'] = identity  # what the caller NAMED: a refusal from here on is a refusal about this capture
    root, _ = cap.load(api, repository=args.repository, token=environ.get('GH_TOKEN'), run_id=int(args.capture_run), attempt=int(args.capture_attempt),
                       digest=args.capture_digest, unit=args.unit, version=args.version, trusted_sha=args.trusted_sha, work_dir=work / 'capture', **fetch)
    state['authenticated'] = True
    clean = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'HOME': (work / 'home').as_posix(), 'LC_ALL': 'C.UTF-8', 'PYTHONDONTWRITEBYTECODE': '1'}
    (work / 'home').mkdir(exist_ok=True)
    out = cov.prove(unit=args.unit, version=args.version, trusted_dir=args.trusted_dir, capture_dir=root, work_dir=work / 'proof', base_sha=args.trusted_sha,
                     env=clean, make_candidate=make_candidate, ready=ready, **tools)
    return dict(out, capture=identity)  # the proof names the capture it is a proof OF: two captures never give the same proof.json


def main(argv=None, *, environ=None, api_factory=ReadApi, **hooks):
    environ = os.environ if environ is None else environ
    parser = argparse.ArgumentParser()
    parser.add_argument('--repository', required=True)
    parser.add_argument('--unit', required=True)
    parser.add_argument('--version', required=True)
    parser.add_argument('--trusted-dir', type=Path, required=True)
    parser.add_argument('--trusted-sha', required=True)
    parser.add_argument('--capture-run', required=True)
    parser.add_argument('--capture-attempt', required=True)
    parser.add_argument('--capture-digest', required=True)
    parser.add_argument('--work-dir', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args(argv)
    state = {}
    try:
        out = prove(api_factory(args.repository, environ.get('GH_TOKEN')), args, environ, state=state, **hooks)
    except Hold as hold:
        out = {'result': 'HOLD', 'reasons': [{'code': hold.code, 'detail': hold.detail}], 'approval': 'none'}
    except Exception as exc:  # fail closed
        out = {'result': 'HOLD', 'reasons': [{'code': 'UNEXPECTED_STATE', 'detail': type(exc).__name__}], 'approval': 'none'}
    if out['result'] == 'HOLD' and 'named' in state:  # a refusal names the capture it is about, and whether it was authenticated before the refusal
        out = dict(out, capture=state['named'], capture_authenticated=state.get('authenticated') is True)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(out, sort_keys=True) + '\n', encoding='utf-8')
    print(json.dumps(out, sort_keys=True))
    return 0 if out['result'] == 'REPRODUCED' else 2


if __name__ == '__main__':
    sys.exit(main())
