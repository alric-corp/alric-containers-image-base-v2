"""Controlled KI-27 entry point. Run with the pinned Factory wheel and its aws extra."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'pipeline' / 'hom'), str(ROOT / 'pipeline' / 'scripts')]
from distroless_factory import composition
from distroless_factory.adapters.file_policies import FilePolicies
from distroless_factory.catalog.units import catalog_artifacts
from distroless_factory.drivers.clock import SystemClock
from distroless_factory.drivers.policy_files import PolicyDirectory
from distroless_factory.lifecycle.approval_policy import policy_for
from distroless_factory.lifecycle.hom_promotion import PromotionHold, require
from distroless_factory.lifecycle.identity import OperationAction, OperationId, ReleaseId, ReleaseRef
from distroless_factory.lifecycle.model import Environment
from distroless_factory.lifecycle.ports import AccessDenied
from approval_runs import fetch
from runtime import Endpoint, run
from storage import aws_code


def load_foundation(path, pin):
    require(pin.is_file(), 'foundation inventory from #41 has not been ratified')
    trusted_sha = pin.read_text().strip()
    raw = path.read_bytes()
    require(re.fullmatch('[0-9a-f]{64}', trusted_sha) and hashlib.sha256(raw).hexdigest() == trusted_sha,
            'foundation bytes differ from protected #41 pin')
    return json.loads(raw)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('mode', choices=('plan', 'execute', 'verify'))
    p.add_argument('--release', required=True)
    p.add_argument('--operation', required=True)
    p.add_argument('--dev-operation', required=True, action='append',
                   help='one DEV promotion for the release or one per canonical unit')
    p.add_argument('--dev-approval-run', required=True, help='r<run>-a<attempt> that issued DEV approval')
    p.add_argument('--hom-approval-run', required=True, help='r<run>-a<attempt> that issued HOM approval')
    p.add_argument('--config', type=Path, required=True)
    p.add_argument('--foundation', type=Path, required=True)
    p.add_argument('--plan-sha256')
    p.add_argument('--window', required=True)
    args = p.parse_args(argv)
    try:
        policies = FilePolicies(PolicyDirectory(ROOT / 'policies'))
        require(policies.promotion(Environment.HOM).enabled, 'HOM promotion policy is disabled')
        require(policy_for(Environment.HOM) is not None, 'approval policy #233 Part B is unavailable')
        foundation = load_foundation(args.foundation, ROOT / 'pipeline/hom/foundation.sha256')
        require(os.getenv('GITHUB_ACTIONS') == 'true' and os.getenv('GITHUB_EVENT_NAME') == 'workflow_dispatch'
                and os.getenv('GITHUB_REF') == 'refs/heads/develop'
                and os.getenv('GITHUB_REF_PROTECTED') == 'true'
                and os.getenv('GITHUB_WORKFLOW_REF') == os.getenv('GITHUB_REPOSITORY', '') +
                    '/.github/workflows/promote-hom.yml@refs/heads/develop', 'protected dispatch required')
        from distroless_factory._build_info import REVISION
        require(re.fullmatch('[a-f0-9]{40}', os.getenv('GITHUB_SHA', ''))
                and REVISION == os.environ['GITHUB_SHA'], 'installed wheel differs from protected checkout')
        producers = policies.accepted_producers()
        matching = [x for x in producers if x.repository == os.getenv('GITHUB_REPOSITORY')
                    and str(x.repository_id) == os.getenv('GITHUB_REPOSITORY_ID')
                    and str(x.owner_id) == os.getenv('GITHUB_REPOSITORY_OWNER_ID')]
        require(len(matching) == 1, 'producer is not the authorized GitHub repository')
        ref = ReleaseRef(matching[0], ReleaseId.parse(args.release))
        op = OperationId.parse(args.operation)
        dev_ops = tuple(OperationId.parse(x) for x in args.dev_operation)
        require(all(x.action is OperationAction.PROMOTE for x in (op, *dev_ops)), 'expected promotion operations')
        if args.mode == 'execute':
            require(str(op.run.run) == os.getenv('GITHUB_RUN_ID'), 'operation belongs to another hosted run')
            require(0 < op.run.attempt <= int(os.environ['GITHUB_RUN_ATTEMPT']), 'invalid hosted attempt')
        if args.mode != 'plan':
            require(bool(re.fullmatch('[0-9a-f]{64}', args.plan_sha256 or '')), 'expected frozen plan SHA-256')
        config, _ = composition.load_configuration(str(args.config))
        require(tuple(c.environment for c in config.environments) == (Environment.DEV, Environment.HOM),
                'both DEV and HOM configurations are required')
        dev, hom = config.environments
        require(dev.profile != hom.profile and dev.records.bucket != hom.records.bucket
                and hom.authorized_window == args.window == foundation['window']
                and all(c.clock == 'system' and not c.records.base_prefix for c in (dev, hom)),
                'invalid window, profile, bucket or clock')
        for c in (dev, hom):
            prefix = 'FACTORY_V2_' + c.environment.value
            require((c.account, c.role_arn, c.records.bucket) == tuple(os.getenv(prefix + k) for k in
                    ('_ACCOUNT', '_OPERATOR_ROLE_ARN', '_RECORDS_BUCKET')), 'protected bindings differ')
        artifacts = tuple(catalog_artifacts())
        proofs = {env: fetch(matching[0], env, ReleaseId.parse(attempt).build)
                  for env, attempt in ((Environment.DEV, args.dev_approval_run), (Environment.HOM, args.hom_approval_run))}
        source = Endpoint(dev, artifacts)
        reader = Endpoint(hom, artifacts)
        writer = Endpoint(hom, artifacts) if args.mode == 'execute' else reader
        result = run(args.mode, dev=source, writer=writer, reader=reader, ref=ref, op=op,
                     dev_ops=dev_ops, proofs=proofs, policies=policies, clock=SystemClock(), foundation=foundation,
                     expected_sha=args.plan_sha256)
    except Exception as exc:
        # Administrative values, presigned URLs, headers and raw SDK diagnostics must stay off stdout.
        code = aws_code(exc)
        reason = (str(exc) if isinstance(exc, PromotionHold) else
                  'ACCESS_DENIED' if isinstance(exc, AccessDenied) or code in ('AccessDenied', 'AccessDeniedException')
                  else type(exc).__name__)
        result = {'result': 'HOLD', 'reason': reason}
        print(json.dumps(result, sort_keys=True))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
