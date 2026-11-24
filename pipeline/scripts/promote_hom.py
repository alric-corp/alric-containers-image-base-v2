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
from approval_runs import collect_evidence, fetch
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
    p.add_argument('mode', choices=('approve', 'plan', 'execute', 'verify'))
    p.add_argument('--release', required=True)
    p.add_argument('--operation', required=True)
    p.add_argument('--dev-operation', required=True, action='append',
                   help='the single DEV promotion observed for the whole release')
    p.add_argument('--dev-approval-run', required=True, help='r<run>-a<attempt> that issued DEV approval')
    p.add_argument('--hom-approval-run', help='r<run>-a<attempt> that issued HOM approval')
    p.add_argument('--dev-read-run', help='independent DEV reading used to issue a HOM approval')
    p.add_argument('--output-dir', type=Path, help='fresh destination for sanitized approval reports')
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
        workflow = 'approve-policy-hom' if args.mode == 'approve' else 'promote-hom'
        require(os.getenv('GITHUB_ACTIONS') == 'true' and os.getenv('GITHUB_EVENT_NAME') == 'workflow_dispatch'
                and os.getenv('GITHUB_REF') == 'refs/heads/develop'
                and os.getenv('GITHUB_REF_PROTECTED') == 'true'
                and os.getenv('GITHUB_WORKFLOW_REF') == os.getenv('GITHUB_REPOSITORY', '') +
                    f'/.github/workflows/{workflow}.yml@refs/heads/develop', 'protected dispatch required')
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
        require(len(dev_ops) == 1 and all(x.action is OperationAction.PROMOTE for x in (op, *dev_ops)),
                'expected a single DEV promotion')
        if args.mode in ('execute', 'approve'):
            require(str(op.run.run) == os.getenv('GITHUB_RUN_ID'), 'operation belongs to another hosted run')
            require(0 < op.run.attempt <= int(os.environ['GITHUB_RUN_ATTEMPT']), 'invalid hosted attempt')
        if args.mode in ('execute', 'verify'):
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
            require(Path(composition._policies_root(str(args.config), c.policies_dir)).resolve() == ROOT / 'policies',
                    'approval would use another policy directory')
        artifacts = tuple(catalog_artifacts())
        source = Endpoint(dev, artifacts)
        reader = Endpoint(hom, artifacts)
        writer = Endpoint(hom, artifacts) if args.mode == 'execute' else reader
        dev_run = fetch(matching[0], Environment.DEV, ReleaseId.parse(args.dev_approval_run).build)
        original = source.records.original(ref)
        require(original is not None, 'original DEV release is absent')
        from distroless_factory.adapters.release_codec import decode_release
        release = decode_release(original.body).release
        if args.mode == 'approve':
            from hom_approval import issue
            require(args.output_dir and args.dev_read_run and not args.hom_approval_run, 'approval inputs differ')
            read_attempt = ReleaseId.parse(args.dev_read_run).build
            evidence = collect_evidence(matching[0], dev_run, read_attempt, release, dev_ops[0])
            result = issue(source, reader, args, op, release, original, dev_run, evidence, foundation)
        else:
            require(args.hom_approval_run and not args.dev_read_run and not args.output_dir, 'copy inputs differ')
            hom_run = fetch(matching[0], Environment.HOM, ReleaseId.parse(args.hom_approval_run).build)
            submitted = json.loads(hom_run.evidence)
            reading = submitted['dev_promotion']['reading']
            read_attempt = ReleaseId.parse(f'r{reading["run"]}-a{reading["attempt"]}').build
            fresh = json.loads(collect_evidence(matching[0], dev_run, read_attempt, release, dev_ops[0]))
            # The general run metadata can change (e.g. its display name). Compare the business
            # facts and the immutable archives. Keep the issuer's original metadata hash as evidence.
            observed = fresh['sources']['dev_independent_read']
            observed['run_sha256'] = submitted['sources']['dev_independent_read']['run_sha256']
            require(re.fullmatch('[0-9a-f]{64}', observed['run_sha256']) and fresh == submitted,
                    'HOM evidence differs from the protected DEV reading and approval')
            result = run(args.mode, dev=source, writer=writer, reader=reader, ref=ref, op=op,
                         dev_ops=dev_ops, proofs={Environment.DEV: dev_run, Environment.HOM: hom_run},
                         policies=policies, clock=SystemClock(), foundation=foundation, expected_sha=args.plan_sha256)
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
