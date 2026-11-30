"""Bind the #237 S3 check to this DEV publisher and confirm its receipt before releasing ECR."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys

# The workflow extracts both reviewed modules from the authorized Git commit into a private directory.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import s3_records_preflight as records


WORKFLOW = '.github/workflows/build-scan-publish-dev.yml'
REF = 'refs/heads/develop'
RECEIPT = 'publish-preflight-receipt.json'
REPORT = 's3-records-preflight.json'


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode('utf-8')


def context(env):
    account, bucket = env['REGISTRY_ID'], env['FACTORY_V2_DEV_RECORDS_BUCKET']
    repository, sha = env['GITHUB_REPOSITORY'], env['GITHUB_SHA']
    if (not records._ACCOUNT.fullmatch(account) or account != env['FACTORY_V2_DEV_ACCOUNT']
            or not records._BUCKET.fullmatch(bucket) or '--' in bucket
            or env['AWS_REGION'] != records.REGION or env['GITHUB_REF'] != REF
            or env['GITHUB_WORKFLOW_REF'] != f'{repository}/{WORKFLOW}@{REF}'
            or not re.fullmatch('[0-9a-f]{40}', sha) or sha != env['GITHUB_WORKFLOW_SHA']
            or not all(re.fullmatch('[1-9][0-9]*', env[key]) for key in ('GITHUB_RUN_ID', 'GITHUB_RUN_ATTEMPT'))):
        raise ValueError('publish context does not match the DEV writer')
    images = {}
    for line in env['UNIT_DIGESTS'].split('\n'):
        if not line:
            continue
        match = re.fullmatch(r'([a-z0-9][a-z0-9-]{0,62})=(sha256:[0-9a-f]{64})', line)
        if match is None or match[1] in images:
            raise ValueError('invalid or repeated ECR member')
        images[match[1]] = match[2]
    if not images:
        raise ValueError('empty ECR destination')
    destination = {'environment': 'DEV', 'region': records.REGION, 'account': account, 'bucket': bucket,
                   'ecr_repositories': {'image-base-' + member: image for member, image in images.items()}}
    return {'workflow_ref': env['GITHUB_WORKFLOW_REF'], 'ref': REF, 'source_sha': sha,
            'run_id': env['GITHUB_RUN_ID'], 'run_attempt': env['GITHUB_RUN_ATTEMPT'],
            'environment': 'DEV', 'region': records.REGION, 'destination_sha256': digest(encoded(destination))}


def capture(folder, foundation, env, *, client=None, now=None):
    folder.mkdir(mode=0o700, exist_ok=False)
    receipt = {'schema_version': 1, 'decision': records.HOLD}
    code = records.EXIT_USAGE
    try:
        receipt['context'] = context(env)
        code = records.check_target(env['REGISTRY_ID'], env['FACTORY_V2_DEV_RECORDS_BUCKET'], None,
                                    foundation, folder, client=client, now=now)
        report_path = folder / REPORT
        if report_path.is_file():
            raw = report_path.read_bytes()
            report = json.loads(raw)
            receipt.update(checked_at=report['checked_at'], report_sha256=digest(raw),
                           evidence_sha256=report['evidence_sha256'])
            if code == records.EXIT_PASS and report['decision'] == records.PASS:
                receipt['decision'] = records.PASS
    except (OSError, ValueError, KeyError, TypeError):
        code = records.EXIT_USAGE
    if code == records.EXIT_PASS and receipt['decision'] != records.PASS:
        code = records.EXIT_HOLD
    receipt['preflight_exit'] = code
    (folder / RECEIPT).write_bytes(encoded(receipt) + b'\n')
    return code


def confirm(folder, expected_receipt_sha, env):
    try:
        raw = (folder / RECEIPT).read_bytes()
        if digest(raw) != expected_receipt_sha:
            return records.EXIT_HOLD
        receipt = json.loads(raw)
        raw = (folder / REPORT).read_bytes()
        report = json.loads(raw)
        evidence = {'checks': report['checks'], 'decision': report['decision']}
        if (receipt['schema_version'] == 1 and receipt['preflight_exit'] == records.EXIT_PASS
                and receipt['context'] == context(env) and receipt['report_sha256'] == digest(raw)
                and receipt['evidence_sha256'] == report['evidence_sha256'] == digest(encoded(evidence))
                and receipt['checked_at'] == report['checked_at'] and receipt['decision'] == report['decision'] == records.PASS
                and report['environment'] == 'DEV' and report['region'] == records.REGION and report['holds'] == []):
            return records.EXIT_PASS
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return records.EXIT_HOLD


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='operation', required=True)
    capture_cmd = commands.add_parser('capture')
    capture_cmd.add_argument('folder', type=Path)
    capture_cmd.add_argument('foundation', type=Path)
    confirm_cmd = commands.add_parser('confirm')
    confirm_cmd.add_argument('folder', type=Path)
    confirm_cmd.add_argument('receipt_sha256')
    args = parser.parse_args(argv)
    if args.operation == 'capture':
        return capture(args.folder, args.foundation, os.environ)
    return confirm(args.folder, args.receipt_sha256, os.environ)


if __name__ == '__main__':
    sys.exit(main())
