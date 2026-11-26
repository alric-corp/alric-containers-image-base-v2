"""Read-only checks of the inspect-dev workflow (#124): the two inspect reports and the records.

Usage, each run by inspect-dev.yml with the venv of the pinned CLI:
  inspect_dev_checks.py directed REPORT RECORD --op-id OP --operation OP --release REL --unit UNIT
  inspect_dev_checks.py general  REPORT RECORD --op-id OP --operation OP
  inspect_dev_checks.py records  RECORD --operation OP --release REL --unit UNIT
        --runtime-digest SHA --dev-digest SHA --receipt-sha256 HEX
    (records reads FACTORY_V2_DEV_ACCOUNT and FACTORY_V2_DEV_RECORDS_BUCKET from the environment
     and the credentials of AWS_PROFILE; region us-east-1)

What each checks, beyond check_report.py of promote-dev.yml (which the workflow runs first):
- directed: the reconcile --mode inspect --operation report names the requested operation, has
  one operation with that op_id and release, exactly the units of that release, each COMPLETE
  with evidence CONSISTENT and nothing repaired or unconfirmed (CL-09 §9.7; usecases.py
  ReconcileClass: COMPLETE needs the PROMOTED receipt, final states, a confirming stable and the
  consistent event).
- general: the reconcile --mode inspect report without --operation discovers no operation:
  operations are discovered from holds (usecases.reconcile_operation), so an empty list is the
  absence of any residual hold on the 24 artifacts, and of any V1 hold.
- records: independent reads, with the same role, of the values the inspect report does not
  carry (cli.py _reconciliation): the receipt of (DEV, unit, operation) by GetObject, its
  SHA-256 equal to record_sha256 of the CLI (sha256 of encode_receipt) and to the expected one,
  status PROMOTED, release and member digests; the COMPLETED event derived from it; the state of
  each member (current release, digest, no hold, no later watermark); the stable tag of each
  member by DescribeImages, and its manifest by BatchGetImage, whose bytes hash to the digest.

Read only, by construction: the AWS clients are wrapped so that only S3 GetObject and ECR
DescribeImages/BatchGetImage can be called (READ_OPERATIONS), and a botocore before-call hook
refuses any other operation name, so a write fails before any request is signed.

Output: one JSON line appended to RECORD and printed; it carries only closed values, digests and
SHA-256 values, never an account, ARN, role, bucket or exception message. Exit status 0 when every
check holds, 1 when one fails, 2 on a usage error.
"""
import argparse
import hashlib
import json
import os
import re
import sys

REGION = 'us-east-1'
REPOSITORY_PREFIX = 'image-base-'
# The only AWS operations this module may call, by service: reads of single objects and images.
READ_OPERATIONS = {'s3': frozenset({'GetObject'}), 'ecr': frozenset({'DescribeImages', 'BatchGetImage'})}
_METHODS = {'s3': frozenset({'get_object'}), 'ecr': frozenset({'describe_images', 'batch_get_image'})}
OP_ID = re.compile(r'op-promote-r[1-9][0-9]*-a[1-9][0-9]*')
SHORT = re.compile(r'r[1-9][0-9]*-a[1-9][0-9]*')
LONG = re.compile(r'([A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+)@(r[1-9][0-9]*-a[1-9][0-9]*)')
DIGEST = re.compile(r'sha256:[0-9a-f]{64}')
HEX64 = re.compile(r'[0-9a-f]{64}')
UNIT = re.compile(r'[a-z0-9][a-z0-9-]*')


class WriteRefused(Exception):
    """An AWS operation outside READ_OPERATIONS was attempted."""


def _object(value):
    return value if isinstance(value, dict) else {}


def release_matches(ref, requested):
    """A ReleaseRef record ({"producer": {...}, "release_id"}) is the requested release."""
    ref = _object(ref)
    long = LONG.fullmatch(requested)
    if long is not None:
        return ref.get('release_id') == long[2] and _object(ref.get('producer')).get('repository') == long[1]
    return SHORT.fullmatch(requested) is not None and ref.get('release_id') == requested


def _common(report, op_id, need):
    reconciliation = _object(report.get('reconciliation'))
    need(report.get('command') == 'reconcile', 'the report is of reconcile')
    need(report.get('environment') == 'DEV', 'the report is of DEV')
    need(report.get('op_id') == op_id, 'the report op_id is the op_id of this run')
    need(reconciliation.get('mode') == 'inspect', 'reconciliation.mode is inspect')
    need(type(report.get('exit_code')) is int and report.get('exit_code') == 0, 'exit_code is 0')
    need(_object(report.get('preflight')).get('result') == 'MATCH', 'preflight.result is MATCH')
    need(report.get('error') is None, 'error is null')
    return reconciliation


def check_directed(report, op_id, operation, release, unit, members):
    """The names of the checks of the directed inspect that fail; empty when all hold."""
    if not isinstance(report, dict):
        return ['the directed report is one JSON object']
    failed = []

    def need(condition, name):
        if not condition:
            failed.append(name)

    need(op_id != operation, 'the op_id of this run is not the inspected operation')
    reconciliation = _common(report, op_id, need)
    need(reconciliation.get('operation') == operation, 'reconciliation.operation is the requested operation')
    need(_object(_object(report.get('provenance')).get('arguments')).get('operation') == operation,
         'provenance.arguments.operation is the requested operation')
    operations = reconciliation.get('operations')
    need(isinstance(operations, list) and len(operations) == 1, 'exactly one operation is reported')
    entry = _object(operations[0]) if isinstance(operations, list) and len(operations) == 1 else {}
    need(entry.get('op_id') == operation, 'the operation reported is the requested one')
    need(release_matches(entry.get('release'), release), 'the operation release is the requested release')
    units = entry.get('units') if isinstance(entry.get('units'), list) else []
    need([_object(item).get('unit') for item in units] == [unit], 'the operation covers exactly the requested unit')
    for item in map(_object, units):
        need(item.get('classification') == 'COMPLETE', 'the unit is COMPLETE')
        need(item.get('evidence') == 'CONSISTENT', 'the unit evidence is CONSISTENT')
        need(item.get('repaired') == [] and item.get('unconfirmed') == [], 'nothing is repaired or unconfirmed')
    need(len(members) == 2, 'the unit has a runtime and a -dev member')
    return failed


def check_general(report, op_id, operation):
    """The names of the checks of the general inspect that fail; empty when all hold."""
    if not isinstance(report, dict):
        return ['the general report is one JSON object']
    failed = []

    def need(condition, name):
        if not condition:
            failed.append(name)

    need(op_id != operation, 'the op_id of this run is not the inspected operation')
    reconciliation = _common(report, op_id, need)
    need(reconciliation.get('operation') is None, 'reconciliation.operation is null (discovery)')
    need(_object(_object(report.get('provenance')).get('arguments')).get('operation') is None,
         'provenance.arguments.operation is null')
    # Discovery is by holds: any operation listed, or the group of V1 holds, is a residual hold.
    need(reconciliation.get('operations') == [], 'the discovery finds no operation (no residual hold)')
    return failed


# --- the independent reads ------------------------------------------------------------------------

class ReadOnlyClient:
    """Expose only the read methods of one service of an AWS client."""

    def __init__(self, service, client):
        if service not in _METHODS:
            raise WriteRefused(f'service {service} is not read by this module')
        self._service, self._client = service, client
        events = getattr(getattr(client, 'meta', None), 'events', None)
        if events is not None:
            events.register_first(f'before-call.{service}', self._refuse)

    def _refuse(self, model=None, **_):
        name = getattr(model, 'name', None)
        if name not in READ_OPERATIONS[self._service]:
            raise WriteRefused(f'{self._service} {name} is not a read of this module')

    def __getattr__(self, name):
        if name not in _METHODS[self._service]:
            raise WriteRefused(f'{self._service}.{name} is not a read of this module')
        return getattr(self._client, name)


def boto3_clients():
    import boto3   # the pinned SDK of the CLI venv; only for the real run
    session = boto3.session.Session(region_name=REGION)
    return ReadOnlyClient('s3', session.client('s3')), ReadOnlyClient('ecr', session.client('ecr'))


def _code(error):
    """A closed description of an AWS error: its type and code, never its message."""
    code = _object(getattr(error, 'response', None)).get('Error', {}).get('Code')
    return type(error).__name__ + (f' {code}' if isinstance(code, str) and re.fullmatch(r'[A-Za-z.]{1,64}', code) else '')


def read_records(s3, ecr, account, bucket, operation, release, unit, digests, receipt_sha256):
    """(failed, facts): the checks of the independent reads that fail, and closed facts read."""
    from distroless_factory.adapters.ecr_registry import ACCEPTED_MEDIA_TYPES, INDEX_MEDIA_TYPES, STABLE_TAG
    from distroless_factory.adapters.receipt_codec import decode_evidence, decode_receipt, encode_receipt
    from distroless_factory.adapters.state_codec import decode_state
    from distroless_factory.lifecycle.model import DerivedEvidence, Environment, EvidenceKind, TerminalStatus

    failed, facts = [], {}

    def need(condition, name):
        if not condition:
            failed.append(name)
        return condition

    def get(key, what):
        try:
            response = s3.get_object(Bucket=bucket, Key=key)
            return response['Body'].read()
        except WriteRefused:
            raise
        except Exception as error:   # noqa: BLE001 -- any failed read stops the check, closed
            failed.append(f'the {what} could not be read ({_code(error)})')
            return None

    members = list(digests)
    receipt_key = f'v2/DEV/receipts/{unit}/{operation}.json'
    body = get(receipt_key, 'receipt')
    receipt = None
    if body is not None:
        try:
            receipt = decode_receipt(body)
        except Exception as error:   # noqa: BLE001
            failed.append(f'the receipt is not a valid record ({type(error).__name__})')
    if receipt is not None:
        stored = hashlib.sha256(body).hexdigest()
        canonical = hashlib.sha256(encode_receipt(receipt)).hexdigest()
        facts['receipt_sha256'] = canonical
        need(stored == canonical, 'the stored receipt is its canonical encoding (record_sha256)')
        need(canonical == receipt_sha256, 'record_sha256 is the expected one')
        need(receipt.status is TerminalStatus.PROMOTED, 'the receipt is terminal PROMOTED')
        need(receipt.environment is Environment.DEV, 'the receipt is of DEV')
        need(str(receipt.unit) == unit and str(receipt.op_id) == operation, 'the receipt is of the unit and operation')
        need(release_matches({'release_id': str(receipt.release.release_id),
                              'producer': {'repository': receipt.release.producer.repository}}, release),
             'the receipt binds the requested release')
        need(list(receipt.digests) == list(digests.items()), 'the receipt binds the expected member digests')
        need(receipt.failed_phase is None, 'the receipt has no failed phase')
        facts['receipt_status'] = receipt.status.value
        event_body = get(f'v2/DEV/evidence/{unit}/{operation}/{EvidenceKind.COMPLETED.value}.json', 'COMPLETED event')
        if event_body is not None:
            try:
                event = decode_evidence(event_body)
            except Exception as error:   # noqa: BLE001
                failed.append(f'the COMPLETED event is not a valid record ({type(error).__name__})')
            else:
                need(receipt.evidence is EvidenceKind.COMPLETED and event == DerivedEvidence(
                    EvidenceKind.COMPLETED, receipt.unit, receipt.op_id, receipt.environment, receipt.release,
                    receipt.completed_at), 'the COMPLETED event is the one the receipt derives')
                facts['event'] = event.kind.value
    for member in members:
        state_body = get(f'v2/DEV/state/{member}.json', f'state of {member}')
        if state_body is not None:
            try:
                state = decode_state(state_body)
            except Exception as error:   # noqa: BLE001
                failed.append(f'the state of {member} is not a valid record ({type(error).__name__})')
            else:
                need(state.environment is Environment.DEV and state.artifact == member, f'the state of {member} is its own')
                need(receipt is not None and state.current == receipt.release, f'the state of {member} is at the release')
                need(state.digest == digests[member], f'the state of {member} has the expected digest')
                need(state.hold is None, f'the state of {member} has no hold')
                need(state.watermark is None or (receipt is not None and state.watermark.release == receipt.release),
                     f'the state of {member} has no watermark past the release')
        repository = REPOSITORY_PREFIX + member
        try:
            described = ecr.describe_images(registryId=account, repositoryName=repository,
                                            imageIds=[{'imageTag': STABLE_TAG}])
        except WriteRefused:
            raise
        except Exception as error:   # noqa: BLE001
            failed.append(f'the stable of {member} could not be described ({_code(error)})')
            continue
        details = described.get('imageDetails')
        if not need(isinstance(details, list) and len(details) == 1 and 'nextToken' not in described,
                    f'the stable of {member} is described by exactly one image'):
            continue
        detail = _object(details[0])
        need(detail.get('registryId') == account and detail.get('repositoryName') == repository,
             f'the stable answer of {member} binds the requested repository')
        need(isinstance(detail.get('imageTags'), list) and STABLE_TAG in detail['imageTags'],
             f'the image of {member} carries the stable tag')
        need(detail.get('imageStatus') in (None, 'ACTIVE'), f'the stable image of {member} is active')
        need(detail.get('imageDigest') == digests[member], f'the stable of {member} has the expected digest')
        facts[f'stable:{member}'] = detail.get('imageDigest') if DIGEST.fullmatch(str(detail.get('imageDigest'))) else 'other'
        try:
            fetched = ecr.batch_get_image(registryId=account, repositoryName=repository,
                                          imageIds=[{'imageDigest': digests[member]}],
                                          acceptedMediaTypes=list(ACCEPTED_MEDIA_TYPES))
        except WriteRefused:
            raise
        except Exception as error:   # noqa: BLE001
            failed.append(f'the stable manifest of {member} could not be read ({_code(error)})')
            continue
        images = fetched.get('images')
        if not need(isinstance(images, list) and len(images) == 1 and not fetched.get('failures'),
                    f'the stable manifest of {member} is one image without failures'):
            continue
        image = _object(images[0])
        manifest = image.get('imageManifest')
        need(isinstance(manifest, str) and 'sha256:' + hashlib.sha256(manifest.encode('utf-8')).hexdigest()
             == digests[member], f'the stable manifest of {member} hashes to the expected digest')
        need(image.get('imageManifestMediaType') in INDEX_MEDIA_TYPES, f'the stable of {member} is an index')
    return failed, facts


# --- the command line ----------------------------------------------------------------------------

def _members(unit):
    from distroless_factory.lifecycle.identity import UnitId
    return tuple(UnitId.parse(unit).unit.members)


def _load(path):
    try:
        with open(path, 'rb') as handle:
            return json.loads(handle.read().decode('utf-8'))
    except (OSError, ValueError):
        return None


def _arguments(argv):
    parser = argparse.ArgumentParser(prog='inspect_dev_checks.py')
    commands = parser.add_subparsers(dest='command', required=True)
    for name in ('directed', 'general'):
        command = commands.add_parser(name)
        command.add_argument('report')
        command.add_argument('record')
        command.add_argument('--op-id', required=True)
        command.add_argument('--operation', required=True)
        if name == 'directed':
            command.add_argument('--release', required=True)
            command.add_argument('--unit', required=True)
    records = commands.add_parser('records')
    records.add_argument('record')
    for name in ('--operation', '--release', '--unit', '--runtime-digest', '--dev-digest', '--receipt-sha256'):
        records.add_argument(name, required=True)
    return parser.parse_args(argv)


def _valid(args):
    """Every argument in its form, before any read; a value is never echoed."""
    checks = [OP_ID.fullmatch(args.operation)]
    if args.command in ('directed', 'general'):
        checks.append(OP_ID.fullmatch(args.op_id))
    if args.command in ('directed', 'records'):
        checks += [SHORT.fullmatch(args.release) or LONG.fullmatch(args.release), UNIT.fullmatch(args.unit)]
    if args.command == 'records':
        checks += [DIGEST.fullmatch(args.runtime_digest), DIGEST.fullmatch(args.dev_digest),
                   HEX64.fullmatch(args.receipt_sha256)]
    return all(item is not None for item in checks)


def main(argv, environ=os.environ, clients=None):
    try:
        args = _arguments(argv)
    except SystemExit:
        return 2
    if not _valid(args):
        print('::error::an argument is not in its form', file=sys.stderr)
        return 2
    summary = {'check': args.command}
    if args.command == 'directed':
        try:
            members = _members(args.unit)
        except Exception:   # noqa: BLE001 -- an unknown unit fails closed
            members = ()
        failed = check_directed(_load(args.report), args.op_id, args.operation, args.release, args.unit, members)
    elif args.command == 'general':
        failed = check_general(_load(args.report), args.op_id, args.operation)
    else:
        account, bucket = environ.get('FACTORY_V2_DEV_ACCOUNT', ''), environ.get('FACTORY_V2_DEV_RECORDS_BUCKET', '')
        try:
            members = _members(args.unit)
        except Exception:   # noqa: BLE001
            members = ()
        if not (re.fullmatch(r'[0-9]{12}', account) and bucket and len(members) == 2):
            failed, facts = ['the account, the bucket and the two members of the unit are known'], {}
        else:
            digests = dict(zip(members, (args.runtime_digest, args.dev_digest)))
            try:
                s3, ecr = (clients or boto3_clients)()
                failed, facts = read_records(s3, ecr, account, bucket, args.operation, args.release, args.unit,
                                             digests, args.receipt_sha256)
            except WriteRefused:
                failed, facts = ['a non-read AWS operation was refused'], {}
            except Exception as error:   # noqa: BLE001 -- e.g. no credentials: closed, type only
                failed, facts = [f'the reads did not run ({type(error).__name__})'], {}
        summary['facts'] = facts
    summary.update({'failed': failed, 'holds': not failed})
    line = json.dumps(summary, sort_keys=True)
    with open(args.record, 'a', encoding='utf-8') as handle:
        handle.write(line + '\n')
    print(line)
    for name in failed:
        print(f'::error::{args.command}: {name}')
    return 0 if not failed else 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
