"""Verify the raw saved plan of infra/dev against the ECR increment recomputed from the catalog (issue 236, phase 2).

Usage:
    python3 -I -B tools/infra_plan/verify_plan_raw.py --plan-json <file> --observed <file> [--layout indexed|singleton]

``--plan-json`` is the output of ``terraform show -json <plan>``. ``--observed`` is the observation of the existing
ECR resources, a JSON list of ``{"type", "name"}`` entries (the input of ``compute_increment``). The list of
addresses the plan may create is never typed: it is recomputed here from the catalog and the observation, and the
plan must create exactly that and nothing else. The decision is GO (exit 0) or HOLD (exit 1).

Nothing is rewritten. The checks of the plan itself are those of ``verify_plan_increment.verify`` (D17, which in turn
reuses ``infra/tools/verify_plan.py``, the verifier that read the HOM foundation plan). This module adds only what the
raw plan needs and phase 1 could not see:

* the increment is recomputed, so a received list is never trusted (``compute_increment`` refuses a bad observation);
* the plan binds to the observation: the prior state holds the observed repositories, with the observed names;
* an address listed twice in ``resource_changes`` (any mode) is a HOLD, and a repeated address cannot hide an action;
* ``importing`` anywhere in a change, and any ``aws_iam_*`` or ``aws_ecr_registry``/``aws_ecr_repository_policy``
  style resource by address or by ``type`` field, are a HOLD (explicit IAM, not only by address pattern);
* type, name, mode and provider of every change must agree with its address (a creation at an ECR address with
  another ``type`` or provider, or a read of the identity address with another ``type``, is a HOLD);
* ``previous_address`` in any change, data reads included, is a HOLD (a move is not an increment in either mode);
* the managed changes go through ``check_plan_changes`` (update, delete, replace, move, forget, create outside the
  increment, any resource outside the two admitted types);
* a data source read follows the rule of ``infra/tools/verify_plan.py`` (``_data_check``, CL-10 section 6.9): only the
  read of the caller identity is allowed; every other ``read`` is a HOLD.

Known limits (shortcut): an increment that creates only a lifecycle policy of an existing repository is a HOLD here,
because the D17 verifier requires repository and policy in pairs and its ``repositories`` output check needs a new
repository; upgrade when D17 supports policy-only increments. This verifier does not read AWS and does not prove the
observation is faithful to the registry: reading it is the job of the identity that plans.

Standard library and the package only: no network, no AWS, no credential. The output names addresses, counts and the
SHA-256 of the files read, never an account, an ARN or a bucket.
"""
import argparse
import hashlib
import importlib.util
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def _load(name, filename):
    spec = importlib.util.spec_from_file_location(name, HERE / filename)
    module = importlib.util.module_from_spec(spec)
    sys.modules.setdefault(name, module)
    spec.loader.exec_module(module)
    return module


d17 = _load('infra_plan_verify_plan_increment', 'verify_plan_increment.py')
inc = _load('infra_plan_ecr_catalog_increment', 'ecr_catalog_increment.py')
vp = d17.vp
VerificationError = vp.VerificationError
ADDRESS = re.compile(r'(?:^|\.)(data\.)?(aws_[a-z0-9_]+)\.([A-Za-z0-9_-]+)(?:\[[^\]]*\])?$')
IAM_TYPE = re.compile(r'^aws_iam_|^aws_ecr_(registry|repository_policy|replication|pull_through)')


def _identity_agrees(change):
    found = ADDRESS.search(change['address'])
    return bool(found and change.get('type') == found.group(2) and change.get('name') == found.group(3)
                and change.get('mode') == ('data' if found.group(1) else 'managed')
                and change.get('provider_name') == vp.PROVIDER)


def _plan_checks(plan, observed, increment, report):
    changes = vp._changes(plan)
    addresses = [change['address'] for change in changes]
    repeated = sorted({address for address in addresses if addresses.count(address) > 1})
    report.add('no_repeated_address', not repeated, f'repeated {repeated}' if repeated else 'every address once')
    importing = sorted(change['address'] for change in changes
                       if change.get('importing') is not None or change['change'].get('importing') is not None)
    report.add('no_importing', not importing, f'importing {importing}' if importing else 'no import')
    iam = sorted(change['address'] for change in changes
                 if isinstance(change.get('type'), str) and IAM_TYPE.search(change['type'])
                 or vp.IAM_RESOURCE.search(change['address']))
    report.add('no_explicit_iam_or_registry_resource', not iam, f'present {iam}' if iam else 'none')
    misfit = sorted(change['address'] for change in changes if not _identity_agrees(change))
    report.add('type_and_provider_match_the_address', not misfit, f'mismatch {misfit}' if misfit else 'every change agrees')
    moved = sorted(change['address'] for change in changes if change.get('previous_address') is not None)
    report.add('no_moved_address', not moved, f'moved {moved}' if moved else 'no move')
    managed = [{'address': change['address'], 'actions': change['change'].get('actions'),
                'previous_address': change.get('previous_address')}
               for change in changes if change.get('mode') != 'data']
    try:
        inc.check_plan_changes(increment, managed)
        report.add('managed_changes_are_the_increment', True, f'{len(increment.addresses)} creation(s), the rest no-op')
    except inc.IncrementRefused as error:
        report.add('managed_changes_are_the_increment', False, '; '.join(sorted({i.code for i in error.issues})))
    data = sorted(f'{change["address"]} {change["change"].get("actions")}' for change in changes
                  if change.get('mode') == 'data' and not vp._data_check(change)[0])
    report.add('data_source_reads_are_the_identity_only', not data, f'refused {data}' if data else 'identity only')
    names = d17._prior_repository_artifacts(plan)
    observed_repos = {entry['name'].removeprefix(inc.NAME_PREFIX) for entry in observed if entry['type'] == inc.REPOSITORY_TYPE}
    wrong = sorted(key for key, name in names.items() if name != f'{inc.NAME_PREFIX}{key}')
    report.add('prior_state_is_the_observation', set(names) == observed_repos and not wrong,
               f'prior state {len(names)} repositories, observation {len(observed_repos)}; '
               f'missing {sorted(observed_repos - set(names))}; extra {sorted(set(names) - observed_repos)}; '
               f'wrong name {wrong}')


def verify(plan, observed, layout='indexed', plan_sha256=None, observed_sha256=None):
    """The decision document for one parsed plan and one observation."""
    document = {'kind': 'infra-dev-plan-raw-increment', 'plan_json_sha256': plan_sha256,
                'observed_sha256': observed_sha256, 'layout': layout, 'decision': 'HOLD'}
    try:
        increment = inc.compute_increment(observed, layout)
    except inc.IncrementRefused as error:
        document['checks'] = [{'check': 'increment_from_catalog', 'result': 'FAIL',
                               'detail': '; '.join(f'{i.code} {i.subject}' for i in error.issues)}]
        return document
    except (TypeError, ValueError) as error:
        document['checks'] = [{'check': 'increment_from_catalog', 'result': 'FAIL', 'detail': str(error)}]
        return document
    document['expected_created'] = list(increment.addresses)
    if not increment.creations:
        document['checks'] = [{'check': 'increment_from_catalog', 'result': 'FAIL', 'detail': 'nothing to create'}]
        return document
    kinds = {}
    for creation in increment.creations:
        kinds.setdefault(creation.artifact, set()).add(creation.resource_type)
    unpaired = sorted(name for name, found in kinds.items() if found != set(inc.ADMITTED_TYPES))
    if unpaired:
        document['checks'] = [{'check': 'increment_from_catalog', 'result': 'FAIL',
                               'detail': f'policy-only or repository-only increment is not supported: {unpaired}'}]
        return document
    result = d17.verify(plan, list(increment.addresses), 'plan.json', plan_sha256)
    report = vp.Report('dev', 'plan.json')
    report.checks = result['checks']
    if isinstance(plan, dict):
        report.run('raw_plan_checks', lambda: _run(plan, observed, increment, report))
    document['checks'] = report.checks
    document['decision'] = 'GO' if report.document()['result'] == 'PASS' else 'HOLD'
    return document


def _run(plan, observed, increment, report):
    _plan_checks(plan, observed, increment, report)
    return True, 'raw plan checks recorded'


def main(argv=None):
    document = {'kind': 'infra-dev-plan-raw-increment', 'decision': 'HOLD', 'plan_json_sha256': None}
    try:
        parser = vp._Parser(description='Verify the raw ECR increment plan of infra/dev.')
        parser.add_argument('--plan-json', required=True)
        parser.add_argument('--observed', required=True)
        parser.add_argument('--layout', default='indexed', choices=inc.LAYOUTS)
        arguments = parser.parse_args(argv)
        raw, seen = Path(arguments.plan_json).read_bytes(), Path(arguments.observed).read_bytes()
        document = verify(vp.loads(raw.decode('utf-8')), vp.loads(seen.decode('utf-8')), arguments.layout,
                          hashlib.sha256(raw).hexdigest(), hashlib.sha256(seen).hexdigest())
    except (VerificationError, OSError, UnicodeDecodeError) as error:
        document['checks'] = [{'check': 'read_input', 'result': 'FAIL', 'detail': f'{type(error).__name__}: {error}'}]
    print(json.dumps(document, indent=2))
    return 0 if document['decision'] == 'GO' else 1


if __name__ == '__main__':
    sys.exit(main())
