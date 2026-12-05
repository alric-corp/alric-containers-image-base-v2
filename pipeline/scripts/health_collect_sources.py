"""Typed sources of the manual health collection (OS-2a-1 of KI-34, #158).

``build_sources(*, run_plan, run_inspect, catalog_reads)`` is the one public point the interface of
2026-11-13 fixes: it returns the ``CliSources`` and the ``CatalogSources`` of the collector of #151
(``adapters/health_collection.py``), whose types are imported, never redefined. ``ActionsSources``
(A-6 to A-9) are the sibling request's (#159) and are not built here.

- ``run_plan`` and ``run_inspect`` run the CLI in-process, under ``health_collect_guard``
  (``cli_plan`` and ``cli_inspect``): ``plan`` as an ``Invocation`` with the step the job counts,
  the ``op_id`` passed in ``--op-id`` and the exit code the CLI returned; ``inspect`` as a ``Read``.
  A run that writes no report is the class of a reading that did not conclude (INDETERMINATE),
  never an invented report.
- ``catalog_reads`` is a ``CatalogReads``: the units of the catalog by value, and one reading through
  the ports for each of states, ``stable``, receipt histories, approval and policy (``port_reads``).
  The class of each reading is the one its port gave: ``Read.of`` for a value, the port's confirmed
  absence included, and ``Read.failed`` for a ``PortError``. Any other exception is not a reading
  and propagates. The receipt histories are complete or a ``PortError``: the S3 port lists every
  page, without ``MaxKeys``, and a listing cut without its continuation raises ``Indeterminate``,
  which becomes INDETERMINATE here, never a shorter history. ``catalog_reads=None`` only when the
  caller chooses not to read the catalog (alternative (c) of D-KI33-5), never because of a failure.
- ``writes`` is an empty map: the collection runs no ``promote`` and no ``repair``.

Nothing here calls ``read_health``, ``classify`` or ``decode_capture``, and nothing declares
``coherent``: that is the assertion of ``health_report_dev.py``, which composes the sources with the
collector. Only ``catalog_capture`` calls ``collect``, to encode the catalog read without loss.

``main`` runs the steps of ``health-collect-dev.yml``. ``plan``, ``inspect`` and ``catalog`` are one
reading each, in its own process, with its own AWS profile and its own fresh OIDC token (the token of
GitHub lives minutes, and the helper of promote-dev.yml gives one token to one CLI invocation). Each
installs the guard before it imports the CLI, builds the typed sources and calls only the source of its
step, in the order of the collector (``plan``; ``inspect``; states, ``stable``, histories, approval,
policy and ``writes``). The catalog step takes the winner from the ``plan`` report the plan step wrote.
Each writes the reports of the CLI as they came and a record of closed values
(``<reading>.record.json``): classes, counts, SHA-256 digests and image digests; never an account,
ARN, role, bucket or the text of an exception. ``verdict`` reads no AWS: it joins the three records
into ``collection.json``. The job judges the collection only, never health.
"""
import argparse
import contextlib
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import importlib.util
import io
import json
import pathlib
import re
import sys
import tomllib

from distroless_factory.adapters.health_classification import Invocation, Read, ReadClass
from distroless_factory.adapters.health_collection import ActionsSources, CatalogSources, CliSources, collect
from distroless_factory.lifecycle.identity import OperationId, ProducerIdentity, ReleaseId, ReleaseRef, UnitId
from distroless_factory.lifecycle.model import Environment
from distroless_factory.lifecycle.ports import PortError

ENVIRONMENT = 'DEV'
READINGS = ('plan', 'inspect', 'catalog')
READING_RECORD = 'health-collection-reading'
REGISTRY_READBACK = 'registry-readback'
REGISTRY_WINDOW = 'dev-v2-hold-r46795777125'
CONTINUITY_WINDOW = 'dev-v2-hold-r47116874152'
CONTINUITY_REPOSITORY = 'alric-corp/alric-containers-image-base-v2'
CONTINUITY_RELEASE = 'r47117016491-a1'
_WINDOW = re.compile(r'[a-z0-9][a-z0-9-]{2,62}')


@dataclass(frozen=True)
class CatalogReads:
    """The catalog readings through the ports: the units by value and one callable per reading."""

    units: tuple
    states: object
    stable: object
    histories: object
    approval: object
    policy: object

    def __post_init__(self):
        if not (isinstance(self.units, tuple) and self.units and all(isinstance(unit, UnitId) for unit in self.units)):
            raise TypeError('units is a non-empty tuple of UnitId')
        for name in ('states', 'stable', 'histories', 'approval', 'policy'):
            if not callable(getattr(self, name)):
                raise TypeError(f'{name} must be a reading, a callable')


def build_sources(*, run_plan, run_inspect, catalog_reads):
    """The CliSources and the CatalogSources (or None, by choice) of the collector of #151."""
    if not (callable(run_plan) and callable(run_inspect)):
        raise TypeError('run_plan and run_inspect are callables')
    cli = CliSources(run_plan, run_inspect, lambda: {})
    if catalog_reads is None:
        return cli, None
    if not isinstance(catalog_reads, CatalogReads):
        raise TypeError('catalog_reads is a CatalogReads or None')
    return cli, CatalogSources(catalog_reads.units, catalog_reads.states, catalog_reads.stable,
                               catalog_reads.histories, catalog_reads.approval, catalog_reads.policy)


def read(call):
    """One reading through a port: its value, or the class the port's error gives (KI-33 §4.1)."""
    try:
        return Read.of(call())
    except PortError as error:
        return Read.failed(error)


def port_reads(ports, environment, units, winner):
    """The readings of the catalog through ``ports``. ``winner`` is a callable, asked only when the
    approval or the policy is read: the release the plan of this collection names, or None. Without
    a winner there is no approval to read, and the policy is not read either (the reviewed captures
    carry both only with an EXECUTABLE plan)."""
    def states():
        return {artifact: read(lambda artifact=artifact: ports.states.read(environment, artifact))
                for unit in units for artifact in unit.unit.members}

    def stable():
        return {artifact: read(lambda artifact=artifact: ports.registry.read_stable(environment, artifact))
                for unit in units for artifact in unit.unit.members}

    def histories():
        return {unit: read(lambda unit=unit: ports.receipts.history(environment, unit)) for unit in units}

    def approval():
        ref = winner()
        return None if ref is None else read(lambda: ports.releases.approval(ref, environment))

    def policy():
        return None if winner() is None else read(lambda: ports.policies.promotion(environment))

    return CatalogReads(tuple(units), states, stable, histories, approval, policy)


def run_cli(main, argv):
    """The CLI run in-process: (exit code, the bytes of its standard output, its standard error)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = main(list(argv))
        except SystemExit as exit_:   # argparse refuses a usage with SystemExit
            code = exit_.code if isinstance(exit_.code, int) else 2
    return code, out.getvalue().encode('utf-8'), err.getvalue()


def report_read(body):
    """The bytes of a readable JSON report; absent or unreadable output is INDETERMINATE."""
    try:
        if isinstance(json.loads(body), dict):
            return Read.of(body)
    except (ValueError, TypeError):
        pass
    return Read.indeterminate()


def _public_plan_bytes(body, config):
    """Use the upload's redactions before hashing the plan for this incident."""
    with open(config, 'rb') as stream:
        dev = tomllib.load(stream)['environments'][ENVIRONMENT]
    role_arn, bucket, account = dev['role_arn'], dev['records']['bucket'], dev['account']
    role = role_arn.rpartition('/')[2]
    literals = ((role_arn, '<ARN>'), (bucket, '<BUCKET>'), (role, '<ROLE>'), (account, '<ACCOUNT>'))
    if not all(literal for literal, _ in literals):
        raise ValueError('the configuration does not identify the redactions')
    text = body.decode('utf-8')
    for literal, replacement in literals:
        text = text.replace(literal, replacement)
    text = re.sub(r'arn:aws[a-z-]*:[^"\s]*', '<ARN>', text)
    text = re.sub(r'\bARO[A-Z0-9]{12,}', '<ROLE-ID>', text)
    return text.encode('utf-8')


def cli_plan(main, *, config, op_id, window, step, record):
    """``run_plan``: ``plan`` of the CLI in-process, as the Invocation the job ran."""
    def run_plan():
        argv = ['plan', '--config', config, '--env', ENVIRONMENT, '--op-id', str(op_id), '--window', window]
        code, body, err = run_cli(main, argv)
        if body and window == CONTINUITY_WINDOW:
            body = _public_plan_bytes(body, config)
        record['plan'] = (code, body, err)
        return Invocation(step, op_id, code, report_read(body))
    return run_plan


def cli_inspect(main, *, config, op_id, window, record):
    """``run_inspect``: ``reconcile --mode inspect`` of the CLI in-process, as a Read."""
    def run_inspect():
        argv = ['reconcile', '--config', config, '--env', ENVIRONMENT, '--op-id', str(op_id), '--mode', 'inspect',
                '--window', window]
        code, body, err = run_cli(main, argv)
        record['inspect'] = (code, body, err)
        return report_read(body)
    return run_inspect


def plan_winner(body):
    """The release the plan report names as the winner of an EXECUTABLE plan, else None. Only the
    fields of CL-09 §9.5 are read; a report that is not one gives None."""
    try:
        plan = json.loads(body)['plan']
        if plan['status'] != 'EXECUTABLE':
            return None
        ref = plan['release']['ref']
        producer = ref['producer']
        return ReleaseRef(ProducerIdentity(producer['repository'], producer['repository_id'], producer['owner_id']),
                          ReleaseId.parse(ref['release_id']))
    except (ValueError, TypeError, KeyError):
        return None


# --- the record of the collection: closed values only ---------------------------------------------------------

def _sha256(body):
    return hashlib.sha256(body).hexdigest()


def _class(value):
    return value.status.value if isinstance(value, Read) else None


def _state(value):
    from distroless_factory.adapters.state_codec import encode_state
    entry = {'read': _class(value)}
    if value.status is ReadClass.CONCLUDED:
        entry['value'] = None if value.value is None else _sha256(encode_state(value.value))
    return entry


def _stable(value):
    entry = {'read': _class(value)}
    if value.status is ReadClass.CONCLUDED:
        entry['digest'] = value.value.digest
    return entry


def _history(value):
    from distroless_factory.adapters.receipt_codec import encode_receipt
    entry = {'read': _class(value)}
    if value.status is ReadClass.CONCLUDED:
        entry['receipts'] = [_sha256(encode_receipt(receipt)) for receipt in value.value]
    return entry


def _approval(value):
    if value is None:
        return None
    entry = {'read': _class(value)}
    if value.status is ReadClass.CONCLUDED:
        entry['release'] = None if value.value is None else str(value.value.release.release_id)
    return entry


def _policy(value):
    if value is None:
        return None
    entry = {'read': _class(value)}
    if value.status is ReadClass.CONCLUDED:
        entry.update(enabled=value.value.enabled, units=len(value.value.units),
                     soak_seconds=int(value.value.soak.total_seconds()))
    return entry


def guard_entry(guard):
    """What the guard of one process allowed, let through and refused: closed names only."""
    return {'allowed': {service: sorted(names) for service, names in sorted(guard.allowed.items())},
            'seen': sorted({f'{service} {operation}' for service, operation in guard.seen}),
            'refused': [f'{service} {operation}' for service, operation in guard.refused]}


def plan_entry(plan):
    """The closed values of the ``plan`` Invocation."""
    return {'step': plan.step, 'exit_code': plan.exit_code, 'read': _class(plan.report),
            'report_sha256': _sha256(plan.report.value) if plan.report.status is ReadClass.CONCLUDED else None}


def inspect_entry(inspect):
    """The closed values of the ``inspect`` reading."""
    return {'read': _class(inspect),
            'report_sha256': _sha256(inspect.value) if inspect.status is ReadClass.CONCLUDED else None}


def catalog_entry(values):
    """The closed values of the catalog readings."""
    return {'units': [str(unit) for unit in values['units']],
            'states': {name: _state(value) for name, value in sorted(values['states'].items())},
            'stable': {name: _stable(value) for name, value in sorted(values['stable'].items())},
            'histories': {str(unit): _history(value) for unit, value in sorted(values['histories'].items(), key=str)},
            'approval': _approval(values['approval']), 'policy': _policy(values['policy'])}


def catalog_capture(values, op_id):
    """The bytes of an HC-1 capture whose only real section is the catalog, lossless (#49, #36/7429750151).

    The record of the catalog reading keeps digests only, which the classifier cannot read. This is the
    catalog the process just read, encoded by the collector of #151 (which reads it back before it returns).
    Every other section is a reading that did not conclude (INDETERMINATE), and ``coherent`` is false, so
    the file alone never classifies as anything but INCONCLUSIVE: ``health_report_dev.py`` takes only the
    ``catalog`` of it, decoded by ``decode_capture``."""
    def unread(*_):
        return Read.indeterminate()
    cli = CliSources(lambda: Invocation(1, op_id, 0, Read.indeterminate()), unread, dict)
    catalog = CatalogSources(values['units'], lambda: values['states'], lambda: values['stable'],
                             lambda: values['histories'], lambda: values['approval'], lambda: values['policy'])
    actions = ActionsSources(unread, dict, dict, unread, 'operation-report')
    return collect(environment=Environment.DEV, config_sha256='0' * 64, coherent=False,
                   moment=lambda: datetime.now(timezone.utc), cli=cli, catalog=catalog, actions=actions,
                   scenario='catalog-reading-only', story='the catalog section only; the others are unread').capture


def _release_ref(ref):
    producer = ref.producer
    return {'release_id': str(ref.release_id),
            'producer': {'repository': producer.repository, 'repository_id': producer.repository_id,
                         'owner_id': producer.owner_id}}


def continuity_hold_read(ports, environment):
    """Read the exact approval key, plus the complete versioned DEV release space."""
    producer, = [item for item in ports.policies.accepted_producers() if item.repository == CONTINUITY_REPOSITORY]
    target = ReleaseRef(producer, ReleaseId.parse(CONTINUITY_RELEASE))
    approval = ports.releases.approval(target, environment)
    releases = ports.releases.release_inventory()
    return {
        'record': 'dev-continuity-hold-destination-read',
        'schema_version': 1,
        'approval': {'read': 'CONCLUDED', 'state': 'ABSENT' if approval is None else 'PRESENT',
                     'release': _release_ref(target)},
        'release_inventory': {'prefix': 'v2/DEV/releases/', 'complete': True, 'records': [
            {'release': _release_ref(release.ref), 'members': {image.artifact: image.digest for image in release.images}}
            for release in releases
        ]},
    }


def _concluded(reading, entry):
    """Qualify the existing read classes, including confirmed absence and explicit waivers."""
    if not isinstance(entry, dict):
        return False
    if reading in ('plan', 'inspect'):
        return entry.get('read') == ReadClass.CONCLUDED.value
    groups = [entry.get(name) for name in ('states', 'stable', 'histories')]
    if not all(isinstance(group, dict) for group in groups):
        return False
    required = [value for group in groups for value in group.values()]
    for name in ('approval', 'policy'):
        if name not in entry:
            return False
        if entry[name] is not None:
            required.append(entry[name])
    return all(isinstance(value, dict) and value.get('read') == ReadClass.CONCLUDED.value for value in required)


def _write_json(path, document):
    path.write_text(json.dumps(document, sort_keys=True, indent=2) + '\n', encoding='ascii')


# --- the steps of the workflow --------------------------------------------------------------------------------

_OP = re.compile(r'op-promote-r[1-9][0-9]*-a[1-9][0-9]*')


def _arguments(argv):
    parser = argparse.ArgumentParser(prog='health_collect_sources.py')
    steps = parser.add_subparsers(dest='step', required=True)
    for step in READINGS + ('verdict', REGISTRY_READBACK):
        sub = steps.add_parser(step)
        if step != 'verdict':
            sub.add_argument('--config', required=True)
        if step == REGISTRY_READBACK:
            sub.add_argument('--sha', required=True)
        sub.add_argument('--op-id', required=True)
        sub.add_argument('--window', required=True)
        sub.add_argument('--out', required=True)
    args = parser.parse_args(argv)
    # CL-09 §7: the op_id of a workflow is op-promote-r<run>-a<attempt>, the run and the attempt of the job.
    if _OP.fullmatch(args.op_id) is None:
        parser.error('--op-id is not op-promote-r<run>-a<attempt>')
    OperationId.parse(args.op_id)
    if _WINDOW.fullmatch(args.window) is None:
        parser.error('--window does not match ^[a-z0-9][a-z0-9-]{2,62}$')
    if args.step == REGISTRY_READBACK and (args.window != REGISTRY_WINDOW or not args.op_id.endswith('-a1')
                                           or re.fullmatch(r'[0-9a-f]{40}', args.sha) is None):
        parser.error('registry-readback requires the admitted HOLD window, first attempt and commit')
    return args


def guard_module():
    """health_collect_guard.py of this directory, by its path: ``python -I`` puts no script directory on
    ``sys.path``, and the guard must never be another module of the same name."""
    path = pathlib.Path(__file__).with_name('health_collect_guard.py')
    spec = importlib.util.spec_from_file_location('health_collect_guard', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def registry_readback(args, guard, out):
    """Run the same CL-13 gate as approval, under the already installed read guard."""
    from distroless_factory.adapters.destination import gates_passed
    from distroless_factory.catalog.units import canonical_units
    from distroless_factory.cli import _gates
    from distroless_factory.composition import Command, Invocation as Call, compose
    from distroless_factory.lifecycle.model import Environment

    started = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    expected_session = 'github-' + args.op_id.removeprefix('op-promote-') + '-h0-registry'
    gates = failure = config_sha256 = oidc_session = None
    try:
        composed = compose(Call(Command.PLAN, args.config, Environment.DEV, OperationId.parse(args.op_id),
                                window=args.window))
        config_sha256 = composed.config_sha256
        if composed.preflight.operator == expected_session:
            oidc_session = expected_session
            checks = composed.destination()
            gates = _gates(checks, gates_passed(checks))
        else:
            failure = 'OIDC_SESSION_MISMATCH'
    except Exception as error:   # fail closed and publish only the class, never AWS identifiers
        failure = type(error).__name__
    recorded_guard = guard_entry(guard)
    recorded_guard['describe_repositories'] = guard.seen.count(('ecr', 'DescribeRepositories'))
    count = sum(len(unit.members) for unit in canonical_units())
    registry = [check for check in (gates or {}).get('checks', []) if check['check'] == 'registry-repositories']
    required = {'sts AssumeRoleWithWebIdentity', 'sts GetCallerIdentity', 'ecr DescribeRepositories'}
    passed = (failure is None and recorded_guard['refused'] == [] and required <= set(recorded_guard['seen'])
              and count == recorded_guard['describe_repositories'] == 24 and len(registry) == 1
              and registry[0]['result'] == 'PASSED')
    _write_json(out / 'registry-readback.json', {
        'record': 'dev-registry-readback', 'schema_version': 1, 'environment': ENVIRONMENT,
        'source_sha': args.sha, 'op_id': args.op_id, 'window': args.window, 'config_sha256': config_sha256,
        'oidc_session': oidc_session,
        'started_at': started, 'finished_at': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
        'destination_gates': gates, 'guard': recorded_guard, 'failure': failure,
    })
    print(json.dumps({'registry_repositories_passed': passed, 'failure': failure}, sort_keys=True))
    return 0 if passed else 1


def main(argv=None, *, guard=None):
    """One step of health-collect-dev.yml: a reading (``plan``, ``inspect`` or ``catalog``), in its own
    process and under the guard, or the ``verdict``. Exit 0 when the step completed (for a reading: its
    required reads concluded, nothing failed and the guard refused nothing), 1 otherwise, 2 for a usage error.
    ``guard`` is the module of the guard; tests pass a fresh copy."""
    args = _arguments(argv)
    out = pathlib.Path(args.out)
    if args.step == 'verdict':
        return verdict(out, op_id=args.op_id, window=args.window)
    guard = (guard or guard_module()).install()   # before the CLI is imported
    if args.step == REGISTRY_READBACK:
        out.mkdir(parents=True, exist_ok=True)
        return registry_readback(args, guard, out)
    from distroless_factory import cli
    from distroless_factory.catalog.units import canonical_units
    from distroless_factory.composition import Command, Invocation as Call, compose
    from distroless_factory.lifecycle.model import Environment

    op_id = OperationId.parse(args.op_id)
    out.mkdir(parents=True, exist_ok=True)
    runs, composed, plan_report = {}, {}, {}

    def ports():
        if 'ports' not in composed:
            composed['ports'] = compose(Call(Command.PLAN, args.config, Environment.DEV, op_id,
                                             window=args.window)).ports
        return composed['ports']

    def lazy(name):
        def reading():
            return getattr(port_reads(ports(), Environment.DEV, units, winner), name)()
        return reading

    def winner():
        return plan_winner(plan_report['body'])

    units = tuple(UnitId.of(unit) for unit in canonical_units())
    cli_sources, catalog_sources = build_sources(
        run_plan=cli_plan(cli.main, config=args.config, op_id=op_id, window=args.window, step=1, record=runs),
        run_inspect=cli_inspect(cli.main, config=args.config, op_id=op_id, window=args.window, record=runs),
        catalog_reads=CatalogReads(units, lazy('states'), lazy('stable'), lazy('histories'), lazy('approval'),
                                   lazy('policy')))
    entry = failure = None
    try:
        if args.step == 'plan':
            entry = plan_entry(cli_sources.plan())
        elif args.step == 'inspect':
            entry = inspect_entry(cli_sources.inspect())
        else:
            # The winner is the one of the report the plan step of this job wrote: a missing report
            # fails this reading, it never stands for "no winner".
            plan_report['body'] = (out / 'plan.json').read_bytes()
            values = {'units': catalog_sources.units, 'states': catalog_sources.states(),
                      'stable': catalog_sources.stable(), 'histories': catalog_sources.histories(),
                      'approval': catalog_sources.approval(), 'policy': catalog_sources.policy()}
            if cli_sources.writes() != {}:
                raise RuntimeError('the collection runs no write')
            body = plan_report['body']
            entry = dict(catalog_entry(values), writes={}, plan_report_sha256=_sha256(body) if body else None)
            # shortcut: a catalog that cannot be encoded leaves no file and does not fail the reading (the
            # B1 window runs share this step); the report then reads the catalog as not read. Upgrade when
            # the report step is required to run on every window.
            try:
                (out / 'catalog.capture.json').write_bytes(catalog_capture(values, op_id))
            except Exception:   # noqa: BLE001
                (out / 'catalog.capture.json').unlink(missing_ok=True)
            if args.window == CONTINUITY_WINDOW:
                entry['continuity_hold'] = continuity_hold_read(ports(), Environment.DEV)
    except Exception as error:   # noqa: BLE001 -- recorded by its class only; the step fails
        failure = type(error).__name__
    if args.step in runs:
        code, body, err = runs[args.step]
        (out / f'{args.step}.json').write_bytes(body)
        (out / f'{args.step}.stderr.txt').write_text(err, encoding='utf-8')
        (out / f'{args.step}.exit').write_text(f'{code}\n', encoding='ascii')
    complete = failure is None and not guard.refused and _concluded(args.step, entry)
    document = {'record': READING_RECORD, 'schema_version': 1, 'reading': args.step, 'environment': ENVIRONMENT,
                'op_id': str(op_id), 'window': args.window, 'guard': guard_entry(guard), args.step: entry,
                'failure': failure, 'complete': complete}
    _write_json(out / f'{args.step}.record.json', document)
    print(json.dumps({'reading': args.step, 'complete': complete, 'refused': document['guard']['refused'],
                      'failure': failure}, sort_keys=True))
    return 0 if complete else 1


def verdict(out, *, op_id, window):
    """``collection.json`` from the records of the three readings, and 0 only when each reading of this
    operation and window completed, with its own record, and no guard refused anything. Reads no AWS."""
    problems, records = [], {}
    for name in READINGS:
        try:
            document = json.loads((out / f'{name}.record.json').read_text(encoding='ascii'))
        except (OSError, ValueError):
            document = None
        if not isinstance(document, dict):
            problems.append(f'{name}: no record of the reading')
            continue
        records[name] = document
        expected = {'record': READING_RECORD, 'schema_version': 1, 'reading': name, 'environment': ENVIRONMENT,
                    'op_id': op_id, 'window': window}
        if any(document.get(key) != value for key, value in expected.items()):
            problems.append(f'{name}: the record is not of this reading, operation and window')
        if document.get('complete') is not True or document.get('failure') is not None \
                or not _concluded(name, document.get(name)):
            problems.append(f'{name}: the reading did not complete')
        if not isinstance(document.get('guard'), dict) or document['guard'].get('refused') != []:
            problems.append(f'{name}: the guard refused an operation')
    plan = (records.get('plan') or {}).get('plan')
    catalog = (records.get('catalog') or {}).get('catalog')
    if isinstance(plan, dict) and isinstance(catalog, dict) \
            and catalog.get('plan_report_sha256') != plan.get('report_sha256'):
        problems.append('catalog: the winner was not taken from the plan report of this collection')
    complete = not problems
    out.mkdir(parents=True, exist_ok=True)
    _write_json(out / 'collection.json', {
        'record': 'health-collection', 'schema_version': 1, 'environment': ENVIRONMENT, 'op_id': op_id,
        'window': window, 'readings': {name: records[name].get(name) for name in READINGS if name in records},
        'guard': {name: records[name].get('guard') for name in READINGS if name in records},
        'problems': problems, 'complete': complete})
    print(json.dumps({'complete': complete, 'problems': problems}, sort_keys=True))
    return 0 if complete else 1


if __name__ == '__main__':
    sys.exit(main())
