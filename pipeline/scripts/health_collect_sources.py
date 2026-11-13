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

Nothing here calls ``collect``, ``read_health``, ``classify`` or ``decode_capture``, and nothing
declares ``coherent``: that is the assertion of the step that composes the sources with the
collector, later (OS-2a-2 and after), which the collector does not check either.

``main`` is the step of ``health-collect-dev.yml``: it installs the guard before it imports the
CLI, then calls each source once, in the order of the collector (``plan``, ``inspect``, states,
``stable``, histories, approval, policy, ``writes``), each reading with its own AWS profile, and
writes the reports of the CLI as they came and a record of closed values (``collection.json``):
classes, counts, SHA-256 digests and image digests; never an account, ARN, role, bucket or the
text of an exception. The job judges the collection only, never health.
"""
import argparse
import contextlib
from dataclasses import dataclass
import hashlib
import importlib.util
import io
import json
import os
import pathlib
import re
import sys

from distroless_factory.adapters.health_classification import Invocation, Read, ReadClass
from distroless_factory.adapters.health_collection import CatalogSources, CliSources
from distroless_factory.lifecycle.identity import OperationId, ProducerIdentity, ReleaseId, ReleaseRef, UnitId
from distroless_factory.lifecycle.ports import PortError

ENVIRONMENT = 'DEV'
LABELS = ('plan', 'inspect', 'catalog')
_LABEL = re.compile(r'(plan|inspect|catalog)=(.+)')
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
    """The reading of one CLI report: its bytes, or INDETERMINATE when the run wrote none."""
    return Read.of(body) if body else Read.indeterminate()


def cli_plan(main, *, config, op_id, window, step, record):
    """``run_plan``: ``plan`` of the CLI in-process, as the Invocation the job ran."""
    def run_plan():
        argv = ['plan', '--config', config, '--env', ENVIRONMENT, '--op-id', str(op_id), '--window', window]
        code, body, err = run_cli(main, argv)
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


def record_of(guard, plan, inspect, values, op_id, window):
    """The record of one collection, from the values the sources gave."""
    return {
        'record': 'health-collection', 'schema_version': 1, 'environment': ENVIRONMENT,
        'op_id': str(op_id), 'window': window,
        'guard': {'allowed': {service: sorted(names) for service, names in sorted(guard.allowed.items())},
                  'seen': sorted({f'{service} {operation}' for service, operation in guard.seen}),
                  'refused': [f'{service} {operation}' for service, operation in guard.refused]},
        'plan': {'step': plan.step, 'exit_code': plan.exit_code, 'read': _class(plan.report),
                 'report_sha256': _sha256(plan.report.value) if plan.report.status is ReadClass.CONCLUDED else None},
        'inspect': {'read': _class(inspect),
                    'report_sha256': _sha256(inspect.value) if inspect.status is ReadClass.CONCLUDED else None},
        'catalog': None if values is None else {
            'units': [str(unit) for unit in values['units']],
            'states': {name: _state(value) for name, value in sorted(values['states'].items())},
            'stable': {name: _stable(value) for name, value in sorted(values['stable'].items())},
            'histories': {str(unit): _history(value) for unit, value in sorted(values['histories'].items(), key=str)},
            'approval': _approval(values['approval']), 'policy': _policy(values['policy'])},
        'writes': {},
    }


# --- the step of the workflow ---------------------------------------------------------------------------------

def _arguments(argv):
    parser = argparse.ArgumentParser(prog='health_collect_sources.py')
    parser.add_argument('--config', required=True)
    parser.add_argument('--op-id', required=True)
    parser.add_argument('--window', required=True)
    parser.add_argument('--aws-config', action='append', default=[], metavar='LABEL=PATH')
    parser.add_argument('--out', required=True)
    args = parser.parse_args(argv)
    OperationId.parse(args.op_id)
    if _WINDOW.fullmatch(args.window) is None:
        parser.error('--window does not match ^[a-z0-9][a-z0-9-]{2,62}$')
    profiles = {}
    for item in args.aws_config:
        found = _LABEL.fullmatch(item)
        if found is None or found[1] in profiles:
            parser.error('--aws-config is LABEL=PATH, once per label: plan, inspect, catalog')
        profiles[found[1]] = found[2]
    if sorted(profiles) != sorted(LABELS):
        parser.error('one --aws-config for each of plan, inspect and catalog')
    return args, profiles


def guard_module():
    """health_collect_guard.py of this directory, by its path: ``python -I`` puts no script directory on
    ``sys.path``, and the guard must never be another module of the same name."""
    path = pathlib.Path(__file__).with_name('health_collect_guard.py')
    spec = importlib.util.spec_from_file_location('health_collect_guard', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main(argv=None, *, guard=None):
    """The collection step: 0 when every source was called and the guard refused nothing, 1 otherwise.
    ``guard`` is the module of the guard; tests pass a fresh copy."""
    args, profiles = _arguments(argv)
    guard = (guard or guard_module()).install()   # before the CLI is imported
    from distroless_factory import cli
    from distroless_factory.catalog.units import canonical_units
    from distroless_factory.composition import Command, Invocation as Call, compose
    from distroless_factory.lifecycle.model import Environment

    op_id = OperationId.parse(args.op_id)
    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    runs = {}

    def profile(label, call):
        def reading():
            os.environ['AWS_CONFIG_FILE'] = profiles[label]
            return call()
        return reading

    composed = {}

    def ports():
        if 'ports' not in composed:
            os.environ['AWS_CONFIG_FILE'] = profiles['catalog']
            composed['ports'] = compose(Call(Command.PLAN, args.config, Environment.DEV, op_id,
                                             window=args.window)).ports
        return composed['ports']

    def lazy(name):
        def reading():
            return getattr(port_reads(ports(), Environment.DEV, units, winner), name)()
        return reading

    def winner():
        return plan_winner(runs['plan'][1]) if 'plan' in runs else None

    units = tuple(UnitId.of(unit) for unit in canonical_units())
    catalog = CatalogReads(units, lazy('states'), lazy('stable'), lazy('histories'), lazy('approval'),
                           lazy('policy'))
    cli_sources, catalog_sources = build_sources(
        run_plan=profile('plan', cli_plan(cli.main, config=args.config, op_id=op_id, window=args.window, step=1,
                                          record=runs)),
        run_inspect=profile('inspect', cli_inspect(cli.main, config=args.config, op_id=op_id, window=args.window,
                                                   record=runs)),
        catalog_reads=catalog)
    complete = False
    plan = inspect = None
    values = None
    try:
        plan = cli_sources.plan()
        inspect = cli_sources.inspect()
        values = {'units': catalog_sources.units, 'states': catalog_sources.states(),
                  'stable': catalog_sources.stable(), 'histories': catalog_sources.histories(),
                  'approval': catalog_sources.approval(), 'policy': catalog_sources.policy()}
        if cli_sources.writes() != {}:
            raise RuntimeError('the collection runs no write')
        complete = True
    except Exception as error:   # noqa: BLE001 -- recorded by its class only, the step fails
        failure = type(error).__name__
    else:
        failure = None
    for label in ('plan', 'inspect'):
        if label in runs:
            code, body, err = runs[label]
            (out / f'{label}.json').write_bytes(body)
            (out / f'{label}.stderr.txt').write_text(err, encoding='utf-8')
            (out / f'{label}.exit').write_text(f'{code}\n', encoding='ascii')
    document = record_of(guard, plan, inspect, values, op_id, args.window) if complete else {
        'record': 'health-collection', 'schema_version': 1, 'environment': ENVIRONMENT, 'op_id': str(op_id),
        'window': args.window, 'failure': failure,
        'guard': {'refused': [f'{service} {operation}' for service, operation in guard.refused]}}
    document['complete'] = complete and not guard.refused
    (out / 'collection.json').write_text(json.dumps(document, sort_keys=True, indent=2) + '\n', encoding='ascii')
    print(json.dumps({'complete': document['complete'], 'refused': document['guard']['refused'],
                      'failure': document.get('failure')}, sort_keys=True))
    return 0 if document['complete'] else 1


if __name__ == '__main__':
    sys.exit(main())
