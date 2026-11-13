"""Offline contract of pipeline/scripts/health_collect_sources.py (OS-2a-1 of KI-34, #158).

The typed sources are the ones the interface of 2026-11-13 fixes: ``build_sources`` returns the
``CliSources`` and ``CatalogSources`` of the collector of #151. They are exercised over the real CLI
run in-process and the real composition and drivers, under the guard, with the simulator of
``test_health_collect_guard`` answering every send; and over port stand-ins where only the class of
a reading is at stake.

``collect`` is called here, in tests only: with a stand-in ``ActionsSources`` (the sibling request's,
#159), the sources go through the collector and the capture comes back equal through the HC-1
decoder. The production modules never call it, which ``test_production_calls_no_collector`` checks
on their syntax trees. ``coherent`` is passed to ``collect`` as False by the test, never as an
assertion of the collection.
"""
import ast
import contextlib
from datetime import datetime, timezone
import hashlib
import json
import os
import re
import unittest
from unittest import mock

from distroless_factory.adapters import health_collection
from distroless_factory.adapters.health_capture import decode_capture
from distroless_factory.adapters.health_classification import (
    ActionsReading, Invocation, Listing, Page, Read, ReadClass,
)
from distroless_factory.adapters.health_collection import ActionsSources, collect
from distroless_factory.lifecycle.identity import OperationId, UnitId
from distroless_factory.lifecycle.model import Environment, StableObservation
from distroless_factory.lifecycle.ports import AccessDenied, Indeterminate, RecordConflict, RecordIntegrityError
from tests.contracts.test_health_collect_guard import (
    ACCOUNT, BUCKET, DEV, OP, PY, RELEASE, ROLE, SCRIPTS, UNITS, Offline, client, first_promotion, interrupted,
    load,
)

WINDOW = 'dev-2026102401'
PRODUCTION = (SCRIPTS / 'health_collect_sources.py', SCRIPTS / 'health_collect_guard.py')
COLLECTOR = {'collect', 'read_health', 'classify', 'decode_capture', 'read_capture', 'ActionsSources', 'coherent'}


def actions_stand_in():
    """ActionsSources of tests only: complete and empty listings, no run read (the sibling request's)."""
    empty = Listing((Page((), 0, False),))
    return ActionsSources(lambda: empty, lambda: {}, lambda: {}, lambda: empty, 'operation-report')


class Ports:
    """Port stand-ins: each reading answers ``answer(name, key)`` or raises it when it is an exception."""

    def __init__(self, answer):
        self.answer = answer
        self.calls = []
        outer = self

        class Port:
            def __init__(self, name):
                self.name = name

            def __getattr__(self, method):
                def call(*args):
                    outer.calls.append((self.name, method, args))
                    value = outer.answer(self.name, args)
                    if isinstance(value, BaseException):
                        raise value
                    return value
                return call

        self.states, self.registry, self.receipts = Port('states'), Port('registry'), Port('receipts')
        self.releases, self.policies = Port('releases'), Port('policies')


class BuildTests(unittest.TestCase):
    def test_the_sources_are_the_collectors_types_and_writes_is_empty(self):
        sources = load('health_collect_sources')
        reads = sources.CatalogReads(UNITS, dict, dict, dict, lambda: None, lambda: None)
        cli, catalog = sources.build_sources(run_plan=lambda: 'plan', run_inspect=lambda: 'inspect', catalog_reads=reads)
        self.assertIs(type(cli), health_collection.CliSources)
        self.assertIs(type(catalog), health_collection.CatalogSources)
        self.assertEqual((cli.plan(), cli.inspect(), cli.writes()), ('plan', 'inspect', {}))
        self.assertEqual(catalog.units, UNITS)
        self.assertEqual([getattr(catalog, name) for name in ('states', 'stable', 'histories', 'approval', 'policy')],
                         [reads.states, reads.stable, reads.histories, reads.approval, reads.policy])

    def test_no_catalog_only_by_choice_and_never_from_another_value(self):
        sources = load('health_collect_sources')
        cli, catalog = sources.build_sources(run_plan=dict, run_inspect=dict, catalog_reads=None)
        self.assertIsNone(catalog)
        for wrong in ({}, (), 'catalog', object()):
            with self.subTest(catalog=wrong), self.assertRaises(TypeError):
                sources.build_sources(run_plan=dict, run_inspect=dict, catalog_reads=wrong)
        for name, value in (('run_plan', None), ('run_inspect', 'plan')):
            arguments = {'run_plan': dict, 'run_inspect': dict, 'catalog_reads': None, name: value}
            with self.subTest(argument=name), self.assertRaises(TypeError):
                sources.build_sources(**arguments)
        with self.assertRaises(TypeError):
            sources.CatalogReads((), dict, dict, dict, dict, dict)
        with self.assertRaises(TypeError):
            sources.CatalogReads(UNITS, dict, dict, None, dict, dict)


class ReadingClassTests(unittest.TestCase):
    def test_each_port_error_keeps_its_class_and_a_value_is_a_concluded_reading(self):
        sources = load('health_collect_sources')
        for error, cls in ((AccessDenied('denied'), ReadClass.UNAVAILABLE), (Indeterminate('lost'), ReadClass.INDETERMINATE),
                           (RecordIntegrityError('broken'), ReadClass.CONFLICT), (RecordConflict('two'), ReadClass.CONFLICT)):
            reads = sources.port_reads(Ports(lambda name, args, error=error: error), DEV, UNITS, lambda: RELEASE.ref)
            with self.subTest(error=type(error).__name__):
                for name in ('states', 'stable', 'histories'):
                    self.assertEqual({read.status for read in getattr(reads, name)().values()}, {cls})
                self.assertIs(reads.approval().status, cls)
                self.assertIs(reads.policy().status, cls)
        reads = sources.port_reads(Ports(lambda name, args: None), DEV, UNITS, lambda: RELEASE.ref)
        self.assertEqual(set(reads.states().values()), {Read.of(None)})   # the port's confirmed absence
        self.assertEqual(reads.approval(), Read.of(None))

    def test_an_exception_that_is_not_a_port_error_is_not_a_reading(self):
        sources = load('health_collect_sources')
        for error in (RuntimeError('defect'), KeyError('k'), TypeError('t')):
            reads = sources.port_reads(Ports(lambda name, args, error=error: error), DEV, UNITS, lambda: RELEASE.ref)
            with self.subTest(error=type(error).__name__), self.assertRaises(type(error)):
                reads.states()

    def test_every_artifact_and_unit_of_the_catalog_is_read_once(self):
        sources = load('health_collect_sources')
        ports = Ports(lambda name, args: None)
        reads = sources.port_reads(ports, DEV, UNITS, lambda: None)
        artifacts = [member for unit in UNITS for member in unit.unit.members]
        self.assertEqual(list(reads.states()), artifacts)
        self.assertEqual(list(reads.stable()), artifacts)
        self.assertEqual(list(reads.histories()), list(UNITS))
        self.assertEqual(len(ports.calls), 2 * len(artifacts) + len(UNITS))

    def test_approval_and_policy_only_with_the_winner_of_the_plan(self):
        sources = load('health_collect_sources')
        ports = Ports(lambda name, args: None)
        reads = sources.port_reads(ports, DEV, UNITS, lambda: None)
        self.assertEqual((reads.approval(), reads.policy()), (None, None))
        self.assertEqual(ports.calls, [])
        reads = sources.port_reads(ports, DEV, UNITS, lambda: RELEASE.ref)
        self.assertEqual((reads.approval(), reads.policy()), (Read.of(None), Read.of(None)))
        self.assertEqual([call[:2] for call in ports.calls], [('releases', 'approval'), ('policies', 'promotion')])
        self.assertEqual(ports.calls[0][2], (RELEASE.ref, DEV))

    def test_the_winner_is_read_from_an_executable_plan_only(self):
        sources = load('health_collect_sources')
        ref = RELEASE.ref
        report = {'plan': {'status': 'EXECUTABLE', 'release': {'ref': {
            'producer': {'repository': ref.producer.repository, 'repository_id': ref.producer.repository_id,
                         'owner_id': ref.producer.owner_id}, 'release_id': str(ref.release_id)}}}}
        self.assertEqual(sources.plan_winner(json.dumps(report).encode()), ref)
        for body in (json.dumps({'plan': {'status': 'BLOCKED', 'release': None}}).encode(), b'', b'not json',
                     json.dumps({'plan': None}).encode(), json.dumps({'plan': {'status': 'EXECUTABLE'}}).encode()):
            with self.subTest(body=body[:40]):
                self.assertIsNone(sources.plan_winner(body))


class PaginationTests(Offline):
    def histories(self, page, cut=False):
        self.fresh()
        sources = load('health_collect_sources')
        load('health_collect_guard').install()
        from distroless_factory.composition import Command, Invocation, compose
        simulator = self.simulate(interrupted())
        simulator.page, simulator.cut_listing = page, cut
        ports = compose(Invocation(Command.PLAN, str(self.config), DEV, OP, window=WINDOW)).ports
        return sources.port_reads(ports, DEV, UNITS, lambda: None).histories(), simulator

    def test_every_page_is_read_and_a_cut_listing_is_indeterminate_never_shorter(self):
        complete, simulator = self.histories(page=1000)
        self.assertEqual(len(complete[PY].value), 3)
        paged, simulator = self.histories(page=1)
        self.assertEqual(paged[PY], complete[PY])
        self.assertGreater(simulator.requests.count(('s3', 'ListObjectVersions')), len(UNITS))
        cut, _ = self.histories(page=1, cut=True)
        self.assertIs(cut[PY].status, ReadClass.INDETERMINATE)
        self.assertIsNone(cut[PY].value)


class CliTests(Offline):
    def test_plan_is_the_invocation_the_job_ran_and_inspect_its_reading(self):
        sources = load('health_collect_sources')
        load('health_collect_guard').install()
        from distroless_factory import cli
        self.simulate(first_promotion())
        runs = {}
        plan = sources.cli_plan(cli.main, config=str(self.config), op_id=OP, window=WINDOW, step=7, record=runs)()
        self.assertIsInstance(plan, Invocation)
        report = json.loads(plan.report.value)
        self.assertEqual((plan.step, plan.op_id, plan.exit_code), (7, OP, report['exit_code']))
        self.assertEqual((report['command'], report['op_id'], report['provenance']['arguments']['window']),
                         ('plan', str(OP), WINDOW))
        self.assertEqual(runs['plan'][1], plan.report.value)
        inspect = sources.cli_inspect(cli.main, config=str(self.config), op_id=OP, window=WINDOW, record=runs)()
        self.assertEqual(json.loads(inspect.value)['reconciliation']['mode'], 'inspect')

    def test_a_run_without_a_report_is_indeterminate_and_a_usage_error_is_its_exit_code(self):
        sources = load('health_collect_sources')
        silent = sources.cli_plan(lambda argv: 3, config='c', op_id=OP, window=WINDOW, step=1, record={})()
        self.assertEqual((silent.exit_code, silent.report), (3, Read.indeterminate()))

        def refused(argv):
            raise SystemExit(2)

        self.assertEqual(sources.cli_inspect(refused, config='c', op_id=OP, window=WINDOW, record={})(),
                         Read.indeterminate())
        self.assertEqual(sources.run_cli(refused, []), (2, b'', ''))


class FitTests(Offline):
    """The typed sources of a real run go through the collector (in tests only) and come back equal."""

    def test_the_sources_go_through_collect_and_the_capture_decodes_to_what_they_read(self):
        sources = load('health_collect_sources')
        load('health_collect_guard').install()
        from distroless_factory import cli
        from distroless_factory.composition import Command, Invocation, compose
        self.simulate(interrupted())
        runs = {}
        ports = {}

        def port_reads(name):
            def reading():
                if 'ports' not in ports:
                    ports['ports'] = compose(Invocation(Command.PLAN, str(self.config), DEV, OP, window=WINDOW)).ports
                return getattr(sources.port_reads(ports['ports'], DEV, UNITS, lambda: None), name)()
            return reading

        reads = sources.CatalogReads(UNITS, *(port_reads(name) for name in ('states', 'stable', 'histories',
                                                                            'approval', 'policy')))
        cli_sources, catalog_sources = sources.build_sources(
            run_plan=sources.cli_plan(cli.main, config=str(self.config), op_id=OP, window=WINDOW, step=1, record=runs),
            run_inspect=sources.cli_inspect(cli.main, config=str(self.config), op_id=OP, window=WINDOW, record=runs),
            catalog_reads=reads)
        moments = iter((datetime(2026, 11, 13, 12, tzinfo=timezone.utc), datetime(2026, 11, 13, 12, 1, tzinfo=timezone.utc)))
        collection = collect(environment=Environment.DEV, config_sha256=hashlib.sha256(self.config.read_bytes()).hexdigest(),
                             coherent=False, moment=lambda: next(moments), cli=cli_sources, catalog=catalog_sources,
                             actions=actions_stand_in(), scenario='OS-2a-1', story='Typed sources of a real run.')
        observation = decode_capture(collection.capture, collection.resolve)
        self.assertEqual(observation.plan.report.value, runs['plan'][1])
        self.assertEqual(observation.inspect.value, runs['inspect'][1])
        self.assertEqual(observation.catalog.units, UNITS)
        self.assertEqual(len(observation.catalog.histories[PY].value), 3)
        self.assertEqual(observation.writes, {})
        self.assertIs(observation.coherent, False)
        self.assertIsInstance(observation.actions, ActionsReading)

    def test_a_reading_that_fails_at_the_source_arrives_as_its_class(self):
        sources = load('health_collect_sources')
        def answer(name, args):
            if name == 'states':
                return AccessDenied('denied')
            return StableObservation(DEV, args[1], None) if name == 'registry' else ()

        reads = sources.port_reads(Ports(answer), DEV, UNITS, lambda: None)
        cli_sources, catalog_sources = sources.build_sources(
            run_plan=lambda: Invocation(1, OP, 3, Read.indeterminate()), run_inspect=Read.indeterminate,
            catalog_reads=reads)
        moments = iter((datetime(2026, 11, 13, 12, tzinfo=timezone.utc), datetime(2026, 11, 13, 12, 1, tzinfo=timezone.utc)))
        collection = collect(environment=Environment.DEV, config_sha256='a' * 64, coherent=False,
                             moment=lambda: next(moments), cli=cli_sources, catalog=catalog_sources,
                             actions=actions_stand_in(), scenario='OS-2a-1', story='A denied reading.')
        document = json.loads(collection.capture)
        self.assertEqual({entry['read'] for entry in document['catalog']['states'].values()}, {'UNAVAILABLE'})
        self.assertEqual(document['plan']['read'], 'INDETERMINATE')


class ProductionTests(unittest.TestCase):
    def test_production_calls_no_collector_and_declares_no_coherence(self):
        for path in PRODUCTION:
            tree = ast.parse(path.read_text(encoding='utf-8'))
            names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
            attributes = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
            imported = {alias.name for node in ast.walk(tree) if isinstance(node, (ast.Import, ast.ImportFrom))
                        for alias in node.names}
            keywords = {keyword.arg for node in ast.walk(tree) if isinstance(node, ast.Call) for keyword in node.keywords}
            with self.subTest(module=path.name):
                self.assertFalse((names | attributes | imported | keywords) & COLLECTOR)
                self.assertFalse({node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
                                 & {'distroless_factory.adapters.health_capture'})


class StepTests(Offline):
    """main, the steps of the workflow, over the simulator: one process per reading, then the verdict.

    A new process is a fresh copy of the guard module and botocore put back as it was (``fresh``)."""

    def step(self, reading, out, world, *, guard_module=None):
        self.fresh()
        sources = load('health_collect_sources')
        guard_module = guard_module or load('health_collect_guard')
        simulator = self.simulate(world)
        token = self.tmp / f'token-{reading}'
        token.write_text('eyJ' + reading, encoding='ascii')
        os.environ['AWS_CONFIG_FILE'] = str(self.profile(reading, token))   # the env -i of its step
        code = sources.main([reading, '--config', str(self.config), '--op-id', str(OP), '--window', WINDOW,
                             '--out', str(out)], guard=guard_module)
        return code, simulator

    def verdict(self, out, op_id=OP):
        return load('health_collect_sources').main(['verdict', '--op-id', str(op_id), '--window', WINDOW,
                                                    '--out', str(out)])

    def collection(self, world):
        out = self.tmp / 'reports'
        codes = [self.step(reading, out, world)[0] for reading in ('plan', 'inspect', 'catalog')]
        return codes, self.verdict(out), out

    def test_the_steps_collect_under_the_guard_and_record_closed_values_only(self):
        codes, verdict, out = self.collection(interrupted())
        self.assertEqual((codes, verdict), ([0, 0, 0], 0))
        record = json.loads((out / 'collection.json').read_text(encoding='ascii'))
        self.assertEqual((record['complete'], record['problems']), (True, []))
        self.assertEqual(sorted(record['readings']), ['catalog', 'inspect', 'plan'])
        catalog = record['readings']['catalog']
        self.assertEqual(catalog['writes'], {})
        self.assertEqual(sorted(catalog['states']), sorted(member for unit in UNITS for member in unit.unit.members))
        self.assertEqual(len(catalog['histories'][str(PY)]['receipts']), 3)
        self.assertEqual(catalog['plan_report_sha256'], record['readings']['plan']['report_sha256'])
        for name, guard in record['guard'].items():
            with self.subTest(reading=name):
                self.assertEqual(guard['refused'], [])
                self.assertTrue(guard['seen'])
        self.assertEqual(sorted(path.name for path in out.iterdir()),
                         ['catalog.record.json', 'collection.json', 'inspect.exit', 'inspect.json',
                          'inspect.record.json', 'inspect.stderr.txt', 'plan.exit', 'plan.json', 'plan.record.json',
                          'plan.stderr.txt'])
        self.assertEqual(json.loads((out / 'plan.json').read_bytes())['op_id'], str(OP))
        for path in out.glob('*.json'):
            if path.name in ('plan.json', 'inspect.json'):
                continue   # the reports of the CLI as they came; the sanitize step of the workflow cleans them
            text = path.read_text(encoding='ascii')
            with self.subTest(record=path.name):
                for identifier in (ACCOUNT, BUCKET, ROLE, 'arn:', 'coherent'):
                    self.assertNotIn(identifier, text)

    def test_the_catalog_takes_the_winner_from_the_plan_report_of_this_collection(self):
        codes, verdict, out = self.collection(first_promotion())
        self.assertEqual((codes, verdict), ([0, 0, 0], 0))
        catalog = json.loads((out / 'catalog.record.json').read_text(encoding='ascii'))['catalog']
        self.assertEqual((catalog['approval']['read'], catalog['policy']['read']), ('CONCLUDED', 'CONCLUDED'))
        self.assertEqual(catalog['approval']['release'], str(RELEASE.ref.release_id))
        # Without the report of the plan step, the catalog reading fails: never "no winner".
        alone = self.tmp / 'alone'
        code, _ = self.step('catalog', alone, first_promotion())
        record = json.loads((alone / 'catalog.record.json').read_text(encoding='ascii'))
        self.assertEqual((code, record['failure'], record['catalog'], record['complete']),
                         (1, 'FileNotFoundError', None, False))
        # A catalog record that read another plan report does not make a collection.
        changed = json.loads((out / 'catalog.record.json').read_text(encoding='ascii'))
        changed['catalog']['plan_report_sha256'] = '0' * 64
        (out / 'catalog.record.json').write_text(json.dumps(changed), encoding='ascii')
        self.assertEqual(self.verdict(out), 1)
        self.assertIn('catalog: the winner was not taken from the plan report of this collection',
                      json.loads((out / 'collection.json').read_text(encoding='ascii'))['problems'])

    def test_a_write_during_a_reading_is_refused_by_the_guard_and_fails_the_step(self):
        # The guard is installed before the CLI is imported and run: a write inside the reading is
        # refused by the guard before it is signed, never by the transport, and the step fails on it.
        sources = load('health_collect_sources')
        guard_module = load('health_collect_guard')
        real = sources.cli_plan

        def writing(*args, **kwargs):
            run = real(*args, **kwargs)

            def run_plan():
                with contextlib.suppress(guard_module.WriteRefused):
                    client('s3').put_object(Bucket=BUCKET, Key='v2/DEV/state/go1-26.json', Body=b'{}')
                return run()
            return run_plan

        out = self.tmp / 'reports'
        with mock.patch.object(sources, 'cli_plan', writing):
            self.fresh()
            simulator = self.simulate(interrupted())
            code = sources.main(['plan', '--config', str(self.config), '--op-id', str(OP), '--window', WINDOW,
                                 '--out', str(out)], guard=guard_module)
        record = json.loads((out / 'plan.record.json').read_text(encoding='ascii'))
        self.assertEqual((code, record['complete'], record['failure']), (1, False, None))
        self.assertEqual(record['guard']['refused'], ['s3 PutObject'])
        self.assertNotIn(('s3', 'PutObject'), simulator.requests)
        self.assertEqual(json.loads((out / 'plan.json').read_bytes())['command'], 'plan')   # the reading still ran

    def test_a_broken_reading_fails_its_step_and_the_verdict(self):
        sources = load('health_collect_sources')
        guard_module = load('health_collect_guard')
        out = self.tmp / 'reports'
        self.assertEqual(self.step('plan', out, interrupted())[0], 0)
        self.assertEqual(self.step('inspect', out, interrupted())[0], 0)
        with mock.patch.object(sources, 'port_reads', side_effect=guard_module.WriteRefused('s3 PutObject is not a read')):
            self.fresh()
            self.simulate(interrupted())
            code = sources.main(['catalog', '--config', str(self.config), '--op-id', str(OP), '--window', WINDOW,
                                 '--out', str(out)], guard=guard_module)
        record = json.loads((out / 'catalog.record.json').read_text(encoding='ascii'))
        self.assertEqual((code, record['complete'], record['failure'], record['catalog']), (1, False, 'WriteRefused', None))
        self.assertEqual(self.verdict(out), 1)
        self.assertEqual(json.loads((out / 'collection.json').read_text(encoding='ascii'))['problems'],
                         ['catalog: the reading did not complete'])

    def test_the_verdict_needs_the_record_of_each_reading_of_this_collection(self):
        out = self.tmp / 'records'
        out.mkdir()

        def write(name, **changes):
            document = {'record': 'health-collection-reading', 'schema_version': 1, 'reading': name,
                        'environment': 'DEV', 'op_id': str(OP), 'window': WINDOW,
                        'guard': {'allowed': {}, 'seen': [], 'refused': []},
                        name: {'report_sha256': None} if name != 'catalog' else {'plan_report_sha256': None},
                        'failure': None, 'complete': True}
            document.update(changes)
            (out / f'{name}.record.json').write_text(json.dumps(document), encoding='ascii')

        def problems():
            code = self.verdict(out)
            return code, json.loads((out / 'collection.json').read_text(encoding='ascii'))['problems']

        for name in ('plan', 'inspect', 'catalog'):
            write(name)
        self.assertEqual(problems(), (0, []))
        cases = {
            'inspect: no record of the reading': lambda: (out / 'inspect.record.json').unlink(),
            'plan: the record is not of this reading, operation and window': lambda: write('plan', op_id='op-promote-r1-a1'),
            'catalog: the record is not of this reading, operation and window': lambda: write('catalog', window='dev-other'),
            'plan: the reading did not complete': lambda: write('plan', complete=False),
            'inspect: the guard refused an operation': lambda: write('inspect', guard={'refused': ['s3 PutObject']}),
            'catalog: the reading did not complete': lambda: write('catalog', failure='PortError'),
        }
        for expected, change in cases.items():
            with self.subTest(case=expected):
                for name in ('plan', 'inspect', 'catalog'):
                    write(name)
                change()
                code, found = problems()
                self.assertEqual(code, 1)
                self.assertIn(expected, found)
        (out / 'plan.record.json').write_text('not json', encoding='ascii')
        self.assertIn('plan: no record of the reading', problems()[1])

    def test_the_arguments_take_no_credential_and_no_profile(self):
        sources = load('health_collect_sources')
        good = ['--config', 'c', '--op-id', str(OP), '--window', WINDOW, '--out', 'o']
        for argv in ([], ['plan'], good, ['plan', *good, '--aws-config', 'plan=a'], ['verdict', *good],
                     ['plan', '--config', 'c', '--op-id', 'not-an-op', '--window', WINDOW, '--out', 'o'],
                     ['plan', '--config', 'c', '--op-id', 'op-recover-r1-a1', '--window', WINDOW, '--out', 'o'],
                     ['inspect', '--config', 'c', '--op-id', str(OP), '--window', 'X', '--out', 'o'],
                     ['promote', *good]):
            with self.subTest(argv=argv), mock.patch('sys.stderr'), self.assertRaises(SystemExit) as refused:
                sources.main(argv)
            self.assertEqual(refused.exception.code, 2)
        source = (SCRIPTS / 'health_collect_sources.py').read_text(encoding='utf-8')
        self.assertEqual(set(re.findall(r"add_argument\('(--[a-z-]+)'", source)), {'--config', '--op-id', '--window', '--out'})
        self.assertEqual(sources.READINGS, ('plan', 'inspect', 'catalog'))
        # The profile of a reading is the environment its step gives: the module never sets one.
        self.assertIsNone(re.search(r'\bimport os\b|\benviron\b|putenv', source))

    def test_the_cli_runs_only_plan_and_reconcile_inspect(self):
        sources = load('health_collect_sources')
        argvs = []

        def main(argv):
            argvs.append(argv)
            return 0

        sources.cli_plan(main, config='c', op_id=OP, window=WINDOW, step=1, record={})()
        sources.cli_inspect(main, config='c', op_id=OP, window=WINDOW, record={})()
        self.assertEqual(argvs, [['plan', '--config', 'c', '--env', 'DEV', '--op-id', str(OP), '--window', WINDOW],
                                 ['reconcile', '--config', 'c', '--env', 'DEV', '--op-id', str(OP), '--mode', 'inspect',
                                  '--window', WINDOW]])


if __name__ == '__main__':
    unittest.main()
