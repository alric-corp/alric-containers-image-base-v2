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
import subprocess
import sys
import unittest
from unittest import mock

from distroless_factory.adapters import health_collection
from distroless_factory.adapters.health_capture import decode_capture
from distroless_factory.adapters.health_classification import (
    ActionsReading, Invocation, Listing, Page, Read, ReadClass,
)
from distroless_factory.adapters.health_collection import ActionsSources, collect
from distroless_factory.lifecycle.identity import OperationId, ReleaseId, ReleaseRef, UnitId
from distroless_factory.lifecycle.model import Approval, Environment, StableObservation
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

    def test_continuity_read_keeps_target_approval_errors_as_errors(self):
        sources = load('health_collect_sources')
        ports = Ports(lambda name, args: (RELEASE.ref.producer,) if name == 'policies' else AccessDenied('denied'))
        with self.assertRaises(AccessDenied):
            sources.continuity_hold_read(ports, DEV)
        expected = ReleaseRef(RELEASE.ref.producer, ReleaseId.parse(sources.CONTINUITY_RELEASE))
        self.assertEqual(ports.calls[-1], ('releases', 'approval', (expected, DEV)))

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
    # #49: the one place where the sources call the collector, to encode the catalog read without loss.
    ENCODER = {'catalog_capture'}
    ALLOWED_IMPORTS = {'collect', 'ActionsSources'}

    def test_production_calls_no_collector_and_declares_no_coherence(self):
        for path in PRODUCTION:
            tree = ast.parse(path.read_text(encoding='utf-8'))
            skipped = {id(node) for function in ast.walk(tree)
                       if isinstance(function, ast.FunctionDef) and function.name in self.ENCODER
                       for node in ast.walk(function)}
            names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name) and id(node) not in skipped}
            attributes = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)
                          and id(node) not in skipped}
            imported = {alias.name for node in ast.walk(tree) if isinstance(node, (ast.Import, ast.ImportFrom))
                        for alias in node.names} - (self.ALLOWED_IMPORTS if path.name == 'health_collect_sources.py'
                                                    else set())
            keywords = {keyword.arg for node in ast.walk(tree) if isinstance(node, ast.Call)
                        and id(node) not in skipped for keyword in node.keywords}
            with self.subTest(module=path.name):
                self.assertFalse((names | attributes | imported | keywords) & COLLECTOR)
                self.assertFalse({node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
                                 & {'distroless_factory.adapters.health_capture'})

    def test_the_encoder_never_asserts_coherence(self):
        tree = ast.parse(PRODUCTION[0].read_text(encoding='utf-8'))
        (function,) = [node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)
                       and node.name == 'catalog_capture']
        coherent = [keyword.value for node in ast.walk(function) if isinstance(node, ast.Call)
                    for keyword in node.keywords if keyword.arg == 'coherent']
        self.assertEqual([getattr(value, 'value', None) for value in coherent], [False])


class CatalogCaptureTests(unittest.TestCase):
    """#49: the catalog the reading took is encoded without loss, and nothing else in the file is a reading."""

    @staticmethod
    def answer(name, args):
        return StableObservation(DEV, args[1], None) if name == 'registry' else (() if name == 'receipts' else None)

    def values(self, answer):
        sources = load('health_collect_sources')
        reads = sources.port_reads(Ports(answer), DEV, UNITS, lambda: None)
        values = {'units': reads.units, 'states': reads.states(), 'stable': reads.stable(),
                  'histories': reads.histories(), 'approval': reads.approval(), 'policy': reads.policy()}
        return sources, values

    def test_the_catalog_decodes_to_what_was_read(self):
        sources, values = self.values(lambda name, args: StableObservation(DEV, args[1], None)
                                      if name == 'registry' else (AccessDenied('denied') if name == 'states' else ()))
        capture = sources.catalog_capture(values, OP)
        catalog = decode_capture(capture, lambda path: b'{}').catalog
        self.assertEqual(catalog.units, values['units'])
        for name in ('states', 'stable', 'histories'):
            self.assertEqual(dict(getattr(catalog, name)), values[name], name)
        self.assertEqual((catalog.approval, catalog.policy), (None, None))

    def test_every_other_section_of_the_file_is_unread_and_not_coherent(self):
        sources, values = self.values(self.answer)
        document = json.loads(sources.catalog_capture(values, OP))
        self.assertEqual((document['plan']['read'], document['inspect']['read'], document['coherent']),
                         ('INDETERMINATE', 'INDETERMINATE', False))
        self.assertEqual(document['writes'], {})
        self.assertEqual(document['scenario'], 'catalog-reading-only')

    def test_a_catalog_with_a_credential_shape_is_refused_not_encoded(self):
        sources, values = self.values(self.answer)
        with mock.patch.object(sources, 'collect', side_effect=health_collection.CollectionRefused(
                health_collection.Refusal.SECRET_SHAPE, 'x')), self.assertRaises(health_collection.CollectionRefused):
            sources.catalog_capture(values, OP)


class StepTests(Offline):
    """main, the steps of the workflow, over the simulator: one process per reading, then the verdict.

    A new process is a fresh copy of the guard module and botocore put back as it was (``fresh``)."""

    def registry_readback(self, repositories='all', session='github-r900-a1-h0-registry'):
        self.fresh()
        sources = load('health_collect_sources')
        world = first_promotion()
        world.objects.clear()  # the registry gate must work without a release or approval
        if repositories == 'missing':
            world.repositories = world.repositories[:-1]
        simulator = self.simulate(world)
        out = self.tmp / 'registry'
        self.config.write_text(self.config.read_text(encoding='utf-8').replace(WINDOW, sources.REGISTRY_WINDOW),
                               encoding='utf-8')
        with mock.patch('tests.contracts.test_health_collect_guard.SESSION', session):
            token = self.tmp / 'oidc-token'
            os.environ['AWS_CONFIG_FILE'] = str(self.profile('h0-registry', token))
            code = sources.main(['registry-readback', '--config', str(self.config), '--op-id', str(OP),
                                 '--sha', 'b' * 40, '--window', sources.REGISTRY_WINDOW, '--out', str(out)])
        self.assertEqual(sorted(path.name for path in out.iterdir()), ['registry-readback.json'])
        return code, json.loads((out / 'registry-readback.json').read_bytes()), simulator

    def test_a_catalog_that_cannot_be_encoded_leaves_no_capture_and_does_not_fail_the_reading(self):
        # P2-2 of #49/7431046815: the encoding of catalog.capture.json is outside the reading. Refused (a credential
        # shape in the catalog), the three readings still end 0, the verdict is 0, the record of the catalog is
        # there and the capture file is not (a stale one is removed too).
        sources = load('health_collect_sources')
        out = self.tmp / 'reports'
        out.mkdir()
        (out / 'catalog.capture.json').write_bytes(b'stale')
        refusal = health_collection.CollectionRefused(health_collection.Refusal.SECRET_SHAPE, 'x')
        with mock.patch.object(sources, 'collect', side_effect=refusal):
            codes = [self.step(reading, out, first_promotion(), source_module=sources)[0]
                     for reading in ('plan', 'inspect', 'catalog')]
        self.assertEqual((codes, self.verdict(out)), ([0, 0, 0], 0))
        self.assertFalse((out / 'catalog.capture.json').exists())
        self.assertTrue((out / 'catalog.record.json').exists())

    def test_registry_readback_uses_the_real_cl13_gate_without_an_approved_release(self):
        for availability, code, result in (('all', 0, 'PASSED'), ('missing', 1, 'FAILED')):
            with self.subTest(availability=availability):
                observed, report, calls = self.registry_readback(availability)
                self.assertEqual(observed, code, report)
                self.assertEqual((report['record'], report['environment'], report['oidc_session'], report['failure']),
                                 ('dev-registry-readback', 'DEV', 'github-r900-a1-h0-registry', None))
                registry = [check for check in report['destination_gates']['checks'] if check['check'] == 'registry-repositories']
                self.assertEqual([(check['result'], check['permission']) for check in registry],
                                 [(result, 'ecr:DescribeRepositories')])
                self.assertEqual(calls.requests.count(('ecr', 'DescribeRepositories')), 24)
                self.assertEqual((report['guard']['describe_repositories'], report['guard']['refused']), (24, []))
                self.assertNotIn(('s3', 'GetObject'), calls.requests)
                self.assertNotIn(('s3', 'ListObjectVersions'), calls.requests)

    def test_registry_readback_stops_before_ecr_when_the_role_session_is_another(self):
        code, report, calls = self.registry_readback(session='github-r900-a1-h1-plan')
        self.assertEqual((code, report['failure'], report['oidc_session'], report['destination_gates']),
                         (1, 'OIDC_SESSION_MISMATCH', None, None))
        self.assertNotIn(('ecr', 'DescribeRepositories'), calls.requests)

    def step(self, reading, out, world, *, guard_module=None, source_module=None):
        self.fresh()
        sources = source_module or load('health_collect_sources')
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

    def record(self, out, name):
        return json.loads((out / f'{name}.record.json').read_text(encoding='ascii'))

    def collection_record(self, out):
        return json.loads((out / 'collection.json').read_text(encoding='ascii'))

    def test_normal_health_keeps_its_plan_bytes_and_catalog_contract(self):
        codes, verdict, out = self.collection(first_promotion())
        self.assertEqual((codes, verdict), ([0, 0, 0], 0))
        plan_bytes = (out / 'plan.json').read_bytes()
        self.assertIn(ACCOUNT.encode(), plan_bytes)
        catalog = self.record(out, 'catalog')['catalog']
        self.assertEqual(set(catalog), {'units', 'states', 'stable', 'histories', 'approval', 'policy',
                                        'writes', 'plan_report_sha256'})
        digest = hashlib.sha256(plan_bytes).hexdigest()
        self.assertEqual(catalog['plan_report_sha256'], digest)
        self.assertEqual(self.record(out, 'plan')['plan']['report_sha256'], digest)

    def test_continuity_read_binds_the_uploaded_plan_and_checks_approval_without_a_winner(self):
        from distroless_factory.adapters.release_codec import encode_approval
        from tests.contracts.test_health_collect_dev_workflow import SanitizeTests

        sources = load('health_collect_sources')
        producer = RELEASE.ref.producer
        target = ReleaseRef(producer, ReleaseId.parse(sources.CONTINUITY_RELEASE))
        key = f'v2/DEV/approvals/{producer.repository_id}-{producer.owner_id}/{target.release_id}.json'
        role_arn = f'arn:aws:iam::{ACCOUNT}:role/{ROLE}'
        self.config.write_text(self.config.read_text(encoding='utf-8').replace(WINDOW, sources.CONTINUITY_WINDOW),
                               encoding='utf-8')
        public = self.tmp / 'public'
        public.mkdir()
        for expected in ('ABSENT', 'PRESENT'):
            with self.subTest(approval=expected):
                world = first_promotion()
                world.objects = {name: versions for name, versions in world.objects.items() if '/releases/' in name}
                if expected == 'PRESENT':
                    body = encode_approval(Approval(target, DEV, datetime(2026, 10, 24, tzinfo=timezone.utc)), 'factory-owner:101')
                    world.objects[key] = [('v0001', body)]
                with mock.patch(f'{__name__}.WINDOW', sources.CONTINUITY_WINDOW):
                    codes, verdict, out = self.collection(world)
                self.assertEqual((codes, verdict), ([0, 0, 0], 0))
                catalog = self.record(out, 'catalog')['catalog']
                self.assertIsNone(catalog['approval'])
                incident = catalog['continuity_hold']
                self.assertEqual(incident['approval']['state'], expected)
                self.assertEqual(incident['approval']['release']['release_id'], str(target.release_id))
                inventory = incident['release_inventory']
                self.assertTrue(inventory['complete'])
                self.assertEqual(inventory['prefix'], 'v2/DEV/releases/')
                self.assertEqual(len(inventory['records']), 1)
                item, = inventory['records']
                self.assertEqual(item['release']['release_id'], str(RELEASE.ref.release_id))
                self.assertEqual(item['members'], {image.artifact: image.digest for image in RELEASE.images})

                saved = (out / 'plan.json').read_bytes()
                self.assertNotIn(ACCOUNT.encode(), saved)
                proc = subprocess.run(
                    [sys.executable, '-I', '-c', SanitizeTests.CODE, str(out), str(public)],
                    env={'PATH': '/usr/bin:/bin', 'FACTORY_V2_DEV_ACCOUNT': ACCOUNT,
                         'FACTORY_V2_DEV_OPERATOR_ROLE_ARN': role_arn, 'FACTORY_V2_DEV_RECORDS_BUCKET': BUCKET},
                    capture_output=True, text=True,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual((public / 'plan.json').read_bytes(), saved)
                digest = hashlib.sha256(saved).hexdigest()
                self.assertEqual(self.record(public, 'plan')['plan']['report_sha256'], digest)
                self.assertEqual(self.record(public, 'catalog')['catalog']['plan_report_sha256'], digest)

    def catalog_error(self, out, name, error, key=None):
        sources = load('health_collect_sources')
        original = sources.port_reads
        routes = {'states': ('states', 'read'), 'stable': ('registry', 'read_stable'),
                  'histories': ('receipts', 'history'), 'approval': ('releases', 'approval'),
                  'policy': ('policies', 'promotion')}
        selected, _ = routes[name]
        observed = []

        def reads(ports, environment, units, winner):
            def answer(service, args):
                if service == selected and (key is None or args[1] == key):
                    observed.append(service)
                    return error
                _, method = next(value for value in routes.values() if value[0] == service)
                return getattr(getattr(ports, service), method)(*args)
            return original(Ports(answer), environment, units, winner)

        with mock.patch.object(sources, 'port_reads', side_effect=reads):
            code, simulator = self.step('catalog', out, first_promotion(), source_module=sources)
        return code, simulator, observed

    def test_r1_plan_without_stdout_fails_the_step_and_verdict_even_with_exit_zero(self):
        from distroless_factory import cli
        for exit_code in (0, 1, 2, 3, 70):
            with self.subTest(exit_code=exit_code):
                codes, verdict, out = self.collection(interrupted())
                self.assertEqual((codes, verdict), ([0, 0, 0], 0))
                with mock.patch.object(cli, 'main', return_value=exit_code):
                    code, _ = self.step('plan', out, interrupted())
                self.step('catalog', out, interrupted())
                verdict = self.verdict(out)
                record = self.record(out, 'plan')
                self.assertEqual(record['plan']['read'], 'INDETERMINATE')
                self.assertEqual(record['plan']['exit_code'], exit_code)
                self.assertIsNone(record['plan']['report_sha256'])
                self.assertEqual((out / 'plan.json').read_bytes(), b'')
                self.assertEqual((code, record['complete'], verdict, self.collection_record(out)['complete']),
                                 (1, False, 1, False))

    def test_r1_inspect_without_stdout_fails_the_step_and_verdict(self):
        from distroless_factory import cli
        codes, verdict, out = self.collection(interrupted())
        self.assertEqual((codes, verdict), ([0, 0, 0], 0))
        with mock.patch.object(cli, 'main', return_value=0):
            code, _ = self.step('inspect', out, interrupted())
        verdict = self.verdict(out)
        record = self.record(out, 'inspect')
        self.assertEqual(record['inspect']['read'], 'INDETERMINATE')
        self.assertEqual((code, record['complete'], verdict, self.collection_record(out)['complete']),
                         (1, False, 1, False))

    def test_r1_unreadable_cli_report_preserves_stdout_and_is_not_a_concluded_reading(self):
        from distroless_factory import cli
        for reading in ('plan', 'inspect'):
            for body in ('not-json', '[]'):
                with self.subTest(reading=reading, kind='syntax' if body == 'not-json' else 'shape'):
                    codes, verdict, out = self.collection(interrupted())
                    self.assertEqual((codes, verdict), ([0, 0, 0], 0))
                    def unreadable(argv):
                        print(body)
                        return 0
                    with mock.patch.object(cli, 'main', side_effect=unreadable):
                        code, _ = self.step(reading, out, interrupted())
                    self.step('catalog', out, interrupted())
                    verdict = self.verdict(out)
                    record = self.record(out, reading)
                    self.assertEqual((out / f'{reading}.json').read_bytes(), (body + '\n').encode())
                    self.assertEqual(record[reading]['read'], 'INDETERMINATE')
                    self.assertEqual((code, record['complete'], verdict, self.collection_record(out)['complete']),
                                     (1, False, 1, False))

    def test_r1_business_negative_with_a_concluded_report_remains_complete(self):
        codes, verdict, out = self.collection(interrupted())
        record = self.record(out, 'plan')
        self.assertEqual(record['plan']['exit_code'], 1)
        self.assertEqual(record['plan']['read'], 'CONCLUDED')
        self.assertEqual((codes, verdict, record['complete'], self.collection_record(out)['complete']),
                         ([0, 0, 0], 0, True, True))
        self.assertIsNone(self.record(out, 'catalog')['catalog']['approval'])
        self.assertIsNone(self.record(out, 'catalog')['catalog']['policy'])

    def test_r1_confirmed_absence_is_concluded_and_optional_sources_follow_the_winner(self):
        codes, verdict, out = self.collection(first_promotion())
        self.assertEqual((codes, verdict), ([0, 0, 0], 0))
        catalog = self.record(out, 'catalog')['catalog']
        self.assertTrue(all(entry['read'] == 'CONCLUDED' for entry in catalog['states'].values()))
        self.assertTrue(all(entry['value'] is None for entry in catalog['states'].values()))
        self.assertTrue(all(entry['read'] == 'CONCLUDED' and entry['digest'] is None
                            for entry in catalog['stable'].values()))
        self.assertEqual((catalog['approval']['read'], catalog['policy']['read']), ('CONCLUDED', 'CONCLUDED'))
        codes, verdict, out = self.collection(interrupted())
        self.assertEqual((codes, verdict), ([0, 0, 0], 0))
        catalog = self.record(out, 'catalog')['catalog']
        self.assertIsNone(catalog['approval'])
        self.assertIsNone(catalog['policy'])

    def test_r1_each_catalog_reading_and_port_error_keeps_its_class_and_refuses_completeness(self):
        codes, verdict, out = self.collection(first_promotion())
        self.assertEqual((codes, verdict), ([0, 0, 0], 0))
        artifacts = tuple(member for unit in UNITS for member in unit.unit.members)
        for name, keys in (('states', artifacts), ('stable', artifacts), ('histories', UNITS),
                           ('approval', (None,)), ('policy', (None,))):
            for key in keys:
                for error, status in ((AccessDenied, 'UNAVAILABLE'), (Indeterminate, 'INDETERMINATE'),
                                      (RecordConflict, 'CONFLICT'), (RecordIntegrityError, 'CONFLICT')):
                    with self.subTest(reading=name, key=str(key), error=error.__name__):
                        code, simulator, seen = self.catalog_error(out, name, error('injected port failure'), key)
                        verdict = self.verdict(out)
                        record = self.record(out, 'catalog')
                        entry = record['catalog'][name]
                        entry = entry[str(key)] if name in ('states', 'stable', 'histories') else entry
                        self.assertEqual(entry['read'], status)
                        self.assertIsNone(record['failure'])
                        self.assertEqual(seen, [{'states': 'states', 'stable': 'registry', 'histories': 'receipts',
                                                'approval': 'releases', 'policy': 'policies'}[name]])
                        self.assertEqual(record['guard']['refused'], [])
                        self.assertFalse(any(op in ('PutObject', 'PutImage', 'DeleteObject') for _, op in simulator.requests))
                        self.assertEqual((code, record['complete'], verdict, self.collection_record(out)['complete']),
                                         (1, False, 1, False))

    def test_r1_each_cli_source_class_is_required_even_with_exit_zero(self):
        for reading in ('plan', 'inspect'):
            for status in (ReadClass.UNAVAILABLE, ReadClass.INDETERMINATE, ReadClass.CONFLICT):
                with self.subTest(reading=reading, status=status.value):
                    codes, verdict, out = self.collection(interrupted())
                    self.assertEqual((codes, verdict), ([0, 0, 0], 0))
                    sources = load('health_collect_sources')
                    def failed(*args, **kwargs):
                        kwargs['record'][reading] = (0, b'', '')
                        value = Read(status)
                        return lambda: Invocation(1, OP, 0, value) if reading == 'plan' else value
                    with mock.patch.object(sources, 'cli_' + reading, side_effect=failed):
                        code, _ = self.step(reading, out, interrupted(), source_module=sources)
                    self.step('catalog', out, interrupted())
                    verdict = self.verdict(out)
                    record = self.record(out, reading)
                    self.assertEqual(record[reading]['read'], status.value)
                    self.assertIsNone(record['failure'])
                    self.assertEqual((code, record['complete'], verdict, self.collection_record(out)['complete']),
                                     (1, False, 1, False))

    def test_r1_truncated_history_does_not_complete_the_catalog_or_collection(self):
        codes, verdict, out = self.collection(interrupted())
        self.assertEqual((codes, verdict), ([0, 0, 0], 0))
        original = self.simulate
        def paged(world, *, cut):
            simulator = original(world)
            simulator.page, simulator.cut_listing = 1, cut
            return simulator
        with mock.patch.object(self, 'simulate', side_effect=lambda world: paged(world, cut=False)):
            code, _ = self.step('catalog', out, interrupted())
        self.assertEqual((code, self.verdict(out)), (0, 0))
        self.assertEqual(len(self.record(out, 'catalog')['catalog']['histories'][str(PY)]['receipts']), 3)
        with mock.patch.object(self, 'simulate', side_effect=lambda world: paged(world, cut=True)):
            code, _ = self.step('catalog', out, interrupted())
        verdict = self.verdict(out)
        record = self.record(out, 'catalog')
        self.assertEqual(record['catalog']['histories'][str(PY)]['read'], 'INDETERMINATE')
        self.assertEqual((code, record['complete'], verdict, self.collection_record(out)['complete']),
                         (1, False, 1, False))

    def test_r1_verdict_rechecks_every_required_class_despite_a_true_complete_flag(self):
        codes, verdict, out = self.collection(first_promotion())
        self.assertEqual((codes, verdict), ([0, 0, 0], 0))
        originals = {name: (out / f'{name}.record.json').read_bytes() for name in ('plan', 'inspect', 'catalog')}
        for name in ('plan', 'inspect', 'states', 'stable', 'histories', 'approval', 'policy'):
            for status in ('UNAVAILABLE', 'INDETERMINATE', 'CONFLICT'):
                with self.subTest(reading=name, status=status):
                    for step, raw in originals.items():
                        (out / f'{step}.record.json').write_bytes(raw)
                    step = name if name in ('plan', 'inspect') else 'catalog'
                    record = self.record(out, step)
                    entry = record[step] if step != 'catalog' else record['catalog'][name]
                    if name in ('states', 'stable', 'histories'):
                        entry = next(iter(entry.values()))
                    entry['read'] = status
                    self.assertTrue(record['complete'])
                    (out / f'{step}.record.json').write_text(json.dumps(record), encoding='ascii')
                    self.assertEqual(self.verdict(out), 1)
                    self.assertFalse(self.collection_record(out)['complete'])
                    self.assertEqual(self.collection_record(out)['readings'][step], record[step])

    def test_r1_verdict_cannot_assume_a_missing_or_unknown_class_is_concluded(self):
        codes, verdict, out = self.collection(interrupted())
        self.assertEqual((codes, verdict), ([0, 0, 0], 0))
        original = self.record(out, 'inspect')
        for status in (None, True, 'FUTURE', 'missing'):
            with self.subTest(status=status):
                record = json.loads(json.dumps(original))
                if status == 'missing':
                    record['inspect'].pop('read')
                else:
                    record['inspect']['read'] = status
                (out / 'inspect.record.json').write_text(json.dumps(record), encoding='ascii')
                self.assertEqual(self.verdict(out), 1)
                self.assertFalse(self.collection_record(out)['complete'])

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
                         ['catalog.capture.json', 'catalog.record.json', 'collection.json', 'inspect.exit',
                          'inspect.json', 'inspect.record.json', 'inspect.stderr.txt', 'plan.exit', 'plan.json',
                          'plan.record.json', 'plan.stderr.txt'])
        self.assertEqual(json.loads((out / 'plan.json').read_bytes())['op_id'], str(OP))
        for path in out.glob('*.json'):
            if path.name in ('plan.json', 'inspect.json'):
                continue   # the reports of the CLI as they came; the sanitize step of the workflow cleans them
            text = path.read_text(encoding='ascii')
            if path.name == 'catalog.capture.json':
                # #49: an HC-1 capture, the one file with the key (it asserts no coherence) and the receipts.
                self.assertFalse(json.loads(text)['coherent'])
                for identifier in (ACCOUNT, BUCKET, ROLE, 'arn:'):
                    self.assertNotIn(identifier, text)
                continue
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
            entry = {'read': 'CONCLUDED', 'report_sha256': 'a' * 64}
            if name == 'catalog':
                artifacts = [member for unit in UNITS for member in unit.unit.members]
                entry = {'units': [str(unit) for unit in UNITS], 'plan_report_sha256': 'a' * 64,
                         'states': {key: {'read': 'CONCLUDED', 'value': None} for key in artifacts},
                         'stable': {key: {'read': 'CONCLUDED', 'digest': None} for key in artifacts},
                         'histories': {str(unit): {'read': 'CONCLUDED', 'receipts': []} for unit in UNITS},
                         'approval': None, 'policy': None, 'writes': {}}
            document = {'record': 'health-collection-reading', 'schema_version': 1, 'reading': name,
                        'environment': 'DEV', 'op_id': str(OP), 'window': WINDOW,
                        'guard': {'allowed': {}, 'seen': [], 'refused': []},
                        name: entry,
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
        self.assertEqual(set(re.findall(r"add_argument\('(--[a-z-]+)'", source)),
                         {'--config', '--sha', '--op-id', '--window', '--out'})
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
