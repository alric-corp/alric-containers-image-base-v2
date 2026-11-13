"""The health capture collector (KI-34): injected read-only sources into the HC-1 capture format.

Every source here is a deterministic double built from the reviewed fixtures: the 22 scenarios of
KI-33 §7.1, the gate cases of §7.4 and the listing edges of §7.3, imported with their decoders and
never edited. The composition under test is doubles -> ``collect`` -> ``read_capture`` (HC-1) ->
``classify`` and ``render`` as they exist. A refusal test pins the reason of the refusal, so a
refusal that comes from another guard does not pass for it. Offline: nothing here reads a real
service, and no test proves the origin of a report, the completeness of a collection or ``coherent``.
"""
import ast
from collections.abc import Mapping
from dataclasses import fields, replace
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import socket
import time
import unittest
from unittest.mock import Mock, patch

from distroless_factory.adapters import health_collection
from distroless_factory.adapters.health_capture import CaptureRefused, decode_capture, read_capture
from distroless_factory.adapters.health_classification import (
    ArtifactEntry, Invocation, Listing, Page, Read, ReadClass, Result, RunStatus, WorkflowRun, WorkflowState,
    classify, listing_read, read_health, render,
)
from distroless_factory.adapters.health_collection import (
    ActionsSources, CatalogSources, CliSources, Collection, CollectionRefused, Refusal, collect, default_report_path,
)
from distroless_factory.adapters.health_contract import ContractRefused, credential_shape
from distroless_factory.lifecycle.identity import OperationId, ProducerIdentity, UnitId
from distroless_factory.lifecycle.model import (
    ArtifactState, Environment, Hold, HoldCause, OperationPhase, PromotionPolicy, StableObservation, TerminalReceipt,
    TerminalStatus,
)
from distroless_factory.lifecycle.ports import AccessDenied, Indeterminate, RecordIntegrityError
from tests.unit.adapters.test_health_fixtures import (
    SCENARIO_NAMES, contract, contract_bytes, observation, observation_of, scenario,
)
from tests.unit.adapters.test_health_gates import CASES as GATE_CASES, gates_observation
from tests.unit.adapters.test_health_listings import EDGES, runs

OP = OperationId.parse('op-promote-r200-a1')
OTHER_OP = OperationId.parse('op-promote-r201-a1')
THIRD_OP = OperationId.parse('op-promote-r202-a1')
GO = UnitId('go1-26')
CLASSES = (ReadClass.UNAVAILABLE, ReadClass.INDETERMINATE, ReadClass.CONFLICT)
# The order the module documents: the instants around every source, the run status before the inspect.
ORDER = ['moment', 'workflows', 'runs', 'run_status', 'plan', 'inspect', 'states', 'stable', 'histories',
         'approval', 'policy', 'artifacts', 'writes', 'moment']
SOURCES = [name for name in ORDER if name != 'moment']
CATALOG_SOURCES = ('states', 'stable', 'histories', 'approval', 'policy')
TOP = {'actions', 'catalog', 'coherent', 'config_sha256', 'environment', 'finished_at', 'inspect', 'plan',
       'scenario', 'started_at', 'story', 'writes'}
# Synthetic markers in the shapes of ``credential_shape``; none is a credential.
SHAPES = ('arn:aws:iam::000000000000:role/marker', 'AKIA' + 'A' * 16, 'ghp_marker',
          'https://example.invalid/report?X-Amz-Signature=marker', 'X-Amz-Security-Token=marker')


def returning(value):
    return lambda: value


def raising(error):
    def source():
        raise error
    return source


class Doubles:
    """Deterministic read-only sources over one ``Observation``. Every call is logged by name;
    ``sources`` replaces a source by another callable."""

    def __init__(self, observation_, sources=None):
        self.observation = observation_
        self.replaced = dict(sources or {})
        self.calls = []

    def value(self, name):
        found = self.observation
        if name == 'moment':
            return (found.started_at, found.finished_at)[self.calls.count('moment') - 1]
        if name in ('plan', 'inspect', 'writes'):
            return getattr(found, name)
        return getattr(found.catalog if name in CATALOG_SOURCES else found.actions, name)

    def source(self, name):
        def read():
            self.calls.append(name)
            return self.replaced[name]() if name in self.replaced else self.value(name)
        return read

    def arguments(self, **changes):
        found = self.observation
        arguments = {
            'environment': found.environment, 'config_sha256': found.config_sha256, 'coherent': found.coherent,
            'moment': self.source('moment'), 'scenario': 'collection', 'story': 'Deterministic doubles.',
            'cli': CliSources(self.source('plan'), self.source('inspect'), self.source('writes')),
            'catalog': None if found.catalog is None else CatalogSources(
                found.catalog.units, *(self.source(name) for name in CATALOG_SOURCES)),
            'actions': ActionsSources(self.source('runs'), self.source('run_status'), self.source('artifacts'),
                                      self.source('workflows'), found.actions.report_artifact)}
        arguments.update(changes)
        return arguments


def collected(observation_, sources=None, **changes):
    return collect(**Doubles(observation_, sources).arguments(**changes))


def fixture_texts(value):
    """The descriptions and the report paths of one reviewed scenario, as a caller would give them."""
    paths = {'plan': value['plan'].get('report'), 'inspect': value['inspect'].get('report')}
    paths.update((op_id, entry.get('report')) for op_id, entry in value['writes'].items())
    return {'scenario': value['scenario'], 'story': value['story'], 'report_path': paths.__getitem__}


def health(collection):
    return read_capture(contract_bytes(), collection.capture, collection.resolve)


def document(collection):
    return json.loads(collection.capture)


def at(value, path):
    for part in path:
        value = value[part]
    return value


def texts(value):
    """Every text of a capture, keys included."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for name, item in value.items():
            yield name
            yield from texts(item)
    elif isinstance(value, list):
        for item in value:
            yield from texts(item)


def with_catalog(observation_, **changes):
    return replace(observation_, catalog=replace(observation_.catalog, **changes))


def with_actions(observation_, **changes):
    return replace(observation_, actions=replace(observation_.actions, **changes))


def with_entry(observation_, group, field, key, value):
    """One entry of one map of the catalog or of the Actions readings replaced."""
    change = with_catalog if group == 'catalog' else with_actions
    return change(observation_, **{field: {**getattr(getattr(observation_, group), field), key: value}})


def invocation_entry(invocation, read):
    return {'step': invocation.step, 'op_id': str(invocation.op_id), 'exit_code': invocation.exit_code,
            'read': read.status.value}


def reading_cases(read):
    """(reading of KI-33 §9, base scenario, observation with that reading as ``read``, where the
    capture carries it, the entry expected there). Every base scenario is HEALTHY."""
    h1, h3, i3 = observation('H-1'), observation('H-3'), observation('I-3.com-status')
    plain = {'read': read.status.value}
    return (
        ('A-1 state', 'H-1', with_entry(h1, 'catalog', 'states', 'go1-26', read),
         ('catalog', 'states', 'go1-26'), plain),
        ('A-2 receipts', 'H-1', with_entry(h1, 'catalog', 'histories', GO, read),
         ('catalog', 'histories', 'go1-26'), plain),
        ('A-3 stable', 'H-1', with_entry(h1, 'catalog', 'stable', 'go1-26', read),
         ('catalog', 'stable', 'go1-26'), plain),
        ('A-4 plan', 'H-1', replace(h1, plan=replace(h1.plan, report=read)), ('plan',),
         invocation_entry(h1.plan, read)),
        ('A-4 inspect', 'H-1', replace(h1, inspect=read), ('inspect',), plain),
        ('A-5 write', 'H-1', replace(h1, writes={OP: replace(h1.writes[OP], report=read)}), ('writes', str(OP)),
         invocation_entry(h1.writes[OP], read)),
        ('A-6 runs', 'H-1', with_actions(h1, runs=read), ('actions', 'runs'), plain),
        ('A-7 run status', 'I-3.com-status', with_entry(i3, 'actions', 'run_status', OP, read),
         ('actions', 'run_status', str(OP)), plain),
        ('A-8 artifacts', 'H-1', with_entry(h1, 'actions', 'artifacts', OP, read),
         ('actions', 'artifacts', str(OP)), plain),
        ('A-9 workflows', 'H-1', with_actions(h1, workflows=read), ('actions', 'workflows'), plain),
        ('approval', 'H-3', with_catalog(h3, approval=read), ('catalog', 'approval'), plain),
        ('policy', 'H-3', with_catalog(h3, policy=read), ('catalog', 'policy'), plain),
    )


class CollectorTestCase(unittest.TestCase):
    def assert_refused(self, reason, observation_, sources=None, **changes):
        """The collection is refused for ``reason`` and for no other; nothing is returned."""
        with patch.object(health_collection, 'decode_capture', wraps=decode_capture) as decoder:
            with self.assertRaises(CollectionRefused) as refused:
                collected(observation_, sources, **changes)
        self.assertIs(refused.exception.reason, reason)
        if reason is not Refusal.NOT_READ_BACK:
            decoder.assert_not_called()  # refused before any capture existed
        return refused.exception


class CompositionTests(CollectorTestCase):
    def test_each_of_the_22_scenarios_gives_the_reviewed_document_the_oracle_observation_and_its_render(self):
        self.assertEqual(len(SCENARIO_NAMES), 22)
        healthy = set()
        for name in SCENARIO_NAMES:
            with self.subTest(scenario=name):
                value = scenario(name)
                expected = observation_of(value)
                collection = collected(expected, **fixture_texts(value))
                self.assertEqual(document(collection), value)
                self.assertEqual(decode_capture(collection.capture, collection.resolve), expected)
                report = health(collection)
                self.assertEqual(render(report), render(classify(contract(), expected)))
                if report.result is Result.HEALTHY:
                    healthy.add(name)
        # The table of KI-33 §7.1, as test_health_scenarios pins it.
        self.assertEqual(healthy, {'H-1', 'H-2', 'H-3', 'F-1.sem-relatorio', 'I-3.com-status', 'H-4.em-quarentena',
                                   'H-4', 'H-5', 'I-4.confirmacao', 'I-5.confirmacao'})

    def test_each_gate_case_of_ki33_7_4_gives_its_render(self):
        self.assertEqual(len(GATE_CASES), 40)
        for name in GATE_CASES:
            with self.subTest(case=name):
                expected = gates_observation(name)
                collection = collected(expected)
                self.assertEqual(decode_capture(collection.capture, collection.resolve), expected)
                self.assertEqual(render(health(collection)), render(classify(contract(), expected)))

    def test_the_capture_has_the_twelve_keys_of_the_format_and_no_other(self):
        for name in SCENARIO_NAMES:
            with self.subTest(scenario=name):
                self.assertEqual(set(document(collected(observation(name)))), TOP)

    def test_the_default_paths_name_the_plan_the_inspect_and_each_write(self):
        self.assertEqual([default_report_path(label) for label in ('plan', 'inspect', str(OP))],
                         ['reports/plan.json', 'reports/inspect.json', f'reports/{OP}.json'])
        expected = observation('H-1')
        collection = collected(expected)
        self.assertEqual(dict(collection.reports), {
            'reports/plan.json': expected.plan.report.value, 'reports/inspect.json': expected.inspect.value,
            f'reports/{OP}.json': expected.writes[OP].report.value})
        self.assertEqual([path for path, _ in collection.reports], sorted(dict(collection.reports)))
        found = document(collection)
        self.assertEqual((found['plan']['report'], found['inspect']['report'], found['writes'][str(OP)]['report']),
                         ('reports/plan.json', 'reports/inspect.json', f'reports/{OP}.json'))

    def test_report_path_is_asked_once_for_each_report_that_was_read(self):
        base = observation('H-1')
        labels = []

        def named(label):
            labels.append(label)
            return f'reports/{label}.json'

        collected(base, report_path=named)
        self.assertEqual(labels, ['plan', 'inspect', str(OP)])
        del labels[:]
        collected(replace(base, plan=replace(base.plan, report=Read.unavailable()), inspect=Read.indeterminate()),
                  report_path=named)
        self.assertEqual(labels, [str(OP)])  # a reading that did not conclude has no report to name

    def test_resolve_gives_every_collected_report(self):
        expected = observation('H-1')
        collection = collected(expected)
        self.assertEqual(len(collection.reports), 3)
        for path, body in collection.reports:
            self.assertEqual(collection.resolve(path), body)
        self.assertEqual({collection.resolve(path) for path, _ in collection.reports},
                         {expected.plan.report.value, expected.inspect.value, expected.writes[OP].report.value})

    def test_a_collection_cannot_be_changed_after_the_read_back(self):
        collection = collected(observation('H-1'))
        self.assertIsInstance(collection, Collection)
        self.assertIs(type(collection.capture), bytes)
        self.assertIs(type(collection.reports), tuple)
        self.assertTrue(all(type(path) is str and type(body) is bytes for path, body in collection.reports))
        with self.assertRaises(AttributeError):
            collection.capture = b'{}'

    def test_no_catalog_is_the_choice_of_the_caller_and_the_catalog_signals_are_not_available(self):
        # D-KI33-5 (c): the catalog is null only because the caller chose not to read it.
        expected = replace(observation('H-1'), catalog=None)
        doubles = Doubles(expected)
        collection = collect(**doubles.arguments())
        self.assertIsNone(document(collection)['catalog'])
        self.assertEqual(doubles.calls, [name for name in ORDER if name not in CATALOG_SOURCES])
        report = health(collection)
        self.assertFalse(report.catalog_read)
        self.assertEqual(render(report), render(classify(contract(), expected)))
        arguments = Doubles(observation('H-1')).arguments()
        del arguments['catalog']
        with self.assertRaises(TypeError):  # never a default: leaving the catalog out is not alternative (c)
            collect(**arguments)


class NoExternalCallTests(CollectorTestCase):
    def test_the_22_scenarios_run_with_the_network_blocked_and_touch_it_never(self):
        blocked = AssertionError('the network is blocked')
        with patch.object(socket, 'socket', side_effect=blocked) as opened, \
                patch.object(socket, 'getaddrinfo', side_effect=blocked) as resolved, \
                patch.object(socket, 'create_connection', side_effect=blocked) as connected:
            for name in SCENARIO_NAMES:
                with self.subTest(scenario=name):
                    value = scenario(name)
                    expected = observation_of(value)
                    collection = collected(expected, **fixture_texts(value))
                    self.assertEqual(render(health(collection)), render(classify(contract(), expected)))
            self.assertEqual((opened.call_count, resolved.call_count, connected.call_count), (0, 0, 0))

    def test_the_module_imports_no_io_and_reads_no_clock_or_environment(self):
        tree = ast.parse(Path(health_collection.__file__).read_text(encoding='utf-8'))
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                imported.add(node.module)
        roots = {name.split('.')[0] for name in imported}
        self.assertFalse(roots & {'socket', 'http', 'urllib', 'ssl', 'os', 'subprocess', 'time', 'pathlib', 'sys',
                                  'io', 'shutil', 'tempfile', 'requests', 'boto3', 'botocore'})
        self.assertEqual(roots, {'collections', 'dataclasses', 'datetime', 'enum', 'hashlib', 'json', 're',
                                 'distroless_factory'})
        # Only the public API of the other modules: no private name crosses a module boundary.
        names = {alias.name for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) for alias in node.names}
        self.assertFalse({name for name in names if name.startswith('_')})
        self.assertEqual({name for name in imported if name.startswith('distroless_factory')}, {
            'distroless_factory.adapters.health_capture', 'distroless_factory.adapters.health_classification',
            'distroless_factory.adapters.health_contract', 'distroless_factory.adapters.receipt_codec',
            'distroless_factory.lifecycle.identity', 'distroless_factory.lifecycle.model'})
        called = {node.func.id for node in ast.walk(tree)
                  if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
        self.assertFalse(called & {'open', 'print', 'input', 'exec', 'eval', 'compile', '__import__', 'breakpoint'})
        attributes = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
        self.assertFalse(attributes & {'now', 'utcnow', 'today', 'environ', 'getenv', 'sleep'})
        # No write of a lifecycle port, and no transport verb, is ever named.
        self.assertFalse(attributes & {'write', 'create', 'record', 'copy_image', 'write_stable', 'put', 'post',
                                       'delete', 'send', 'request', 'urlopen'})

    def test_the_clock_replaced_by_a_failure_is_never_called(self):
        read = AssertionError('the clock was read')
        with patch.object(time, 'time', side_effect=read) as wall, \
                patch.object(time, 'time_ns', side_effect=read) as wall_ns, \
                patch.object(time, 'monotonic', side_effect=read) as monotonic, \
                patch.object(time, 'sleep', side_effect=read) as slept:
            expected = observation('H-1')
            collection = collected(expected)
            self.assertEqual(decode_capture(collection.capture, collection.resolve), expected)
            self.assertEqual((wall.call_count, wall_ns.call_count, monotonic.call_count, slept.call_count),
                             (0, 0, 0, 0))


class ReadOnlyTests(CollectorTestCase):
    def test_the_source_groups_name_readings_only(self):
        self.assertEqual([field.name for field in fields(CliSources)], ['plan', 'inspect', 'writes'])
        self.assertEqual([field.name for field in fields(CatalogSources)],
                         ['units', 'states', 'stable', 'histories', 'approval', 'policy'])
        self.assertEqual([field.name for field in fields(ActionsSources)],
                         ['runs', 'run_status', 'artifacts', 'workflows', 'report_artifact'])
        # ``writes`` are the reports of invocations that already ran; nothing here is a port write.
        self.assertEqual(set(SOURCES), {field.name for group in (CliSources, CatalogSources, ActionsSources)
                                        for field in fields(group)} - {'units', 'report_artifact'})

    def test_every_source_is_called_once_without_arguments_and_nothing_else_is(self):
        for name in SCENARIO_NAMES:
            with self.subTest(scenario=name):
                doubles = Doubles(observation(name))
                collect(**doubles.arguments())
                self.assertEqual(doubles.calls, ORDER)

    def test_a_map_is_copied_when_its_source_gives_it(self):
        # Every map source hands its live records, and they are emptied after the last source was asked: each
        # reading stays as it was read.
        base = observation('F-2')
        live = {'states': dict(base.catalog.states), 'stable': dict(base.catalog.stable),
                'histories': dict(base.catalog.histories), 'run_status': dict(base.actions.run_status),
                'artifacts': dict(base.actions.artifacts), 'writes': dict(base.writes)}
        self.assertTrue(all(live.values()))
        moments = iter([base.started_at, base.finished_at])

        def moment():
            value = next(moments)
            if value is base.finished_at:
                for records in live.values():
                    records.clear()
            return value

        collection = collected(base, {name: returning(records) for name, records in live.items()}, moment=moment)
        self.assertFalse(any(live.values()))
        self.assertEqual(decode_capture(collection.capture, collection.resolve), base)
        for name in live:
            with self.subTest(lazy=name):
                self.assert_refused(Refusal.SOURCE_RAISED, base, {name: returning(LazyMap())})

    def test_the_run_status_is_asked_before_the_inspect_and_the_instants_around_everything(self):
        doubles = Doubles(observation('I-3.com-status'))
        collect(**doubles.arguments())
        self.assertLess(doubles.calls.index('run_status'), doubles.calls.index('inspect'))  # KI-33 §6, SH-01
        self.assertEqual((doubles.calls[0], doubles.calls[-1], doubles.calls.count('moment')),
                         ('moment', 'moment', 2))


class LazyMap(Mapping):
    """A mapping that reads when it is copied, and fails there."""

    def __getitem__(self, key):
        raise Indeterminate('the record was lost')

    def __iter__(self):
        raise Indeterminate('the listing was lost')

    def __len__(self):
        return 1


class Destination:
    """A destination whose records change once, right after one reading: a legitimate promotion
    lands between two readings. Any write is counted and fails."""

    def __init__(self, before, after, changes_after):
        self.records, self.after, self.changes_after = before, after, changes_after
        self.plan_time = before
        self.writes = 0

    def reader(self, name):
        def read():
            records = self.plan_time if name in ('approval', 'policy') else self.records
            value = getattr(records, name)
            if name == self.changes_after:
                self.records = self.after
            return value
        return read

    def write(self, *arguments):
        self.writes += 1
        raise AssertionError('a health reading never writes')

    create = record = copy_image = write_stable = write


class InterposedChangeTests(CollectorTestCase):
    """KI-33 §7.1, I-4 and I-5: the reviewed captures of a promotion between two readings, here
    produced by a destination that really changes between two source calls."""

    def collected_across(self, name, changes_after, **changes):
        value = scenario(name)
        expected = observation_of(value)
        destination = Destination(expected.catalog, observation(f'{name}.confirmacao').catalog, changes_after)
        sources = {source: destination.reader(source) for source in CATALOG_SOURCES}
        collection = collected(expected, sources, **(fixture_texts(value) | changes))
        self.assertEqual(destination.writes, 0)
        return value, expected, collection

    def test_a_promotion_between_two_readings_is_recorded_as_read_and_stays_inconclusive(self):
        for name, changes_after, signals in (('I-4', 'states', {'SC-01', 'SH-05'}), ('I-5', 'stable', {'SH-05'})):
            with self.subTest(scenario=name):
                value, expected, collection = self.collected_across(name, changes_after)
                self.assertFalse(expected.coherent)
                self.assertEqual(document(collection), value)  # each reading as it was when it was made
                report = health(collection)
                self.assertIs(report.result, Result.INCONCLUSIVE)
                self.assertEqual({item.signal for item in report.findings
                                  if item.outcome.value == 'INCONCLUSIVE'}, signals)

    def test_the_same_readings_under_the_assertion_of_the_caller_are_a_failure(self):
        # The collector does not check the assertion: with it, the divergence is charged to a foreign writer.
        for name, changes_after in (('I-4', 'states'), ('I-5', 'stable')):
            with self.subTest(scenario=name):
                _, expected, collection = self.collected_across(name, changes_after, coherent=True)
                self.assertIs(document(collection)['coherent'], True)
                self.assertIs(health(collection).result, Result.FAILURE)
                self.assertEqual(render(health(collection)),
                                 render(classify(contract(), replace(expected, coherent=True))))


class ReadingClassTests(CollectorTestCase):
    def test_every_base_scenario_of_the_table_is_healthy(self):
        for name in ('H-1', 'H-3', 'I-3.com-status'):
            self.assertIs(health(collected(observation(name))).result, Result.HEALTHY)

    def test_each_reading_keeps_its_class_and_is_never_healthy(self):
        count = 0
        for cls in CLASSES:
            for label, _, changed, path, entry in reading_cases(Read(cls)):
                with self.subTest(reading=label, cls=cls.value):
                    collection = collected(changed)
                    self.assertEqual(at(document(collection), path), entry)  # the class, and no invented value
                    self.assertEqual(decode_capture(collection.capture, collection.resolve), changed)
                    report = health(collection)
                    self.assertIsNot(report.result, Result.HEALTHY)
                    self.assertEqual(render(report), render(classify(contract(), changed)))
                    count += 1
        self.assertEqual(count, 36)

    def test_a_reading_that_did_not_conclude_leaves_no_report_behind(self):
        expected = replace(observation('H-1'), inspect=Read.unavailable())
        collection = collected(expected)
        self.assertEqual(dict(collection.reports), {'reports/plan.json': expected.plan.report.value,
                                                    f'reports/{OP}.json': expected.writes[OP].report.value})

    def test_a_confirmed_absence_is_a_value_and_only_where_the_port_has_one(self):
        base = observation('H-3')
        absent = with_catalog(with_entry(base, 'catalog', 'states', 'go1-26', Read.of(None)), approval=Read.of(None))
        found = document(collected(absent))
        self.assertEqual(found['catalog']['states']['go1-26'], {'value': None})
        self.assertEqual(found['catalog']['approval'], {'value': None})
        no_receipt = with_entry(base, 'catalog', 'histories', GO, Read.of(()))
        self.assertEqual(document(collected(no_receipt))['catalog']['histories']['go1-26'], {'value': []})
        for label, changed in (
                ('stable', with_entry(base, 'catalog', 'stable', 'go1-26', Read.of(None))),
                ('receipts', with_entry(base, 'catalog', 'histories', GO, Read.of(None))),
                ('policy', with_catalog(base, policy=Read.of(None))),
                ('run status', with_entry(base, 'actions', 'run_status', OP, Read.of(None))),
                ('plan report', replace(base, plan=replace(base.plan, report=Read.of(None)))),
                ('inspect report', replace(base, inspect=Read.of(None)))):
            with self.subTest(reading=label):
                self.assert_refused(Refusal.OUT_OF_DOMAIN, changed)

    def test_a_map_the_source_did_not_read_stays_absent(self):
        base = observation('H-1')
        for group, field in (('catalog', 'states'), ('catalog', 'stable'), ('catalog', 'histories'),
                             ('actions', 'artifacts'), ('actions', 'run_status')):
            for kept in ({}, dict(list(getattr(getattr(base, group), field).items())[:1])):
                with self.subTest(map=field, kept=len(kept)):
                    change = with_catalog if group == 'catalog' else with_actions
                    changed = change(base, **{field: kept})
                    collection = collected(changed)
                    self.assertEqual(sorted(document(collection)[group][field]), sorted(str(key) for key in kept))
                    self.assertEqual(render(health(collection)), render(classify(contract(), changed)))
        for field in ('states', 'stable', 'histories', 'artifacts'):
            with self.subTest(empty=field):
                change = with_catalog if field != 'artifacts' else with_actions
                self.assertIsNot(health(collected(change(base, **{field: {}}))).result, Result.HEALTHY)
        no_writes = replace(base, writes={})
        self.assertEqual(document(collected(no_writes))['writes'], {})


class ListingTests(CollectorTestCase):
    def test_each_edge_of_ki33_7_3_is_carried_as_it_came(self):
        base = with_actions(observation('H-4'), artifacts={})
        for row in EDGES:
            with self.subTest(case=row['case']):
                listing = Listing(runs(row['pages'], row.get('repeat', False)), row['filtered'])
                collection = collected(with_actions(base, runs=listing))
                found = document(collection)['actions']['runs']
                self.assertEqual(found['filtered'], row['filtered'])
                self.assertEqual([[len(page['items']), page['total_count'], page['next_link']]
                                  for page in found['pages']], row['pages'])
                decoded = decode_capture(collection.capture, collection.resolve).actions.runs
                self.assertEqual(decoded, listing)
                self.assertIs(listing_read(decoded).status, ReadClass(row['expected']))  # the existing rule decides

    def test_an_incomplete_listing_is_neither_completed_nor_closed(self):
        base = observation('H-1')
        entry = base.actions.artifacts[OP].pages[0].items[0]
        workflow = base.actions.workflows.pages[0].items[0]
        run = base.actions.runs.pages[0].items[0]
        cases = (
            ('artifacts, next link not followed', 'artifacts', Listing((Page((entry,), 1, True),))),
            ('artifacts, total above the items', 'artifacts', Listing((Page((entry,), 2, False),))),
            ('workflows, next link not followed', 'workflows', Listing((Page((workflow,), 1, True),))),
            ('workflows, total above the items', 'workflows', Listing((Page((workflow,), 3, False),))),
            ('runs, the count changes between pages', 'runs',
             Listing((Page((run,), 2, True), Page((), 3, False)), True)),
            ('runs, no page at all', 'runs', Listing((), True)),
        )
        for label, field, given in cases:
            with self.subTest(case=label):
                if field == 'artifacts':
                    changed, path = with_entry(base, 'actions', field, OP, given), ('actions', field, str(OP))
                else:
                    changed, path = with_actions(base, **{field: given}), ('actions', field)
                collection = collected(changed)
                found = at(document(collection), path)
                self.assertEqual([(len(page['items']), page['total_count'], page['next_link'])
                                  for page in found['pages']],
                                 [(len(page.items), page.total_count, page.next_link) for page in given.pages])
                self.assertIs(listing_read(given).status, ReadClass.INDETERMINATE)
                self.assertIsNot(health(collection).result, Result.HEALTHY)
                self.assertEqual(render(health(collection)), render(classify(contract(), changed)))

    def test_a_list_without_its_pages_is_never_a_complete_listing(self):
        base = observation('H-1')
        run = base.actions.runs.pages[0].items[0]
        for label, value in (('empty tuple', Read.of(())), ('nothing', Read.of(None)), ('the items', Read.of((run,)))):
            for field in ('runs', 'workflows'):
                with self.subTest(listing=field, given=label):
                    self.assert_refused(Refusal.OUT_OF_DOMAIN, with_actions(base, **{field: value}))
            with self.subTest(listing='artifacts', given=label):
                self.assert_refused(Refusal.OUT_OF_DOMAIN, with_entry(base, 'actions', 'artifacts', OP, value))
        for label, value in (('a tuple', ()), ('a list', []), ('nothing', None)):
            with self.subTest(listing='runs', given=label):
                self.assert_refused(Refusal.OUT_OF_DOMAIN, base, {'runs': returning(value)})
        # The complete empty listing is the one that brings its evidence: one page, no item, no next link.
        empty = with_actions(base, runs=Listing((Page((), 0, False),), True), artifacts={})
        self.assertEqual(document(collected(empty))['actions']['runs'],
                         {'filtered': True, 'pages': [{'items': [], 'total_count': 0, 'next_link': False}]})


class RefusalTests(CollectorTestCase):
    def test_a_source_that_raises_refuses_the_collection_and_never_becomes_a_reading_class(self):
        base = observation('H-3')
        errors = (AccessDenied('denied'), Indeterminate('lost'), RecordIntegrityError('broken'), RuntimeError('x'),
                  KeyError('k'), TimeoutError('t'), ValueError('v'), TypeError('t'))
        for name in SOURCES:
            for error in errors:
                with self.subTest(source=name, error=type(error).__name__):
                    refused = self.assert_refused(Refusal.SOURCE_RAISED, base, {name: raising(error)})
                    self.assertIs(refused.__cause__, error)
        for call in (1, 2):
            with self.subTest(source='moment', call=call):
                moments = iter([base.started_at, base.finished_at][:call - 1])

                def moment():
                    return next(moments)  # StopIteration on the call under test

                self.assert_refused(Refusal.SOURCE_RAISED, base, moment=moment)
        with self.subTest(source='report_path'):
            self.assert_refused(Refusal.SOURCE_RAISED, base, report_path=Mock(side_effect=RuntimeError('x')))

    def test_an_interruption_is_not_swallowed(self):
        with self.assertRaises(KeyboardInterrupt):
            collected(observation('H-1'), {'plan': raising(KeyboardInterrupt())})

    def test_a_value_outside_the_domain_is_refused(self):
        base = observation('H-1')
        naive = base.started_at.replace(tzinfo=None)
        before_time = datetime.min.replace(tzinfo=timezone(timedelta(hours=1)))  # OverflowError when taken to UTC
        state = base.catalog.states['go1-26'].value
        cases = (
            ('plan is not an invocation', {'plan': returning(base.plan.report)}, {}),
            ('plan is nothing', {'plan': returning(None)}, {}),
            ('inspect is bytes, not a reading', {'inspect': returning(base.inspect.value)}, {}),
            ('inspect report is text', {'inspect': returning(Read.of('{}'))}, {}),
            ('writes is a list', {'writes': returning([base.writes[OP]])}, {}),
            ('a write under another op_id', {'writes': returning({OTHER_OP: base.writes[OP]})}, {}),
            ('a write on the step of the plan',
             {'writes': returning({OP: replace(base.writes[OP], step=base.plan.step)})}, {}),
            ('states is a list of pairs', {'states': returning(list(base.catalog.states.items()))}, {}),
            ('a state outside the catalog', {'states': returning({'unknown': Read.of(None)})}, {}),
            ('a state that is not a reading', {'states': returning({'go1-26': state})}, {}),
            ('a state reading with a stable inside', {'states': returning({'go1-26': base.catalog.stable['go1-26']})},
             {}),
            ('a history that is a list',
             {'histories': returning({GO: Read.of(list(base.catalog.histories[GO].value))})}, {}),
            ('a history of states', {'histories': returning({GO: Read.of((state,))})}, {}),
            ('approval is a value, not a reading', {'approval': returning(state)}, {}),
            ('a run status keyed by text', {'run_status': returning({str(OP): Read.unavailable()})}, {}),
            ('a run status that is a run',
             {'run_status': returning({OP: Read.of(base.actions.runs.pages[0].items[0])})}, {}),
            ('a runs page of artifacts',
             {'runs': returning(Listing((Page(base.actions.artifacts[OP].pages[0].items, 1, False),), True))}, {}),
            ('a workflows page of runs',
             {'workflows': returning(Listing((Page(base.actions.runs.pages[0].items, 1, False),)))}, {}),
            ('an artifacts page of workflows',
             {'artifacts': returning({OP: Listing((Page(base.actions.workflows.pages[0].items, 1, False),))})}, {}),
            ('environment as text', {}, {'environment': 'DEV'}),
            ('config_sha256 in upper case', {}, {'config_sha256': base.config_sha256.upper()}),
            ('config_sha256 missing', {}, {'config_sha256': None}),
            ('a naive instant', {'moment': returning(naive)}, {}),
            ('an instant no UTC text can carry', {'moment': returning(before_time)}, {}),
            ('an instant as text', {'moment': returning('2026-10-19T14:00:00.000000Z')}, {}),
            ('a source that is not callable', {}, {'moment': base.started_at}),
            ('cli that is not the group', {}, {'cli': object()}),
            ('cli that is nothing', {}, {'cli': None}),
            ('actions that is not the group', {}, {'actions': object()}),
            ('actions that is nothing', {}, {'actions': None}),
            ('catalog that is not the group', {}, {'catalog': object()}),
            ('catalog that is the reading itself', {}, {'catalog': base.catalog}),
            ('a story in bytes', {}, {'story': b'bytes'}),
            ('a story that is a list of texts', {}, {'story': ['text']}),
            ('a story that is a number', {}, {'story': 3}),
            ('a scenario that is nothing', {}, {'scenario': None}),
            ('a scenario that is an object', {}, {'scenario': {'name': 'H-1'}}),
            ('an exit code no JSON number carries', {'plan': returning(replace(base.plan, exit_code=10 ** 5000))}, {}),
        )
        for label, sources, changes in cases:
            with self.subTest(case=label):
                sources = dict(sources)
                if 'moment' in sources:
                    changes = changes | {'moment': sources.pop('moment')}
                self.assert_refused(Refusal.OUT_OF_DOMAIN, base, sources, **changes)
        units = list(base.catalog.units)
        arguments = Doubles(base).arguments()
        arguments['catalog'] = replace(arguments['catalog'], units=units)
        with self.assertRaises(CollectionRefused) as refused:
            collect(**arguments)
        self.assertIs(refused.exception.reason, Refusal.OUT_OF_DOMAIN)
        arguments = Doubles(base).arguments()
        arguments['actions'] = replace(arguments['actions'], report_artifact='')
        with self.assertRaises(CollectionRefused) as refused:
            collect(**arguments)
        self.assertIs(refused.exception.reason, Refusal.OUT_OF_DOMAIN)

    def test_the_reading_ends_after_it_starts(self):
        base = observation('H-1')
        moments = iter([base.finished_at, base.started_at])
        self.assertLess(base.started_at, base.finished_at)
        self.assert_refused(Refusal.OUT_OF_DOMAIN, base, moment=lambda: next(moments))

    def test_a_report_path_is_lexically_relative_by_the_rule_of_the_decoder(self):
        base = observation('H-1')
        refused = ('../report.json', 'reports/../report.json', '/absolute.json', '', '.', '..', 'reports/',
                   'reports//report.json', 'reports/./report.json', 'reports\\report.json', 'C:/report.json',
                   'https://host/report.json', 'reports/%2e%2e/report.json', 'report\x00.json', 'relatório.json',
                   'reports/report.json\n', None, 1, b'reports/report.json', ['reports', 'report.json'])
        accepted = ('report.json', 'reports/report.json', 'a/b/c/d.json', 'reports/H-1.plan.json', 'r_1/-x/.y',
                    '...', 'a..b')
        capture = document(collected(base))
        for path in refused:
            with self.subTest(refused=path):
                self.assert_refused(Refusal.REPORT_PATH, replace(base, writes={}),
                                    report_path=lambda label, path=path: path if label == 'plan' else f'{label}.json')
                if isinstance(path, (str, type(None), int)):  # the same path is refused by the HC-1 decoder
                    changed = json.loads(json.dumps(capture))
                    changed['plan']['report'] = path
                    with self.assertRaises(CaptureRefused):
                        decode_capture(json.dumps(changed).encode('ascii'), Mock(return_value=b'{}'))
        for path in accepted:
            with self.subTest(accepted=path):
                collection = collected(replace(base, writes={}),
                                       report_path=lambda label, path=path: path if label == 'plan' else 'other')
                self.assertEqual(document(collection)['plan']['report'], path)
                self.assertEqual(collection.resolve(path), base.plan.report.value)

    def test_one_path_with_different_bytes_is_refused_and_with_the_same_bytes_is_one_report(self):
        base = observation('H-1')
        self.assertNotEqual(base.plan.report.value, base.inspect.value)
        for labels in (('plan', 'inspect'), ('plan', str(OP)), ('inspect', str(OP))):
            with self.subTest(same=labels):
                self.assert_refused(
                    Refusal.REPORT_CONFLICT, base,
                    report_path=lambda label, labels=labels: 'reports/one.json' if label in labels else f'{label}.json')
        twice = replace(base, writes={OP: base.writes[OP],
                                      OTHER_OP: Invocation(7, OTHER_OP, 0, base.writes[OP].report)})
        collection = collected(twice, report_path=lambda label: 'reports/write.json' if label.startswith('op-')
                               else f'reports/{label}.json')
        self.assertEqual(sorted(dict(collection.reports)),
                         ['reports/inspect.json', 'reports/plan.json', 'reports/write.json'])
        self.assertEqual(decode_capture(collection.capture, collection.resolve), twice)

    def test_what_the_format_cannot_carry_without_loss_is_refused_by_the_read_back(self):
        base = observation('H-3')
        policy = base.catalog.policy.value
        fraction = replace(policy, soak=policy.soak + timedelta(milliseconds=500))
        self.assertIsInstance(fraction, PromotionPolicy)  # the domain accepts half a second; the format does not
        surrogate = Hold(HoldCause.INCOMPLETE_OPERATION, 'lone \ud800 surrogate', None, OP)
        held = replace(base.catalog.states['go1-26'].value, hold=surrogate)

        class Bytes(bytes):
            pass

        cases = (
            ('a soak with a fraction of a second', with_catalog(base, policy=Read.of(fraction)), {}),
            ('a text with a lone surrogate', with_entry(base, 'catalog', 'states', 'go1-26', Read.of(held)), {}),
            ('a report in a subclass of bytes', replace(base, inspect=Read.of(Bytes(base.inspect.value))), {}),
        )
        for label, changed, changes in cases:
            with self.subTest(case=label):
                self.assert_refused(Refusal.NOT_READ_BACK, changed, **changes)
        with patch.object(health_collection, 'decode_capture', return_value=replace(base, coherent=not base.coherent)):
            with self.assertRaises(CollectionRefused) as refused:  # decoded, but not to what was collected
                collected(base)
        self.assertIs(refused.exception.reason, Refusal.NOT_READ_BACK)

    def test_resolve_of_a_path_that_was_not_collected_is_refused(self):
        collection = collected(observation('H-1'))
        for path in ('reports/other.json', 'reports/plan.json/', 'plan.json', '', None, 3):
            with self.subTest(path=path):
                with self.assertRaises(CollectionRefused) as refused:
                    collection.resolve(path)
                self.assertIs(refused.exception.reason, Refusal.UNKNOWN_REPORT)
        # A capture that names a report the collection does not hold is refused by the HC-1 decoder.
        changed = document(collection)
        changed['plan']['report'] = 'reports/other.json'
        with self.assertRaises(CaptureRefused):
            read_capture(contract_bytes(), json.dumps(changed).encode('ascii'), collection.resolve)

    def test_a_refusal_carries_its_reason_and_copies_no_value(self):
        base = observation('H-1')
        refused = self.assert_refused(Refusal.SECRET_SHAPE, base, story=f'see {SHAPES[0]}')
        self.assertEqual(str(refused), 'SECRET_SHAPE: a capture text has a credential shape')
        refused = self.assert_refused(Refusal.REPORT_PATH, base, report_path=returning_path('../' + SHAPES[2]))
        self.assertNotIn(SHAPES[2], str(refused))
        self.assertEqual({reason.value for reason in Refusal},
                         {'SOURCE_RAISED', 'OUT_OF_DOMAIN', 'REPORT_PATH', 'REPORT_CONFLICT', 'SECRET_SHAPE',
                          'NOT_READ_BACK', 'UNKNOWN_REPORT'})


def returning_path(path):
    return lambda label: path


class NoInferenceTests(CollectorTestCase):
    def test_coherent_leaves_as_it_entered_in_every_scenario(self):
        for name in SCENARIO_NAMES:
            for coherent in (True, False):
                with self.subTest(scenario=name, coherent=coherent):
                    expected = replace(observation(name), coherent=coherent)
                    collection = collected(expected)
                    self.assertIs(document(collection)['coherent'], coherent)
                    report = health(collection)
                    self.assertIs(report.coherent_claimed, coherent)
                    self.assertEqual(render(report), render(classify(contract(), expected)))

    def test_without_the_assertion_a_divergence_is_never_a_failure_nor_healthy(self):
        # F-3: a foreign writer moved the stable tag. Asserted coherent it is a FAILURE; not asserted, INCONCLUSIVE.
        failed = observation('F-3')
        self.assertTrue(failed.coherent)
        self.assertIs(health(collected(failed)).result, Result.FAILURE)
        self.assertIs(health(collected(replace(failed, coherent=False))).result, Result.INCONCLUSIVE)

    def test_coherent_is_a_boolean_given_by_the_caller_and_has_no_default(self):
        base = observation('H-1')
        for wrong in (None, 1, 0, 'true', 'false', [], Read.of(True)):
            with self.subTest(coherent=wrong):
                self.assert_refused(Refusal.OUT_OF_DOMAIN, base, coherent=wrong)
        for name in ('coherent', 'environment', 'config_sha256', 'moment', 'cli', 'actions', 'scenario', 'story'):
            with self.subTest(missing=name):
                arguments = Doubles(base).arguments()
                del arguments[name]
                with self.assertRaises(TypeError):
                    collect(**arguments)

    def test_step_exit_code_op_id_and_config_leave_as_they_entered(self):
        base = observation('H-1')
        config = 'ab' * 32
        for step, exit_code in ((5, 3), (9, 70), (2, -9), (10 ** 6, 2), (0, 1)):
            with self.subTest(step=step, exit_code=exit_code):
                changed = replace(base, plan=Invocation(step, OTHER_OP, exit_code, base.plan.report),
                                  writes={OP: replace(base.writes[OP], step=step + 1, exit_code=exit_code)},
                                  config_sha256=config)
                collection = collected(changed)
                found = document(collection)
                self.assertEqual((found['plan']['step'], found['plan']['op_id'], found['plan']['exit_code']),
                                 (step, str(OTHER_OP), exit_code))
                self.assertEqual((found['writes'][str(OP)]['step'], found['writes'][str(OP)]['exit_code']),
                                 (step + 1, exit_code))
                self.assertEqual(found['config_sha256'], config)
                self.assertEqual(decode_capture(collection.capture, collection.resolve), changed)
                # The reports bind another invocation and another configuration: the classifier says so.
                self.assertIsNot(health(collection).result, Result.HEALTHY)

    def test_the_instants_leave_as_they_entered_in_utc_with_six_places(self):
        base = observation('I-3.com-status')
        offset = timezone(timedelta(hours=-3))
        started = datetime(2026, 10, 19, 9, 0, 0, 123456, tzinfo=offset)
        finished = datetime(2026, 10, 19, 12, 0, 3, 999999, tzinfo=timezone.utc)
        read_at = datetime(2026, 10, 19, 9, 0, 1, 1, tzinfo=offset)
        status = RunStatus(OP, 'in_progress', read_at)
        moments = iter([started, finished])
        changed = with_entry(replace(base, started_at=started, finished_at=finished), 'actions', 'run_status', OP,
                             Read.of(status))
        collection = collected(changed, moment=lambda: next(moments))
        found = document(collection)
        self.assertEqual((found['started_at'], found['finished_at']),
                         ('2026-10-19T12:00:00.123456Z', '2026-10-19T12:00:03.999999Z'))
        self.assertEqual(found['actions']['run_status'][str(OP)]['value']['read_at'], '2026-10-19T12:00:01.000001Z')
        decoded = decode_capture(collection.capture, collection.resolve)
        self.assertEqual((decoded.started_at, decoded.finished_at), (started, finished))
        self.assertEqual(decoded.actions.run_status[OP].value.read_at, read_at)

    def test_the_environment_of_each_record_leaves_as_it_entered(self):
        # A record of another environment is carried as read; the classifier makes it an inconclusive reading.
        base = observation('H-1')
        state = base.catalog.states['go1-26'].value
        stable = base.catalog.stable['go1-26'].value
        cases = (
            ('state', with_entry(base, 'catalog', 'states', 'go1-26',
                                 Read.of(replace(state, environment=Environment.HOM))),
             ('catalog', 'states', 'go1-26', 'value', 'environment')),
            ('stable', with_entry(base, 'catalog', 'stable', 'go1-26',
                                  Read.of(StableObservation(Environment.HOM, stable.artifact, stable.digest))),
             ('catalog', 'stable', 'go1-26', 'value', 'environment')),
        )
        receipt = base.catalog.histories[GO].value[0]
        cases += (('receipt', with_entry(base, 'catalog', 'histories', GO,
                                         Read.of((replace(receipt, environment=Environment.HOM),))),
                   ('catalog', 'histories', 'go1-26', 'value', 0, 'environment')),)
        for label, changed, path in cases:
            with self.subTest(record=label):
                collection = collected(changed)
                self.assertEqual(at(document(collection), path), 'HOM')
                self.assertIs(health(collection).result, Result.INCONCLUSIVE)
        self.assertIsInstance(state, ArtifactState)

    def test_the_operation_of_each_record_leaves_as_it_entered(self):
        # The status read for one operation names another: carried as read, and the classifier does not take it.
        base = observation('I-3.com-status')
        status = base.actions.run_status[OP].value
        self.assertIs(health(collected(base)).result, Result.HEALTHY)
        changed = with_entry(base, 'actions', 'run_status', OP, Read.of(RunStatus(OTHER_OP, status.status,
                                                                                  status.read_at)))
        collection = collected(changed)
        self.assertEqual(document(collection)['actions']['run_status'][str(OP)]['value']['op_id'], str(OTHER_OP))
        self.assertIs(health(collection).result, Result.FAILURE)
        self.assertEqual(render(health(collection)), render(classify(contract(), changed)))
        # A collection of an environment the contract does not cover gives no health result at all.
        hom = collected(replace(base, environment=Environment.HOM))
        self.assertEqual(document(hom)['environment'], 'HOM')
        with self.assertRaises(CaptureRefused):
            health(hom)


class DeterminismTests(CollectorTestCase):
    def test_the_same_sources_give_the_same_bytes_in_both_insertion_orders(self):
        for name in ('H-1', 'F-2', 'I-3.com-status', 'H-3'):
            with self.subTest(scenario=name):
                base = observation(name)
                two = replace(base, writes={**base.writes, OTHER_OP: Invocation(8, OTHER_OP, 0, base.inspect),
                                            THIRD_OP: Invocation(9, THIRD_OP, 3, Read.indeterminate())})
                two = with_actions(two, run_status={OP: Read.unavailable(), OTHER_OP: Read.indeterminate()},
                                   artifacts={OP: Read.unavailable(), OTHER_OP: Read.conflict()})

                def backwards(mapping):
                    return dict(reversed(list(mapping.items())))

                other = replace(two, writes=backwards(two.writes))
                other = with_catalog(other, states=backwards(two.catalog.states), stable=backwards(two.catalog.stable),
                                     histories=backwards(two.catalog.histories))
                other = with_actions(other, run_status=backwards(two.actions.run_status),
                                     artifacts=backwards(two.actions.artifacts))
                self.assertNotEqual(list(two.catalog.states), list(other.catalog.states))
                self.assertNotEqual(list(two.writes), list(other.writes))
                first, second = collected(two), collected(other)
                self.assertEqual(first.capture, second.capture)
                self.assertEqual(first.reports, second.reports)
                self.assertEqual(first, collected(two))

    def test_the_bytes_are_ascii_json_with_sorted_keys_and_one_final_newline(self):
        value = scenario('H-1')
        collection = collected(observation_of(value), **fixture_texts(value))
        self.assertEqual(collection.capture, (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True,
                                                         allow_nan=False) + '\n').encode('ascii'))


class SecretTests(CollectorTestCase):
    def test_no_capture_of_the_reviewed_scenarios_holds_a_credential_shape(self):
        for name in SCENARIO_NAMES:
            with self.subTest(scenario=name):
                value = scenario(name)
                collection = collected(observation_of(value), **fixture_texts(value))
                self.assertFalse([text for text in texts(document(collection)) if credential_shape(text)])

    def test_a_source_that_delivers_a_credential_shape_or_a_signed_url_is_refused(self):
        base = observation('F-2')
        op = next(iter(base.actions.run_status))
        state = next(read.value for read in base.catalog.states.values() if read.value and read.value.hold)
        promoted = base.catalog.histories[GO].value[0]
        receipt = TerminalReceipt(promoted.unit, promoted.op_id, promoted.environment, promoted.release,
                                  TerminalStatus.FAILED, promoted.completed_at, (), OperationPhase.REGISTRY_WRITE,
                                  'Read-back did not confirm the candidate.')
        for shape in SHAPES:
            self.assertTrue(credential_shape(shape))
            held = replace(state, hold=replace(state.hold, detail=f'Failed: {shape}.'))
            cases = (
                ('hold detail', with_entry(base, 'catalog', 'states', state.artifact, Read.of(held)), {}),
                ('receipt detail',
                 with_entry(base, 'catalog', 'histories', GO, Read.of((replace(receipt, detail=shape),))), {}),
                ('artifact name', with_entry(base, 'actions', 'artifacts', op,
                                             Listing((Page((ArtifactEntry(1, shape, False),), 1, False),))), {}),
                ('report artifact', with_actions(base, report_artifact=shape), {}),
                ('scenario', base, {'scenario': shape}),
                ('story', base, {'story': f'A story with {shape} inside.'}),
            )
            for label, changed, changes in cases:
                with self.subTest(text=label, shape=shape[:12]):
                    refused = self.assert_refused(Refusal.SECRET_SHAPE, changed, **changes)
                    self.assertNotIn(shape, str(refused))
        token = SHAPES[2]
        current = state.current
        marked = replace(current, producer=ProducerIdentity(f'owner/{token}', current.producer.repository_id,
                                                            current.producer.owner_id))
        cases = (
            ('workflow path', with_actions(base, workflows=Listing((Page((WorkflowState(f'{token}/w.yml', 'active'),),
                                                                         1, False),)))),
            ('workflow state', with_actions(base, workflows=Listing((Page((WorkflowState('w.yml', 'gho_'),),
                                                                          1, False),)))),
            ('run status', with_actions(base, runs=Listing((Page((WorkflowRun(op, 'ghp_', None),), 1, False),), True))),
            ('run conclusion',
             with_actions(base, runs=Listing((Page((WorkflowRun(op, 'completed', 'ghs_'),), 1, False),), True))),
            ('repository of a release',
             with_entry(base, 'catalog', 'states', state.artifact, Read.of(replace(state, current=marked)))),
        )
        for label, changed in cases:
            with self.subTest(text=label):
                self.assert_refused(Refusal.SECRET_SHAPE, changed)

    def test_the_report_bytes_are_opaque_and_are_not_scanned(self):
        # A CL-09 report holds the caller ARN by contract: the declared limit of the rule above.
        base = observation('H-1')
        self.assertTrue(credential_shape(base.plan.report.value.decode('ascii')))
        collection = collected(base)
        self.assertEqual(collection.resolve('reports/plan.json'), base.plan.report.value)
        self.assertFalse([text for text in texts(document(collection)) if credential_shape(text)])


class ContractOrderTests(CollectorTestCase):
    """R-1 and SM-02 of KI-33: no reading runs on an invalid contract. ``collect`` does not load
    the contract; inside the ``observe`` of ``read_health`` the order is kept."""

    def observed(self, contract_body, doubles):
        collections = []

        def observe(loaded, environment):
            collections.append(collect(**doubles.arguments()))
            return decode_capture(collections[-1].capture, collections[-1].resolve)

        return read_health(contract_body, doubles.observation.environment, observe), collections

    def test_inside_read_health_an_invalid_contract_calls_no_source(self):
        doubles = Doubles(observation('H-1'))
        with self.assertRaises(ContractRefused):
            self.observed(b'{}', doubles)
        self.assertEqual(doubles.calls, [])
        report, collections = self.observed(contract_bytes(), doubles)
        self.assertEqual(doubles.calls, ORDER)
        self.assertEqual(render(report), render(health(collections[0])))

    def test_collected_first_the_sources_ran_before_the_contract_was_refused(self):
        doubles = Doubles(observation('H-1'))
        collection = collect(**doubles.arguments())
        with self.assertRaises(ContractRefused):
            read_capture(b'{}', collection.capture, collection.resolve)
        self.assertEqual(doubles.calls, ORDER)  # the declared limit: the order is the caller's


if __name__ == '__main__':
    unittest.main()
