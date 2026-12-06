"""CL-09 §9.8, §9.9 and §11.5: the ``verifier`` section, its evidence channel and the barrier.

The decorator is exercised directly (each rule of §9.9, item 5, at the first, an intermediate
and the last call, and the edges of each) and through the command line over the use-case
fakes (the defect scenarios with no write, the controls, the counterproofs of §11.5), and the
missing channel of §9.9, item 7, through the real ``compose``. The backends are doubles: they
prove the contract of the composition, never a real cosign, Trivy or registry.
"""
from dataclasses import replace
import functools
import io
import json
import re
from contextlib import redirect_stderr, redirect_stdout
import unittest
from unittest import mock

from distroless_factory import cli, composition
from distroless_factory.adapters.verifier_report import (
    CallResult, Cause, Channel, DatabaseEvidence, Source, ToolEvidence, VerificationEvidence, VerifierCallLog,
    VerifierEvidenceError,
)
from distroless_factory.cli import main
from distroless_factory.composition import BackendParts, Command, ConfigurationError, compose
from distroless_factory.lifecycle.identity import BuildTag, OperationId
from distroless_factory.lifecycle.model import Gate, GateResult, GateStatus
from distroless_factory.lifecycle.ports import (
    AccessDenied, Indeterminate, PortError, RecordConflict, RecordIntegrityError,
)
from distroless_factory.lifecycle.usecases import execute_promotion, plan_promotion
from tests.unit.composition_fakes import (
    AT_PIN, COSIGN_ABSENT, COSIGN_PIN, DATABASE_READ, NOT_CONCLUDED_CHECKS, TRIVY_PIN, EvidenceVerifier,
    read_evidence, refusing, stand_in, wall_clock,
)
from tests.unit.lifecycle.usecase_fakes import DEV, HOM, OP, PRODUCER, World, context, release
from tests.unit.test_cli_operations import (
    configuration_error, document, plan_args, promote_args, published, reconcile_args, run, with_evidence,
)
from tests.unit.test_composition import V2, FakeAws, Workspace, backends as composition_backends

P, F = GateStatus.PASSED, GateStatus.FAILED
IMAGES = release().images                      # go1-26, go1-26-dev (unit go1-26), python3-14, python3-14-dev (#122)
# The first, an intermediate and the last call (the docstring); 3 was the last call until #122 gave python3-14 a -dev.
POSITIONS = (1, 2, len(IMAGES))
OTHER_TAG = replace(IMAGES[0], build_tag=BuildTag('201026-1300', IMAGES[0].build_tag.release_id))
DIVERGENT = ToolEvidence(Source.RUNNING_TOOL, COSIGN_PIN, '2.4.2')
DATABASE_UNREAD = DatabaseEvidence(Source.NOT_DETERMINED, None, None, None, None)
ONLY_VERSION_READ = replace(DATABASE_READ, updated_at=None)                    # §11.5, line 7: RUNNING_TOOL
ONLY_UPDATED_AT_READ = replace(DATABASE_UNREAD, updated_at=DATABASE_READ.updated_at)   # and NOT_DETERMINED
VERSION_AND_DIGEST_READ = replace(ONLY_VERSION_READ, digest='sha256:' + 'd' * 64)    # and updated_at still null
WINDOW = 'dev-2026102401'
CALL_KEYS = {'environment', 'evidence', 'gates', 'image', 'op_id', 'result', 'sequence'}


def gate(which, image, status=P):
    return GateResult(which, image.artifact, image.digest, status, f'{which} {image.artifact}: refused.'
                      if status is F else '')


def both(image, trust=P, scan=P):
    return gate(Gate.TRUST, image, trust), gate(Gate.SCAN, image, scan)


def arranged(*, channel=True, deliver=True, world=None, **kwargs):
    """(log, world, backend): a decorator over an EvidenceVerifier on a published world, plan delivered."""
    world = world or published()
    backend = EvidenceVerifier(world.ports.verifier, **kwargs)
    log = VerifierCallLog(backend, environment=DEV, op_id=OP, evidence=backend.channel if channel else None)
    if deliver:
        log.deliver_plan(plan_promotion(world.ports, DEV, OP))
    return log, world, backend


def at(k, change):
    """A ``read`` script: ``change(recorded)`` while call ``k`` is the last one, else the channel as is."""
    return lambda recorded, count: change(recorded) if count == k else recorded


class Counting:
    """A channel that counts its reads."""

    def __init__(self, backend):
        self.backend, self.reads = backend, 0

    def __call__(self):
        self.reads += 1
        return self.backend.channel()


# --- the decorator ---------------------------------------------------------------------------------

class AcceptanceTests(unittest.TestCase):
    """§9.9, items 1 and 8: an accepted call hands back the very tuple, or re-raises the very exception."""

    def test_the_very_tuple_in_the_order_returned_with_or_without_a_channel(self):
        for channel in (True, False):
            for order in ((0, 1), (1, 0)):
                with self.subTest(channel=channel, order=order):
                    returned = []

                    def reorder(found, image, order=order):
                        returned.append(tuple(found[i] for i in order))
                        return returned[-1]
                    log, _, _ = arranged(channel=channel, gates={1: reorder})
                    got = log.verify(DEV, PRODUCER, IMAGES[0])
                    self.assertIs(got, returned[0])
                    self.assertEqual([item['gate'] for item in log.report()['calls'][0]['gates']],
                                     [returned[0][0].gate.value, returned[0][1].gate.value])

    def test_the_very_exception_and_the_result_of_each_class(self):
        rows = ((Indeterminate('no'), CallResult.INDETERMINATE), (AccessDenied('no'), CallResult.ACCESS_DENIED),
                (RecordConflict('no'), CallResult.STOPPED), (RecordIntegrityError('no'), CallResult.STOPPED),
                (ValueError('no'), CallResult.DEFECT), (TypeError('no'), CallResult.DEFECT))
        for error, result in rows:
            with self.subTest(error=type(error).__name__):
                world = published()
                world.fail('ArtifactVerifier.verify', error)
                log, _, _ = arranged(world=world)
                with self.assertRaises(type(error)) as caught:
                    log.verify(DEV, PRODUCER, IMAGES[0])
                self.assertIs(caught.exception, error)
                call = log.report()['calls'][0]
                self.assertEqual((call['result'], call['gates'], log.channel), (result.value, [], Channel.PROVIDED))
                self.assertEqual(call['evidence']['cause'], 'TOOL_ABSENT' if result is CallResult.INDETERMINATE
                                 else None)

    def test_each_result_of_section_9_8_through_the_command_line(self):
        def failing(error):
            world = published()
            world.fail('ArtifactVerifier.verify', error)
            return world
        scan_failed = published()
        scan_failed.gate_failures[('go1-26', Gate.SCAN)] = 'SCAN go1-26: critical finding.'
        rows = ((published(), 'PASSED', 0), (scan_failed, 'FAILED', 1),
                (failing(Indeterminate('no')), 'INDETERMINATE', 3), (failing(AccessDenied('no')), 'ACCESS_DENIED', 3),
                (failing(RecordConflict('no')), 'STOPPED', 3), (failing(RecordIntegrityError('no')), 'STOPPED', 3),
                (failing(ValueError('no')), 'DEFECT', 3))
        for world, result, code in rows:
            with self.subTest(result=result):
                found_code, stdout, _ = run(promote_args(), with_evidence(world))
                found = document(stdout)
                self.assertEqual((found_code, found['verifier']['calls'][0]['result'], found['verifier']['channel']),
                                 (code, result, 'PROVIDED'))

    def test_an_interruption_crosses_unchanged_without_reading_the_channel(self):
        for interruption in (KeyboardInterrupt(), SystemExit(9)):
            with self.subTest(interruption=type(interruption).__name__):
                world = published()
                world.fail('ArtifactVerifier.verify', interruption)
                backend = EvidenceVerifier(world.ports.verifier)
                channel = Counting(backend)
                log = VerifierCallLog(backend, environment=DEV, op_id=OP, evidence=channel)
                log.deliver_plan(plan_promotion(world.ports, DEV, OP))
                with self.assertRaises(type(interruption)) as caught:
                    log.verify(DEV, PRODUCER, IMAGES[0])
                self.assertIs(caught.exception, interruption)
                self.assertEqual((channel.reads, log.report()['calls'], log.channel), (0, [], Channel.PROVIDED))

    def test_the_channel_is_read_once_per_call_and_never_by_the_report(self):
        world = published()
        backend = EvidenceVerifier(world.ports.verifier)
        channel = Counting(backend)
        log = VerifierCallLog(backend, environment=DEV, op_id=OP, evidence=channel)
        log.deliver_plan(plan_promotion(world.ports, DEV, OP))
        for image in IMAGES:
            log.verify(DEV, PRODUCER, image)
        log.report()
        log.report()
        self.assertEqual(channel.reads, 4)

    def test_the_report_renders_the_copies_the_barrier_accepted(self):
        fresh = {1: lambda item: replace(item, cosign=ToolEvidence(Source.RUNNING_TOOL, COSIGN_PIN, COSIGN_PIN))}
        log, _, backend = arranged(evidence=fresh)
        log.verify(DEV, PRODUCER, IMAGES[0])
        before = log.report()
        object.__setattr__(backend.recorded[0].cosign, 'executed', '9.9.9')   # the channel's own object, mutated
        self.assertEqual(log.report(), before)
        with self.assertRaises(VerifierEvidenceError) as caught:   # and C-1 sees the change
            log.verify(DEV, PRODUCER, IMAGES[1])
        self.assertEqual(caught.exception.rule, 'C-1')

    def test_the_same_image_in_two_calls_and_an_image_never_called(self):
        log, _, _ = arranged(channel=False)
        log.verify(DEV, PRODUCER, IMAGES[2])
        log.verify(DEV, PRODUCER, IMAGES[2])
        calls = log.report()['calls']
        self.assertEqual([(call['sequence'], call['image']['artifact']) for call in calls],
                         [(1, 'python3-14'), (2, 'python3-14')])
        self.assertNotIn('go1-26', {call['image']['artifact'] for call in calls})

    def test_the_error_is_neither_a_port_error_nor_a_value_error(self):
        self.assertFalse(issubclass(VerifierEvidenceError, (PortError, ValueError)))
        self.assertTrue(issubclass(VerifierEvidenceError, Exception))
        self.assertEqual(str(VerifierEvidenceError('C-6')), 'C-6')

    def test_the_constructor_refuses_what_is_not_a_backend_or_a_channel(self):
        backend = EvidenceVerifier(World().ports.verifier)
        for kwargs in ({'backend': object()}, {'environment': 'DEV'}, {'op_id': str(OP)}, {'evidence': 'channel'}):
            arguments = {'backend': backend, 'environment': DEV, 'op_id': OP, 'evidence': None, **kwargs}
            with self.subTest(**{key: repr(value) for key, value in kwargs.items()}), self.assertRaises(TypeError):
                VerifierCallLog(arguments.pop('backend'), **arguments)


class BarrierByRuleTests(unittest.TestCase):
    """§9.9, item 5: one refusal per rule, at the first, an intermediate and the last call."""

    def refused_at(self, k, rule, log, world, *, environment=lambda n: DEV, image=lambda n: IMAGES[n - 1]):
        for n in range(1, k):
            log.verify(environment(n), PRODUCER, image(n))
        with self.assertRaises(VerifierEvidenceError) as caught:
            log.verify(environment(k), PRODUCER, image(k))
        self.assertEqual((caught.exception.rule, str(caught.exception)), (rule, rule))
        report = log.report()
        self.assertEqual(report['channel'], 'REFUSED')
        self.assertEqual([call['result'] for call in report['calls']], ['PASSED'] * (k - 1) + ['DEFECT'])
        self.assertEqual(report['calls'][-1]['gates'], [])
        self.assertTrue(all(call['evidence'] is None for call in report['calls']))
        self.assertEqual(world.writes(), [])
        return caught.exception

    def test_every_rule_at_every_position(self):
        for k in POSITIONS:
            other = IMAGES[k % len(IMAGES)]
            rows = {
                'C-1': dict(read=at(k, lambda recorded: recorded[:-1])),
                'C-2': dict(environment=lambda n, k=k: HOM if n == k else DEV),
                'C-3': dict(image=lambda n, k=k: OTHER_TAG if n == k else IMAGES[n - 1]),
                'C-7': dict(gates={k: lambda found, image: found[:1]}),
                'C-4': dict(gates={k: lambda found, image, other=other: both(other)}),
                'C-5': dict(evidence={k: lambda item, other=other: replace(item, image=other)}),
                'C-6': dict(evidence={k: lambda item: replace(item, cosign=COSIGN_ABSENT)}),
            }
            for rule, script in rows.items():
                with self.subTest(rule=rule, position=k):
                    calls = {key: script.pop(key) for key in ('environment', 'image') if key in script}
                    log, world, _ = arranged(**script)
                    self.refused_at(k, rule, log, world, **calls)

    def test_a_refusal_chains_the_backend_exception(self):
        world = published()
        error = Indeterminate('no')
        world.fail('ArtifactVerifier.verify', error)
        log, _, _ = arranged(world=world, evidence={1: lambda item: replace(item, cause=None)})
        with self.assertRaises(VerifierEvidenceError) as caught:
            log.verify(DEV, PRODUCER, IMAGES[0])
        self.assertEqual(caught.exception.rule, 'C-6')
        self.assertIs(caught.exception.__cause__, error)


class BarrierEdgeTests(unittest.TestCase):
    """The edges of each rule (lesson 3)."""

    def rule_of(self, log, *images, environment=DEV):
        try:
            for image in images:
                log.verify(environment, PRODUCER, image)
        except VerifierEvidenceError as error:
            return error.rule
        return None

    def test_c1_the_channel_read(self):
        def raising():
            raise RuntimeError('the channel broke')
        backend = EvidenceVerifier(published().ports.verifier)
        log = VerifierCallLog(backend, environment=DEV, op_id=OP, evidence=raising)
        log.deliver_plan(plan_promotion(published().ports, DEV, OP))
        with self.assertRaises(VerifierEvidenceError) as caught:
            log.verify(DEV, PRODUCER, IMAGES[0])
        self.assertEqual(caught.exception.rule, 'C-1')
        self.assertIsInstance(caught.exception.__cause__, RuntimeError)
        rows = {'one more item': at(1, lambda recorded: recorded + recorded),
                'a list': at(1, list),
                'no item': at(1, lambda recorded: ())}
        for name, read in rows.items():
            with self.subTest(case=name):
                self.assertEqual(self.rule_of(arranged(read=read)[0], IMAGES[0]), 'C-1')
        earlier = at(2, lambda recorded: ('evidence',) + recorded[1:])
        self.assertEqual(self.rule_of(arranged(read=earlier)[0], *IMAGES[:2]), 'C-1')
        altered = at(3, lambda recorded: (replace(recorded[0], cause=None, cosign=DIVERGENT),) + recorded[1:])
        self.assertEqual(self.rule_of(arranged(read=altered)[0], *IMAGES), 'C-1')
        same_values = at(3, lambda recorded: (replace(recorded[0]),) + recorded[1:])   # equal, not the same object
        self.assertIsNone(self.rule_of(arranged(read=same_values)[0], *IMAGES))

    def test_c2_and_c3_the_plan(self):
        log, _, _ = arranged(deliver=False)
        self.assertEqual(self.rule_of(log, IMAGES[0]), 'C-3')
        world = published()
        log, _, _ = arranged(world=world, deliver=False)
        log.deliver_plan(plan_promotion(world.ports, DEV, OperationId.parse('op-promote-r201-a1')))
        self.assertEqual(self.rule_of(log, IMAGES[0]), 'C-2')
        other_release = release(run=101).images[0]
        self.assertEqual(self.rule_of(arranged()[0], other_release), 'C-3')
        self.assertEqual(self.rule_of(arranged()[0], 'go1-26'), 'C-3')

    def test_c7_every_coverage_that_is_not_exact(self):
        rows = {'empty': lambda found, image: (), 'only SCAN': lambda found, image: found[1:],
                'TRUST twice': lambda found, image: (found[0], found[0]),
                'three elements': lambda found, image: found + found[:1],
                'two images in one call': lambda found, image: found + both(IMAGES[1]),
                'an element that is not a GateResult': lambda found, image: (found[0], 'SCAN'),
                'a list': lambda found, image: list(found)}
        for name, rewrite in rows.items():
            for channel in (True, False):
                with self.subTest(case=name, channel=channel):
                    self.assertEqual(self.rule_of(arranged(channel=channel, gates={1: rewrite})[0], IMAGES[0]), 'C-7')

    def test_c4_one_result_of_another_digest(self):
        for channel in (True, False):
            with self.subTest(channel=channel):
                rewrite = {1: lambda found, image: (found[0], gate(Gate.SCAN, IMAGES[1]))}
                self.assertEqual(self.rule_of(arranged(channel=channel, gates=rewrite)[0], IMAGES[0]), 'C-4')

    def test_c5_the_closed_form_and_the_valid_values(self):
        db = DATABASE_READ
        rows = {
            'not evidence': lambda item: 'evidence',
            'a cause as text': lambda item: replace(item, cause='TOOL_ABSENT'),
            'a source as text': lambda item: replace(item, cosign=replace(item.cosign, source='RUNNING_TOOL')),
            'a version with a space': lambda item: replace(item, trivy=ToolEvidence(Source.RUNNING_TOOL,
                                                                                    '0.58 0', '0.58 0')),
            'a version of 65 characters': lambda item: replace(item, cosign=ToolEvidence(
                Source.RUNNING_TOOL, 'v' * 65, 'v' * 65)),
            'nine fraction digits': lambda item: replace(item, vulnerability_db=replace(
                db, updated_at='2026-11-07T12:52:01.765289267Z')),
            'an offset instead of Z': lambda item: replace(item, vulnerability_db=replace(
                db, updated_at='2026-10-19T08:00:00.000000+00:00')),
            'a day not in the calendar': lambda item: replace(item, vulnerability_db=replace(
                db, downloaded_at='2026-02-30T00:00:00.000000Z')),
            'a database digest that is not sha256': lambda item: replace(item, vulnerability_db=replace(
                db, digest='/var/cache/trivy/db')),
            'a tool record of another type': lambda item: replace(item, trivy=db),
            'an environment as text': lambda item: replace(item, environment='DEV'),
            'the image of another build tag': lambda item: replace(item, image=OTHER_TAG),
            'another environment': lambda item: replace(item, environment=HOM),
        }
        for name, rewrite in rows.items():
            with self.subTest(case=name):
                self.assertEqual(self.rule_of(arranged(evidence={1: rewrite})[0], IMAGES[0]), 'C-5')
        leap = {1: lambda item: replace(item, vulnerability_db=replace(db, updated_at='2028-02-29T23:59:59.999999Z'))}
        self.assertIsNone(self.rule_of(arranged(evidence=leap)[0], IMAGES[0]))

    def test_c6_each_clause_and_what_it_allows(self):
        def scan_failed(world):
            world.gate_failures[('go1-26', Gate.SCAN)] = 'SCAN go1-26: critical finding.'
            return world

        def indeterminate(world):
            world.fail('ArtifactVerifier.verify', Indeterminate('no'))
            return world
        refused = {
            '(a) TRUST PASSED, cosign not read': (published, dict(cosign=COSIGN_ABSENT)),
            '(a) TRUST PASSED and SCAN FAILED, cosign divergent': (lambda: scan_failed(published()),
                                                                   dict(cosign=DIVERGENT)),
            '(b) SCAN PASSED, trivy not read': (published, dict(trivy=ToolEvidence(Source.NOT_DETERMINED, TRIVY_PIN,
                                                                                     None))),
            '(b) SCAN PASSED, database not read': (published, dict(vulnerability_db=DATABASE_UNREAD)),
            '(c) a cause without Indeterminate': (published, dict(cause=Cause.INFRASTRUCTURE)),
            '(c) Indeterminate without a cause': (lambda: indeterminate(published()), dict(cause=None)),
            '(d) NOT_DETERMINED with a version read': (lambda: scan_failed(published()), dict(
                trivy=ToolEvidence(Source.NOT_DETERMINED, TRIVY_PIN, TRIVY_PIN))),
            '(d) RUNNING_TOOL without a version': (lambda: scan_failed(published()), dict(
                trivy=ToolEvidence(Source.RUNNING_TOOL, TRIVY_PIN, None))),
            '(d) RUNNING_TOOL without a pin': (lambda: indeterminate(published()), dict(
                trivy=ToolEvidence(Source.RUNNING_TOOL, None, TRIVY_PIN))),
            '(d) RUNNING_TOOL without a pin, even with TOOL_VERSION_DIFFERS': (lambda: indeterminate(published()), dict(
                cause=Cause.TOOL_VERSION_DIFFERS, cosign=AT_PIN[0], trivy=ToolEvidence(Source.RUNNING_TOOL, None,
                                                                                         TRIVY_PIN))),
            '(d) divergent in Indeterminate with another cause': (lambda: indeterminate(published()), dict(
                trivy=ToolEvidence(Source.RUNNING_TOOL, TRIVY_PIN, '0.59.0'))),
            '(e) database NOT_DETERMINED with a version': (lambda: indeterminate(published()), dict(
                cause=Cause.DB_UNIDENTIFIED, vulnerability_db=replace(DATABASE_UNREAD, version='2'))),
            '(e) database RUNNING_TOOL without a version': (lambda: indeterminate(published()), dict(
                cause=Cause.DB_UNIDENTIFIED, vulnerability_db=replace(DATABASE_READ, version=None))),
        }
        for name, (build, fields) in refused.items():
            with self.subTest(refused=name):
                log, _, _ = arranged(world=build(), evidence={1: lambda item, fields=fields: replace(item, **fields)})
                self.assertEqual(self.rule_of(log, IMAGES[0]), 'C-6')
        accepted = {
            'TRUST and SCAN FAILED with nothing read': (
                lambda: _both_failed(published()),
                dict(cosign=COSIGN_ABSENT, trivy=ToolEvidence(Source.NOT_DETERMINED, TRIVY_PIN, None),
                     vulnerability_db=DATABASE_UNREAD)),
            'divergent with TOOL_VERSION_DIFFERS': (lambda: indeterminate(published()), dict(
                cause=Cause.TOOL_VERSION_DIFFERS, cosign=AT_PIN[0],
                trivy=ToolEvidence(Source.RUNNING_TOOL, TRIVY_PIN, '0.59.0'))),
            'a pin unknown to the backend while not read': (lambda: indeterminate(published()), dict(
                cosign=ToolEvidence(Source.NOT_DETERMINED, None, None))),
            'database NOT_DETERMINED keeps the metadata read': (lambda: indeterminate(published()), dict(
                cause=Cause.DB_UNIDENTIFIED, vulnerability_db=DatabaseEvidence(
                    Source.NOT_DETERMINED, None, None, '2026-10-19T11:00:00.000000Z', None))),
        }
        for name, (build, fields) in accepted.items():
            with self.subTest(accepted=name):
                world = build()
                log, _, _ = arranged(world=world, evidence={1: lambda item, fields=fields: replace(item, **fields)})
                try:
                    log.verify(DEV, PRODUCER, IMAGES[0])
                except (Indeterminate, VerifierEvidenceError) as error:
                    self.assertIsInstance(error, Indeterminate)
                self.assertNotEqual(log.channel, Channel.REFUSED)


def _both_failed(world):
    for which in Gate:
        world.gate_failures[('go1-26', which)] = f'go1-26 is absent from the DEV registry ({which}).'
    return world


# --- through the command line ------------------------------------------------------------------------

def refusal_scenarios():
    """The 25 defect scenarios: (name, position, rule, world, EvidenceVerifier script, coverage)."""
    rows = []
    for k in POSITIONS:
        image, other = IMAGES[k - 1], IMAGES[k % len(IMAGES)]
        rows += [
            ('evidence absent', k, 'C-1', published(), dict(read=at(k, lambda recorded: recorded[:-1])), False),
            ('evidence of another image', k, 'C-5', published(),
             dict(evidence={k: lambda item, other=other: replace(item, image=other)}), False),
            ('incoherent evidence', k, 'C-6', published(),
             dict(evidence={k: lambda item: replace(item, cosign=COSIGN_ABSENT)}), False),
            ('only TRUST', k, 'C-7', published(), dict(gates={k: lambda found, image: found[:1]}), True),
            ('empty tuple', k, 'C-7', published(), dict(gates={k: lambda found, image: ()}), True),
            ('TRUST twice', k, 'C-7', published(), dict(gates={k: lambda found, image: found + found[:1]}), True),
        ]
        mixed = published()
        mixed.gate_failures[(image.artifact, Gate.SCAN)] = f'SCAN {image.artifact}: critical finding.'
        rows.append(('mixed with cosign not read', k, 'C-6', mixed,
                     dict(evidence={k: lambda item: replace(item, cosign=COSIGN_ABSENT)}), False))
        if k > 1:
            rows.append(('an entry already checked, altered', k, 'C-1', published(),
                         dict(read=at(k, lambda recorded: (replace(recorded[0], cosign=DIVERGENT),) + recorded[1:])),
                         False))
    rows.append(('coverage redistributed between calls', 1, 'C-7', published(),
                 dict(gates={1: lambda found, image: found[:1],
                             2: lambda found, image: (gate(Gate.SCAN, IMAGES[0]),) + found}), True))
    rows.append(('gates swapped between calls', 1, 'C-4', published(),
                 dict(gates={1: lambda found, image: both(IMAGES[1]), 2: lambda found, image: both(IMAGES[0])}),
                 True))
    return rows


class RefusalThroughTheCommandLineTests(unittest.TestCase):
    """§9.9, item 6: exit 70, REFUSED, execution null, the refused call DEFECT, and no write."""

    def assert_refused(self, code, stdout, err, world, k, rule):
        found = document(stdout)
        self.assertEqual((code, found['outcome'], found['error']),
                         (70, 'DEFECT', {'kind': 'DEFECT', 'type': 'VerifierEvidenceError', 'detail': rule}))
        self.assertIsNone(found['execution'])
        verifier = found['verifier']
        self.assertEqual((verifier['channel'], len(verifier['calls'])), ('REFUSED', k))
        self.assertEqual((verifier['calls'][-1]['result'], verifier['calls'][-1]['gates']), ('DEFECT', []))
        self.assertTrue(all(call['evidence'] is None for call in verifier['calls']))
        self.assertTrue(all(call['result'] in ('PASSED', 'FAILED') for call in verifier['calls'][:-1]))
        self.assertEqual(found['plan']['status'], 'EXECUTABLE')
        self.assertEqual(world.writes(), [])
        self.assertIn('Traceback (most recent call last)', err)
        self.assertIn('VerifierEvidenceError', err)

    def test_the_25_defect_scenarios_with_a_channel(self):
        rows = refusal_scenarios()
        self.assertEqual(len(rows), 25)
        for name, k, rule, world, script, _ in rows:
            with self.subTest(scenario=name, position=k):
                self.assert_refused(*run(promote_args(), with_evidence(world, **script)), world, k, rule)

    def test_the_coverage_scenarios_again_without_a_channel(self):
        rows = [row for row in refusal_scenarios() if row[5]]
        self.assertEqual(len(rows), 11)
        for name, k, rule, world, script, _ in rows:
            with self.subTest(scenario=name, position=k):
                backend = EvidenceVerifier(world.ports.verifier, **script)
                self.assert_refused(*run(promote_args(), stand_in(replace(world.ports, verifier=backend))),
                                    world, k, rule)


class ControlTests(unittest.TestCase):
    """The 9 controls: what the barrier must accept, at the first, an intermediate and the last call."""

    def direct(self, world, script):
        """The calls of plan and execute run directly on the same backend, without the decorator."""
        ports = replace(world.ports, verifier=EvidenceVerifier(world.ports.verifier, **script))
        plan = plan_promotion(ports, DEV, OP)
        execute_promotion(ports, plan, context())
        return world.calls

    def arranged(self, case, k):
        world, script = published(), {}
        artifact = IMAGES[k - 1].artifact
        if case == 'reversed order':
            script = dict(gates={k: lambda found, image: (found[1], found[0])})
        elif case == 'valid mix':
            world.gate_failures[(artifact, Gate.SCAN)] = f'SCAN {artifact}: critical finding.'
        else:
            world.fail('ArtifactVerifier.verify', Indeterminate(f'cosign is not available for {artifact}'),
                       when=lambda environment, producer, image: image.artifact == artifact)
        return world, script

    def test_the_9_controls(self):
        for case, code in (('reversed order', 0), ('valid mix', 1), ('Indeterminate with the pin kept', 3)):
            for k in POSITIONS:
                with self.subTest(case=case, position=k):
                    world, script = self.arranged(case, k)
                    found_code, stdout, _ = run(promote_args(), with_evidence(world, **script))
                    found = document(stdout)
                    verifier = found['verifier']
                    self.assertEqual((found_code, verifier['channel'], found['error']), (code, 'PROVIDED', None))
                    if case == 'Indeterminate with the pin kept':
                        self.assertEqual((found['execution']['cause'], world.writes()), ('PORT_ERROR', []))
                        last = verifier['calls'][-1]
                        self.assertEqual((len(verifier['calls']), last['result'], last['evidence']['cause'],
                                          last['evidence']['cosign']),
                                         (k, 'INDETERMINATE', 'TOOL_ABSENT',
                                          {'executed': None, 'pinned': COSIGN_PIN, 'source': 'NOT_DETERMINED'}))
                        continue
                    reference, _ = self.arranged(case, k)
                    self.assertEqual(world.calls, self.direct(reference, script))
                    self.assertEqual(len(verifier['calls']), 4)
                    if case == 'reversed order':
                        self.assertEqual([item['gate'] for item in verifier['calls'][k - 1]['gates']], ['SCAN', 'TRUST'])
                    else:
                        refused_unit = 'go1-26' if k < 3 else 'python3-14'
                        outcomes = {unit['unit']: unit['outcome'] for unit in found['execution']['units']}
                        self.assertEqual(outcomes[refused_unit], 'REFUSED')
                        self.assertEqual(verifier['calls'][k - 1]['result'], 'FAILED')


class CounterproofTests(unittest.TestCase):
    """CL-09 §11.5, the seven counterproofs, with a channel unless said otherwise."""

    def promote(self, world, **script):
        code, stdout, _ = run(promote_args(), with_evidence(world, **script))
        return code, document(stdout)

    def test_1_tool_absent_with_its_pin_known(self):
        world = published()
        world.fail('ArtifactVerifier.verify', Indeterminate('cosign is not available'))
        code, found = self.promote(world)
        call = found['verifier']['calls'][0]
        self.assertEqual((code, found['execution']['cause'], found['verifier']['channel']), (3, 'PORT_ERROR', 'PROVIDED'))
        self.assertEqual((call['result'], call['evidence']['cause'], call['evidence']['cosign']),
                         ('INDETERMINATE', 'TOOL_ABSENT',
                          {'executed': None, 'pinned': COSIGN_PIN, 'source': 'NOT_DETERMINED'}))
        self.assertEqual((len(found['verifier']['calls']), world.writes()), (1, []))

    def test_2_partial_coverage_never_passes_nor_fails(self):
        rewrites = {'only TRUST': lambda found, image: found[:1], 'only SCAN': lambda found, image: found[1:],
                    'empty': lambda found, image: (), 'TRUST twice': lambda found, image: (found[0], found[0]),
                    'SCAN twice': lambda found, image: (found[1], found[1]),
                    'three elements': lambda found, image: found + found[1:]}
        for channel in (True, False):
            for name, rewrite in rewrites.items():
                with self.subTest(case=name, channel=channel):
                    world = published()
                    backend = EvidenceVerifier(world.ports.verifier, gates={1: rewrite})
                    compose_ = stand_in(replace(world.ports, verifier=backend),
                                        verifier_evidence=backend.channel if channel else None)
                    code, stdout, _ = run(promote_args(), compose_)
                    found = document(stdout)
                    self.assertEqual((code, found['verifier']['channel'], found['verifier']['calls'][0]['result']),
                                     (70, 'REFUSED', 'DEFECT'))
        world = published()   # the results of two images in one call, then an empty tuple in the next
        code, found = self.promote(world, gates={1: lambda found, image: found + both(IMAGES[1]),
                                                 2: lambda found, image: ()})
        self.assertEqual((code, found['error']['detail'], len(found['verifier']['calls'])), (70, 'C-7', 1))

    def test_3_the_mixed_vector(self):
        rows = ((AT_PIN[0], 1, 'FAILED'), (COSIGN_ABSENT, 70, 'DEFECT'), (DIVERGENT, 70, 'DEFECT'))
        for cosign, code, result in rows:
            with self.subTest(cosign=cosign):
                world = published()
                world.gate_failures[('python3-14', Gate.SCAN)] = 'SCAN python3-14: critical finding.'
                found_code, found = self.promote(world, evidence={3: lambda item, cosign=cosign: replace(item,
                                                                                                         cosign=cosign)})
                self.assertEqual((found_code, found['verifier']['calls'][2]['result']), (code, result))

    def test_4_a_database_entirely_not_determined(self):
        scan_failed = published()
        scan_failed.gate_failures[('go1-26', Gate.SCAN)] = 'SCAN go1-26: critical finding.'
        indeterminate = published()
        indeterminate.fail('ArtifactVerifier.verify', Indeterminate('the database has no version'))
        rows = ((scan_failed, dict(vulnerability_db=DATABASE_UNREAD), 1, 'PROVIDED'),
                (indeterminate, dict(cause=Cause.DB_UNIDENTIFIED, cosign=AT_PIN[0], vulnerability_db=DATABASE_UNREAD),
                 3, 'PROVIDED'),
                (published(), dict(vulnerability_db=DATABASE_UNREAD), 70, 'REFUSED'),
                (scan_failed, dict(vulnerability_db=replace(DATABASE_UNREAD, version='2')), 70, 'REFUSED'))
        for index, (world, fields, code, channel) in enumerate(rows):
            with self.subTest(row=index):
                world = _copy_world(world)
                found_code, found = self.promote(world, evidence={1: lambda item, fields=fields: replace(item,
                                                                                                         **fields)})
                self.assertEqual((found_code, found['verifier']['channel']), (code, channel))
                if channel == 'PROVIDED':
                    self.assertEqual(found['verifier']['calls'][0]['evidence']['vulnerability_db'],
                                     {'digest': None, 'downloaded_at': None, 'source': 'NOT_DETERMINED',
                                      'updated_at': None, 'version': None})

    def test_5_the_confirmed_absence_of_the_image(self):
        unread = dict(cosign=COSIGN_ABSENT, trivy=ToolEvidence(Source.NOT_DETERMINED, TRIVY_PIN, None),
                      vulnerability_db=DATABASE_UNREAD)
        world = _both_failed(published())
        code, found = self.promote(world, evidence={1: lambda item: replace(item, **unread)})
        call = found['verifier']['calls'][0]
        self.assertEqual((code, call['result'], [item['status'] for item in call['gates']]), (1, 'FAILED', ['FAILED'] * 2))
        self.assertEqual(found['execution']['units'][0]['outcome'], 'REFUSED')
        divergent = dict(cosign=DIVERGENT, trivy=ToolEvidence(Source.RUNNING_TOOL, TRIVY_PIN, '0.59.0'))
        code, found = self.promote(_both_failed(published()), evidence={1: lambda item: replace(item, **divergent)})
        self.assertEqual((code, found['error']['detail']), (70, 'C-6'))
        world = published()
        world.fail('ArtifactVerifier.verify', Indeterminate('cosign 2.4.2 is not the pinned 2.4.1'))
        code, found = self.promote(world, evidence={1: lambda item: replace(
            item, cause=Cause.TOOL_VERSION_DIFFERS, **divergent)})
        self.assertEqual((code, found['verifier']['channel'], found['verifier']['calls'][0]['result']),
                         (3, 'PROVIDED', 'INDETERMINATE'))

    def test_6_the_order_of_the_gates(self):
        for order in ((0, 1), (1, 0)):
            with self.subTest(order=order):
                handed = []

                def rewrite(found, image, order=order):
                    handed.append(tuple(found[i] for i in order))
                    return handed[-1]
                world = published()
                backend = EvidenceVerifier(world.ports.verifier, gates={1: rewrite})
                log = VerifierCallLog(backend, environment=DEV, op_id=OP, evidence=backend.channel)
                received = []

                class Spy:
                    def verify(self, environment, producer, image):
                        received.append(log.verify(environment, producer, image))
                        return received[-1]
                ports = replace(world.ports, verifier=Spy())
                plan = plan_promotion(ports, DEV, OP)
                log.deliver_plan(plan)
                report = execute_promotion(ports, plan, context())
                self.assertIs(received[0], handed[0])
                self.assertEqual([unit.outcome.value for unit in report.units], ['PROMOTED', 'PROMOTED'])
                self.assertEqual([item['gate'] for item in log.report()['calls'][0]['gates']],
                                 [handed[0][0].gate.value, handed[0][1].gate.value])

    def test_7_a_database_with_only_one_of_the_two_read(self):
        """§11.5, line 7: a database with only one of ``version`` and ``updated_at`` read.

        The line, and the ``updated_at`` that C-6 (b) asks with SCAN PASSED (D-5 of CL-14), come from
        the amendment of #75, CL-09 at ab5c2b2a, not yet integrated in develop at this test's base.
        The line, literally: case "base com só um dos dois lidos: RUNNING_TOOL com version preenchida
        e updated_at null; NOT_DETERMINED com updated_at preenchido e version null"; expected "com SCAN
        PASSED: as duas recusadas; com SCAN FAILED, ou em INDETERMINATE com DB_UNIDENTIFIED: as duas
        aceitas, com o valor lido preservado e o outro null"; decided by §9.8 (vulnerability_db) and
        C-6 (b), (c) and (e). Refused is the barrier's (§11.5): rule C-6, exit 70, REFUSED, execution
        null and no write. Each case at the first, an intermediate and the last call, with the edges.
        """
        def refused(code, found, world, k, rule):
            verifier = found['verifier']
            self.assertEqual((code, found['outcome'], found['error']),
                             (70, 'DEFECT', {'kind': 'DEFECT', 'type': 'VerifierEvidenceError', 'detail': rule}))
            self.assertIsNone(found['execution'])
            self.assertEqual((verifier['channel'], len(verifier['calls'])), ('REFUSED', k))
            self.assertEqual((verifier['calls'][-1]['result'], verifier['calls'][-1]['gates']), ('DEFECT', []))
            self.assertTrue(all(call['result'] in ('PASSED', 'FAILED') for call in verifier['calls'][:-1]))
            self.assertEqual(world.writes(), [])

        def accepted(code, found, k, expected_code, result, database):
            verifier = found['verifier']
            self.assertEqual((code, verifier['channel'], found['error']), (expected_code, 'PROVIDED', None))
            evidence = verifier['calls'][k - 1]['evidence']
            self.assertEqual((verifier['calls'][k - 1]['result'], evidence['vulnerability_db']), (result, database))
            return evidence

        version_only = {'digest': None, 'downloaded_at': DATABASE_READ.downloaded_at, 'source': 'RUNNING_TOOL',
                        'updated_at': None, 'version': DATABASE_READ.version}
        updated_at_only = {'digest': None, 'downloaded_at': None, 'source': 'NOT_DETERMINED',
                           'updated_at': DATABASE_READ.updated_at, 'version': None}
        cases = (('version only', ONLY_VERSION_READ, version_only),
                 ('updated_at only', ONLY_UPDATED_AT_READ, updated_at_only))
        both_read = dict(version_only, updated_at=DATABASE_READ.updated_at)

        def at_call(k, **fields):
            return {k: lambda item: replace(item, **fields)}

        def failed(k, which=Gate.SCAN):
            world, artifact = published(), IMAGES[k - 1].artifact
            world.gate_failures[(artifact, which)] = f'{which} {artifact}: critical finding.'
            return world

        def indeterminate(k):
            world, artifact = published(), IMAGES[k - 1].artifact
            world.fail('ArtifactVerifier.verify', Indeterminate(f'the database of {artifact} is not identified'),
                       when=lambda environment, producer, image: image.artifact == artifact)
            return world
        for k in (1, 2, 3):
            for name, database, rendered in cases:
                with self.subTest(case=name, scan='PASSED', position=k):
                    world = published()
                    refused(*self.promote(world, evidence=at_call(k, vulnerability_db=database)), world, k, 'C-6')
                with self.subTest(case=name, scan='FAILED', position=k):
                    code, found = self.promote(failed(k), evidence=at_call(k, vulnerability_db=database))
                    accepted(code, found, k, 1, 'FAILED', rendered)
                with self.subTest(case=name, scan='INDETERMINATE with DB_UNIDENTIFIED', position=k):
                    code, found = self.promote(indeterminate(k), evidence=at_call(
                        k, cause=Cause.DB_UNIDENTIFIED, cosign=AT_PIN[0], vulnerability_db=database))
                    read = accepted(code, found, k, 3, 'INDETERMINATE', rendered)
                    self.assertEqual((read['cause'], len(found['verifier']['calls'])), ('DB_UNIDENTIFIED', k))
            # the edges (lesson 3)
            with self.subTest(edge='both read, SCAN PASSED: the control that already passes', position=k):
                accepted(*self.promote(published()), k, 0, 'PASSED', both_read)
            with self.subTest(edge='RUNNING_TOOL with neither read, SCAN PASSED', position=k):
                world, neither = published(), replace(DATABASE_READ, version=None, updated_at=None)
                refused(*self.promote(world, evidence=at_call(k, vulnerability_db=neither)), world, k, 'C-6')
            # a digest read does not stand in for the updated_at: refused with SCAN PASSED; the SCAN FAILED
            # control is accepted with every read value, the digest included (P3-1 of the review of #109)
            with self.subTest(edge='RUNNING_TOOL with version and digest read, updated_at null', scan='PASSED',
                              position=k):
                world = published()
                refused(*self.promote(world, evidence=at_call(k, vulnerability_db=VERSION_AND_DIGEST_READ)), world,
                        k, 'C-6')
            with self.subTest(edge='RUNNING_TOOL with version and digest read, updated_at null', scan='FAILED',
                              position=k):
                code, found = self.promote(failed(k), evidence=at_call(k, vulnerability_db=VERSION_AND_DIGEST_READ))
                accepted(code, found, k, 1, 'FAILED', dict(version_only, digest=VERSION_AND_DIGEST_READ.digest))
            with self.subTest(edge='TRUST FAILED and SCAN PASSED, version only', position=k):
                world = failed(k, Gate.TRUST)
                refused(*self.promote(world, evidence=at_call(k, vulnerability_db=ONLY_VERSION_READ)), world, k,
                        'C-6')
            with self.subTest(edge='TRUST FAILED and SCAN PASSED, both read', position=k):
                accepted(*self.promote(failed(k, Gate.TRUST)), k, 1, 'FAILED', both_read)
            for form in ('', '2026-10-19T08:00:00Z', '2026-02-30T08:00:00.000000Z',
                         '2026-10-19T08:00:00.000000+00:00'):
                for scan, build in (('PASSED', lambda k: published()), ('FAILED', failed)):
                    with self.subTest(edge='updated_at not in the form of §9.4', form=form, scan=scan, position=k):
                        world, malformed = build(k), replace(ONLY_VERSION_READ, updated_at=form)
                        refused(*self.promote(world, evidence=at_call(k, vulnerability_db=malformed)), world, k,
                                'C-5')


def _copy_world(world):
    """A new published world with the same gate failures and faults (each scenario needs its own)."""
    fresh = published()
    fresh.gate_failures = dict(world.gate_failures)
    fresh.faults = [replace(fault) for fault in world.faults]
    return fresh


# --- the section in the report -----------------------------------------------------------------------

class SectionTests(unittest.TestCase):
    """§9.2 and §9.8: where ``verifier`` is null, its closed form, and nothing private in it."""

    def test_null_outside_promote_and_before_the_composition(self):
        rows = ((plan_args(), stand_in(published().ports)), (reconcile_args(), stand_in(published().ports)),
                (promote_args(), refusing(configuration_error('schema_version = 2\n'))),
                (plan_args(), with_evidence(published())))
        for argv, compose_ in rows:
            with self.subTest(argv=argv[0], compose=compose_.__qualname__):
                found = document(run(argv, compose_)[1])
                self.assertIsNone(found['verifier'])
                self.assertEqual(found['schema_version'], 2)

    def test_an_object_in_promote_even_without_a_call(self):
        nothing = published()
        nothing.current(release())
        rows = ((stand_in(published().ports, checks=NOT_CONCLUDED_CHECKS), 'NOT_PROVIDED'),
                (with_evidence(nothing), 'PROVIDED'), (stand_in(World().ports), 'NOT_PROVIDED'))
        for compose_, channel in rows:
            with self.subTest(channel=channel):
                found = document(run(promote_args(), compose_)[1])
                self.assertEqual(found['verifier'], {'calls': [], 'channel': channel})

    def test_not_provided_has_no_evidence_and_only_the_call_and_gate_checks(self):
        world = published()
        backend = EvidenceVerifier(world.ports.verifier, evidence={1: lambda item: 'not evidence'})
        found = document(run(promote_args(), stand_in(replace(world.ports, verifier=backend)))[1])
        self.assertEqual((found['exit_code'], found['verifier']['channel']), (0, 'NOT_PROVIDED'))
        self.assertTrue(all(call['evidence'] is None for call in found['verifier']['calls']))

    def test_the_closed_form_and_no_private_value(self):
        world = published()
        world.gate_failures[('python3-14', Gate.SCAN)] = 'SCAN python3-14: critical finding.'
        found = document(run(promote_args(), with_evidence(world))[1])
        verifier = found['verifier']
        self.assertEqual(set(verifier), {'calls', 'channel'})
        allowed = re.compile(r'(sha256:[0-9a-f]{64}|[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}\.[0-9]{6}Z|'
                             r'[A-Za-z0-9._+-]{1,64}|SCAN python3-14: critical finding\.)')
        for call in verifier['calls']:
            self.assertEqual(set(call), CALL_KEYS)
            self.assertEqual(set(call['image']), {'artifact', 'build_tag', 'digest'})
            self.assertEqual(set(call['evidence']), {'cause', 'cosign', 'scan', 'trivy', 'vulnerability_db'})
            self.assertIsNone(call['evidence']['scan'])      # this stand-in gives no counts (X-16)
            self.assertEqual(set(call['evidence']['cosign']), {'executed', 'pinned', 'source'})
            self.assertEqual(set(call['evidence']['vulnerability_db']),
                             {'digest', 'downloaded_at', 'source', 'updated_at', 'version'})
            for item in call['gates']:
                self.assertEqual(set(item), {'detail', 'gate', 'status'})
                self.assertEqual(item['detail'] is None, item['status'] == 'PASSED')
            for value in _leaves(call):
                if isinstance(value, str):
                    self.assertIsNotNone(allowed.fullmatch(value), value)
                    self.assertNotIn('://', value)
                    self.assertFalse(value.startswith('/'))

    def test_the_report_and_the_writer_schemas_are_separate(self):
        self.assertEqual((cli.REPORT_SCHEMA_VERSION, cli.WRITER_SCHEMA_VERSION), (2, 1))
        report = cli._writer_report('approve', DEV, None, None, None, wall_clock()(), wall_clock()(), 0, '', None)
        self.assertEqual((report['record'], report['schema_version']), ('release-record-report', 1))


def _leaves(value):
    if isinstance(value, dict):
        for item in value.values():
            yield from _leaves(item)
    elif isinstance(value, list):
        for item in value:
            yield from _leaves(item)
    else:
        yield value


# --- §9.9, item 7: the missing channel, through the real compose ----------------------------------------

class MissingChannelTests(unittest.TestCase):
    """D2: the default table's verifier without a channel cannot promote; an injected one may."""

    def argv(self, command, workspace):
        base = ['--config', str(workspace.config), '--env', 'DEV']
        return {'plan': ['plan', *base, '--op-id', str(OP)],
                'promote': ['promote', *base, '--op-id', str(OP), '--window', WINDOW],
                'inspect': ['reconcile', *base, '--op-id', 'op-promote-r201-a1']}[command]

    def run_default(self, command, verifier_parts, *, inject=False):
        """main over the real compose: releases and registry injected; the verifier from the default
        table (``_default_verifier`` replaced by the test) or, with ``inject``, through ``backends=``."""
        workspace = Workspace(self)
        world = World()
        world.publish(release(producer=V2))
        aws = FakeAws()
        table = {name: built for name, built in composition_backends(world).items() if name != 'verifier'}
        built = verifier_parts(world)
        if inject:
            table['verifier'] = lambda session, configuration: built
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(composition, '_default_verifier', lambda *args: built), \
                redirect_stdout(out), redirect_stderr(err):
            code = main(self.argv(command, workspace), compose=functools.partial(compose, aws=aws, backends=table),
                        wall_clock=wall_clock())
        return code, json.loads(out.getvalue()), err.getvalue(), world, aws

    def test_promote_on_the_default_verifier_without_a_channel_is_refused_at_step_8(self):
        code, found, err, world, aws = self.run_default('promote', lambda world: BackendParts(world.ports.verifier))
        self.assertEqual((code, found['outcome'], found['error']['kind'], found['error']['type']),
                         (2, 'INVALID_INVOCATION', 'CONFIGURATION', 'ConfigurationError'), err)
        self.assertIn('CL-09 §9.9, item 7', found['error']['detail'])
        self.assertIn('verifier backend (CL-14)', found['error']['detail'])
        self.assertEqual((found['verifier'], found['plan'], found['gates'], found['preflight']), (None,) * 4)
        self.assertIsNotNone(found['configuration'])
        self.assertEqual((world.names(), aws.bucket.calls, aws.model.bucket.list_object_versions('v2/').versions),
                         ([], [], ()))
        self.assertNotIn('Traceback', err)

    def test_the_same_verifier_injected_is_not_provided(self):
        code, found, err, world, _ = self.run_default('promote', lambda world: BackendParts(world.ports.verifier),
                                                      inject=True)
        self.assertEqual((code, found['verifier']['channel'], len(found['verifier']['calls'])), (0, 'NOT_PROVIDED', 4),
                         err)

    def test_the_default_verifier_with_a_channel_promotes(self):
        def parts(world):
            backend = EvidenceVerifier(world.ports.verifier)
            return BackendParts(backend, verification_evidence=backend.channel)
        code, found, err, world, _ = self.run_default('promote', parts)
        self.assertEqual((code, found['verifier']['channel']), (0, 'PROVIDED'), err)
        self.assertEqual([call['evidence']['cosign']['source'] for call in found['verifier']['calls']],
                         ['RUNNING_TOOL'] * 4)

    def test_plan_and_reconcile_never_need_the_channel(self):
        for command in ('plan', 'inspect'):
            with self.subTest(command=command):
                code, found, err, _, _ = self.run_default(command, lambda world: BackendParts(world.ports.verifier))
                self.assertEqual((code, found['error'], found['verifier']), (0, None, None), err)

    def test_compose_itself(self):
        workspace = Workspace(self)
        world = World()
        table = {name: built for name, built in composition_backends(world).items() if name != 'verifier'}
        with mock.patch.object(composition, '_default_verifier', lambda *args: BackendParts(world.ports.verifier)):
            with self.assertRaises(ConfigurationError) as caught:
                compose(composition.Invocation(Command.PROMOTE, str(workspace.config), DEV, OP, window=WINDOW),
                        aws=FakeAws(), backends=table)
            self.assertIsNotNone(caught.exception.config_sha256)
            self.assertIsNotNone(caught.exception.configuration)
            planned = compose(composition.Invocation(Command.PLAN, str(workspace.config), DEV, OP), aws=FakeAws(),
                              backends=table)
        self.assertIs(planned.ports.verifier, planned.verifier_log)
        self.assertIsInstance(planned.verifier_log, VerifierCallLog)
        self.assertEqual((planned.verifier_log.channel, planned.verifier_evidence), (Channel.NOT_PROVIDED, None))

    def test_a_channel_that_is_not_callable_is_a_defect_at_the_assembly(self):
        workspace = Workspace(self)
        world = World()
        table = dict(composition_backends(world))
        table['verifier'] = lambda session, configuration: BackendParts(world.ports.verifier,
                                                                         verification_evidence=('evidence',))
        with self.assertRaises(TypeError):
            compose(composition.Invocation(Command.PLAN, str(workspace.config), DEV, OP), aws=FakeAws(),
                    backends=table)

    def test_each_invocation_has_its_own_log(self):
        compose_ = stand_in(published().ports)
        run(promote_args(), compose_)
        run(promote_args(), compose_)
        self.assertEqual(len(compose_.logs), 2)
        self.assertIsNot(compose_.logs[0], compose_.logs[1])


if __name__ == '__main__':
    unittest.main()
