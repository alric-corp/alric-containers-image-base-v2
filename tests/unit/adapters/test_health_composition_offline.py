"""Offline composition of the health components (KI-34, #155): one chain, with the real API of each.

    doubles of the external sources
      -> health_collection.collect                       (#151, accepted at 13166df7)
      -> health_capture.read_capture                     (HC-1, #147): loads the contract, decodes, classifies
      -> health_classification.render, confirm_written   (KI-34 slice 1)
      -> health_delivery.process, process_many           (OS-3a, #150)
      -> the simulated provider and client of the OS-3a tests (``Fake``)

Only the external sources and the destination are doubles. The glue between the components lives in
this file and is not an API: the read-only sources over a reviewed observation, one OS-3a occurrence
per event of a health report (with that report's contract and instants), the evidence of a later
reading, and the ACK label and the cut listings of the simulated destination. Every scenario is a
reviewed fixture, imported with its decoder and never edited. The one input built here is the
reading of F-3 made on later days: the same readings, with the instants of the reading and of its two
reports moved, and nothing else (``LaterReadingTests``).

What this does not prove: that a byte came from a real service, that a collection was complete, that
``coherent`` holds, that no other writer exists, or who a real GitHub user is. ``coherent`` and
``complete`` are assertions of the caller, here of the test, and the owner's numeric id is synthetic.
"""
import ast
from dataclasses import replace
from datetime import datetime, timedelta
import importlib
import inspect
import json
import re
import unittest
from unittest.mock import patch

from distroless_factory.adapters.health_capture import CaptureRefused, decode_capture, read_capture
from distroless_factory.adapters.health_classification import (
    Listing, Page, Read, ReadClass, Result, Written, classify, confirm_written, listing_read, render,
)
from distroless_factory.adapters.health_collection import ActionsSources, CatalogSources, CliSources, collect
from distroless_factory.adapters.health_contract import Deadline, Outcome, Severity, event_id
from distroless_factory.adapters.health_delivery import (
    ACK_LABEL, BASE_LABEL, Ack, Actor, Delivery, Lifecycle, Occurrence, ReportEvidence, Resolution, Verdict,
    incident_key, process, process_many,
)
from distroless_factory.lifecycle.model import Environment
from tests.unit.adapters.test_health_delivery import Fake, kinds, listed, records
from tests.unit.adapters.test_health_fixtures import (
    SCENARIO_NAMES, contract, contract_bytes, observation_of, scenario,
)

CONTRACT = contract()
OWNER_LOGIN = CONTRACT.signal('SC-01').owner
REPOSITORY = CONTRACT.signal('SC-01').destination.repository
OWNER_ID = 101  # synthetic: the real numeric id is resolved only by the GitHub adapter (OS-3b)
AUTHORIZED = Actor(OWNER_LOGIN, OWNER_ID)
# KI-33 §7.1, as test_health_scenarios pins it.
HEALTHY = {'H-1', 'H-2', 'H-3', 'F-1.sem-relatorio', 'I-3.com-status', 'H-4.em-quarentena', 'H-4', 'H-5',
           'I-4.confirmacao', 'I-5.confirmacao'}
INSTANT = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z')
FORBIDDEN_MODULES = {'socket', 'http', 'urllib', 'ssl', 'os', 'subprocess', 'time', 'pathlib'}


# -- glue between the components: each function is one point the mutants of this file change ---------------

def sources(observation):
    """The read-only sources of the collector over one reviewed observation: each returns what it read."""
    catalog, actions = observation.catalog, observation.actions
    return {
        'cli': CliSources(lambda: observation.plan, lambda: observation.inspect, lambda: dict(observation.writes)),
        'catalog': None if catalog is None else CatalogSources(
            catalog.units,
            lambda: dict(catalog.states),
            lambda: dict(catalog.stable),
            lambda: dict(catalog.histories),
            lambda: catalog.approval,
            lambda: catalog.policy),
        'actions': ActionsSources(
            lambda: actions.runs,
            lambda: dict(actions.run_status),
            lambda: dict(actions.artifacts),
            lambda: actions.workflows,
            actions.report_artifact),
    }


def collected(observation, **changes):
    """The collector over the doubles of one observation: its instants, its assertion and its configuration."""
    moments = iter((observation.started_at, observation.finished_at))
    arguments = {'environment': observation.environment, 'config_sha256': observation.config_sha256,
                 'coherent': observation.coherent, 'moment': lambda: next(moments),
                 'scenario': 'composition', 'story': 'Offline composition of the health components.'}
    arguments.update(sources(observation))
    arguments.update(changes)
    return collect(**arguments)


def health(collection, contract_body=None):
    """HC-1 over one collection: the contract is loaded first, then the capture is decoded and classified."""
    return read_capture(contract_bytes() if contract_body is None else contract_body, collection.capture,
                        collection.resolve)


def written(report, read_back=None):
    """The health report written and read back: its own bytes, unless the read-back says otherwise."""
    return confirm_written(report, Read.of(render(report)) if read_back is None else read_back)


def evidence(report, complete=True, read_back=None):
    """A later reading as the OS-3a provider hands it: the report, its confirmation, and the caller's
    assertion that the collection was complete. Nothing here proves that assertion."""
    return ReportEvidence(report, written(report, read_back), complete)


def occurrences(report):
    """One OS-3a occurrence per alert of a health report, with that report's contract and instants."""
    return tuple(Occurrence(event, report.contract_sha256, report.started_at, report.finished_at)
                 for event in report.events)


def destination():
    """The simulated GitHub of the OS-3a tests, bound to the destination and the owner of the contract."""
    fake = Fake()
    fake.repository, fake.owner = REPOSITORY, AUTHORIZED
    return fake


def delivered(report, fake=None):
    """Every alert of one report processed by the OS-3a against the simulated destination, in order."""
    fake = destination() if fake is None else fake
    fake.now = max(fake.now, report.finished_at + timedelta(seconds=1))
    return fake, process_many(occurrences(report), fake, fake)


def acknowledged(fake, number, actor):
    """The ACK label applied on the simulated Issue: its timeline records ``actor`` as who applied it."""
    fake.label(number, ACK_LABEL, actor)


def cut(fake, number, field):
    """The Issue served with one of its listings cut short: a next page that is never followed."""
    items = tuple(fake.comments[number] if field == 'history_read' else fake.events[number])
    setattr(fake, field, Listing((Page(items, len(items) + 1, True),)))


def moved(value, delta):
    """Every instant of a report document moved by ``delta``; every other value kept."""
    if isinstance(value, dict):
        return {key: moved(item, delta) for key, item in value.items()}
    if isinstance(value, list):
        return [moved(item, delta) for item in value]
    if isinstance(value, str) and INSTANT.fullmatch(value):
        return (datetime.fromisoformat(value) + delta).strftime('%Y-%m-%dT%H:%M:%S.%fZ')
    return value


def encoded(document):
    """A report document in the bytes of the reviewed fixtures (CL-09 §9.1)."""
    return (json.dumps(document, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False) + '\n').encode('ascii')


def later(observation, days):
    """The same readings of a reviewed observation made ``days`` later: the reading and its two reports move
    by the same amount; the records it read keep their own instants; nothing else changes. Only for a reading
    with no write report and no run status, whose instants would be the reading's too."""
    if observation.writes or observation.actions.run_status:
        raise ValueError('only a reading without write reports or run statuses')
    delta = timedelta(days=days)

    def report(read):
        return Read.of(encoded(moved(json.loads(read.value), delta)))

    return replace(observation, started_at=observation.started_at + delta, finished_at=observation.finished_at + delta,
                   plan=replace(observation.plan, report=report(observation.plan.report)),
                   inspect=report(observation.inspect))


# -- small readers of what happened -------------------------------------------------------------------------

def resolving(value, failure):
    """What C-1 of KI-33 §4.4 looks at in a later reading, against the failure it would resolve."""
    report = value.report
    return {'environment': report.environment, 'contract': report.contract_sha256 == failure.contract_sha256,
            'later': report.started_at > failure.finished_at, 'complete': value.complete,
            'coherent': report.coherent, 'catalog': report.catalog_read, 'result': report.result,
            'written': value.confirmation.written, 'confirmed': value.confirmation.result}


def reading(name):
    return observation_of(scenario(name))


def operations(fake):
    return [call[0] for call in fake.calls]


def issue_of(fake, event):
    """The number of the Issue whose marker carries the incident of ``event``; exactly one."""
    found = [number for number, issue in fake.data.items() if incident_key(event) in issue.body]
    if len(found) != 1:
        raise AssertionError(f'{len(found)} Issues for one incident')
    return found[0]


def event_of(report, signal):
    return next(event for event in report.events if event.signal == signal)


def occurrence_of(report, signal):
    return next(item for item in occurrences(report) if item.event.signal == signal)


def with_state(observation, artifact, read):
    catalog = observation.catalog
    return replace(observation, catalog=replace(catalog, states={**catalog.states, artifact: read}))


def with_runs(observation, runs):
    return replace(observation, actions=replace(observation.actions, runs=runs))


class Environ(dict):
    """An empty process environment that records every key looked up."""

    def __init__(self):
        super().__init__()
        self.reads = []

    def __getitem__(self, key):
        self.reads.append(key)
        return super().__getitem__(key)

    def get(self, key, default=None):
        self.reads.append(key)
        return super().get(key, default)

    def __contains__(self, key):
        self.reads.append(key)
        return super().__contains__(key)


class OfflineTestCase(unittest.TestCase):
    """Every test runs with the network blocked and an empty environment that counts its reads. A component
    that swallows exceptions (as the OS-3a does around its provider) cannot hide a call: tearDown checks the
    counts, not only the exceptions."""

    def setUp(self):
        blocked = AssertionError('no external call in an offline composition')
        self.environ = Environ()
        self.guards = {name: self.enterContext(patch(f'socket.{name}', side_effect=blocked))
                       for name in ('socket', 'getaddrinfo', 'create_connection')}
        self.guards['getenv'] = self.enterContext(patch('os.getenv', side_effect=self.environ.get))
        self.enterContext(patch('os.environ', self.environ))

    def tearDown(self):
        self.assertEqual({name: guard.call_count for name, guard in self.guards.items()},
                         dict.fromkeys(self.guards, 0))
        self.assertEqual(self.environ.reads, [])


class FailedMixin:
    """F-3 delivered on 2026-10-19: one Issue for SL-02 and one for SC-01, whose number is returned."""

    def failed(self):
        report = health(collected(reading('F-3')))
        fake, decisions = delivered(report)
        self.assertEqual([decision.delivery for decision in decisions], [Delivery.CONFIRMED] * 2)
        return report, fake, issue_of(fake, event_of(report, 'SC-01'))


# -- 9: the whole chain, and A: a healthy reading ------------------------------------------------------------

class ChainTests(OfflineTestCase):
    def test_each_of_the_22_scenarios_goes_through_the_whole_chain(self):
        self.assertEqual(len(SCENARIO_NAMES), 22)
        healthy = set()
        for name in SCENARIO_NAMES:
            with self.subTest(scenario=name):
                observation = reading(name)
                collection = collected(observation)
                self.assertEqual(decode_capture(collection.capture, collection.resolve), observation)
                report = health(collection)
                self.assertEqual(render(report), render(classify(CONTRACT, observation)))
                confirmation = written(report)
                self.assertEqual((confirmation.written, confirmation.result), (Written.CONFIRMED, report.result))
                fake, decisions = delivered(report)
                keys = {incident_key(event) for event in report.events}
                self.assertEqual([decision.delivery for decision in decisions],
                                 [Delivery.CONFIRMED] * len(report.events))
                self.assertEqual([decision.event for decision in decisions], list(report.events))
                self.assertEqual(len(fake.data), len(keys))
                self.assertEqual(operations(fake), ['create_issue', 'comment'] * len(keys))
                for event in report.events:
                    self.assertEqual([item['event_id'] for item in records(fake, issue_of(fake, event))],
                                     [event.event_id])
                if report.result is Result.HEALTHY:
                    healthy.add(name)
        self.assertEqual(healthy, HEALTHY)

    def test_a_healthy_reading_raises_no_alert_and_calls_no_destination_operation(self):
        for name in ('H-1', 'H-3', 'H-4.em-quarentena'):
            with self.subTest(scenario=name):
                report = health(collected(reading(name)))
                self.assertIs(report.result, Result.HEALTHY)
                self.assertEqual(report.events, ())
                fake, decisions = delivered(report)
                self.assertEqual((decisions, fake.calls, fake.data), ((), [], {}))
        # Visible and known findings are not alerts: H-3 shows SL-01, H-4.em-quarentena a known quarantine.
        self.assertIn('SL-01', {item.signal for item in health(collected(reading('H-3'))).findings})
        self.assertTrue(health(collected(reading('H-4.em-quarentena'))).known)

    def test_the_same_reading_with_one_state_unavailable_raises_one_alert_and_one_issue(self):
        report = health(collected(with_state(reading('H-1'), 'go1-26', Read.unavailable())))
        self.assertIs(report.result, Result.INCONCLUSIVE)
        self.assertEqual([(event.signal, event.subject) for event in report.events], [('SH-04', 'state:go1-26')])
        fake, decisions = delivered(report)
        self.assertEqual((decisions[0].delivery, len(fake.data), operations(fake)),
                         (Delivery.CONFIRMED, 1, ['create_issue', 'comment']))


# -- 2: a degraded reading is delivered, and only a matching read-back confirms it -----------------------------

class DegradedTests(OfflineTestCase):
    def test_a_degraded_reading_is_delivered_and_confirmed_by_the_read_back(self):
        report = health(collected(reading('I-1')))
        self.assertIs(report.result, Result.INCONCLUSIVE)
        fake, decisions = delivered(report)
        self.assertEqual(len(report.events), 3)
        for event, decision in zip(report.events, decisions):
            with self.subTest(subject=event.subject):
                number = issue_of(fake, event)
                self.assertEqual((decision.delivery, decision.issue_number, decision.reason),
                                 (Delivery.CONFIRMED, number, 'readback-confirmed'))
                self.assertIn(event.event_id, fake.data[number].body)
                self.assertEqual(fake.data[number].labels, (BASE_LABEL,))
                self.assertEqual(kinds(fake, number), ['OCORRENCIA'])
                self.assertEqual(decision.event.outcome, Outcome.INCONCLUSIVE)

    def test_a_delivery_whose_read_back_diverges_is_never_confirmed(self):
        report = health(collected(reading('I-1')))
        for mode, change in (('body', lambda shot: replace(shot, issue=replace(shot.issue, body='divergent'))),
                             ('label', lambda shot: replace(shot, issue=replace(shot.issue, labels=()))),
                             ('not read', None)):
            fake = destination()
            if change is None:
                fake.snapshot_read = Read.indeterminate()
            else:
                fake.snapshot_change = change
            with self.subTest(read_back=mode):
                _, decisions = delivered(report, fake)
                for decision in decisions:
                    self.assertNotEqual(decision.delivery, Delivery.CONFIRMED)
                    self.assertEqual((decision.ack.state, decision.resolution), (Ack.NOT_PROVEN, Resolution.NOT_PROVEN))


# -- 3: a cut listing crosses the collector as it came, is never healthy and never resolves -----------------

class TruncatedListingTests(FailedMixin, OfflineTestCase):
    def cuts(self, observation):
        runs = observation.actions.runs
        items = tuple(item for page in runs.pages for item in page.items)
        return {'next link not followed': Listing((Page(items, len(items) + 1, True),), runs.filtered),
                'total above the items': Listing((Page(items, len(items) + 1, False),), runs.filtered)}

    def test_a_cut_listing_crosses_the_collector_as_it_came_and_is_never_healthy(self):
        base = reading('H-1')
        self.assertIs(health(collected(base)).result, Result.HEALTHY)
        for label, runs in self.cuts(base).items():
            with self.subTest(cut=label):
                collection = collected(with_runs(base, runs))
                carried = json.loads(collection.capture)['actions']['runs']
                self.assertEqual([(len(page['items']), page['total_count'], page['next_link'])
                                  for page in carried['pages']],
                                 [(len(page.items), page.total_count, page.next_link) for page in runs.pages])
                decoded = decode_capture(collection.capture, collection.resolve).actions.runs
                self.assertEqual(decoded, runs)
                self.assertIs(listing_read(decoded).status, ReadClass.INDETERMINATE)
                report = health(collection)
                self.assertIs(report.result, Result.INCONCLUSIVE)
                self.assertEqual([(event.signal, event.subject) for event in report.events],
                                 [('SH-04', 'actions:runs')])

    def test_a_cut_reading_never_resolves_an_open_incident(self):
        later_base = reading('H-2')
        for label, runs in self.cuts(later_base).items():
            report, fake, number = self.failed()
            cut_report = health(collected(with_runs(later_base, runs)))
            self.assertIs(cut_report.result, Result.INCONCLUSIVE)
            fake.report_read = listed((evidence(cut_report),))
            before = len(fake.calls)
            with self.subTest(cut=label):
                decision = process(occurrence_of(report, 'SC-01'), fake, fake)
                self.assertEqual((decision.resolution, decision.lifecycle), (Resolution.NOT_PROVEN, Lifecycle.OPEN))
                self.assertEqual((fake.calls[before:], fake.data[number].state), ([], 'open'))
        # Control: the same later reading, complete, resolves.
        report, fake, number = self.failed()
        fake.report_read = listed((evidence(health(collected(later_base))),))
        decision = process(occurrence_of(report, 'SC-01'), fake, fake)
        self.assertEqual((decision.resolution, fake.data[number].state), (Resolution.PROVEN, 'closed'))


# -- 4: coherent enters as given and leaves as given; without it there is no automatic resolution -----------

class IncoherentTests(FailedMixin, OfflineTestCase):
    def test_coherent_enters_as_given_and_leaves_as_given(self):
        for name in SCENARIO_NAMES:
            observation = reading(name)
            with self.subTest(scenario=name):
                collection = collected(observation)
                self.assertIs(json.loads(collection.capture)['coherent'], observation.coherent)
                report = health(collection)
                self.assertIs(report.coherent_claimed, observation.coherent)
                if not observation.coherent:
                    self.assertFalse(report.coherent)
        # I-4: a legitimate promotion between two readings, read outside the serialization: never a failure.
        report = health(collected(reading('I-4')))
        self.assertEqual({(event.signal, event.outcome) for event in report.events},
                         {('SC-01', Outcome.INCONCLUSIVE), ('SH-05', Outcome.INCONCLUSIVE)})
        self.assertEqual({event.deadline for event in report.events}, {Deadline.COHERENT_CONFIRMATION})

    def test_a_healthy_reading_without_coherence_never_resolves(self):
        report, fake, number = self.failed()
        incoherent = health(collected(reading('H-2'), coherent=False))
        self.assertEqual((incoherent.result, incoherent.coherent), (Result.HEALTHY, False))
        fake.report_read = listed((evidence(incoherent),))
        before = len(fake.calls)
        decision = process(occurrence_of(report, 'SC-01'), fake, fake)
        self.assertEqual((decision.resolution, fake.calls[before:], fake.data[number].state),
                         (Resolution.NOT_PROVEN, [], 'open'))
        self.assertNotIn('RESOLVIDO', kinds(fake, number))


# -- 5, 6 and E: ACK ------------------------------------------------------------------------------------------

class AckTests(FailedMixin, OfflineTestCase):
    def test_the_authorized_actor_acknowledges_once(self):
        report, fake, number = self.failed()
        source = occurrence_of(report, 'SC-01')
        acknowledged(fake, number, AUTHORIZED)
        decision = process(source, fake, fake)
        self.assertEqual((decision.ack.state, decision.ack.reason), (Ack.ACKED, 'authorized-labeled'))
        self.assertEqual(kinds(fake, number), ['OCORRENCIA', 'ACK_PROVADO'])
        self.assertEqual(records(fake, number)[-1]['evidence']['owner_id'], OWNER_ID)
        before = list(fake.calls)
        self.assertIs(process(source, fake, fake).ack.state, Ack.ACKED)
        self.assertEqual(fake.calls, before)

    def test_an_actor_who_is_not_the_authorized_id_never_acknowledges(self):
        actors = {'same login, another id': Actor(OWNER_LOGIN, 999), 'another login and id': Actor('someone-else', 999),
                  'no actor': None, 'a bot with the id': Actor(OWNER_LOGIN, OWNER_ID, 'Bot'),
                  'through an app': Actor(OWNER_LOGIN, OWNER_ID, performed_via_github_app={'id': 1})}
        for label, actor in actors.items():
            report, fake, number = self.failed()
            acknowledged(fake, number, actor)
            before = list(fake.calls)
            with self.subTest(actor=label):
                decision = process(occurrence_of(report, 'SC-01'), fake, fake)
                self.assertEqual((decision.ack.state, decision.ack.reason), (Ack.NOT_PROVEN, 'actor-not-authorized'))
                self.assertEqual(fake.calls, before)
                self.assertIn(ACK_LABEL, fake.data[number].labels)  # A-7: the module neither adds nor removes it

    def test_a_revoked_ack_and_a_label_without_its_event_are_not_acked(self):
        report, fake, number = self.failed()
        source = occurrence_of(report, 'SC-01')
        acknowledged(fake, number, AUTHORIZED)
        self.assertIs(process(source, fake, fake).ack.state, Ack.ACKED)
        fake.unlabel(number)
        self.assertEqual(process(source, fake, fake).ack.state, Ack.NOT_ACKED)
        report, fake, number = self.failed()
        fake.data[number] = replace(fake.data[number], labels=(BASE_LABEL, ACK_LABEL))
        decision = process(occurrence_of(report, 'SC-01'), fake, fake)
        self.assertEqual((decision.ack.state, decision.ack.reason), (Ack.NOT_PROVEN, 'label-readback-diverges'))


# -- the input built here: F-3 read on later days -----------------------------------------------------------

class LaterReadingTests(OfflineTestCase):
    def leaves(self, value, path=()):
        if isinstance(value, dict):
            for key, item in value.items():
                yield from self.leaves(item, (*path, key))
        elif isinstance(value, list):
            for index, item in enumerate(value):
                yield from self.leaves(item, (*path, index))
        else:
            yield path, value

    def test_a_later_reading_moves_only_the_instants_of_the_reading_and_of_its_reports(self):
        base = reading('F-3')
        for days in (1, 5, 11):
            shifted = later(base, days)
            delta = timedelta(days=days)
            with self.subTest(days=days):
                self.assertEqual((shifted.started_at, shifted.finished_at),
                                 (base.started_at + delta, base.finished_at + delta))
                self.assertEqual((shifted.catalog, shifted.actions, shifted.writes, shifted.coherent,
                                  shifted.config_sha256, shifted.plan.step, shifted.plan.op_id, shifted.plan.exit_code),
                                 (base.catalog, base.actions, base.writes, base.coherent,
                                  base.config_sha256, base.plan.step, base.plan.op_id, base.plan.exit_code))
                for name, old, new, instants in (('plan', base.plan.report, shifted.plan.report, 3),
                                                 ('inspect', base.inspect, shifted.inspect, 2)):
                    self.assertEqual(encoded(json.loads(old.value)), old.value)  # the format of the fixture
                    before, after = dict(self.leaves(json.loads(old.value))), dict(self.leaves(json.loads(new.value)))
                    self.assertEqual(before.keys(), after.keys())
                    changed = [path for path in before if before[path] != after[path]]
                    self.assertEqual(len(changed), instants, name)
                    for path in changed:
                        self.assertEqual(datetime.fromisoformat(after[path]) - datetime.fromisoformat(before[path]),
                                         delta)

    def test_the_later_reading_classifies_as_the_reviewed_one_on_its_own_day(self):
        base = health(collected(reading('F-3')))
        for days in (1, 11):
            report = health(collected(later(reading('F-3'), days)))
            with self.subTest(days=days):
                self.assertIs(report.result, base.result)
                self.assertEqual([(event.signal, event.subject, event.outcome, event.severity, event.deadline)
                                  for event in report.events],
                                 [(event.signal, event.subject, event.outcome, event.severity, event.deadline)
                                  for event in base.events])
                self.assertEqual({event.date for event in report.events},
                                 {(base.started_at + timedelta(days=days)).date()})

    def test_only_a_reading_without_write_reports_or_run_statuses_is_moved(self):
        for name in ('F-2', 'I-3.com-status'):
            with self.subTest(scenario=name), self.assertRaises(ValueError):
                later(reading(name), 1)


# -- 7 and B: the same failure on two UTC days --------------------------------------------------------------

class TwoDaysTests(FailedMixin, OfflineTestCase):
    def test_the_same_failure_on_two_utc_days_is_two_occurrences_of_one_incident_in_one_issue(self):
        first, fake, _ = self.failed()
        second = health(collected(later(reading('F-3'), 1)))
        _, decisions = delivered(second, fake)
        self.assertEqual([decision.delivery for decision in decisions], [Delivery.CONFIRMED] * 2)
        self.assertEqual(len(fake.data), 2)
        self.assertEqual(operations(fake), ['create_issue', 'comment'] * 2 + ['comment'] * 2)
        for day_one, day_two in zip(first.events, second.events):
            with self.subTest(signal=day_one.signal):
                self.assertEqual((day_one.signal, day_one.subject), (day_two.signal, day_two.subject))
                self.assertEqual(day_two.date - day_one.date, timedelta(days=1))
                self.assertNotEqual(day_one.event_id, day_two.event_id)
                self.assertEqual(day_two.event_id, event_id(day_two.signal, day_two.subject, day_two.date,
                                                            day_two.environment))
                self.assertEqual(incident_key(day_one), incident_key(day_two))
                number = issue_of(fake, day_one)
                self.assertEqual(kinds(fake, number), ['OCORRENCIA', 'OCORRENCIA'])
                self.assertEqual([item['event_id'] for item in records(fake, number)],
                                 [day_one.event_id, day_two.event_id])
                self.assertEqual(records(fake, number)[-1]['after']['last']['date'], str(day_two.date))

    def test_another_condition_opens_its_own_issue_and_leaves_the_others_untouched(self):
        first, fake, _ = self.failed()
        history = {number: list(fake.comments[number]) for number in fake.data}
        other = health(collected(reading('F-4')))
        _, decisions = delivered(other, fake)
        self.assertEqual([decision.delivery for decision in decisions], [Delivery.CONFIRMED] * 2)
        self.assertEqual(len(fake.data), 4)
        self.assertFalse({incident_key(event) for event in other.events}
                         & {incident_key(event) for event in first.events})
        for number, comments in history.items():
            self.assertEqual(fake.comments[number], comments)


# -- C: the same occurrence again ------------------------------------------------------------------------------

class RepetitionTests(FailedMixin, OfflineTestCase):
    def test_the_same_reading_collected_and_processed_again_has_no_new_effect(self):
        report, fake, _ = self.failed()
        before, comments = list(fake.calls), {number: list(items) for number, items in fake.comments.items()}
        again, once_more = collected(reading('F-3')), collected(reading('F-3'))
        self.assertEqual((again.capture, again.reports), (once_more.capture, once_more.reports))
        repeated = health(again)
        self.assertEqual(repeated.events, report.events)
        _, decisions = delivered(repeated, fake)
        self.assertEqual([decision.delivery for decision in decisions], [Delivery.CONFIRMED] * 2)
        self.assertEqual((fake.calls, fake.comments), (before, comments))

    def test_duplicates_in_one_batch_are_one_occurrence_each(self):
        report = health(collected(reading('F-3')))
        fake = destination()
        fake.now = report.finished_at + timedelta(seconds=1)
        decisions = process_many(occurrences(report) * 3, fake, fake)
        self.assertEqual(len(decisions), 6)
        self.assertTrue(all(decision.delivery is Delivery.CONFIRMED for decision in decisions))
        self.assertEqual(operations(fake), ['create_issue', 'comment'] * 2)
        for event in report.events:
            self.assertEqual(kinds(fake, issue_of(fake, event)), ['OCORRENCIA'])


# -- 8 and D: incomplete evidence, divergent read-back ---------------------------------------------------------

class IncompleteEvidenceTests(FailedMixin, OfflineTestCase):
    def test_an_incomplete_history_blocks_every_dependent_write(self):
        second = occurrence_of(health(collected(later(reading('F-3'), 1))), 'SC-01')
        for mode in ('cut', 'not concluded'):
            _, fake, number = self.failed()
            if mode == 'cut':
                cut(fake, number, 'history_read')
            else:
                fake.history_read = Read.unavailable()
            before = list(fake.calls)
            with self.subTest(history=mode):
                decision = process(second, fake, fake)
                self.assertEqual((decision.delivery, decision.ack.state, decision.lifecycle),
                                 (Delivery.NOT_PROVEN, Ack.NOT_PROVEN, Lifecycle.NOT_PROVEN))
                self.assertEqual(decision.reason, 'history-incomplete')
                self.assertEqual(fake.calls, before)
        _, fake, number = self.failed()
        self.assertIs(process(second, fake, fake).delivery, Delivery.CONFIRMED)
        self.assertEqual(kinds(fake, number), ['OCORRENCIA', 'OCORRENCIA'])

    def test_an_incomplete_timeline_never_proves_an_ack(self):
        for mode in ('cut', 'not concluded'):
            report, fake, number = self.failed()
            acknowledged(fake, number, AUTHORIZED)
            if mode == 'cut':
                cut(fake, number, 'timeline_read')
            else:
                fake.timeline_read = Read.indeterminate()
            before = list(fake.calls)
            with self.subTest(timeline=mode):
                decision = process(occurrence_of(report, 'SC-01'), fake, fake)
                self.assertEqual((decision.ack.state, decision.reason), (Ack.NOT_PROVEN, 'timeline-incomplete'))
                self.assertEqual(fake.calls, before)
                self.assertNotIn('ACK_PROVADO', kinds(fake, number))

    def test_an_incomplete_search_never_creates_an_issue(self):
        report = health(collected(reading('F-3')))
        for label, value in (('cut', Listing((Page((), 1, True),))), ('not concluded', Read.unavailable())):
            fake = destination()
            fake.search_read = value
            with self.subTest(search=label):
                _, decisions = delivered(report, fake)
                self.assertTrue(all(decision.delivery is Delivery.NOT_PROVEN for decision in decisions))
                self.assertEqual((fake.calls, fake.data), ([], {}))

    def test_an_incomplete_list_of_later_readings_never_resolves(self):
        healthy = evidence(health(collected(reading('H-2'))))
        for label, value in (('cut', Listing((Page((healthy,), 2, True),))), ('not concluded', Read.indeterminate())):
            report, fake, number = self.failed()
            fake.report_read = value
            before = len(fake.calls)
            with self.subTest(readings=label):
                decision = process(occurrence_of(report, 'SC-01'), fake, fake)
                self.assertEqual((decision.resolution, fake.calls[before:], fake.data[number].state),
                                 (Resolution.NOT_PROVEN, [], 'open'))
        report, fake, number = self.failed()
        fake.report_read = listed((healthy,))
        self.assertIs(process(occurrence_of(report, 'SC-01'), fake, fake).resolution, Resolution.PROVEN)

    def test_a_health_report_whose_read_back_diverges_keeps_its_effective_class_and_proves_nothing(self):
        failed = health(collected(reading('F-3')))
        healthy = health(collected(reading('H-2')))
        for label, read_back in (('other bytes', Read.of(b'divergent')), ('not concluded', Read.unavailable()),
                                 ('the bytes of another report', Read.of(render(failed)))):
            with self.subTest(read_back=label):
                confirmation = written(healthy, read_back)
                self.assertEqual((confirmation.written, confirmation.result),
                                 (Written.INDETERMINATE, Result.INCONCLUSIVE))
        confirmation = written(failed, Read.of(b'divergent'))
        self.assertEqual((confirmation.written, confirmation.result), (Written.INDETERMINATE, Result.FAILURE))
        self.assertEqual({event.severity for event in failed.events}, {Severity.CRITICAL})
        # The unconfirmed healthy reading never resolves the open incident.
        _, fake, number = self.failed()
        fake.report_read = listed((evidence(healthy, read_back=Read.of(b'divergent')),))
        before = len(fake.calls)
        decision = process(occurrence_of(failed, 'SC-01'), fake, fake)
        self.assertEqual((decision.resolution, fake.calls[before:], fake.data[number].state),
                         (Resolution.NOT_PROVEN, [], 'open'))

    def test_an_alert_of_a_report_not_confirmed_written_is_still_delivered(self):
        # How the components meet today, pinned for the reviewer: an Occurrence carries no confirmation of the
        # report that raised it, so the OS-3a delivers the alert of a FAILURE whose report was not read back.
        # The effective class is FAILURE either way (confirm_written keeps a FAILURE).
        failed = health(collected(reading('F-3')))
        self.assertIs(written(failed, Read.of(b'divergent')).written, Written.INDETERMINATE)
        fake, decisions = delivered(failed)
        self.assertEqual([decision.delivery for decision in decisions], [Delivery.CONFIRMED] * 2)


# -- F: resolution -----------------------------------------------------------------------------------------------

class ResolutionTests(FailedMixin, OfflineTestCase):
    def test_a_later_complete_coherent_confirmed_healthy_reading_resolves_and_a_recurrence_opens_cycle_two(self):
        first, fake, number = self.failed()
        sl02 = issue_of(fake, event_of(first, 'SL-02'))
        second = health(collected(later(reading('F-3'), 1)))
        delivered(second, fake)
        acknowledged(fake, number, AUTHORIZED)
        self.assertIs(process(occurrence_of(first, 'SC-01'), fake, fake).ack.state, Ack.ACKED)
        healthy = health(collected(reading('H-2')))
        self.assertEqual((healthy.result, healthy.coherent, healthy.catalog_read), (Result.HEALTHY, True, True))
        fake.now = max(fake.now, healthy.finished_at + timedelta(seconds=1))
        fake.report_read = listed((evidence(healthy),))
        before = len(fake.calls)
        decision = process(occurrence_of(first, 'SC-01'), fake, fake)
        self.assertEqual((decision.resolution, decision.lifecycle, decision.cycle),
                         (Resolution.PROVEN, Lifecycle.RESOLVED, 1))
        self.assertEqual((operations(fake)[before:], fake.data[number].state), (['comment', 'close'], 'closed'))
        self.assertEqual(records(fake, number)[-1]['evidence']['report_sha256'], written(healthy).report_sha256)
        # P-4 and P-5: still critical, immediate, unknown verdict, human follow-up.
        self.assertEqual((decision.event.severity, decision.deadline.deadline, decision.deadline.verdict,
                          decision.deadline.acompanhamento_humano),
                         (Severity.CRITICAL, Deadline.IMMEDIATE, Verdict.UNKNOWN, True))
        self.assertEqual(fake.data[sl02].state, 'open')  # only the processed incident is resolved
        # Recurrence after the resolution: the same failure, eleven days later.
        recurring = health(collected(later(reading('F-3'), 11)))
        before = len(fake.calls)
        _, decisions = delivered(recurring, fake)
        cycle = dict(zip((event.signal for event in recurring.events), decisions))
        self.assertEqual((cycle['SC-01'].lifecycle, cycle['SC-01'].cycle, cycle['SC-01'].ack.state),
                         (Lifecycle.NEW_CYCLE, 2, Ack.NOT_ACKED))
        self.assertEqual((cycle['SL-02'].lifecycle, cycle['SL-02'].cycle), (Lifecycle.OPEN, 1))
        self.assertEqual(operations(fake)[before:],
                         ['comment', 'reopen', 'comment', 'remove_label', 'comment', 'comment', 'comment'])
        self.assertEqual(kinds(fake, number), ['OCORRENCIA', 'OCORRENCIA', 'ACK_PROVADO', 'RESOLVIDO', 'REABERTO',
                                               'ACK_REMOVIDO', 'NOVO_CICLO', 'OCORRENCIA'])
        self.assertEqual((fake.data[number].state, ACK_LABEL in fake.data[number].labels), ('open', False))

    def test_an_incomplete_or_incompatible_later_reading_never_resolves(self):
        h2 = reading('H-2')
        healthy = health(collected(h2))
        document = json.loads(contract_bytes())
        document['budget'] = {'github_requests': 1000}  # the same contract with another digest
        other_contract = json.dumps(document).encode('ascii')
        variants = {
            'collection not asserted complete': evidence(healthy, complete=False),
            'not coherent': evidence(health(collected(h2, coherent=False))),
            'read-back diverges': evidence(healthy, read_back=Read.of(b'divergent')),
            'read-back not concluded': evidence(healthy, read_back=Read.unavailable()),
            'another contract': evidence(health(collected(h2), other_contract)),
            'not later than the failure': evidence(health(collected(reading('H-4')))),
            'later but inconclusive': evidence(health(collected(with_state(h2, 'go1-26', Read.unavailable())))),
            'later without the catalog': evidence(health(collected(replace(h2, catalog=None)))),
        }
        differs = {'collection not asserted complete': {'complete'}, 'not coherent': {'coherent'},
                   'read-back diverges': {'written', 'confirmed'}, 'read-back not concluded': {'written', 'confirmed'},
                   'another contract': {'contract'}, 'not later than the failure': {'later'},
                   'later but inconclusive': {'result', 'confirmed'}, 'later without the catalog': {'catalog'}}
        failure = health(collected(reading('F-3')))
        control = resolving(evidence(healthy), failure)
        self.assertEqual(control, {'environment': Environment.DEV, 'contract': True, 'later': True, 'complete': True,
                                   'coherent': True, 'catalog': True, 'result': Result.HEALTHY,
                                   'written': Written.CONFIRMED, 'confirmed': Result.HEALTHY})
        for label, value in variants.items():
            found = resolving(value, failure)
            self.assertEqual({key for key in control if found[key] != control[key]}, differs[label], label)
        for label, value in variants.items():
            report, fake, number = self.failed()
            fake.now = max(fake.now, value.report.finished_at + timedelta(seconds=1))
            fake.report_read = listed((value,))
            before = len(fake.calls)
            with self.subTest(reading=label):
                decision = process(occurrence_of(report, 'SC-01'), fake, fake)
                self.assertEqual((decision.resolution, decision.lifecycle), (Resolution.NOT_PROVEN, Lifecycle.OPEN))
                self.assertEqual((fake.calls[before:], fake.data[number].state), ([], 'open'))
                self.assertNotIn('RESOLVIDO', kinds(fake, number))
        # A reading of an environment the contract does not cover is not even classified, so it is never offered.
        with self.assertRaises(CaptureRefused):
            health(collected(replace(h2, environment=Environment.HOM)))
        # Control: the same later reading, complete, coherent, confirmed and of the same contract, resolves.
        report, fake, number = self.failed()
        fake.report_read = listed((evidence(healthy),))
        self.assertIs(process(occurrence_of(report, 'SC-01'), fake, fake).resolution, Resolution.PROVEN)

    def test_a_failure_read_before_the_resolution_is_not_evaluated(self):
        report, fake, number = self.failed()
        healthy = health(collected(reading('H-2')))
        fake.now = max(fake.now, healthy.finished_at + timedelta(seconds=1))
        fake.report_read = listed((evidence(healthy),))
        self.assertIs(process(occurrence_of(report, 'SC-01'), fake, fake).resolution, Resolution.PROVEN)
        earlier = occurrence_of(health(collected(later(reading('F-3'), 5))), 'SC-01')
        before = list(fake.calls)
        decision = process(earlier, fake, fake)
        self.assertEqual((decision.lifecycle, decision.reason),
                         (Lifecycle.NOT_EVALUATED, 'recurrence-order-not-proven'))
        self.assertEqual(fake.calls, before)


# -- no external call, and the destination is the simulated one -------------------------------------------------

class NoExternalCallTests(FailedMixin, OfflineTestCase):
    def test_the_whole_chain_runs_with_the_network_blocked_and_reads_no_environment(self):
        # The guards of setUp are on: the 22 scenarios, two days, an ACK and a resolution, then the counts.
        for name in SCENARIO_NAMES:
            delivered(health(collected(reading(name))))
        first, fake, number = self.failed()
        delivered(health(collected(later(reading('F-3'), 1))), fake)
        acknowledged(fake, number, AUTHORIZED)
        fake.report_read = listed((evidence(health(collected(reading('H-2')))),))
        self.assertIs(process(occurrence_of(first, 'SC-01'), fake, fake).resolution, Resolution.PROVEN)
        self.assertEqual({name: guard.call_count for name, guard in self.guards.items()},
                         dict.fromkeys(self.guards, 0))
        self.assertEqual(self.environ.reads, [])

    def test_the_destination_is_the_simulated_one_with_the_expected_operations(self):
        first, fake, number = self.failed()
        self.assertIsInstance(fake, Fake)
        self.assertEqual(operations(fake), ['create_issue', 'comment', 'create_issue', 'comment'])
        self.assertEqual([call[2] for call in fake.calls if call[0] == 'create_issue'], [(BASE_LABEL,)] * 2)
        self.assertEqual({issue.repository for issue in fake.data.values()}, {REPOSITORY})

    def test_this_file_imports_no_io_module_and_calls_no_open_or_print(self):
        tree = ast.parse(inspect.getsource(importlib.import_module(__name__)))
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split('.')[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                imported.add(node.module.split('.')[0])
        self.assertFalse(imported & FORBIDDEN_MODULES)
        called = {node.func.id for node in ast.walk(tree)
                  if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
        self.assertFalse(called & {'open', 'print', 'input', 'exec', 'eval', '__import__'})


if __name__ == '__main__':
    unittest.main()
