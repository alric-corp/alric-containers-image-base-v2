"""OS-3a: só objetos em memória; nenhuma API, socket ou credencial.

Fake implementa o provedor e as seis operações injetadas. Seus instantes são
dados determinísticos. Os relatórios sintéticos não são evidência hospedada.
"""
import ast
from dataclasses import replace
from datetime import date, datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import unittest

from distroless_factory.adapters import health_delivery as delivery
from distroless_factory.adapters.health_delivery import (
    ACK_LABEL, BASE_LABEL, Ack, Actor, DeadlineClass, DeadlineEvidence, Delivery, DeliveryClient,
    DeliveryRefused, HistoryEntry, Issue, Lifecycle, Occurrence, ReportEvidence, Resolution,
    Snapshot, TimelineEvent, Verdict, incident_key, process, process_many,
)
from distroless_factory.adapters.health_classification import (
    Confirmation, HealthReport, Listing, Page, Read, Result, Written, classify, confirm_written, render,
)
from distroless_factory.adapters.health_contract import (
    Deadline, Destination, Event, Outcome, Severity, credential_shape, event_id, load_contract, ContractRefused,
)
from distroless_factory.lifecycle.model import Environment
from tests.unit.adapters.test_health_fixtures import SCENARIO_NAMES, contract, observation_of, scenario

T = datetime(2026, 11, 3, 12, tzinfo=timezone.utc)
HASH = 'a' * 64
REPOSITORY = 'example/factory'
OWNER = Actor('factory-owner', 101)


def listed(items=(), **changes):
    items = tuple(items)
    pages = tuple(Page(items[start:start + 100], len(items), start + 100 < len(items))
                  for start in range(0, len(items), 100)) or (Page((), 0, False),)
    return Listing(pages, **changes)


def occurrence(day=0, **changes):
    start = T + timedelta(days=day, minutes=-10)
    event = Event(event_id('SC-01', 'go1-26', start.date(), Environment.DEV), 'SC-01', Outcome.FAILURE,
                  Severity.CRITICAL, 'go1-26', OWNER.login, Destination('github-issue', REPOSITORY),
                  Deadline.IMMEDIATE, Environment.DEV, start.date())
    event = replace(event, **changes)
    event = replace(event, event_id=event_id(event.signal, event.subject, event.date, event.environment))
    return Occurrence(event, HASH, start, start + timedelta(seconds=2))


def reading(start=None, **changes):
    start = T + timedelta(minutes=10) if start is None else start
    report = HealthReport(HASH, Environment.DEV, start, start + timedelta(seconds=2), True, True, True,
                          Result.HEALTHY, 'NOTHING_TO_DO', 'NOT_APPLICABLE', (), (), (), ())
    report = replace(report, **changes)
    return ReportEvidence(report, confirm_written(report, Read.of(render(report))), True)


class Fake:
    repository = REPOSITORY

    def __init__(self):
        self.now = T
        self.owner = OWNER
        self.calls = []
        self.data = {}
        self.comments = {}
        self.events = {}
        self.search_read = self.snapshot_read = self.identity_read = None
        self.history_read = self.timeline_read = None
        self.report_read = listed()
        self.due_read = Read.of(None)
        self.snapshot_change = None
        self.after_comment = None
        self.fail_operation = None

    def tick(self):
        self.now += timedelta(seconds=1)
        return self.now

    def issues(self, label, state):
        assert (label, state) == (BASE_LABEL, 'all')
        return self.search_read if self.search_read is not None else listed(self.data.values())

    def readback(self, number):
        if self.snapshot_read is not None:
            return self.snapshot_read
        if number not in self.data:
            return Read.indeterminate()
        snapshot = Snapshot(self.data[number],
                            self.history_read if self.history_read is not None else listed(self.comments[number]),
                            self.timeline_read if self.timeline_read is not None else listed(self.events[number]), self.tick())
        if self.snapshot_change:
            snapshot = self.snapshot_change(snapshot)
        return Read.of(snapshot)

    def identity(self, login):
        return self.identity_read if self.identity_read is not None else Read.of(self.owner)

    def reports(self, key):
        return self.report_read

    def deadline(self, source):
        return self.due_read

    def effect(self, operation, *args):
        self.calls.append((operation, *args))
        if self.fail_operation == operation:
            raise RuntimeError('simulated write failure')

    def create_issue(self, body, labels):
        self.effect('create_issue', body, labels)
        number = len(self.data) + 1
        self.data[number] = Issue(number, self.repository, body, labels, 'open', self.tick())
        self.comments[number], self.events[number] = [], []
        return number

    def comment(self, number, body):
        self.effect('comment', number, body)
        self.comments[number].append(HistoryEntry(len(self.comments[number]) + 1, body, self.tick()))
        if self.after_comment:
            self.after_comment(self, number)

    def label(self, number, label=ACK_LABEL, actor=OWNER):
        self.events[number].append(TimelineEvent(len(self.events[number]) + 1, 'labeled', self.tick(), label, actor))
        self.data[number] = replace(self.data[number], labels=(*self.data[number].labels, label))

    def unlabel(self, number, label=ACK_LABEL):
        self.events[number].append(TimelineEvent(len(self.events[number]) + 1, 'unlabeled', self.tick(), label, OWNER))
        self.data[number] = replace(self.data[number], labels=tuple(item for item in self.data[number].labels if item != label))

    def add_label(self, number, label):
        self.effect('add_label', number, label)
        self.label(number, label)

    def remove_label(self, number, label):
        self.effect('remove_label', number, label)
        self.unlabel(number, label)

    def manual_state(self, number, state):
        kind = 'closed' if state == 'closed' else 'reopened'
        self.events[number].append(TimelineEvent(len(self.events[number]) + 1, kind, self.tick(), actor=OWNER))
        self.data[number] = replace(self.data[number], state=state)

    def reopen(self, number):
        self.effect('reopen', number)
        self.manual_state(number, 'open')

    def close(self, number):
        self.effect('close', number)
        self.manual_state(number, 'closed')


def records(fake, number=1):
    return [json.loads(entry.body.split('\n', 1)[1]) for entry in fake.comments[number]]


def kinds(fake, number=1):
    return [item['kind'] for item in records(fake, number)]


class DeliveryTests(unittest.TestCase):
    def start(self, source=None):
        source = occurrence() if source is None else source
        fake = Fake()
        result = process(source, fake, fake)
        self.assertEqual(result.delivery, Delivery.CONFIRMED, result)
        return source, fake, result

    def acknowledge(self, source=None):
        source, fake, _ = self.start(source)
        fake.label(1)
        result = process(source, fake, fake)
        self.assertEqual(result.ack.state, Ack.ACKED, result)
        return source, fake, result

    def resolve(self, source=None):
        source, fake, _ = self.start(source)
        fake.now = T + timedelta(hours=1)
        fake.report_read = listed((reading(),))
        result = process(source, fake, fake)
        self.assertEqual((result.resolution, fake.data[1].state), (Resolution.PROVEN, 'closed'), result)
        return source, fake, result

    def test_incident_key_known_vectors_without_date_and_event_id_unchanged(self):
        first, later = occurrence(), occurrence(1)
        self.assertEqual(incident_key(first.event), 'd4599ba4ac1996b6f183695a5bd671308a552e1aa433c440ae61802854376793')
        self.assertEqual(first.event.event_id, '1012ccab73d6bb9f305eddac3721a4b5a3c0aa89c01c122e6540cf6e03e0ff45')
        self.assertEqual(incident_key(first.event), incident_key(later.event))
        self.assertNotEqual(first.event.event_id, later.event.event_id)
        event = replace(first.event, signal='SM-02', subject='abc', environment=None, date=None)
        self.assertEqual(incident_key(event), 'f6756ba5ad312802fd6c8cd0feb82d7cd47b1f1f31495ae0a8052bcbaf0c42f6')
        for event in (replace(first.event, signal='SC-02'), replace(first.event, subject='go1-25'),
                      replace(first.event, environment=Environment.HOM)):
            self.assertNotEqual(incident_key(event), incident_key(first.event))

    def test_different_days_one_issue_two_occurrences_and_duplicate_has_no_effect(self):
        first, fake, _ = self.start()
        fake.now += timedelta(days=1)
        later = occurrence(1)
        result = process(later, fake, fake)
        self.assertEqual(result.delivery, Delivery.CONFIRMED, result)
        self.assertEqual(len(fake.data), 1)
        self.assertEqual(kinds(fake), ['OCORRENCIA', 'OCORRENCIA'])
        self.assertEqual({item['event_id'] for item in records(fake)}, {first.event.event_id, later.event.event_id})
        before = list(fake.calls)
        self.assertEqual(process(later, fake, fake).delivery, Delivery.CONFIRMED)
        self.assertEqual(fake.calls, before)
        batch = Fake()
        decisions = process_many((first, first, first), batch, batch)
        self.assertEqual(len(decisions), 3)
        self.assertTrue(all(item.delivery is Delivery.CONFIRMED for item in decisions))
        self.assertEqual(kinds(batch), ['OCORRENCIA'])
        self.assertEqual(sum(call[0] == 'create_issue' for call in batch.calls), 1)

    def test_duplicate_incident_is_conflict_without_adoption_or_effect(self):
        source, fake, _ = self.start()
        fake.data[2] = replace(fake.data[1], number=2)
        before = list(fake.calls)
        result = process(source, fake, fake)
        self.assertEqual((result.delivery, result.issue_number), (Delivery.CONFLICT, None))
        self.assertEqual(fake.calls, before)

    def test_batch_conflicting_event_authority_is_rejected_before_any_effect(self):
        first = occurrence()
        other = replace(first, event=replace(first.event, owner='another-owner'))
        fake = Fake()
        results = process_many((first, other, occurrence(1)), fake, fake)
        self.assertEqual(len(results), 3)
        self.assertTrue(all(item.delivery is Delivery.CONFLICT for item in results))
        self.assertEqual(fake.calls, [])

    def test_incomplete_search_never_creates_even_with_zero_results(self):
        sources = (Read.unavailable(), Read.indeterminate(), Read.conflict(), Listing(()),
                   Listing((Page((), 1, False),)), Listing((Page((), 0, True),)))
        for value in sources:
            with self.subTest(value=value):
                fake = Fake()
                fake.search_read = value
                result = process(occurrence(), fake, fake)
                self.assertNotEqual(result.delivery, Delivery.CONFIRMED)
                self.assertEqual(fake.calls, [])

    def test_request_to_create_is_not_delivery_without_exact_readback(self):
        for mode in ('unavailable', 'missing-label', 'wrong-body', 'missing-occurrence'):
            fake = Fake()
            if mode == 'unavailable':
                fake.snapshot_read = Read.unavailable()
            elif mode == 'missing-label':
                fake.snapshot_change = lambda s: replace(s, issue=replace(s.issue, labels=()))
            elif mode == 'wrong-body':
                fake.snapshot_change = lambda s: replace(s, issue=replace(s.issue, body='divergent'))
            else:
                fake.history_read = listed()
            with self.subTest(mode=mode):
                result = process(occurrence(), fake, fake)
                self.assertNotEqual(result.delivery, Delivery.CONFIRMED)
                self.assertEqual(len(fake.data), 1)
                self.assertTrue(fake.calls)
        fake = Fake()
        fake.snapshot_read = Read.indeterminate()
        self.assertNotEqual(process(occurrence(), fake, fake).delivery, Delivery.CONFIRMED)
        fake.snapshot_read = None
        self.assertEqual(process(occurrence(), fake, fake).delivery, Delivery.CONFIRMED)
        self.assertEqual(len(fake.data), 1)
        self.assertEqual(kinds(fake), ['OCORRENCIA'])
        for invalid in ('not-an-id', True, None):
            fake = Fake()
            fake.create_issue = lambda body, labels: invalid
            result = process(occurrence(), fake, fake)
            self.assertNotEqual(result.delivery, Delivery.CONFIRMED)
            self.assertIsNone(result.issue_number)

    def test_complete_empty_timeline_is_not_acked_and_label_alone_is_not_proven(self):
        source, fake, result = self.start()
        self.assertEqual(result.ack.state, Ack.NOT_ACKED)
        fake.data[1] = replace(fake.data[1], labels=(BASE_LABEL, ACK_LABEL))
        before = list(fake.calls)
        result = process(source, fake, fake)
        self.assertEqual(result.ack.state, Ack.NOT_PROVEN)
        self.assertEqual(fake.calls, before)
        self.assertIn(ACK_LABEL, fake.data[1].labels)

    def test_ack_requires_verified_login_and_authorized_actor_id_not_actor_login(self):
        for owner in (Actor('other', 101), Actor('Factory-Owner', 101), Actor(OWNER.login, True),
                      Actor(OWNER.login, 101, 'Bot'), Actor(OWNER.login, 101, performed_via_github_app={})):
            source, fake, _ = self.start()
            fake.owner = owner
            fake.label(1)
            before = list(fake.calls)
            with self.subTest(owner=owner):
                self.assertEqual(process(source, fake, fake).ack.state, Ack.NOT_PROVEN)
                self.assertEqual(fake.calls, before)
        actors = (None, Actor('other', 999), Actor(OWNER.login, 999), Actor(OWNER.login, True),
                  Actor(OWNER.login, 101, 'Bot'), Actor(OWNER.login, 101, 'user'),
                  Actor(OWNER.login, 101, performed_via_github_app={'id': 1}))
        for actor in actors:
            source, fake, _ = self.start()
            fake.label(1, actor=actor)
            before = list(fake.calls)
            with self.subTest(actor=actor):
                result = process(source, fake, fake)
                self.assertEqual(result.ack.state, Ack.NOT_PROVEN)
                self.assertEqual(fake.calls, before)
        source, fake, _ = self.start()
        fake.label(1, actor=Actor('text-is-not-authority', OWNER.id))
        self.assertEqual(process(source, fake, fake).ack.state, Ack.ACKED)

    def test_unlabeled_revokes_ack_and_inconsistent_or_ambiguous_order_never_acks(self):
        source, fake, _ = self.acknowledge()
        fake.unlabel(1)
        self.assertEqual(process(source, fake, fake).ack.state, Ack.NOT_ACKED)
        fake.data[1] = replace(fake.data[1], labels=(BASE_LABEL, ACK_LABEL))
        self.assertEqual(process(source, fake, fake).ack.state, Ack.NOT_PROVEN)
        source, fake, _ = self.start()
        fake.label(1)
        fake.unlabel(1)
        fake.events[1][-1] = replace(fake.events[1][-1], created_at=fake.events[1][-2].created_at)
        self.assertEqual(process(source, fake, fake).ack.state, Ack.NOT_PROVEN)

    def test_nonconcluded_core_evidence_and_incomplete_pagination_block_dependent_writes(self):
        failed = (Read.unavailable(), Read.indeterminate(), Read.conflict(), Listing(()),
                  Listing((Page((), 1, False),)), Listing((Page((), 0, True),)))
        for field in ('search_read', 'history_read', 'timeline_read'):
            for value in failed:
                source, fake, _ = self.start()
                setattr(fake, field, value)
                before = list(fake.calls)
                with self.subTest(field=field, value=value):
                    result = process(source, fake, fake)
                    self.assertNotEqual(result.delivery, Delivery.CONFIRMED)
                    self.assertEqual(result.ack.state, Ack.NOT_PROVEN)
                    self.assertEqual(fake.calls, before)
        for field in ('snapshot_read', 'identity_read'):
            for value in (Read.unavailable(), Read.indeterminate(), Read.conflict()):
                source, fake, _ = self.start()
                setattr(fake, field, value)
                before = list(fake.calls)
                with self.subTest(field=field, value=value):
                    result = process(source, fake, fake)
                    self.assertNotEqual(result.delivery, Delivery.CONFIRMED)
                    self.assertEqual(result.ack.state, Ack.NOT_PROVEN)
                    self.assertEqual(fake.calls, before)

    def test_contradictory_or_repeated_history_blocks_all_writes(self):
        for mode in ('wrong-key', 'wrong-before', 'wrong-cycle', 'duplicate-event', 'malformed'):
            source, fake, _ = self.start()
            entry = fake.comments[1][0]
            value = records(fake)[0]
            if mode == 'wrong-key':
                value['incident_key'] = 'b' * 64
            elif mode == 'wrong-before':
                value['before']['cycle'] = 3
            elif mode == 'wrong-cycle':
                value['after']['cycle'] = 3
            elif mode == 'duplicate-event':
                value['before'] = value['after']
                value['after'] = delivery._clone(value['before'])
                value['after']['sequence'] += 1
            body = 'not-a-marker' if mode == 'malformed' else delivery._pack(value)
            if mode == 'duplicate-event':
                fake.comments[1].append(HistoryEntry(2, body, fake.tick()))
            else:
                fake.comments[1][0] = replace(entry, body=body)
            before = list(fake.calls)
            with self.subTest(mode=mode):
                result = process(source, fake, fake)
                self.assertEqual(result.delivery, Delivery.CONFLICT)
                self.assertEqual(fake.calls, before)

    def test_resolution_requires_strictly_later_complete_confirmed_coherent_global_health(self):
        source = occurrence()
        good = reading(source.finished_at + timedelta(seconds=1))
        variations = {
            'equal-start': replace(good, report=replace(good.report, started_at=source.finished_at)),
            'earlier-start': reading(source.finished_at - timedelta(seconds=1)),
            'other-contract': reading(contract_sha256='b' * 64),
            'other-environment': reading(environment=Environment.HOM),
            'not-coherent': reading(coherent=False),
            'no-catalog': reading(catalog_read=False),
            'inconclusive': reading(result=Result.INCONCLUSIVE),
            'other-failure': reading(result=Result.FAILURE),
            'incomplete': replace(good, complete=False),
            'not-confirmed': replace(good, confirmation=replace(good.confirmation, written=Written.INDETERMINATE)),
            'wrong-hash': replace(good, confirmation=replace(good.confirmation, report_sha256='b' * 64)),
        }
        # O controle de igualdade usa confirmação correta dos bytes alterados.
        equal = variations['equal-start'].report
        variations['equal-start'] = ReportEvidence(equal, confirm_written(equal, Read.of(render(equal))), True)
        for name, evidence in variations.items():
            _, fake, _ = self.start(source)
            fake.now = T + timedelta(hours=1)
            fake.report_read = listed((evidence,))
            with self.subTest(case=name):
                result = process(source, fake, fake)
                self.assertEqual(result.resolution, Resolution.NOT_PROVEN, result)
                self.assertNotIn('RESOLVIDO', kinds(fake))
                self.assertEqual(fake.data[1].state, 'open')
                self.assertFalse(any(call[0] == 'close' for call in fake.calls))
        _, fake, _ = self.start(source)
        fake.now = T + timedelta(hours=1)
        fake.report_read = listed((good,))
        self.assertEqual(process(source, fake, fake).resolution, Resolution.PROVEN)
        self.assertEqual(kinds(fake), ['OCORRENCIA', 'RESOLVIDO'])
        self.assertEqual(fake.data[1].state, 'closed')

    def test_resolution_is_recorded_and_read_back_before_close(self):
        source, fake, _ = self.start()
        fake.now = T + timedelta(hours=1)
        fake.report_read = listed((reading(),))
        fake.after_comment = lambda f, n: setattr(f, 'history_read', listed(f.comments[n][:-1]))
        result = process(source, fake, fake)
        self.assertNotEqual(result.resolution, Resolution.PROVEN)
        self.assertFalse(any(call[0] == 'close' for call in fake.calls))
        self.assertEqual(fake.data[1].state, 'open')

    def test_closed_without_resolution_reopens_in_same_cycle(self):
        source, fake, _ = self.start()
        fake.manual_state(1, 'closed')
        result = process(source, fake, fake)
        self.assertEqual((result.cycle, result.lifecycle), (1, Lifecycle.REOPENED_SAME_CYCLE), result)
        self.assertEqual(result.resolution, Resolution.NOT_PROVEN)
        self.assertEqual(fake.data[1].state, 'open')
        self.assertEqual(kinds(fake), ['OCORRENCIA', 'REABERTO_SEM_PROVA'])
        before = list(fake.calls)
        process(source, fake, fake)
        self.assertEqual(fake.calls, before)

    def test_same_cycle_reopening_preserves_ack_only_with_all_a6_bindings(self):
        source, fake, _ = self.acknowledge()
        fake.manual_state(1, 'closed')
        result = process(source, fake, fake)
        self.assertEqual((result.cycle, result.ack.state), (1, Ack.ACKED), result)
        self.assertIn(ACK_LABEL, fake.data[1].labels)
        for mode in ('owner-id', 'contract', 'unauthorized', 'revoked', 'incomplete', 'label-without-event'):
            source, fake, _ = self.acknowledge()
            fake.manual_state(1, 'closed')
            if mode == 'owner-id':
                fake.owner = Actor(OWNER.login, 202)
            elif mode == 'contract':
                source = replace(source, contract_sha256='b' * 64)
            elif mode == 'unauthorized':
                fake.events[1][0] = replace(fake.events[1][0], actor=Actor('other', 999))
            elif mode == 'revoked':
                fake.unlabel(1)
            elif mode == 'incomplete':
                fake.timeline_read = Listing((Page(tuple(fake.events[1]), len(fake.events[1]), True),))
            else:
                fake.events[1] = fake.events[1][1:]
            with self.subTest(mode=mode):
                result = process(source, fake, fake)
                self.assertEqual(result.ack.state, Ack.NOT_PROVEN, result)
                self.assertFalse(any(call[0] == 'remove_label' for call in fake.calls))

    def test_authority_or_contract_change_requires_new_labeled_after_change_record(self):
        for change in ('owner', 'contract'):
            source, fake, _ = self.acknowledge()
            if change == 'owner':
                fake.owner = Actor(OWNER.login, 202)
            else:
                source = replace(source, contract_sha256='b' * 64)
            previous = tuple(fake.comments[1])
            result = process(source, fake, fake)
            self.assertEqual(result.ack.state, Ack.NOT_PROVEN)
            self.assertEqual(tuple(fake.comments[1])[:len(previous)], previous)
            self.assertEqual(kinds(fake)[-1], 'RESPONSAVEL_ALTERADO')
            self.assertIn(ACK_LABEL, fake.data[1].labels)
            fake.unlabel(1)
            fake.label(1, actor=fake.owner)
            self.assertEqual(process(source, fake, fake).ack.state, Ack.ACKED)

    def test_recurrence_after_resolution_starts_next_cycle_and_removes_old_ack(self):
        for initially_closed in (True, False):
            source, fake, _ = self.acknowledge()
            fake.now = T + timedelta(hours=1)
            fake.report_read = listed((reading(),))
            self.assertEqual(process(source, fake, fake).resolution, Resolution.PROVEN)
            if not initially_closed:
                fake.manual_state(1, 'open')
            fake.now = T + timedelta(days=1)
            fake.report_read = listed()
            previous = tuple(fake.comments[1])
            result = process(occurrence(1), fake, fake)
            with self.subTest(closed=initially_closed):
                self.assertEqual((result.delivery, result.cycle, result.lifecycle),
                                 (Delivery.CONFIRMED, 2, Lifecycle.NEW_CYCLE), result)
                self.assertEqual(result.ack.state, Ack.NOT_ACKED)
                self.assertNotIn(ACK_LABEL, fake.data[1].labels)
                self.assertIn('ACK_REMOVIDO', kinds(fake))
                self.assertIn('NOVO_CICLO', kinds(fake))
                self.assertEqual('REABERTO' in kinds(fake), initially_closed)
                self.assertEqual(tuple(fake.comments[1])[:len(previous)], previous)
                self.assertEqual(sum(item['kind'] == 'OCORRENCIA' for item in records(fake)), 2)

    def test_occurrence_not_later_than_resolution_is_not_evaluated(self):
        source, fake, _ = self.resolve()
        # Mesmo sujeito no dia seguinte, mas metadados anteriores/iguais à resolução.
        for start in (T + timedelta(minutes=9), T + timedelta(minutes=10, seconds=2)):
            candidate = replace(occurrence(1), started_at=start, finished_at=start + timedelta(seconds=1))
            before = list(fake.calls)
            result = process(candidate, fake, fake)
            self.assertEqual(result.lifecycle, Lifecycle.NOT_EVALUATED)
            self.assertEqual(fake.calls, before)

    def test_previous_cycle_labeled_is_not_acked_even_if_label_is_still_present(self):
        source, fake, _ = self.acknowledge()
        fake.now = T + timedelta(hours=1)
        fake.report_read = listed((reading(),))
        process(source, fake, fake)
        fake.now = T + timedelta(days=1)
        fake.report_read = listed()
        result = process(occurrence(1), fake, fake)
        self.assertEqual(result.cycle, 2)
        # Um snapshot consistente antigo pode mostrar o rótulo ainda aplicado; A-4 não o reconhece.
        snap = fake.readback(1).value
        old = fake.events[1][0]
        snap = replace(snap, issue=replace(snap.issue, labels=(BASE_LABEL, ACK_LABEL)),
                       timeline=listed((old,)))
        journal = delivery._Journal(replace(snap, issue=replace(snap.issue, state='open')))
        self.assertEqual(delivery._ack(snap, journal, OWNER).state, Ack.NOT_ACKED)

    def test_sm02_refusal_event_has_no_automatic_resolution(self):
        document = json.loads((Path(__file__).parents[2] / 'fixtures/health/contract-reference.json').read_bytes())
        document['signals'][0]['criterion'] = None
        with self.assertRaises(ContractRefused) as caught:
            load_contract(json.dumps(document).encode())
        event = caught.exception.event
        self.assertEqual(event.signal, 'SM-02')
        source = Occurrence(event, event.subject, T - timedelta(minutes=1), T)
        fake = Fake()
        # O contrato recusado pode não ter um responsável/destino recuperável: isso nunca é inventado.
        if event.owner is None or event.destination is None:
            self.assertEqual(process(source, fake, fake).delivery, Delivery.NOT_PROVEN)
            self.assertEqual(fake.calls, [])
        else:
            fake.repository = event.destination.repository
            fake.owner = Actor(event.owner, 101)
            fake.report_read = listed((reading(),))
            result = process(source, fake, fake)
            self.assertEqual(result.resolution, Resolution.NOT_PROVEN)
            self.assertFalse(any(call[0] == 'close' for call in fake.calls))

    def test_all_eleven_deadlines_preserve_contract_values_and_never_escalate(self):
        self.assertEqual(len(Deadline), 11)
        categories = {
            Deadline.IMMEDIATE: DeadlineClass.TIME, Deadline.REVIEW_CYCLE: DeadlineClass.TIME,
            Deadline.NO_TIME_THRESHOLD: DeadlineClass.TIME, Deadline.EACH_READING: DeadlineClass.NO_EVENT,
            Deadline.NONE_BY_DATE: DeadlineClass.NO_EVENT, Deadline.INPUT_DEFINED: DeadlineClass.NO_EVENT,
            Deadline.BEFORE_NEXT_READING: DeadlineClass.READING, Deadline.COHERENT_CONFIRMATION: DeadlineClass.READING,
            Deadline.BEFORE_NEXT_WRITE: DeadlineClass.EXTERNAL, Deadline.BEFORE_NEXT_WINDOW: DeadlineClass.EXTERNAL,
            Deadline.BEFORE_NEXT_SCHEDULE: DeadlineClass.EXTERNAL,
        }
        for deadline in Deadline:
            source, fake, result = self.start(occurrence(deadline=deadline))
            with self.subTest(deadline=deadline):
                self.assertEqual(result.deadline.deadline, deadline)
                self.assertEqual(result.deadline.category, categories[deadline])
                self.assertEqual(result.deadline.verdict, Verdict.UNKNOWN)
                self.assertTrue(result.deadline.acompanhamento_humano)
                self.assertEqual(result.event.severity, Severity.CRITICAL)
                self.assertEqual(result.resolution, Resolution.NOT_PROVEN)
                self.assertEqual(result.ack.state, Ack.NOT_ACKED)
                self.assertFalse(any(call[0] == 'add_label' for call in fake.calls))
                self.assertNotIn('factory-alert-escalated', fake.data[1].labels)

    def due(self, source, at):
        report = reading(at, result=Result.FAILURE)
        return DeadlineEvidence(source.event.deadline, source.event.environment, source.contract_sha256,
                                at, True, True, report if source.event.deadline in delivery._READING else None)

    def test_event_deadlines_prove_met_or_overdue_only_with_required_evidence(self):
        for deadline in (Deadline.BEFORE_NEXT_READING, Deadline.COHERENT_CONFIRMATION, Deadline.BEFORE_NEXT_WRITE,
                         Deadline.BEFORE_NEXT_WINDOW, Deadline.BEFORE_NEXT_SCHEDULE):
            source, fake, _ = self.start(occurrence(deadline=deadline))
            at = T + timedelta(minutes=1)
            fake.due_read = Read.of(self.due(source, at))
            fake.now = at + timedelta(seconds=1)
            self.assertEqual(process(source, fake, fake).deadline.verdict, Verdict.OVERDUE)
            self.assertFalse(any(call[0] == 'add_label' for call in fake.calls))
            self.assertNotIn('factory-alert-escalated', fake.data[1].labels)
            source, fake, _ = self.acknowledge(occurrence(deadline=deadline))
            fake.due_read = Read.of(self.due(source, at))
            fake.now = at + timedelta(seconds=1)
            with self.subTest(deadline=deadline):
                self.assertEqual(process(source, fake, fake).deadline.verdict, Verdict.MET)
                self.assertFalse(any(call[0] == 'add_label' for call in fake.calls))

    def test_threshold_and_no_event_deadlines_are_always_unknown_even_with_ack(self):
        for deadline in (*delivery._TIME, *delivery._NO_EVENT):
            source, fake, _ = self.acknowledge(occurrence(deadline=deadline))
            fake.due_read = Read.of(self.due(source, T + timedelta(minutes=1)))
            fake.now = T + timedelta(hours=1)
            result = process(source, fake, fake)
            with self.subTest(deadline=deadline):
                self.assertEqual(result.deadline.verdict, Verdict.UNKNOWN)
                self.assertTrue(result.deadline.acompanhamento_humano)
                self.assertEqual(result.event.severity, source.event.severity)
                self.assertEqual(result.ack.state, Ack.ACKED)
                self.assertEqual(result.resolution, Resolution.NOT_PROVEN)

    def test_threshold_followup_and_unknown_verdict_survive_a_separately_proven_resolution(self):
        for deadline in (Deadline.IMMEDIATE, Deadline.REVIEW_CYCLE, Deadline.NO_TIME_THRESHOLD):
            source, fake, _ = self.acknowledge(occurrence(deadline=deadline))
            fake.now = T + timedelta(hours=1)
            fake.report_read = listed((reading(),))
            result = process(source, fake, fake)
            with self.subTest(deadline=deadline):
                self.assertEqual(result.resolution, Resolution.PROVEN)
                self.assertEqual(result.ack.state, Ack.ACKED)
                self.assertEqual(result.deadline.verdict, Verdict.UNKNOWN)
                self.assertTrue(result.deadline.acompanhamento_humano)
                self.assertEqual(result.event.severity, Severity.CRITICAL)

    def test_overdue_requires_ack_read_strictly_after_deadline_event(self):
        source, fake, _ = self.start(occurrence(deadline=Deadline.BEFORE_NEXT_WRITE))
        at = T + timedelta(hours=1)
        fake.due_read = Read.of(self.due(source, at))
        self.assertEqual(process(source, fake, fake).deadline.verdict, Verdict.UNKNOWN)
        fake.now = at + timedelta(seconds=1)
        self.assertEqual(process(source, fake, fake).deadline.verdict, Verdict.OVERDUE)

    def test_unproven_ack_never_proves_deadline_met_or_overdue(self):
        for actor in (None, Actor('other', 999)):
            source, fake, _ = self.start(occurrence(deadline=Deadline.BEFORE_NEXT_WRITE))
            fake.label(1, actor=actor)
            fake.due_read = Read.of(self.due(source, T + timedelta(minutes=1)))
            fake.now = T + timedelta(hours=1)
            result = process(source, fake, fake)
            with self.subTest(actor=actor):
                self.assertEqual(result.ack.state, Ack.NOT_PROVEN)
                self.assertEqual(result.deadline.verdict, Verdict.UNKNOWN)

    def test_ack_at_or_after_deadline_is_not_proven_met(self):
        for delta in (0, -1):
            source, fake, _ = self.acknowledge(occurrence(deadline=Deadline.BEFORE_NEXT_WRITE))
            at = fake.events[1][-1].created_at + timedelta(seconds=delta)
            fake.due_read = Read.of(self.due(source, at))
            with self.subTest(delta=delta):
                self.assertEqual(process(source, fake, fake).deadline.verdict, Verdict.UNKNOWN)

    def test_reading_deadline_requires_complete_confirmed_read_and_coherence_when_named(self):
        for deadline in (Deadline.BEFORE_NEXT_READING, Deadline.COHERENT_CONFIRMATION):
            source, fake, _ = self.start(occurrence(deadline=deadline))
            due = self.due(source, T + timedelta(minutes=1))
            variants = [replace(due, reading=replace(due.reading, complete=False)),
                        replace(due, reading=replace(due.reading,
                                                    confirmation=replace(due.reading.confirmation, written=Written.INDETERMINATE)))]
            if deadline is Deadline.COHERENT_CONFIRMATION:
                report = replace(due.reading.report, coherent=False)
                variants.append(replace(due, reading=ReportEvidence(report, confirm_written(report, Read.of(render(report))), True)))
            fake.now = T + timedelta(hours=1)
            for value in variants:
                fake.due_read = Read.of(value)
                with self.subTest(deadline=deadline, value=value):
                    self.assertEqual(process(source, fake, fake).deadline.verdict, Verdict.UNKNOWN)

    def test_confirmation_result_must_agree_with_confirmed_report(self):
        source, fake, _ = self.start(occurrence(deadline=Deadline.BEFORE_NEXT_READING))
        due = self.due(source, T + timedelta(minutes=1))
        fake.now = T + timedelta(hours=1)
        for wrong in (Result.HEALTHY, Result.INCONCLUSIVE):
            confirmation = replace(due.reading.confirmation, result=wrong)
            fake.due_read = Read.of(replace(due, reading=replace(due.reading, confirmation=confirmation)))
            with self.subTest(wrong=wrong):
                self.assertEqual(process(source, fake, fake).deadline.verdict, Verdict.UNKNOWN)

    def test_failed_lifecycle_effects_are_not_confirmed(self):
        for operation in ('reopen', 'remove_label'):
            source, fake, _ = self.acknowledge()
            fake.now = T + timedelta(hours=1)
            fake.report_read = listed((reading(),))
            process(source, fake, fake)
            fake.now = T + timedelta(days=1)
            fake.report_read = listed()
            fake.fail_operation = operation
            with self.subTest(operation=operation):
                result = process(occurrence(1), fake, fake)
                self.assertNotEqual(result.delivery, Delivery.CONFIRMED)
                self.assertNotIn('NOVO_CICLO', kinds(fake))
        source, fake, _ = self.start()
        fake.now = T + timedelta(hours=1)
        fake.report_read = listed((reading(),))
        fake.fail_operation = 'close'
        self.assertNotEqual(process(source, fake, fake).resolution, Resolution.PROVEN)
        self.assertEqual(fake.data[1].state, 'open')

    def test_ack_removal_requires_readback_of_observed_absence(self):
        source, fake, _ = self.acknowledge()
        fake.now = T + timedelta(hours=1)
        fake.report_read = listed((reading(),))
        process(source, fake, fake)
        fake.now = T + timedelta(days=1)
        fake.report_read = listed()
        fake.remove_label = lambda number, label: fake.effect('remove_label', number, label)
        result = process(occurrence(1), fake, fake)
        self.assertNotEqual(result.delivery, Delivery.CONFIRMED)
        self.assertNotIn('NOVO_CICLO', kinds(fake))
        self.assertIn(ACK_LABEL, fake.data[1].labels)

    def test_close_intent_without_observed_closed_state_is_not_resolution_confirmation(self):
        source, fake, _ = self.start()
        fake.now = T + timedelta(hours=1)
        fake.report_read = listed((reading(),))
        fake.close = lambda number: fake.effect('close', number)
        result = process(source, fake, fake)
        self.assertNotEqual(result.resolution, Resolution.PROVEN)
        self.assertEqual(fake.data[1].state, 'open')

    def test_complete_multiple_pages_of_search_history_and_timeline(self):
        source, fake, _ = self.start()
        header = json.loads(fake.data[1].body.split('\n', 1)[1])
        for index in range(2, 104):
            other = delivery._clone(header)
            other['subject'] = 'subject-' + str(index)
            other['event_id'] = event_id(other['signal'], other['subject'], source.event.date, Environment.DEV)
            other['source']['event_id'] = other['event_id']
            other['incident_key'] = hashlib.sha256(delivery._dump({'environment': 'DEV', 'signal': other['signal'],
                                                                 'subject': other['subject']})).hexdigest()
            fake.data[index] = replace(fake.data[1], number=index, body=delivery._pack(other))
        for index in range(101):
            fake.label(1, 'unrelated-' + str(index))
        for day in range(1, 102):
            fake.now = T + timedelta(days=day)
            current = occurrence(day)
            self.assertEqual(process(current, fake, fake).delivery, Delivery.CONFIRMED)
        fake.label(1)
        result = process(current, fake, fake)
        self.assertEqual(result.ack.state, Ack.ACKED)
        self.assertGreater(len(fake.comments[1]), 100)
        self.assertGreater(len(fake.events[1]), 100)
        self.assertEqual(len(fake.data), 103)

    def test_ack_actor_matching_new_owner_does_not_bypass_recorded_authority(self):
        source, fake, _ = self.acknowledge()
        current = Actor(OWNER.login, 202)
        fake.events[1][0] = replace(fake.events[1][0], actor=current)
        snapshot = fake.readback(1).value
        journal = delivery._Journal(snapshot)
        self.assertEqual(delivery._ack(snapshot, journal, current).state, Ack.NOT_PROVEN)

    def test_prior_record_identity_must_not_change_during_append(self):
        source, fake, _ = self.start()
        fake.label(1)
        def edit_identity(f, number):
            f.comments[number][0] = replace(f.comments[number][0], id=999)
        fake.after_comment = edit_identity
        result = process(source, fake, fake)
        self.assertNotEqual(result.delivery, Delivery.CONFIRMED)
        self.assertNotEqual(result.ack.state, Ack.ACKED)

    def test_deadline_absent_divergent_incomplete_or_nonconcluded_is_not_proven(self):
        source, fake, _ = self.start(occurrence(deadline=Deadline.BEFORE_NEXT_READING))
        good = self.due(source, T + timedelta(minutes=1))
        bad = (Read.unavailable(), Read.indeterminate(), Read.conflict(), Read.of(None),
               Read.of(replace(good, complete=False)), Read.of(replace(good, confirmed=False)),
               Read.of(replace(good, environment=Environment.HOM)),
               Read.of(replace(good, contract_sha256='b' * 64)),
               Read.of(replace(good, at=source.finished_at)), Read.of(replace(good, reading=None)),
               Read.of(replace(good, deadline=Deadline.BEFORE_NEXT_WRITE)))
        fake.now = T + timedelta(hours=1)
        for value in bad:
            fake.due_read = value
            with self.subTest(value=value):
                result = process(source, fake, fake)
                self.assertEqual(result.deadline.verdict, Verdict.UNKNOWN)
                self.assertTrue(result.deadline.acompanhamento_humano)

    def test_no_resolution_for_nonconcluded_report_list_and_no_close_by_missing_signal(self):
        for value in (Read.unavailable(), Read.indeterminate(), Read.conflict(), Listing(()),
                      Listing((Page((), 1, False),))):
            source, fake, _ = self.start()
            fake.report_read = value
            before = list(fake.calls)
            with self.subTest(value=value):
                result = process(source, fake, fake)
                self.assertEqual(result.resolution, Resolution.NOT_PROVEN)
                self.assertEqual(fake.calls, before)

    def test_client_has_only_six_effects_and_history_is_append_only(self):
        methods = {name for name, value in DeliveryClient.__dict__.items() if not name.startswith('_') and callable(value)}
        self.assertEqual(methods, {'create_issue', 'comment', 'add_label', 'remove_label', 'reopen', 'close'})
        source, fake, _ = self.start()
        original = tuple(fake.comments[1])
        fake.label(1)
        process(source, fake, fake)
        self.assertEqual(tuple(fake.comments[1])[:len(original)], original)
        for record in records(fake):
            self.assertEqual(record['after']['sequence'], record['before']['sequence'] + 1)
            self.assertIn('cycle', record['before'])
            self.assertIn('owner_id', record['before'])
            self.assertIn('contract_sha256', record['before'])
            self.assertIn(record['incident_key'], fake.comments[1][record['after']['sequence'] - 1].body)
        def edit_previous(f, number):
            first = f.comments[number][0]
            f.comments[number][0] = replace(first, body='edited')
        fake.after_comment = edit_previous
        fake.now += timedelta(days=1)
        self.assertNotEqual(process(occurrence(1), fake, fake).delivery, Delivery.CONFIRMED)

    def test_every_event_of_the_22_scenarios_is_represented_without_secret_or_new_schema(self):
        count = 0
        for name in SCENARIO_NAMES:
            report = classify(contract(), observation_of(scenario(name)))
            for event in report.events:
                fake = Fake()
                fake.repository = event.destination.repository
                fake.owner = Actor(event.owner, 101)
                fake.now = report.finished_at + timedelta(seconds=1)
                source = Occurrence(event, report.contract_sha256, report.started_at, report.finished_at)
                result = process(source, fake, fake)
                with self.subTest(scenario=name, signal=event.signal):
                    self.assertEqual(result.delivery, Delivery.CONFIRMED, result)
                    for body in (fake.data[1].body, *(entry.body for entry in fake.comments[1])):
                        self.assertIn(event.event_id, body)
                        self.assertIn(incident_key(event), body)
                        self.assertFalse(credential_shape(body))
                    preserved = records(fake)[0]['evidence']
                    self.assertEqual((preserved['owner'], preserved['outcome'], preserved['severity'], preserved['deadline']),
                                     (event.owner, event.outcome.value, event.severity.value, event.deadline.value))
                count += 1
        self.assertGreater(count, 20)

    def test_unsafe_event_payload_is_refused_without_effect(self):
        for value in ('ghp_' + 'x' * 32, 'https://example.invalid', 'arn:example', 'ASIA' + 'A' * 16):
            source = occurrence(subject=value)
            fake = Fake()
            with self.subTest(value=value), self.assertRaises(DeliveryRefused):
                process(source, fake, fake)
            self.assertEqual(fake.calls, [])

    def test_destination_is_bound_and_write_error_never_confirms(self):
        source, fake, _ = self.start()
        fake.repository = 'other/factory'
        before = list(fake.calls)
        self.assertNotEqual(process(source, fake, fake).delivery, Delivery.CONFIRMED)
        self.assertEqual(fake.calls, before)
        for operation in ('create_issue', 'comment'):
            fake = Fake()
            fake.fail_operation = operation
            result = process(occurrence(), fake, fake)
            self.assertNotEqual(result.delivery, Delivery.CONFIRMED)
            self.assertIn(operation, result.effects)

    def test_module_has_no_network_process_environment_or_clock_capability(self):
        tree = ast.parse(Path(delivery.__file__).read_text())
        forbidden = {'socket', 'http', 'urllib', 'ssl', 'os', 'subprocess', 'pathlib', 'sys'}
        imports = {alias.name.split('.')[0] for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
        imports |= {node.module.split('.')[0] for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
        self.assertFalse(imports & forbidden)
        self.assertFalse(any(isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                             and node.func.id in {'open', 'eval', 'exec', 'print', 'input'} for node in ast.walk(tree)))
        self.assertFalse(any(isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                             and node.func.attr in {'now', 'utcnow', 'today', 'getenv'} for node in ast.walk(tree)))


if __name__ == '__main__':
    unittest.main()
