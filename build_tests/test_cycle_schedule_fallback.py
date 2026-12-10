"""Directed, offline checks for the P6 second-opportunity contract."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
import sys
from threading import Barrier
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from pipeline.scripts import cycle_schedule as native
from pipeline.scripts import cycle_schedule_fallback as p6

NOMINAL = int(datetime(2026, 12, 10, 22, 32, tzinfo=UTC).timestamp())
SLOT = NOMINAL - 900
NOW = NOMINAL + 20
EXPIRY = NOMINAL + 900
SHA = 'a' * 40
DELIVERY = p6.Delivery(native.REPOSITORY, native.WORKFLOW_PATH, 'refs/heads/develop', SHA, NOMINAL,
                       NOMINAL + 1, 'b' * 64, 'c' * 64)
SNAPSHOT = p6.Observation(SLOT, NOW, SHA, 'd' * 64, 'ABSENT', 'FREE', 'WITHIN', 3, 4)


class FallbackTests(unittest.TestCase):
    def setUp(self):
        self.ledger = p6.Ledger()

    def decide(self, snapshot=SNAPSHOT, *, delivery=DELIVERY, now=NOW, enabled=True):
        return self.ledger.decide(NOMINAL, now, snapshot, delivery=delivery, enabled=enabled)

    def assert_outcome(self, receipt, state, code):
        self.assertEqual((receipt['state'], receipt['code'], receipt['posts']), (state, code, 0))

    def result(self, intent, state='ADMITTED'):
        return p6.ReadBack(intent['intent_sha256'], SHA, NOW + 1, 'e' * 64, state, 314, 1)

    def test_slot_matches_both_native_opportunities_and_is_stable_across_midnight(self):
        for hour in range(0, 24, 2):
            with self.subTest(hour=hour):
                nominal = int(datetime(2026, 12, 10, hour, 32, tzinfo=UTC).timestamp())
                slot = p6.slot_of(nominal)
                self.assertEqual(slot, native.logical_slot('17 */2 * * *', nominal))
                self.assertEqual(slot, native.logical_slot('32 */2 * * *', nominal))
        next_nominal = NOMINAL + 7200
        self.assertEqual(native.slot_key(p6.slot_of(next_nominal)), '20261211T0017Z')
        delayed = replace(DELIVERY, arrived_at=next_nominal + 1)
        result = self.decide(replace(SNAPSHOT, at=next_nominal + 1), delivery=delayed, now=next_nominal + 1)
        self.assert_outcome(result, 'HOLD', 'DELIVERY_EXPIRED')
        self.assertEqual(result['slot_key'], '20261210T2217Z')
        next_delivery = replace(DELIVERY, nominal_at=next_nominal, arrived_at=next_nominal + 1)
        next_snapshot = replace(SNAPSHOT, slot=SLOT + 7200, at=next_nominal + 5)
        result = self.ledger.decide(next_nominal, next_nominal + 5, next_snapshot,
                                    delivery=next_delivery, enabled=True)
        self.assert_outcome(result, 'INTENT_RECORDED', 'SECOND_OPPORTUNITY')

    def test_nominal_time_and_clock_are_strict_utc_epoch_seconds(self):
        for value in (True, None, str(NOMINAL), float(NOMINAL), -1, NOMINAL - 900, NOMINAL + 1, NOMINAL + 3600):
            with self.subTest(value=value):
                self.assert_outcome(self.ledger.decide(value, NOW, SNAPSHOT), 'HOLD', 'NOMINAL_TIME_INVALID')
        self.assert_outcome(self.decide(now=True), 'HOLD', 'CLOCK_INVALID')

    def test_disabled_mode_does_not_reserve_an_intent(self):
        for flag in (False, 1, None):
            with self.subTest(flag=flag):
                receipt = self.decide(enabled=flag)
                self.assert_outcome(receipt, 'OBSERVED', 'FALLBACK_DISABLED')
                self.assertNotIn('intent_sha256', receipt)
        self.assert_outcome(self.decide(), 'INTENT_RECORDED', 'SECOND_OPPORTUNITY')

    def test_delivery_binding_is_closed(self):
        for changes in ({'repository': 'other/repo'}, {'workflow': '.github/workflows/cycle-dev.yml'},
                        {'ref': 'refs/pull/4/merge'}, {'sha': 'abc'}, {'nominal_at': NOMINAL + 7200},
                        {'arrived_at': NOW + 1}, {'arrived_at': NOMINAL - 1},
                        {'resource_sha256': ''}, {'correlation_sha256': 'X' * 64}):
            with self.subTest(changes=changes):
                self.assert_outcome(self.decide(delivery=replace(DELIVERY, **changes)), 'HOLD', 'DELIVERY_INVALID')

    def test_reading_must_match_delivery_time_and_protected_sha(self):
        for snapshot in (replace(SNAPSHOT, at=NOMINAL), replace(SNAPSHOT, sha='f' * 40),
                         replace(SNAPSHOT, seconds=NOW - NOMINAL),
                         replace(SNAPSHOT, emitter='NO_EMISSION')):
            with self.subTest(snapshot=snapshot):
                self.ledger = p6.Ledger()
                self.assert_outcome(self.decide(snapshot), 'HOLD', 'OBSERVATION_BINDING')

    def test_missing_incoherent_and_unavailable_readings_hold(self):
        cases = ((None, 'OBSERVATION_UNAVAILABLE'),
                 (replace(SNAPSHOT, slot=SLOT + 7200), 'OBSERVATION_INVALID'),
                 (replace(SNAPSHOT, at=NOW + 1), 'OBSERVATION_INVALID'),
                 (replace(SNAPSHOT, evidence_sha256=''), 'OBSERVATION_INVALID'),
                 (replace(SNAPSHOT, state='UNAVAILABLE'), 'OBSERVATION_UNAVAILABLE'),
                 (replace(SNAPSHOT, state='AMBIGUOUS'), 'OBSERVATION_AMBIGUOUS'),
                 (replace(SNAPSHOT, native='UNKNOWN'), 'NATIVE_STATE_UNKNOWN'))
        for snapshot, code in cases:
            with self.subTest(code=code):
                self.ledger = p6.Ledger()
                self.assert_outcome(self.decide(snapshot), 'HOLD', code)

    def test_limits_include_reread_and_expired_snapshot_time(self):
        self.assertEqual((p6.MAX_READS, p6.MAX_SECONDS), (400, 600))
        cases = ((replace(SNAPSHOT, reads=401), 'READ_BUDGET'),
                 (replace(SNAPSHOT, reads=0), 'READ_BUDGET'),
                 (replace(SNAPSHOT, reads=True), 'OBSERVATION_INVALID'),
                 (replace(SNAPSHOT, rereads=2), 'READ_BUDGET'),
                 (replace(SNAPSHOT, reads=1, rereads=1), 'READ_BUDGET'),
                 (replace(SNAPSHOT, seconds=600), 'DEADLINE'),
                 (replace(SNAPSHOT, at=NOW - 1, seconds=599), 'DEADLINE'),
                 (replace(SNAPSHOT, budget='EXHAUSTED'), 'BUDGET_EXHAUSTED'),
                 (replace(SNAPSHOT, budget='UNKNOWN'), 'BUDGET_UNKNOWN'))
        for snapshot, code in cases:
            with self.subTest(code=code):
                self.ledger = p6.Ledger()
                self.assert_outcome(self.decide(snapshot), 'HOLD', code)
        self.ledger = p6.Ledger()
        now = NOMINAL + 600
        receipt = self.decide(replace(SNAPSHOT, at=now, reads=400, seconds=599, rereads=1), now=now)
        self.assert_outcome(receipt, 'INTENT_RECORDED', 'SECOND_OPPORTUNITY')
        self.assertEqual((receipt['reads'], receipt['rereads'], receipt['seconds']), (400, 1, 599))

    def test_writer_and_pending_native_refuse_the_opportunity(self):
        for snapshot, code in ((replace(SNAPSHOT, writer='BUSY'), 'WRITER_BUSY'),
                               (replace(SNAPSHOT, writer='HOLD'), 'WRITER_HOLD'),
                               (replace(SNAPSHOT, writer='EFFECT_UNKNOWN'), 'WRITER_EFFECT_UNKNOWN'),
                               (replace(SNAPSHOT, writer='UNKNOWN'), 'WRITER_UNKNOWN'),
                               (replace(SNAPSHOT, native='PENDING'), 'NATIVE_PENDING')):
            with self.subTest(code=code):
                self.ledger = p6.Ledger()
                self.assert_outcome(self.decide(snapshot), 'HOLD', code)
                self.assert_outcome(self.decide(), 'HOLD', 'SECOND_OPPORTUNITY_ALREADY_OBSERVED')

    def test_diagnostics_do_not_erase_a_pending_native_run(self):
        pending = replace(SNAPSHOT, native='PENDING')
        self.assert_outcome(self.decide(pending, delivery=None), 'HOLD', 'NATIVE_PENDING')
        self.assert_outcome(self.decide(), 'HOLD', 'NATIVE_HISTORY_CONFLICT')

    def test_native_consumption_is_sticky_across_sha_and_delivery_changes(self):
        for state in ('ADMITTED', 'FAILED', 'NOTHING_TO_DO'):
            with self.subTest(state=state):
                self.ledger = p6.Ledger()
                receipt = self.decide(replace(SNAPSHOT, native=state, sha='1' * 40), delivery=None)
                self.assert_outcome(receipt, 'DUPLICATE', 'NATIVE_' + state)
                self.assert_outcome(self.decide(), 'DUPLICATE', 'NATIVE_' + state)
                self.assertNotIn('intent_sha256', receipt)

    def test_a_proven_pre_admission_refusal_leaves_a_second_opportunity(self):
        receipt = self.decide(replace(SNAPSHOT, native='REFUSED_BEFORE_ADMISSION'))
        self.assert_outcome(receipt, 'INTENT_RECORDED', 'SECOND_OPPORTUNITY')
        self.assertEqual(receipt['native'], 'REFUSED_BEFORE_ADMISSION')

    def test_chronology_and_emitter_failure_are_observable(self):
        receipt = self.decide(replace(SNAPSHOT, at=NOMINAL - 1), delivery=None, now=NOMINAL - 1)
        self.assert_outcome(receipt, 'OBSERVED', 'BEFORE_SECOND_OPPORTUNITY')
        self.assert_outcome(self.decide(replace(SNAPSHOT, at=EXPIRY - 1), delivery=None, now=EXPIRY),
                            'HOLD', 'OBSERVATION_BEFORE_TOLERANCE')
        self.assert_outcome(self.decide(replace(SNAPSHOT, at=EXPIRY), now=EXPIRY), 'HOLD', 'DELIVERY_EXPIRED')
        for status in ('NO_HEARTBEAT', 'NO_EMISSION', 'EMITTED', 'UNKNOWN'):
            with self.subTest(status=status):
                receipt = self.decide(replace(SNAPSHOT, at=EXPIRY + 4, emitter=status), delivery=None, now=EXPIRY + 4)
                self.assert_outcome(receipt, 'OBSERVED', 'CRON_AUSENTE')
                self.assertEqual(receipt['emitter'], status)
        receipt = self.decide(replace(SNAPSHOT, at=EXPIRY + 4, native='REFUSED_BEFORE_ADMISSION'),
                              delivery=None, now=EXPIRY + 4)
        self.assert_outcome(receipt, 'OBSERVED', 'NATIVE_REFUSED_BEFORE_ADMISSION')

    def test_absence_requires_collection_start_at_or_after_tolerance(self):
        # The initial listing could have missed a native arrival during collection.
        for collected_at, state, code in (
                (EXPIRY, 'HOLD', 'OBSERVATION_BEFORE_TOLERANCE'),
                (EXPIRY + 39, 'HOLD', 'OBSERVATION_BEFORE_TOLERANCE'),
                (EXPIRY + 40, 'OBSERVED', 'CRON_AUSENTE'),
                (EXPIRY + 41, 'OBSERVED', 'CRON_AUSENTE')):
            with self.subTest(collected_at=collected_at):
                snapshot = replace(SNAPSHOT, at=collected_at, seconds=40)
                self.assert_outcome(self.decide(snapshot, delivery=None, now=collected_at), state, code)

    def test_one_local_create_once_under_concurrent_redelivery(self):
        count = 8
        start = Barrier(count)

        def same_event(_):
            start.wait(timeout=5)
            return self.decide()

        with ThreadPoolExecutor(max_workers=count) as pool:
            results = list(pool.map(same_event, range(count)))
        self.assertEqual(sum(item['state'] == 'INTENT_RECORDED' for item in results), 1)
        self.assertEqual(sum(item['code'] == 'RECONCILE_INTENT' for item in results), count - 1)
        self.assertEqual(len({item['intent_sha256'] for item in results}), 1)
        self.assertEqual(sum(item['posts'] for item in results), 0)

    def test_replay_different_arrival_is_same_intent_and_conflicting_identity_holds(self):
        intent = self.decide()
        replay = self.decide(delivery=replace(DELIVERY, arrived_at=NOW))
        self.assert_outcome(replay, 'HOLD', 'RECONCILE_INTENT')
        self.assertEqual(replay['intent_sha256'], intent['intent_sha256'])
        for changes in ({'sha': 'f' * 40}, {'correlation_sha256': '3' * 64}, {'resource_sha256': '4' * 64}):
            with self.subTest(changes=changes):
                self.assert_outcome(self.decide(delivery=replace(DELIVERY, **changes)), 'HOLD', 'INTENT_CONFLICT')

    def test_lost_response_stays_held_even_when_disabled_or_expired(self):
        intent = self.decide()
        self.assert_outcome(self.ledger.reconcile(NOMINAL, NOW, None), 'HOLD', 'RECONCILIATION_UNAVAILABLE')
        for now, enabled in ((NOW, False), (EXPIRY, True), (EXPIRY + 7200, False)):
            with self.subTest(now=now, enabled=enabled):
                result = self.decide(None, delivery=None, now=now, enabled=enabled)
                self.assert_outcome(result, 'HOLD', 'RECONCILE_INTENT')
                self.assertEqual(result['intent_sha256'], intent['intent_sha256'])

    def test_reconciliation_is_bound_and_write_once_after_expiry(self):
        intent = self.decide()
        read_back = self.result(intent)
        for changes in ({'intent_sha256': '0' * 64}, {'sha': '1' * 40}, {'at': NOW - 1}, {'at': EXPIRY + 1},
                        {'attempt': 2}, {'run': True}, {'state': 'PENDING'}, {'evidence_sha256': ''}):
            with self.subTest(changes=changes):
                receipt = self.ledger.reconcile(NOMINAL, EXPIRY, replace(read_back, **changes))
                self.assert_outcome(receipt, 'HOLD', 'RECONCILIATION_INVALID')
        result = self.ledger.reconcile(NOMINAL, EXPIRY, read_back)
        self.assert_outcome(result, 'RECONCILED', 'RECEIVER_ADMITTED')
        self.assertEqual((result['run'], result['attempt'], result['read_back_sha256']), (314, 1, 'e' * 64))
        reread = self.ledger.reconcile(NOMINAL, EXPIRY + 1, replace(read_back, at=EXPIRY + 1))
        self.assert_outcome(reread, 'DUPLICATE', 'INTENT_CONSUMED')
        conflict = self.ledger.reconcile(NOMINAL, EXPIRY, replace(read_back, state='FAILED'))
        self.assert_outcome(conflict, 'HOLD', 'RECONCILIATION_CONFLICT')
        self.assertEqual(conflict['receiver_state'], 'ADMITTED')
        self.assert_outcome(self.decide(), 'DUPLICATE', 'INTENT_CONSUMED')

    def test_native_wins_after_offline_intent_and_confirmed_no_effect_do_not_reopen_slot(self):
        for state in ('DUPLICATE', 'REFUSED_BEFORE_EFFECT'):
            with self.subTest(state=state):
                self.ledger = p6.Ledger()
                intent = self.decide()
                self.assert_outcome(self.decide(replace(SNAPSHOT, native='ADMITTED')), 'HOLD', 'RECONCILE_INTENT')
                result = self.ledger.reconcile(NOMINAL, NOW + 1, self.result(intent, state))
                self.assert_outcome(result, 'RECONCILED', 'RECEIVER_' + state)
                self.assert_outcome(self.decide(), 'DUPLICATE', 'INTENT_CONSUMED')

    def test_receipt_identity_and_hash_are_reproducible(self):
        first = self.decide()
        second = p6.Ledger().decide(NOMINAL, NOW, SNAPSHOT, delivery=DELIVERY, enabled=True)
        self.assertEqual(first, second)
        self.assertEqual((first['slot_key'], first['admission_name']),
                         (native.slot_key(SLOT), native.admission_name(SLOT)))
        self.assertEqual((first['nominal_at'], first['arrived_at'], first['delay_seconds']),
                         ('2026-12-10T22:32:00Z', '2026-12-10T22:32:01Z', 1))
        self.assertEqual((first['sha'], first['observation_sha256'], first['correlation_sha256']),
                         (SHA, SNAPSHOT.evidence_sha256, DELIVERY.correlation_sha256))
        self.assert_outcome(p6.Ledger().reconcile(NOMINAL, NOW + 1, self.result(first)), 'HOLD', 'INTENT_UNKNOWN')
