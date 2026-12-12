"""Cycle lease destination (#235): CAS fence and tag model, in memory, synthetic names.

Nothing here proves that a real store makes If-None-Match or If-Match atomic, or that PutImage and tag
immutability behave as the double does.
"""
import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'pipeline/scripts'))
import cycle_destination_lease as ls  # noqa: E402
import cycle_leased_write as lw  # noqa: E402
import cycle_lease_destination as ld  # noqa: E402
import cycle_retry_policy as policy  # noqa: E402

DEST, KEY, PREFIX = 'destination-dev', 'record', 'fence/area'
OBJECT_KEY = f'{PREFIX}/{DEST}/{KEY}'
FENCE_KEY = f'{PREFIX}/{DEST}/#fence'


def data_puts(port):
    """Put attempts on record keys only; the destination fence object has its own."""
    return [(key, accepted) for key, accepted in port.puts if not key.endswith('/#fence')]


def setup():
    port = ld.InMemoryVersionedObjectPort()
    return port, ld.CasFencedDestination(port, PREFIX)


def stored_at(dest, key):
    envelope = dest.read(DEST, key)
    return None if envelope is None else (envelope.payload, envelope.token)


def stored(dest):
    envelope = dest.read(DEST, KEY)
    return None if envelope is None else (envelope.payload, envelope.token)


class FenceTest(unittest.TestCase):
    def test_first_write_creates_with_the_token_in_the_envelope(self):
        port, dest = setup()
        dest.write(DEST, KEY, 'one', 3)
        self.assertEqual(stored(dest), ('one', 3))
        self.assertEqual(data_puts(port), [(OBJECT_KEY, True)])
        self.assertEqual(port.puts, [(OBJECT_KEY, True), (FENCE_KEY, True)])    # the key, then the fence

    def test_higher_and_equal_tokens_overwrite(self):
        _, dest = setup()
        dest.write(DEST, KEY, 'one', 1)
        dest.write(DEST, KEY, 'two', 2)
        dest.write(DEST, KEY, 'three', 2)
        self.assertEqual(stored(dest), ('three', 2))

    def test_lower_token_is_refused_and_writes_nothing(self):
        port, dest = setup()
        dest.write(DEST, KEY, 'new', 5)
        before = list(port.puts)
        with self.assertRaises(ls.StaleToken):
            dest.write(DEST, KEY, 'old', 4)
        self.assertEqual(stored(dest), ('new', 5))
        self.assertEqual(port.puts, before)

    def test_bad_arguments_are_refused_before_any_io(self):
        port, dest = setup()
        for token in (0, -1, True, 1.5, '1'):
            with self.assertRaises(ValueError):
                dest.write(DEST, KEY, 'x', token)
        with self.assertRaises(ValueError):
            dest.write(DEST, KEY, b'x', 1)
        for bad in ('..', 'a/b', '', 'a b'):
            with self.assertRaises(ValueError):
                dest.write(bad, KEY, 'x', 1)
            with self.assertRaises(ValueError):
                dest.write(DEST, bad, 'x', 1)
        for prefix in ('..', 'a/../b', '', '/a'):
            with self.assertRaises(ValueError):
                ld.CasFencedDestination(port, prefix)
        self.assertEqual(port.puts, [])


class DestinationFenceTest(unittest.TestCase):
    """P2-1: the fence is per destination, not per key."""

    def test_expired_holder_is_refused_on_the_written_key_and_on_a_sibling_key(self):
        port, dest = setup()
        dest.write(DEST, 'key-1', 'a1', 1)           # A holds token 1, then expires
        dest.write(DEST, 'key-1', 'b1', 2)           # B, token 2, writes key 1
        before = list(port.puts)
        for key in ('key-1', 'key-2'):
            with self.assertRaises(ls.StaleToken):
                dest.write(DEST, key, 'a-late', 1)
        self.assertEqual(port.puts, before)
        self.assertIsNone(dest.read(DEST, 'key-2'))

    def test_distinct_destinations_stay_independent(self):
        _, dest = setup()
        dest.write(DEST, KEY, 'x', 5)
        dest.write('destination-hom', KEY, 'y', 1)
        self.assertEqual(dest.read('destination-hom', KEY).token, 1)

    def test_a_key_cannot_name_the_fence_object(self):
        _, dest = setup()
        with self.assertRaises(ValueError):
            dest.write(DEST, '#fence', 'x', 1)

    def test_fence_raised_during_the_write_is_detected(self):
        port, dest = setup()
        other = ld.CasFencedDestination(port, PREFIX)
        port.before_put = lambda: other.write(DEST, 'key-1', 'newer', 3)
        with self.assertRaises(ls.PersistedThenFenced) as caught:
            dest.write(DEST, 'key-2', 'late', 2)     # detected after the fact, the write had landed
        self.assertNotIsInstance(caught.exception, ls.StaleToken)
        self.assertEqual((caught.exception.destination, caught.exception.key, caught.exception.token),
                         (DEST, 'key-2', 2))
        self.assertEqual(stored_at(dest, 'key-2'), ('late', 2))      # the effect stays
        self.assertTrue(dest.stale_effect(DEST, 'key-2'))
        self.assertFalse(dest.stale_effect(DEST, 'key-1'))

    def test_unreadable_fence_is_never_overwritten(self):
        port, dest = setup()
        port.objects[FENCE_KEY] = (b'garbage', 'planted')
        with self.assertRaises(ls.LeaseRecordInvalid):
            dest.write(DEST, KEY, 'x', 9)
        self.assertEqual(port.puts, [])

    def test_fence_naming_another_destination_is_never_overwritten(self):
        port, dest = setup()
        foreign = ld.encode_envelope(ld.Envelope('other', '#fence', 1, ''))
        port.objects[FENCE_KEY] = (foreign, 'planted')
        with self.assertRaises(ls.LeaseRecordInvalid):
            dest.write(DEST, KEY, 'x', 9)
        self.assertEqual(port.puts, [])

    def test_fence_race_loses_by_the_condition_and_is_decided_again(self):
        port, dest = setup()
        other = ld.CasFencedDestination(port, PREFIX)
        port.before_fence_put = lambda: other.write(DEST, 'key-9', 'rival', 4)
        with self.assertRaises(ls.PersistedThenFenced):      # the key is stored, then the fence shows 4
            dest.write(DEST, KEY, 'mine', 2)
        self.assertEqual(stored(dest), ('mine', 2))
        self.assertTrue(dest.stale_effect(DEST, KEY))


class StaleEffectAndFenceContentionTest(unittest.TestCase):
    """B-4 and B-1 at the adapter: a stale effect is never written over by a retry, and a fence that could
    not be raised without any higher token seen is not a confirmed loss."""

    def test_retry_after_a_lost_conditional_put_does_not_overwrite_a_stale_effect(self):
        port, dest = setup()
        dest.write(DEST, 'sibling', 'x', 3)                               # the fence is 3
        stale = ld.encode_envelope(ld.Envelope(DEST, KEY, 2, 'stale-effect'))
        port.before_put = lambda: port.objects.__setitem__(OBJECT_KEY, (stale, 'e-old'))
        puts = list(port.puts)
        with self.assertRaises(ls.StaleEffectFound) as caught:
            dest.write(DEST, KEY, 'mine', 3)
        self.assertEqual((caught.exception.key, caught.exception.token, caught.exception.stored_token),
                         (KEY, 3, 2))
        self.assertEqual(stored(dest), ('stale-effect', 2))
        self.assertEqual([p for p in port.puts[len(puts):] if p[1]], [])    # the one put was refused

    def test_bound_write_does_not_overwrite_a_stale_effect_on_the_first_read(self):
        port, dest = setup()
        dest.write(DEST, 'sibling', 'x', 3)                               # the fence is 3
        port.objects[OBJECT_KEY] = (ld.encode_envelope(ld.Envelope(DEST, KEY, 2, 'stale-effect')), 'e-old')
        puts = list(port.puts)
        absent = ls.StoredEffect(None, None, False)                       # what the caller examined
        with self.assertRaises(ls.StaleEffectFound) as caught:
            dest.write_bound(DEST, KEY, 'mine', 3, absent)
        self.assertEqual((caught.exception.key, caught.exception.token, caught.exception.stored_token),
                         (KEY, 3, 2))
        self.assertEqual(port.puts, puts)                                 # zero puts
        self.assertEqual(stored(dest), ('stale-effect', 2))

    def test_plain_write_has_no_examined_record_and_keeps_the_first_read_behaviour(self):
        port, dest = setup()
        dest.write(DEST, 'sibling', 'x', 3)
        port.objects[OBJECT_KEY] = (ld.encode_envelope(ld.Envelope(DEST, KEY, 2, 'older')), 'e-old')
        dest.write(DEST, KEY, 'mine', 3)                                  # a plain write is not bound
        self.assertEqual(stored(dest), ('mine', 3))

    def test_bound_write_refuses_any_record_that_is_not_the_examined_one(self):
        for examined, planted in ((ls.StoredEffect('seen', 2, False), (2, 'other')),     # other value
                                  (ls.StoredEffect('seen', 2, False), (3, 'seen')),      # other token
                                  (ls.StoredEffect('seen', 2, False), None),             # gone
                                  (ls.StoredEffect(None, None, False), (3, 'new'))):     # appeared
            port, dest = setup()
            if planted is not None:
                port.objects[OBJECT_KEY] = (ld.encode_envelope(ld.Envelope(DEST, KEY, *planted)), 'e1')
            puts = list(port.puts)
            with self.assertRaises(ls.DestinationMoved):
                dest.write_bound(DEST, KEY, 'mine', 3, examined)
            self.assertEqual(port.puts, puts)

    def test_bound_write_of_the_examined_record_writes_and_a_lost_cas_decides_again(self):
        port, dest = setup()
        dest.write(DEST, KEY, 'seen', 2)
        other = ld.CasFencedDestination(port, PREFIX)
        port.before_put = lambda: other.write(DEST, KEY, 'rival', 3)      # not stale, appears after the read
        dest.write_bound(DEST, KEY, 'mine', 3, ls.StoredEffect('seen', 2, False))
        self.assertEqual(stored(dest), ('mine', 3))
        with self.assertRaises(ValueError):
            dest.write_bound(DEST, KEY, 'x', 3, None)

    def test_fence_that_cannot_be_raised_without_a_higher_token_is_not_persisted_then_fenced(self):
        port, dest = setup()
        counter = [0]

        def conflict():
            counter[0] += 1
            port.objects[FENCE_KEY] = (ld.encode_envelope(ld.Envelope(DEST, '#fence', 4, '')), f'x{counter[0]}')
            port.before_fence_put = conflict
        port.before_fence_put = conflict
        with self.assertRaises(ls.FenceNotRaised) as caught:
            dest.write(DEST, KEY, 'mine', 8)
        self.assertNotIsInstance(caught.exception, ls.PersistedThenFenced)
        self.assertEqual((caught.exception.destination, caught.exception.key, caught.exception.token),
                         (DEST, KEY, 8))
        self.assertEqual(stored(dest), ('mine', 8))
        self.assertEqual(counter[0], ld.MAX_ATTEMPTS)

    def test_fence_conflicts_that_end_above_the_token_stay_persisted_then_fenced(self):
        port, dest = setup()
        counter = [0]

        def conflict():
            counter[0] += 1
            port.objects[FENCE_KEY] = (ld.encode_envelope(ld.Envelope(DEST, '#fence', 5 + counter[0], '')),
                                       f'x{counter[0]}')
            port.before_fence_put = conflict
        port.before_fence_put = conflict
        with self.assertRaises(ls.PersistedThenFenced) as caught:
            dest.write(DEST, KEY, 'mine', 5)
        self.assertGreater(caught.exception.fence_token, 5)


class RefusalStoresNothingTest(unittest.TestCase):
    """B-2 (P14): a refused call has zero accepted puts, the fence object included."""

    def test_holder_overtaken_before_its_first_put_stores_nothing(self):
        alone, b_alone = setup()
        b_alone.write(DEST, KEY, 'b', 2)
        b_puts = [p for p in alone.puts if p[1]]                  # what B alone does: key and fence

        port, dest = setup()
        other = ld.CasFencedDestination(port, PREFIX)
        port.before_put = lambda: other.write(DEST, KEY, 'b', 2)  # B takes over right before A's first put
        with self.assertRaises(ls.StaleToken):
            dest.write(DEST, KEY, 'a', 1)
        self.assertEqual([p for p in port.puts if p[1]], b_puts)  # nothing accepted for A, not even #fence
        self.assertEqual(stored(dest), ('b', 2))
        self.assertEqual(dest.stale_effect(DEST, KEY), False)

    def test_refusal_text_is_true_for_the_adapter_and_the_summary_names_detection(self):
        self.assertNotIn('atomically with the write', ld.__doc__)
        self.assertNotIn('on every sibling key', ld.__doc__)      # detection between objects, not exclusion
        self.assertIn('offline detection between objects', ld.__doc__)
        self.assertIn('Nothing of this call was stored', ls.FencedDestination.__doc__)


class DuplicateFieldTest(unittest.TestCase):
    """P2-2: a repeated field is an invalid record, preserved, with zero puts."""

    def test_duplicate_token_is_invalid_and_preserved(self):
        port, dest = setup()
        good = ld.encode_envelope(ld.Envelope(DEST, KEY, 5, 'x'))
        for data in (good.replace(b'"token":5', b'"token":9,"token":5'),
                     good.replace(b'"token":5', b'"token":5,"token":9'),
                     good[:-1] + b',"payload":"x"}',
                     good.replace(b'"key":"record"', b'"key":"record","key":"record"')):
            port.objects[OBJECT_KEY] = (data, 'planted')
            port.puts.clear()
            with self.assertRaises(ls.LeaseRecordInvalid):
                dest.write(DEST, KEY, 'mine', 99)
            self.assertEqual(port.objects[OBJECT_KEY], (data, 'planted'))
            self.assertEqual(port.puts, [])


class ConcurrentWriteTest(unittest.TestCase):
    def test_write_between_read_and_put_loses_by_etag_and_is_decided_again(self):
        port, dest = setup()
        dest.write(DEST, KEY, 'base', 1)
        other = ld.CasFencedDestination(port, PREFIX)
        port.before_put = lambda: other.write(DEST, KEY, 'rival', 2)
        dest.write(DEST, KEY, 'mine', 2)
        self.assertEqual(stored(dest), ('mine', 2))
        # the first conditional put failed on the changed ETag, the second one won
        self.assertEqual([accepted for _, accepted in data_puts(port)], [True, True, False, True])

    def test_higher_token_landing_between_read_and_put_stops_the_stale_writer(self):
        port, dest = setup()
        dest.write(DEST, KEY, 'base', 1)
        other = ld.CasFencedDestination(port, PREFIX)
        port.before_put = lambda: other.write(DEST, KEY, 'newer', 7)
        with self.assertRaises(ls.StaleToken):
            dest.write(DEST, KEY, 'mine', 2)
        self.assertEqual(stored(dest), ('newer', 7))

    def test_create_race_loses_by_if_absent_and_is_decided_again(self):
        port, dest = setup()
        other = ld.CasFencedDestination(port, PREFIX)
        port.before_put = lambda: other.write(DEST, KEY, 'rival', 9)
        with self.assertRaises(ls.StaleToken):
            dest.write(DEST, KEY, 'mine', 2)
        self.assertEqual(stored(dest), ('rival', 9))

    def test_sustained_contention_gives_up_without_writing(self):
        port, dest = setup()
        dest.write(DEST, KEY, 'base', 1)
        other = ld.CasFencedDestination(port, PREFIX)
        counter = [1]

        def interleave():
            counter[0] += 1
            other.write(DEST, KEY, f'rival-{counter[0]}', 2)
            port.before_put = interleave

        port.before_put = interleave
        with self.assertRaises(ld.DestinationContended):
            dest.write(DEST, KEY, 'mine', 2)
        self.assertNotEqual(stored(dest)[0], 'mine')
        # exactly MAX_ATTEMPTS refused data puts, none accepted for us
        self.assertEqual(ld.MAX_ATTEMPTS, 3)
        self.assertEqual([a for _, a in data_puts(port)].count(False), ld.MAX_ATTEMPTS)


class FailClosedTest(unittest.TestCase):
    def _plant(self, port, data):
        port.objects[OBJECT_KEY] = (data, 'planted')

    def test_unreadable_record_is_never_overwritten(self):
        for data in (b'not json', b'[]', b'{}', b'{"schema_version":2}',
                     ld.encode_envelope(ld.Envelope(DEST, KEY, 1, 'x')).replace(b'"token":1', b'"token":true'),
                     ld.encode_envelope(ld.Envelope(DEST, KEY, 1, 'x')).replace(b'"token":1', b'"token":0'),
                     ld.encode_envelope(ld.Envelope(DEST, KEY, 1, 'x')).replace(b'"payload":"x"', b'"payload":5'),
                     ld.encode_envelope(ld.Envelope(DEST, KEY, 1, 'x')).replace(b'"schema_version":1', b'"schema_version":2'),
                     ld.encode_envelope(ld.Envelope(DEST, KEY, 1, 'x')).replace(b'"schema_version":1', b'"schema_version":true'),
                     ld.encode_envelope(ld.Envelope('other', KEY, 1, 'x')),
                     ld.encode_envelope(ld.Envelope(DEST, 'other', 1, 'x'))):
            port, dest = setup()
            self._plant(port, data)
            with self.assertRaises(ls.LeaseRecordInvalid):
                dest.write(DEST, KEY, 'mine', 99)
            self.assertEqual(port.objects[OBJECT_KEY], (data, 'planted'))
            self.assertEqual(port.puts, [])

    def test_a_read_with_no_answer_writes_nothing(self):
        port, dest = setup()
        port.fail_get = 1
        with self.assertRaises(ls.StoreIndeterminate):
            dest.write(DEST, KEY, 'mine', 1)
        self.assertEqual(port.puts, [])
        self.assertEqual(port.objects, {})

    def test_timeout_before_the_write_is_indeterminate_and_not_confirmed(self):
        port, dest = setup()
        port.fail_before_write = 1
        with self.assertRaises(ls.StoreIndeterminate):
            dest.write(DEST, KEY, 'mine', 1)
        self.assertIsNone(dest.read(DEST, KEY))

    def test_lost_response_is_confirmed_by_read_back(self):
        port, dest = setup()
        port.lose_response_after_write = 1
        dest.write(DEST, KEY, 'mine', 1)
        self.assertEqual(stored(dest), ('mine', 1))

    def test_lost_response_with_a_different_stored_record_is_not_confirmed(self):
        port, dest = setup()
        rival = ld.encode_envelope(ld.Envelope(DEST, KEY, 9, 'rival'))

        original = port.put_if_absent

        def rival_lands_and_response_is_lost(key, data):
            if key.endswith('/#fence'):
                return original(key, data)
            port.objects[key] = (rival, 'e-rival')
            raise ls.StoreIndeterminate('lost')
        port.put_if_absent = rival_lands_and_response_is_lost
        with self.assertRaises(ls.StoreIndeterminate):
            dest.write(DEST, KEY, 'mine', 1)
        self.assertEqual(stored(dest), ('rival', 9))

    def test_lost_response_with_a_same_size_rival_is_not_confirmed(self):
        port, dest = setup()
        mine = ld.encode_envelope(ld.Envelope(DEST, KEY, 1, 'mine'))
        rival = mine.replace(b'mine', b'mind')
        self.assertEqual((len(mine), mine == rival), (len(rival), False))
        original = port.put_if_absent

        def rival_lands(key, data):
            if key.endswith('/#fence'):
                return original(key, data)
            port.objects[key] = (rival, 'e-rival')
            raise ls.StoreIndeterminate('lost')
        port.put_if_absent = rival_lands
        with self.assertRaises(ls.StoreIndeterminate):
            dest.write(DEST, KEY, 'mine', 1)

    def test_connection_error_is_indeterminate_on_get_and_on_put(self):
        for error in (ConnectionError('reset'), TimeoutError('slow')):
            port, dest = setup()

            def boom(*args, error=error):
                raise error
            port.get = boom
            with self.assertRaises(ls.StoreIndeterminate):
                dest.write(DEST, KEY, 'x', 1)
            port, dest = setup()
            port.put_if_absent = boom
            with self.assertRaises(ls.StoreIndeterminate):
                dest.write(DEST, KEY, 'x', 1)
            self.assertNotIn(OBJECT_KEY, port.objects)

    def test_lost_response_where_the_write_did_not_take_effect_is_indeterminate(self):
        port, dest = setup()

        original = port.put_if_absent

        def lose(key, data):
            if key.endswith('/#fence'):
                return original(key, data)
            raise ls.StoreIndeterminate('lost, nothing written')
        port.put_if_absent = lose
        with self.assertRaises(ls.StoreIndeterminate):
            dest.write(DEST, KEY, 'mine', 1)
        self.assertNotIn(OBJECT_KEY, port.objects)


class TagModelTest(unittest.TestCase):
    REQ = policy.WriteRequest('op-tag', 'digest-a', 'digest-b')

    class Registry:
        """Tag with no condition and no token: a write always lands."""

        def __init__(self, state='digest-a'):
            self.state = state
            self.reads = 0
            self.writes = []
            self.after_read = {}      # read number -> callable run after that read returned
            self.on_write = None      # callable run instead of landing the write
            self.fail_reads_from = None

        def read(self):
            self.reads += 1
            if self.fail_reads_from is not None and self.reads >= self.fail_reads_from:
                raise TimeoutError('no answer')
            value = policy.Observed(self.state, True)
            hook = self.after_read.get(self.reads)
            if hook:
                hook()
            return value

        def write(self, target):
            self.writes.append(target)
            if self.on_write:
                self.on_write(target)
            else:
                self.state = target

    def run_write(self, registry, record=None):
        return ld.guarded_tag_write(self.REQ, registry.read, registry.write, record)

    def test_normal_move_is_written_and_confirmed(self):
        registry = self.Registry()
        result = self.run_write(registry)
        self.assertEqual((result.outcome, result.reason), (lw.WRITTEN, 'TARGET_CONFIRMED'))
        self.assertEqual((registry.state, registry.writes, registry.reads), ('digest-b', ['digest-b'], 3))

    def test_target_already_present_is_not_written_again(self):
        registry = self.Registry('digest-b')
        result = self.run_write(registry)
        self.assertEqual(result.outcome, lw.ALREADY_APPLIED)
        self.assertEqual(registry.writes, [])

    def test_tag_moved_since_the_plan_is_refused(self):
        registry = self.Registry('digest-z')
        result = self.run_write(registry)
        self.assertEqual((result.outcome, result.reason), (lw.REFUSED, 'DESTINATION_MOVED'))
        self.assertEqual(registry.writes, [])

    def test_tag_moved_between_first_read_and_pre_write_read_is_hold(self):
        registry = self.Registry()
        registry.after_read[1] = lambda: setattr(registry, 'state', 'digest-z')
        result = self.run_write(registry)
        self.assertEqual((result.outcome, result.reason), (lw.HOLD, 'TAG_MOVED_BEFORE_WRITE'))
        self.assertEqual((registry.writes, registry.state), ([], 'digest-z'))

    def test_tag_moved_by_another_writer_after_ours_is_hold(self):
        registry = self.Registry()
        registry.on_write = lambda target: setattr(registry, 'state', 'digest-z')
        result = self.run_write(registry)
        self.assertEqual((result.outcome, result.reason), (lw.HOLD, 'TAG_DIVERGED_AFTER_WRITE'))

    def test_known_limit_a_mover_between_last_read_and_write_is_overwritten_undetected(self):
        registry = self.Registry()
        registry.after_read[2] = lambda: setattr(registry, 'state', 'digest-z')
        result = self.run_write(registry)
        # detection, not exclusion: this is the window only immutability or a condition would close
        self.assertEqual(result.outcome, lw.WRITTEN)
        self.assertEqual(registry.state, 'digest-b')

    def test_unreadable_destination_is_hold_and_writes_nothing(self):
        registry = self.Registry()
        registry.fail_reads_from = 1
        result = self.run_write(registry)
        self.assertEqual((result.outcome, result.reason), (lw.HOLD, 'DESTINATION_NOT_READ'))
        self.assertEqual(registry.writes, [])

    def test_unreadable_pre_write_read_is_hold(self):
        registry = self.Registry()
        registry.fail_reads_from = 2
        result = self.run_write(registry)
        self.assertEqual((result.outcome, result.reason), (lw.HOLD, 'TAG_MOVED_BEFORE_WRITE'))
        self.assertEqual(registry.writes, [])

    def test_write_with_no_answer_is_decided_by_the_read_back(self):
        registry = self.Registry()

        def land_then_time_out(target):
            registry.state = target
            raise TimeoutError('response lost')
        registry.on_write = land_then_time_out
        self.assertEqual(self.run_write(registry).outcome, lw.WRITTEN)
        registry = self.Registry()

        def time_out_without_effect(target):
            raise TimeoutError('nothing written')
        registry.on_write = time_out_without_effect
        result = self.run_write(registry)
        self.assertEqual((result.outcome, result.reason), (lw.HOLD, 'TAG_DIVERGED_AFTER_WRITE'))

    def test_unreadable_read_back_is_hold(self):
        registry = self.Registry()
        registry.fail_reads_from = 3
        result = self.run_write(registry)
        self.assertEqual((result.outcome, result.reason), (lw.HOLD, 'TAG_DIVERGED_AFTER_WRITE'))

    def test_operation_id_reused_for_another_request_is_refused(self):
        registry = self.Registry()
        record = policy.OperationRecord(policy.WriteRequest('op-tag', 'digest-a', 'digest-other'),
                                        policy.STARTED)
        result = self.run_write(registry, record)
        self.assertEqual((result.outcome, result.reason), (lw.REFUSED, 'OPERATION_REUSED'))
        self.assertEqual(registry.writes, [])


if __name__ == '__main__':
    unittest.main()
