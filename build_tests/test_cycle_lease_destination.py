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


def setup():
    port = ld.InMemoryVersionedObjectPort()
    return port, ld.CasFencedDestination(port, PREFIX)


def stored(dest):
    envelope = dest.read(DEST, KEY)
    return None if envelope is None else (envelope.payload, envelope.token)


class FenceTest(unittest.TestCase):
    def test_first_write_creates_with_the_token_in_the_envelope(self):
        port, dest = setup()
        dest.write(DEST, KEY, 'one', 3)
        self.assertEqual(stored(dest), ('one', 3))
        self.assertEqual(port.puts, [(OBJECT_KEY, True)])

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


class ConcurrentWriteTest(unittest.TestCase):
    def test_write_between_read_and_put_loses_by_etag_and_is_decided_again(self):
        port, dest = setup()
        dest.write(DEST, KEY, 'base', 1)
        other = ld.CasFencedDestination(port, PREFIX)
        port.before_put = lambda: other.write(DEST, KEY, 'rival', 1)
        dest.write(DEST, KEY, 'mine', 2)
        self.assertEqual(stored(dest), ('mine', 2))
        # the first conditional put failed on the changed ETag, the second one won
        self.assertEqual([accepted for _, accepted in port.puts], [True, True, False, True])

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
            other.write(DEST, KEY, f'rival-{counter[0]}', 1)
            port.before_put = interleave

        port.before_put = interleave
        with self.assertRaises(ld.DestinationContended):
            dest.write(DEST, KEY, 'mine', 2)
        self.assertNotEqual(stored(dest)[0], 'mine')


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

        def rival_lands_and_response_is_lost(key, data):
            port.objects[key] = (rival, 'e-rival')
            raise ls.StoreIndeterminate('lost')
        port.put_if_absent = rival_lands_and_response_is_lost
        with self.assertRaises(ls.StoreIndeterminate):
            dest.write(DEST, KEY, 'mine', 1)
        self.assertEqual(stored(dest), ('rival', 9))

    def test_lost_response_where_the_write_did_not_take_effect_is_indeterminate(self):
        port, dest = setup()

        def lose(key, data):
            raise ls.StoreIndeterminate('lost, nothing written')
        port.put_if_absent = lose
        with self.assertRaises(ls.StoreIndeterminate):
            dest.write(DEST, KEY, 'mine', 1)
        self.assertEqual(port.objects, {})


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
