"""Cycle leased write (#235): lease + decide_write + fenced write, all in memory, synthetic names.

Nothing here proves a real store is atomic or that a real destination checks the token.
"""
import sys
from pathlib import Path
import threading
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'pipeline/scripts'))
import cycle_destination_lease as ls  # noqa: E402
import cycle_leased_write as lw  # noqa: E402
import cycle_retry_policy as policy  # noqa: E402

DEST, KEY, TTL = 'destination-dev', 'record', 100
REQ = policy.WriteRequest('op-1', 'base', 'target-1')


class Destination(ls.InMemoryFencedDestination):
    """Fenced destination whose current state can be read back."""

    def __init__(self):
        super().__init__()
        self.fail_after_write = False

    def write(self, destination, key, payload, token):
        super().write(destination, key, payload, token)
        if self.fail_after_write:
            raise TimeoutError('response lost after the write')

    def read(self):
        return policy.Observed(self.objects.get((DEST, KEY), 'base'), True)

    after_inspect = None     # runs once after the guard's read of the record: the last moment before the put

    def inspect_effect(self, destination, key):
        effect = super().inspect_effect(destination, key)
        hook, self.after_inspect = self.after_inspect, None
        if hook:
            hook()
        return effect


def setup(start=0.0):
    store = ls.InMemoryLeaseStore(start)
    return store, ls.LeaseManager(store, TTL), Destination()


def run(manager, dest, holder, request=REQ, payload=None, read=None, record=None):
    return lw.leased_write(manager, dest, read or dest.read, DEST, holder, request, KEY,
                           payload or request.target, record)


class ExclusivityTest(unittest.TestCase):
    def test_second_cycle_on_the_same_destination_writes_nothing(self):
        store, manager, dest = setup()
        seen = []

        def read_while_first_holds():
            seen.append(run(manager, dest, 'cycle-b', policy.WriteRequest('op-b', 'base', 'target-b')))
            return dest.read()

        first = run(manager, dest, 'cycle-a', read=read_while_first_holds)
        self.assertEqual((seen[0].outcome, seen[0].reason), (lw.HOLD, 'HOLD_PRESENT'))
        self.assertEqual(first.outcome, lw.WRITTEN)
        self.assertEqual([w[3] for w in dest.writes], [1])
        self.assertEqual(dest.objects[(DEST, KEY)], 'target-1')

    def test_lease_is_released_after_the_write(self):
        store, manager, dest = setup()
        run(manager, dest, 'cycle-a')
        second = run(manager, dest, 'cycle-b', policy.WriteRequest('op-2', 'target-1', 'target-2'))
        self.assertEqual((second.outcome, second.token), (lw.WRITTEN, 2))

    def test_expired_lease_is_taken_over_with_a_higher_token(self):
        store, manager, dest = setup()
        manager.acquire(DEST, 'cycle-gone')            # holder that never came back
        self.assertEqual(run(manager, dest, 'cycle-b').reason, 'HOLD_PRESENT')
        store.advance(TTL)
        result = run(manager, dest, 'cycle-b')
        self.assertEqual((result.outcome, result.token), (lw.WRITTEN, 2))

    def test_threads_with_the_same_op_id_write_once(self):
        store, manager, dest = setup()
        results = []

        def go(i):
            results.append(run(manager, dest, f'cycle-{i}').outcome)

        threads = [threading.Thread(target=go, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(len(dest.writes), 1)
        self.assertEqual(results.count(lw.WRITTEN), 1)


class FencingTest(unittest.TestCase):
    def test_old_writer_is_refused_at_the_write_after_losing_the_lease(self):
        store, manager, dest = setup()
        other = policy.WriteRequest('op-b', 'base', 'target-b')
        taken = []

        def get_overtaken():                            # old holder reads, is guarded, then is paused
            store.advance(TTL)
            taken.append(run(manager, dest, 'cycle-b', other))

        dest.after_inspect = get_overtaken
        old = run(manager, dest, 'cycle-a')
        self.assertEqual(taken[0].outcome, lw.WRITTEN)
        self.assertEqual((old.outcome, old.reason, old.token), (lw.REFUSED, 'LEASE_FENCED', 1))
        self.assertEqual(dest.objects[(DEST, KEY)], 'target-b')
        self.assertEqual([w[3] for w in dest.writes], [2])
        self.assertIn('LEASE_FENCED', policy.PERMANENT_CODES)

    def test_destination_without_token_check_does_not_exclude_the_old_writer(self):
        class Unfenced(Destination):
            def write(self, destination, key, payload, token):
                self.objects[(destination, key)] = payload
                self.writes.append((destination, key, payload, token))

        store, manager, _ = setup()
        dest = Unfenced()

        def get_overtaken():
            store.advance(TTL)
            run(manager, dest, 'cycle-b', policy.WriteRequest('op-b', 'base', 'target-b'))

        dest.after_inspect = get_overtaken
        old = run(manager, dest, 'cycle-a')
        self.assertEqual(old.outcome, lw.WRITTEN)         # the limit the contract names: no fencing here
        self.assertEqual(dest.objects[(DEST, KEY)], 'target-1')


class IdempotencyTest(unittest.TestCase):
    def test_retry_and_duplicate_event_of_the_same_op_id_write_once(self):
        store, manager, dest = setup()
        self.assertEqual(run(manager, dest, 'cycle-a').outcome, lw.WRITTEN)
        again = run(manager, dest, 'cycle-a')
        self.assertEqual((again.outcome, again.reason), (lw.ALREADY_APPLIED, 'TARGET_PRESENT'))
        self.assertEqual(len(dest.writes), 1)

    def test_retry_after_a_read_that_failed_writes_once_with_the_same_op_id(self):
        store, manager, dest = setup()
        blind = run(manager, dest, 'cycle-a', read=lambda: policy.Observed(None, False))
        self.assertEqual((blind.outcome, blind.reason), (lw.HOLD, 'DESTINATION_NOT_READ'))
        self.assertEqual(dest.writes, [])
        self.assertEqual(run(manager, dest, 'cycle-a').outcome, lw.WRITTEN)
        self.assertEqual(len(dest.writes), 1)

    def test_destination_moved_by_someone_else_is_refused(self):
        store, manager, dest = setup()
        dest.objects[(DEST, KEY)] = 'elsewhere'
        result = run(manager, dest, 'cycle-a')
        self.assertEqual((result.outcome, result.reason), (lw.REFUSED, 'DESTINATION_MOVED'))
        self.assertEqual(dest.writes, [])

    def test_reused_op_id_with_another_plan_is_refused(self):
        store, manager, dest = setup()
        record = policy.OperationRecord(REQ, policy.STARTED)
        result = run(manager, dest, 'cycle-a', policy.WriteRequest('op-1', 'base', 'other'), record=record)
        self.assertEqual((result.outcome, result.reason), (lw.REFUSED, 'OPERATION_REUSED'))
        self.assertEqual(dest.writes, [])

    def test_partial_execution_is_reconciled_by_the_next_cycle(self):
        store, manager, dest = setup()
        dest.fail_after_write = True
        with self.assertRaises(TimeoutError):               # effect known only by reading the destination
            run(manager, dest, 'cycle-a')
        dest.fail_after_write = False
        self.assertEqual(policy.reconcile(REQ, policy.OperationRecord(REQ, policy.STARTED), dest.read()),
                         policy.COMPLETED)
        again = run(manager, dest, 'cycle-b')               # the lease was released in the finally
        self.assertEqual((again.outcome, again.reason), (lw.ALREADY_APPLIED, 'TARGET_PRESENT'))
        self.assertEqual(len(dest.writes), 1)


class StoreFailureTest(unittest.TestCase):
    def test_lost_response_after_acquisition_is_confirmed_and_writes_once(self):
        store, manager, dest = setup()
        store.lose_response_after_write = 1
        result = run(manager, dest, 'cycle-a')
        self.assertEqual((result.outcome, result.token), (lw.WRITTEN, 1))
        self.assertEqual(len(dest.writes), 1)

    def test_store_that_cannot_answer_leaves_no_valid_authority(self):
        store, manager, dest = setup()

        def broken(key):
            raise ls.StoreIndeterminate('down')

        store.read = broken
        result = run(manager, dest, 'cycle-a')
        self.assertEqual((result.outcome, result.reason), (lw.HOLD, 'LEASE_UNAVAILABLE'))
        self.assertEqual(dest.writes, [])

    def test_unreadable_record_is_never_overwritten_and_nothing_is_written(self):
        store, manager, dest = setup()
        store.create(DEST, b'not json')
        result = run(manager, dest, 'cycle-a')
        self.assertEqual((result.outcome, result.reason), (lw.HOLD, 'LEASE_UNAVAILABLE'))
        self.assertEqual(store.read(DEST)[0], b'not json')
        self.assertEqual(dest.writes, [])

    def test_release_that_finds_the_lease_lost_does_not_hide_the_result(self):
        store, manager, dest = setup()

        def read_then_lose():
            observed = dest.read()
            store.advance(TTL)
            manager.acquire(DEST, 'cycle-b')
            return observed

        result = run(manager, dest, 'cycle-a', read=read_then_lose)
        self.assertEqual(result.outcome, lw.WRITTEN)        # nobody had written a higher token yet
        self.assertEqual(ls.decode_lease(store.read(DEST)[0]).holder, 'cycle-b')   # release did not touch it


class PersistedThenFencedTest(unittest.TestCase):
    """A destination that can only notice afterwards reports PersistedThenFenced, never a refusal."""

    def test_stored_then_detected_is_its_own_outcome(self):
        class Late(Destination):
            def write(self, destination, key, payload, token):
                self.objects[(destination, key)] = payload
                self.writes.append((destination, key, payload, token))
                raise ls.PersistedThenFenced(destination, key, token, token + 1)

        _, manager, _ = setup()
        dest = Late()
        result = run(manager, dest, 'cycle-a')
        self.assertEqual((result.outcome, result.reason, result.token, result.destination, result.key),
                         (lw.PERSISTED_THEN_FENCED, 'EFFECT_PERSISTED_LEASE_LOST', 1, DEST, KEY))
        self.assertEqual(dest.objects[(DEST, KEY)], 'target-1')           # the effect is not hidden
        self.assertNotIn(result.outcome, (lw.REFUSED, lw.WRITTEN))
        self.assertFalse(issubclass(ls.PersistedThenFenced, ls.StaleToken))

    def test_fence_not_raised_is_unconfirmed_and_never_a_confirmed_loss_or_a_success(self):
        class Contended(Destination):
            def write(self, destination, key, payload, token):
                self.objects[(destination, key)] = payload
                raise ls.FenceNotRaised(destination, key, token)

        _, manager, _ = setup()
        dest = Contended()
        result = run(manager, dest, 'cycle-a')
        self.assertEqual((result.outcome, result.reason, result.token, result.destination, result.key),
                         (lw.PERSISTED_UNCONFIRMED, 'EFFECT_PERSISTED_FENCE_NOT_RAISED', 1, DEST, KEY))
        self.assertNotIn(result.outcome, (lw.REFUSED, lw.WRITTEN, lw.PERSISTED_THEN_FENCED))
        self.assertEqual(dest.objects[(DEST, KEY)], 'target-1')           # the effect is not hidden
        self.assertFalse(issubclass(ls.FenceNotRaised, ls.PersistedThenFenced))

    def test_stale_effect_found_by_the_write_is_a_hold_with_nothing_stored(self):
        class Found(Destination):
            def write(self, destination, key, payload, token):
                raise ls.StaleEffectFound(destination, key, token, token - 1)

        _, manager, _ = setup()
        dest = Found()
        result = run(manager, dest, 'cycle-a')
        self.assertEqual((result.outcome, result.reason, result.destination, result.key),
                         (lw.HOLD, 'STALE_EFFECT_PRESERVED', DEST, KEY))
        self.assertEqual(dest.objects, {})

    def test_destination_moved_before_the_first_put_is_a_hold_with_nothing_stored(self):
        class Moved(Destination):
            def write_bound(self, destination, key, payload, token, examined):
                raise ls.DestinationMoved(destination, key, token)

        _, manager, _ = setup()
        dest = Moved()
        result = run(manager, dest, 'cycle-a')
        self.assertEqual((result.outcome, result.reason, result.destination, result.key),
                         (lw.HOLD, 'DESTINATION_DIVERGED', DEST, KEY))
        self.assertEqual(dest.objects, {})

    def test_the_write_is_bound_to_the_record_the_guard_examined(self):
        seen = []

        class Spy(Destination):
            def write_bound(self, destination, key, payload, token, examined):
                seen.append(examined)
                return super().write_bound(destination, key, payload, token, examined)

        _, manager, _ = setup()
        dest = Spy()
        result = run(manager, dest, 'cycle-a')
        self.assertEqual(result.outcome, lw.WRITTEN)
        self.assertEqual(seen, [ls.StoredEffect(None, None, False)])

    def test_refusal_before_the_write_counts_zero_writes(self):
        store, manager, dest = setup()
        other = policy.WriteRequest('op-b', 'newer', 'target-b')
        dest.write(DEST, KEY, 'newer', 9)
        before = list(dest.writes)
        result = run(manager, dest, 'cycle-a', other)
        self.assertEqual((result.outcome, result.reason), (lw.REFUSED, 'LEASE_FENCED'))
        self.assertEqual(dest.writes, before)


class ChainStoreTest(unittest.TestCase):
    """The same protocol over the create-only chain adapter (F0), still in memory."""

    def make(self):
        import cycle_destination_lease_chain as chain
        port = chain.InMemoryObjectPort()
        return port, ls.LeaseManager(chain.CreateOnceChainLeaseStore(port, 'leases'), TTL), Destination()

    def test_lost_response_and_timeout_over_the_chain(self):
        port, manager, dest = self.make()
        port.lose_response_after_write = 1
        self.assertEqual(run(manager, dest, 'cycle-a').outcome, lw.WRITTEN)
        port.advance(TTL)
        port.fail_before_write = 1                       # the next acquisition times out, nothing written
        result = run(manager, dest, 'cycle-b', policy.WriteRequest('op-2', 'target-1', 'target-2'))
        self.assertEqual((result.outcome, result.reason), (lw.HOLD, 'HOLD_PRESENT'))
        self.assertEqual(len(dest.writes), 1)

    def test_two_cycles_over_the_chain_write_once(self):
        port, manager, dest = self.make()
        self.assertEqual(run(manager, dest, 'cycle-a').outcome, lw.WRITTEN)
        self.assertEqual(run(manager, dest, 'cycle-b').outcome, lw.ALREADY_APPLIED)
        self.assertEqual(len(dest.writes), 1)


if __name__ == '__main__':
    unittest.main()
