"""Cycle destination lease (#235): acquisition, expiry, fencing and lost responses, all in memory.

Synthetic destinations and holders; a fake store clock. No service is read or written. The in-memory
store makes its conditional writes atomic with a lock, which is the property a real store must give;
nothing here proves that a real store does.
"""
import importlib.util
import json
from pathlib import Path
import threading
import unittest

_SCRIPT = Path(__file__).resolve().parents[1] / 'pipeline/scripts/cycle_destination_lease.py'
spec = importlib.util.spec_from_file_location('cycle_destination_lease', _SCRIPT)
ls = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ls)

DEST = 'destination-dev'
TTL = 100


def make(start=0.0):
    store = ls.InMemoryLeaseStore(start)
    return store, ls.LeaseManager(store, TTL), ls.InMemoryFencedDestination()


class UnfencedDestination(ls.FencedDestination):
    """A destination with no token check, like a push that cannot carry one."""

    def __init__(self):
        self.writes = []

    def write(self, destination, key, payload, token):
        self.writes.append((payload, token))


class AcquireTest(unittest.TestCase):
    def test_first_token_is_one_and_second_holder_is_refused(self):
        store, manager, _ = make()
        first = manager.acquire(DEST, 'run-1')
        self.assertEqual((first.token, first.expires_at), (1, TTL))
        with self.assertRaises(ls.LeaseHeld):
            manager.acquire(DEST, 'run-2')
        with self.assertRaises(ls.LeaseHeld):
            manager.acquire(DEST, 'run-1')        # same holder: renew, not acquire

    def test_expiry_edge_and_token_increases(self):
        store, manager, _ = make()
        manager.acquire(DEST, 'run-1')
        store.advance(TTL - 1)
        with self.assertRaises(ls.LeaseHeld):
            manager.acquire(DEST, 'run-2')
        store.advance(1)                          # now == expires_at: expired
        self.assertEqual(manager.acquire(DEST, 'run-2').token, 2)

    def test_release_keeps_the_token_monotonic(self):
        store, manager, _ = make()
        first = manager.acquire(DEST, 'run-1')
        manager.release(first)
        second = manager.acquire(DEST, 'run-2')
        self.assertEqual(second.token, 2)
        manager.release(second)
        self.assertEqual(manager.acquire(DEST, 'run-3').token, 3)

    def test_destinations_are_independent(self):
        _, manager, _ = make()
        self.assertEqual(manager.acquire('dest-a', 'r').token, 1)
        self.assertEqual(manager.acquire('dest-b', 'r').token, 1)

    def test_bad_names_are_refused(self):
        _, manager, _ = make()
        for dest in ('', 'a/b', 'a b', None, 'x' * 129):
            with self.assertRaises(ValueError):
                manager.acquire(dest, 'run')
        for holder in ('', 'a b', None):
            with self.assertRaises(ValueError):
                manager.acquire(DEST, holder)
        for ttl in (0, True, ls.MAX_TTL_SECONDS + 1, 1.5):
            with self.assertRaises(ValueError):
                ls.LeaseManager(ls.InMemoryLeaseStore(), ttl)

    def test_corrupt_record_is_never_overwritten(self):
        store, manager, _ = make()
        store.create(DEST, b'not json')
        with self.assertRaises(ls.LeaseRecordInvalid):
            manager.acquire(DEST, 'run-1')
        self.assertEqual(store.read(DEST)[0], b'not json')

    def test_record_codec_is_strict(self):
        good = ls.LeaseRecord(DEST, 'run-1', 1, 0, 10)
        self.assertEqual(ls.decode_lease(ls.encode_lease(good)), good)
        doc = json.loads(ls.encode_lease(good))
        for change in ({'schema_version': True}, {'token': 0}, {'token': True}, {'token': '1'}, {'released': 1},
                       {'expires_at': -1}, {'schema_version': 2}, {'extra': 1}, {'destination': 'a/b'}):
            bad = dict(doc, **change)
            with self.subTest(change), self.assertRaises(ls.LeaseRecordInvalid):
                ls.decode_lease(json.dumps(bad))
        missing = dict(doc)
        del missing['holder']
        with self.assertRaises(ls.LeaseRecordInvalid):
            ls.decode_lease(json.dumps(missing))

    def test_record_for_another_destination_is_refused(self):
        store, manager, _ = make()
        store.create(DEST, ls.encode_lease(ls.LeaseRecord('other', 'r', 1, 0, 5)))
        with self.assertRaises(ls.LeaseRecordInvalid):
            manager.acquire(DEST, 'run-1')


class RenewReleaseTest(unittest.TestCase):
    def test_renew_extends_and_keeps_the_token(self):
        store, manager, _ = make()
        lease = manager.acquire(DEST, 'run-1')
        store.advance(50)
        renewed = manager.renew(lease)
        self.assertEqual((renewed.token, renewed.expires_at), (1, 50 + TTL))
        store.advance(TTL - 1)
        with self.assertRaises(ls.LeaseHeld):
            manager.acquire(DEST, 'run-2')

    def test_renew_after_expiry_is_lost_even_if_nobody_took_it(self):
        store, manager, _ = make()
        lease = manager.acquire(DEST, 'run-1')
        store.advance(TTL)
        with self.assertRaises(ls.LeaseLost):
            manager.renew(lease)

    def test_renew_and_release_by_a_displaced_holder_are_lost(self):
        store, manager, _ = make()
        old = manager.acquire(DEST, 'run-1')
        store.advance(TTL)
        manager.acquire(DEST, 'run-2')
        for action in (manager.renew, manager.release):
            with self.assertRaises(ls.LeaseLost):
                action(old)

    def test_release_rereads_the_record_after_a_renewal(self):
        store, manager, _ = make()
        lease = manager.acquire(DEST, 'run-1')
        manager.renew(lease)                     # version moved on, the old handle is behind
        manager.release(lease)                   # same holder and token: allowed, re-read inside
        self.assertTrue(ls.decode_lease(store.read(DEST)[0]).released)


class LostResponseTest(unittest.TestCase):
    def test_acquire_whose_response_was_lost_is_confirmed_by_read_back(self):
        store, manager, _ = make()
        store.lose_response_after_write = 1
        lease = manager.acquire(DEST, 'run-1')
        self.assertEqual(lease.token, 1)
        with self.assertRaises(ls.LeaseHeld):
            manager.acquire(DEST, 'run-2')

    def test_takeover_with_lost_response_is_confirmed_too(self):
        store, manager, _ = make()
        manager.acquire(DEST, 'run-1')
        store.advance(TTL)
        store.lose_response_after_write = 1
        self.assertEqual(manager.acquire(DEST, 'run-2').token, 2)


class HookedStore(ls.InMemoryLeaseStore):
    """Runs ``hook`` right after the Nth read, so another actor moves in between a read and a write."""

    def __init__(self, start=0.0):
        super().__init__(start)
        self.reads = 0
        self.hook_at = None
        self.hook = None

    def read(self, key):
        found = super().read(key)
        self.reads += 1
        if self.hook_at == self.reads:
            self.hook()
        return found


class InterleavingTest(unittest.TestCase):
    def test_creator_loses_to_an_acquirer_that_moves_in_after_its_read(self):
        store = HookedStore()
        manager = ls.LeaseManager(store, TTL)
        rival = ls.LeaseManager(store, TTL)
        store.hook_at, store.hook = 1, lambda: rival.acquire(DEST, 'run-rival')
        with self.assertRaises(ls.LeaseHeld):
            manager.acquire(DEST, 'run-1')
        self.assertEqual(ls.decode_lease(store.read(DEST)[0]).holder, 'run-rival')

    def test_taker_loses_to_a_takeover_that_moves_in_after_its_read(self):
        store = HookedStore()
        manager = ls.LeaseManager(store, TTL)
        manager.acquire(DEST, 'run-old')
        store.advance(TTL)
        store.hook_at, store.hook = store.reads + 1, lambda: ls.LeaseManager(store, TTL).acquire(DEST, 'run-rival')
        with self.assertRaises(ls.LeaseHeld):
            manager.acquire(DEST, 'run-1')
        self.assertEqual(ls.decode_lease(store.read(DEST)[0]).token, 2)

    def test_renew_and_release_lose_to_a_change_after_their_read(self):
        for action in ('renew', 'release'):
            store = HookedStore()
            manager = ls.LeaseManager(store, TTL)
            lease = manager.acquire(DEST, 'run-1')
            def other_actor():
                key = DEST
                data, version = ls.InMemoryLeaseStore.read(store, key)
                store.replace(key, data, version)       # same content, new version
            store.hook_at, store.hook = store.reads + 1, other_actor
            with self.subTest(action), self.assertRaises(ls.LeaseLost):
                getattr(manager, action)(lease)

    def test_lost_response_where_the_write_did_not_land_is_not_ownership(self):
        class Dropping(ls.InMemoryLeaseStore):
            def create(self, key, data):
                # another holder got there; this caller's response is lost and its write never landed
                super().create(key, ls.encode_lease(ls.LeaseRecord(DEST, 'run-rival', 1, 0, TTL)))
                raise ls.StoreIndeterminate('lost')
        manager = ls.LeaseManager(Dropping(), TTL)
        with self.assertRaises(ls.LeaseHeld):
            manager.acquire(DEST, 'run-1')

    def test_lost_response_without_a_write_does_not_confirm_an_expired_record_of_the_same_holder(self):
        # the store lost the answer and wrote nothing; the record still shows this holder at the OLD token, expired.
        # Only the token tells that apart from an acquisition that landed (read-back must match holder AND token).
        class DroppingReplace(ls.InMemoryLeaseStore):
            def replace(self, key, data, expected_version):
                raise ls.StoreIndeterminate('lost, nothing written')
        store = DroppingReplace()
        manager = ls.LeaseManager(store, TTL)
        first = manager.acquire(DEST, 'run-1')
        store.advance(TTL)                        # expired: the same holder tries again and would be token 2
        before = store.read(DEST)
        with self.assertRaises(ls.LeaseHeld):
            manager.acquire(DEST, 'run-1')
        self.assertEqual(store.read(DEST), before)   # nothing was written, so nothing was acquired
        record = ls.decode_lease(before[0])
        self.assertEqual((record.holder, record.token, first.token), ('run-1', 1, 1))
        # no write right exists: a rival takes over at token 2 and the fenced destination refuses the old token
        plain, destination = ls.InMemoryLeaseStore(0.0), ls.InMemoryFencedDestination()
        plain_manager = ls.LeaseManager(plain, TTL)
        plain_manager.acquire(DEST, 'run-1')
        plain.advance(TTL)
        second = plain_manager.acquire(DEST, 'run-2')
        ls.fenced_write(destination, second, 'k', b'new')
        with self.assertRaises(ls.StaleToken):
            ls.fenced_write(destination, first, 'k', b'old')
        self.assertEqual(second.token, 2)

    def test_same_holder_with_an_older_token_cannot_renew(self):
        store, manager, _ = make()
        old = manager.acquire(DEST, 'run-1')
        store.advance(TTL)
        manager.acquire(DEST, 'run-1')           # same holder name, token 2
        with self.assertRaises(ls.LeaseLost):
            manager.renew(old)

    def test_released_lease_cannot_be_renewed_or_released_again(self):
        _, manager, _ = make()
        lease = manager.acquire(DEST, 'run-1')
        manager.release(lease)
        for action in (manager.renew, manager.release):
            with self.assertRaises(ls.LeaseLost):
                action(lease)


class PortSemanticsTest(unittest.TestCase):
    """B-3: the port separates refusal before any effect from detection after a stored effect."""

    def test_persisted_then_fenced_is_not_a_refusal(self):
        error = ls.PersistedThenFenced('destination-dev', 'key', 1, 2)
        self.assertNotIsInstance(error, ls.StaleToken)
        self.assertNotIsInstance(error, ls.LeaseError)
        self.assertEqual((error.destination, error.key, error.token, error.fence_token),
                         ('destination-dev', 'key', 1, 2))

    def test_double_refuses_before_writing_and_never_stores_a_stale_effect(self):
        _, manager, destination = make()
        old = manager.acquire('destination-dev', 'a')
        ls.fenced_write(destination, ls.Lease('destination-dev', 'b', 2, 0), 'key', 'new')
        before = list(destination.writes)
        with self.assertRaises(ls.StaleToken):
            ls.fenced_write(destination, old, 'key', 'late')
        self.assertEqual(destination.writes, before)
        self.assertFalse(destination.stale_effect('destination-dev', 'key'))

    def test_a_port_that_cannot_inspect_says_so(self):
        with self.assertRaises(NotImplementedError):
            UnfencedDestination().stale_effect('destination-dev', 'key')

    def test_module_text_promises_detection_not_atomic_exclusion(self):
        self.assertNotIn('atomically with the write', ls.FencedDestination.__doc__)
        self.assertIn('DETECTION', ls.FencedDestination.__doc__)


class StoreDoubleTest(unittest.TestCase):
    def test_conditional_writes_are_conditional(self):
        store = ls.InMemoryLeaseStore()
        version = store.create('k', b'1')
        with self.assertRaises(ls.AlreadyExists):
            store.create('k', b'2')
        with self.assertRaises(ls.VersionMismatch):
            store.replace('k', b'3', 'wrong')
        with self.assertRaises(ls.VersionMismatch):
            store.replace('absent', b'3', version)
        store.replace('k', b'4', version)
        self.assertEqual(store.read('k')[0], b'4')


class ConcurrencyTest(unittest.TestCase):
    def test_racing_acquirers_one_winner_and_no_conflicting_write(self):
        for _ in range(30):
            store, manager, destination = make()
            barrier = threading.Barrier(8)
            winners, losers = [], []

            def worker(index):
                barrier.wait()
                try:
                    lease = manager.acquire(DEST, f'run-{index}')
                except ls.LeaseHeld:
                    losers.append(index)
                    return
                winners.append(lease)
                ls.fenced_write(destination, lease, 'key', f'writer-{index}')

            threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            self.assertEqual((len(winners), len(losers)), (1, 7))
            self.assertEqual(len(destination.writes), 1)
            self.assertEqual(destination.objects[(DEST, 'key')], f'writer-{winners[0].holder.split("-")[1]}')

    def test_racing_takeovers_of_an_expired_lease_one_winner(self):
        for _ in range(30):
            store, manager, _ = make()
            manager.acquire(DEST, 'run-old')
            store.advance(TTL)
            barrier = threading.Barrier(6)
            results = []

            def worker(index):
                barrier.wait()
                try:
                    results.append(manager.acquire(DEST, f'run-{index}').token)
                except ls.LeaseHeld:
                    results.append(None)
                except Exception as exc:       # any other error is a failure of the protocol
                    results.append(exc)

            threads = [threading.Thread(target=worker, args=(i,)) for i in range(6)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            self.assertEqual(sorted(r for r in results if r is not None), [2])
            self.assertEqual(len(results), 6)
            self.assertFalse([r for r in results if isinstance(r, Exception)])


class FencingTest(unittest.TestCase):
    def displaced(self):
        store, manager, destination = make()
        old = manager.acquire(DEST, 'run-old')
        ls.fenced_write(destination, old, 'key', 'old-1')
        store.advance(TTL)                       # the old holder is paused; its lease expires
        new = manager.acquire(DEST, 'run-new')
        return store, manager, destination, old, new

    def test_expired_lease_alone_does_not_exclude_the_old_writer_but_fencing_does(self):
        _, _, destination, old, new = self.displaced()
        # the old holder's own handle still says it is valid: it cannot know it was displaced
        self.assertEqual((old.token, new.token), (1, 2))
        ls.fenced_write(destination, new, 'key', 'new-1')
        with self.assertRaises(ls.StaleToken):
            ls.fenced_write(destination, old, 'key', 'old-2')
        self.assertEqual(destination.objects[(DEST, 'key')], 'new-1')
        self.assertEqual([w[3] for w in destination.writes], [1, 2])

    def test_without_a_token_check_the_expired_writer_does_write(self):
        store, manager, _ = make()
        unfenced = UnfencedDestination()
        old = manager.acquire(DEST, 'run-old')
        store.advance(TTL)
        new = manager.acquire(DEST, 'run-new')
        ls.fenced_write(unfenced, new, 'key', 'new')
        ls.fenced_write(unfenced, old, 'key', 'old')         # nothing stops it: the limit of the lease
        self.assertEqual([w[0] for w in unfenced.writes], ['new', 'old'])

    def test_a_check_before_the_write_is_not_the_guarantee(self):
        store, manager, destination, old, new = self.displaced()
        # the old holder's handle looks valid to itself; only the destination can refuse it
        ls.fenced_write(destination, new, 'key', 'new')
        with self.assertRaises(ls.StaleToken):
            ls.fenced_write(destination, old, 'key', 'late')

    def test_same_holder_may_write_repeatedly_with_its_token(self):
        _, manager, destination = make()
        lease = manager.acquire(DEST, 'run-1')
        for payload in ('a', 'b'):
            ls.fenced_write(destination, lease, 'key', payload)
        self.assertEqual(len(destination.writes), 2)

    def test_fence_is_per_destination(self):
        store, manager, destination = make()
        a = manager.acquire('dest-a', 'r')
        store.advance(TTL)
        a2 = manager.acquire('dest-a', 'r2')
        b = manager.acquire('dest-b', 'r')
        ls.fenced_write(destination, a2, 'key', 'a2')
        ls.fenced_write(destination, b, 'key', 'ok')      # token 1 on dest-b is not stale by dest-a's 2
        with self.assertRaises(ls.StaleToken):
            ls.fenced_write(destination, a, 'key', 'no')

    def test_write_by_a_stale_writer_during_a_race_is_rejected(self):
        for _ in range(30):
            store, manager, destination, old, new = self.displaced()
            barrier = threading.Barrier(2)
            outcome = {}

            def new_writer():
                barrier.wait()
                ls.fenced_write(destination, new, 'key', 'new')

            def old_writer():
                barrier.wait()
                try:
                    ls.fenced_write(destination, old, 'key', 'old-late')
                except ls.StaleToken:
                    outcome['rejected'] = True

            threads = [threading.Thread(target=new_writer), threading.Thread(target=old_writer)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            tokens = [w[3] for w in destination.writes]
            self.assertEqual(tokens, sorted(tokens))           # never a lower token after a higher one
            self.assertEqual(destination.objects[(DEST, 'key')], 'new')


if __name__ == '__main__':
    unittest.main()
