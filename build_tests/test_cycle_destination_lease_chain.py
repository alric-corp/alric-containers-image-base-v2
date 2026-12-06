"""Create-once chain lease adapter (#235, F0): port conformance and chain-specific proofs, all in memory.

Synthetic destinations, holders and prefix; a fake store clock. No service is read or written. The object
double makes ``put_if_absent`` atomic with a lock, which is the property a real store must give; nothing
here proves that a real store does, nor the storage clock, nor fencing at a real destination.
"""
import importlib.util
from pathlib import Path
import threading
import unittest

_SCRIPTS = Path(__file__).resolve().parents[1] / 'pipeline/scripts'


def _load(name, file):
    spec = importlib.util.spec_from_file_location(name, _SCRIPTS / file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


chain = _load('cycle_destination_lease_chain_under_test', 'cycle_destination_lease_chain.py')
ls = chain.lease
rp = _load('cycle_retry_policy_for_chain', 'cycle_retry_policy.py')

DEST = 'destination-dev'
PREFIX = 'leases/synthetic'
TTL = 100


class StrictPort(chain.ObjectPort):
    """Lets the adapter reach the four port methods and nothing else (no delete, no overwrite)."""

    def __init__(self, inner):
        self.inner = inner

    def get(self, key):
        return self.inner.get(key)

    def list_prefix(self, prefix):
        return self.inner.list_prefix(prefix)

    def put_if_absent(self, key, data):
        return self.inner.put_if_absent(key, data)

    def server_time(self):
        return self.inner.server_time()


class MemoryFlavour:
    def build(self, start=0.0):
        self.store = ls.InMemoryLeaseStore(start)
        return self.store

    def advance(self, seconds):
        self.store.advance(seconds)

    def lose_response(self, count=1):
        self.store.lose_response_after_write = count


class ChainFlavour:
    def build(self, start=0.0):
        self.port = chain.InMemoryObjectPort(start)
        self.store = chain.CreateOnceChainLeaseStore(StrictPort(self.port), PREFIX)
        return self.store

    def advance(self, seconds):
        self.port.advance(seconds)

    def lose_response(self, count=1):
        self.port.lose_response_after_write = count


class PortConformance:
    """Scenarios every ``LeaseStore`` must satisfy under ``LeaseManager``."""

    def setUp(self):
        self.store = self.build()
        self.manager = ls.LeaseManager(self.store, TTL)

    def test_first_token_is_one_and_second_holder_is_refused(self):
        first = self.manager.acquire(DEST, 'run-1')
        self.assertEqual((first.token, first.expires_at), (1, TTL))
        with self.assertRaises(ls.LeaseHeld):
            self.manager.acquire(DEST, 'run-2')
        with self.assertRaises(ls.LeaseHeld):
            self.manager.acquire(DEST, 'run-1')

    def test_expiry_edge_and_token_increases(self):
        self.manager.acquire(DEST, 'run-1')
        self.advance(TTL - 1)
        with self.assertRaises(ls.LeaseHeld):
            self.manager.acquire(DEST, 'run-2')
        self.advance(1)
        self.assertEqual(self.manager.acquire(DEST, 'run-2').token, 2)

    def test_release_keeps_the_token_monotonic(self):
        first = self.manager.acquire(DEST, 'run-1')
        self.manager.release(first)
        second = self.manager.acquire(DEST, 'run-2')
        self.assertEqual(second.token, 2)
        self.manager.release(second)
        self.assertEqual(self.manager.acquire(DEST, 'run-3').token, 3)

    def test_destinations_are_independent(self):
        self.assertEqual(self.manager.acquire('dest-a', 'r').token, 1)
        self.assertEqual(self.manager.acquire('dest-b', 'r').token, 1)

    def test_renewal_extends_expiry_and_keeps_the_token(self):
        lease = self.manager.acquire(DEST, 'run-1')
        self.advance(60)
        renewed = self.manager.renew(lease)
        self.assertEqual((renewed.token, renewed.expires_at), (1, 60 + TTL))
        self.advance(TTL - 1)
        with self.assertRaises(ls.LeaseHeld):
            self.manager.acquire(DEST, 'run-2')

    def test_renewal_after_expiry_or_takeover_is_lost(self):
        lease = self.manager.acquire(DEST, 'run-1')
        self.advance(TTL)
        with self.assertRaises(ls.LeaseLost):
            self.manager.renew(lease)
        taken = self.manager.acquire(DEST, 'run-2')
        self.assertEqual(taken.token, 2)
        with self.assertRaises(ls.LeaseLost):
            self.manager.renew(lease)
        with self.assertRaises(ls.LeaseLost):
            self.manager.release(lease)

    def test_release_of_a_lease_makes_it_available(self):
        lease = self.manager.acquire(DEST, 'run-1')
        self.manager.release(lease)
        self.assertEqual(self.manager.acquire(DEST, 'run-2').token, 2)
        with self.assertRaises(ls.LeaseLost):
            self.manager.release(lease)

    def test_lost_response_after_the_write_is_confirmed_by_a_read_back(self):
        self.lose_response()
        lease = self.manager.acquire(DEST, 'run-1')
        self.assertEqual(lease.token, 1)
        with self.assertRaises(ls.LeaseHeld):
            self.manager.acquire(DEST, 'run-2')

    def test_lost_response_on_takeover_is_confirmed_with_the_new_token(self):
        self.manager.acquire(DEST, 'run-1')
        self.advance(TTL)
        self.lose_response()
        self.assertEqual(self.manager.acquire(DEST, 'run-2').token, 2)

    def test_fencing_token_is_monotonic_and_a_fenced_destination_refuses_the_old_one(self):
        destination = ls.InMemoryFencedDestination()
        old = self.manager.acquire(DEST, 'run-1')
        ls.fenced_write(destination, old, 'k', b'old')
        self.advance(TTL)
        new = self.manager.acquire(DEST, 'run-2')
        ls.fenced_write(destination, new, 'k', b'new')
        with self.assertRaises(ls.StaleToken):
            ls.fenced_write(destination, old, 'k', b'late')
        self.assertEqual(destination.objects[(DEST, 'k')], b'new')

    def test_bad_names_are_refused(self):
        for dest in ('', 'a/b', 'a b', None, 'x' * 129):
            with self.assertRaises(ValueError):
                self.manager.acquire(dest, 'run')
        for holder in ('', 'a b', None):
            with self.assertRaises(ValueError):
                self.manager.acquire(DEST, holder)


class MemoryStoreConformanceTest(PortConformance, MemoryFlavour, unittest.TestCase):
    pass


class ChainStoreConformanceTest(PortConformance, ChainFlavour, unittest.TestCase):
    pass


class ChainTestCase(ChainFlavour, unittest.TestCase):
    def setUp(self):
        self.store = self.build()
        self.manager = ls.LeaseManager(self.store, TTL)
        self.key = f'{PREFIX}/{DEST}/'

    def put_count(self):
        return len(self.port.puts)


class ChainLayoutTest(ChainTestCase):
    def test_every_version_is_its_own_object_and_nothing_is_changed_or_removed(self):
        lease = self.manager.acquire(DEST, 'run-1')
        first = dict(self.port.objects)
        self.assertEqual(sorted(first), [f'{self.key}000000000001.json'])
        lease = self.manager.renew(lease)
        self.manager.release(lease)
        self.advance(1)
        self.manager.acquire(DEST, 'run-2')
        self.assertEqual(sorted(self.port.objects), [f'{self.key}00000000000{n}.json' for n in (1, 2, 3, 4)])
        for key, data in first.items():
            self.assertEqual(self.port.objects[key], data)
        self.assertTrue(all(accepted for _, accepted in self.port.puts))

    def test_the_object_port_has_no_delete_or_overwrite(self):
        self.assertEqual({n for n in vars(chain.ObjectPort) if not n.startswith('_')},
                         {'get', 'list_prefix', 'put_if_absent', 'server_time'})
        self.assertFalse(hasattr(chain.InMemoryObjectPort, 'delete'))

    def test_read_returns_the_highest_version_even_if_the_listing_is_descending(self):
        lease = self.manager.acquire(DEST, 'run-1')
        self.manager.renew(lease)
        self.port.reverse_listing = True
        data, version = self.store.read(DEST)
        self.assertEqual(version, '2')
        self.assertEqual(ls.decode_lease(data).expires_at, TTL)

    def test_create_writes_version_one_and_replace_writes_the_next(self):
        self.assertEqual(self.store.create(DEST, b'{}'), '1')
        self.assertEqual(self.store.replace(DEST, b'{}', '1'), '2')
        self.assertEqual(sorted(self.port.objects), [f'{self.key}00000000000{n}.json' for n in (1, 2)])

    def test_replace_with_an_old_version_is_a_version_mismatch_and_writes_nothing(self):
        self.store.create(DEST, b'a')
        self.store.replace(DEST, b'b', '1')
        with self.assertRaises(ls.VersionMismatch):
            self.store.replace(DEST, b'c', '1')
        self.assertEqual(self.port.objects[f'{self.key}000000000002.json'], b'b')
        self.assertEqual(len(self.port.objects), 2)

    def test_create_over_an_existing_chain_is_already_exists(self):
        self.store.create(DEST, b'a')
        with self.assertRaises(ls.AlreadyExists):
            self.store.create(DEST, b'b')
        self.assertEqual(self.port.objects[f'{self.key}000000000001.json'], b'a')

    def test_a_different_destination_prefix_does_not_leak_into_the_chain(self):
        self.manager.acquire('dest', 'run-1')
        self.manager.acquire('dest.2', 'run-1')
        self.assertEqual(self.store.read('dest')[1], '1')
        self.assertEqual(self.store.read('dest.2')[1], '1')


class ChainInputGuardTest(ChainTestCase):
    def test_bad_expected_version_is_refused_before_any_write(self):
        for bad in (None, 1, '', '0', '01', '-1', 'a', '1.0', '1' * 13):
            with self.assertRaises(ValueError):
                self.store.replace(DEST, b'x', bad)
        self.assertEqual(self.put_count(), 0)

    def test_replace_of_a_version_that_is_not_in_the_chain_is_a_mismatch_and_writes_nothing(self):
        self.manager.acquire(DEST, 'run-1')
        before = dict(self.port.objects)
        puts = self.put_count()
        for bad in ('2', '5', '999999999998'):
            with self.assertRaises(ls.VersionMismatch):
                self.store.replace(DEST, b'x', bad)
        with self.assertRaises(ls.VersionMismatch):
            chain.CreateOnceChainLeaseStore(self.port, PREFIX).replace('empty-dest', b'x', '1')
        self.assertEqual((self.port.objects, self.put_count()), (before, puts))
        self.assertEqual(self.store.read(DEST)[1], '1')          # the chain is still readable
        self.assertEqual(self.store.replace(DEST, b'y', '1'), '2')

    def test_replace_get_that_times_out_is_unknown_and_writes_nothing(self):
        self.manager.acquire(DEST, 'run-1')
        puts = self.put_count()

        def boom(key):
            raise TimeoutError('slow')
        self.port.get = boom
        with self.assertRaises(ls.StoreIndeterminate):
            self.store.replace(DEST, b'x', '1')
        self.assertEqual(self.put_count(), puts)

    def test_the_last_representable_version_cannot_be_extended(self):
        self.port.objects[f'{self.key}999999999999.json'] = b'x'      # the version exists; only seq+1 is out of range
        with self.assertRaises(ValueError):
            self.store.replace(DEST, b'x', '999999999999')
        self.assertEqual(self.put_count(), 0)

    def test_bad_destination_prefix_and_data_are_refused(self):
        for dest in ('', 'a/b', '../x', 'a b', None, '.', '..'):
            for call in (lambda d=dest: self.store.read(d), lambda d=dest: self.store.create(d, b'x'),
                         lambda d=dest: self.store.replace(d, b'x', '1')):
                with self.assertRaises(ValueError):
                    call()
        for prefix in ('', '/a', 'a/', 'a//b', 'a b', '..', '.', 'a/..', './a', 'a/./b', None, 'a/b/c/d/e'):
            with self.assertRaises(ValueError):
                chain.CreateOnceChainLeaseStore(self.port, prefix)
        for data in ('text', None, bytearray(b'x')):
            with self.assertRaises(ValueError):
                self.store.create(DEST, data)
        self.assertEqual(self.put_count(), 0)


class ChainInvalidChainTest(ChainTestCase):
    @staticmethod
    def valid(token):
        """A well-formed, already expired record, so only the chain shape can make the acquisition refuse."""
        return ls.encode_lease(ls.LeaseRecord(DEST, 'run-9', token, 0.0, 1.0))

    def acquire_refused(self, error):
        before = dict(self.port.objects)
        puts = self.put_count()
        with self.assertRaises(error):
            self.manager.acquire(DEST, 'run-1')
        self.assertEqual(self.port.objects, before)
        self.assertEqual(self.put_count(), puts)

    def test_a_name_outside_the_pattern_holds_and_nothing_is_written(self):
        for name in ('000000000001.json.bak', '1.json', '000000000001.txt', 'sub/000000000001.json'):
            port = self.port
            port.objects[f'{self.key}{name}'] = b'x'
            self.acquire_refused(ls.LeaseRecordInvalid)
            del port.objects[f'{self.key}{name}']

    def test_a_hole_in_the_sequence_holds_and_nothing_is_written(self):
        self.port.objects[f'{self.key}000000000002.json'] = self.valid(2)
        self.acquire_refused(ls.LeaseRecordInvalid)

    def test_a_hole_after_a_valid_start_holds(self):
        self.manager.acquire(DEST, 'run-1')
        self.port.objects[f'{self.key}000000000003.json'] = self.valid(3)
        self.advance(TTL)
        self.acquire_refused(ls.LeaseRecordInvalid)

    def test_a_listed_key_that_is_not_text_holds_without_a_crash(self):
        for key in (b'bytes', 7, None):
            self.port.list_prefix = lambda prefix, k=key: [k]
            self.acquire_refused(ls.LeaseRecordInvalid)

    def test_an_unreadable_record_is_never_overwritten(self):
        self.port.objects[f'{self.key}000000000001.json'] = b'not json'
        self.acquire_refused(ls.LeaseRecordInvalid)

    def test_a_record_for_another_destination_holds(self):
        other = ls.encode_lease(ls.LeaseRecord('another', 'run-9', 1, 0.0, 10.0))
        self.port.objects[f'{self.key}000000000001.json'] = other
        self.acquire_refused(ls.LeaseRecordInvalid)

    def test_a_listed_version_that_cannot_be_read_is_indeterminate_not_absent(self):
        self.manager.acquire(DEST, 'run-1')
        self.port.hide_from_get.add(f'{self.key}000000000001.json')
        self.advance(TTL)
        self.acquire_refused(ls.StoreIndeterminate)


class ChainRaceTest(ChainTestCase):
    def test_two_writers_that_both_saw_an_empty_chain_have_exactly_one_winner(self):
        other = ls.LeaseManager(chain.CreateOnceChainLeaseStore(self.port, PREFIX), TTL)
        winners = []

        def rival():
            winners.append(other.acquire(DEST, 'run-2'))

        self.port.after_list = rival            # run-2 acquires between run-1's listing and its write
        with self.assertRaises(ls.LeaseHeld):
            self.manager.acquire(DEST, 'run-1')
        self.assertEqual([w.holder for w in winners], ['run-2'])
        self.assertEqual(self.store.read(DEST)[1], '1')
        self.assertEqual(ls.decode_lease(self.store.read(DEST)[0]).holder, 'run-2')
        self.assertEqual([accepted for _, accepted in self.port.puts], [True, False])

    def test_two_takeovers_of_the_same_expired_version_have_one_winner_and_one_token(self):
        self.manager.acquire(DEST, 'run-1')
        self.advance(TTL)
        other = ls.LeaseManager(chain.CreateOnceChainLeaseStore(self.port, PREFIX), TTL)
        winners = []
        self.port.after_list = lambda: winners.append(other.acquire(DEST, 'run-3'))
        with self.assertRaises(ls.LeaseHeld):
            self.manager.acquire(DEST, 'run-2')
        self.assertEqual([(w.holder, w.token) for w in winners], [('run-3', 2)])
        self.assertEqual(len(self.port.objects), 2)

    def test_many_threads_racing_for_one_destination_have_exactly_one_winner(self):
        barrier = threading.Barrier(8)
        results = []

        def go(n):
            manager = ls.LeaseManager(chain.CreateOnceChainLeaseStore(self.port, PREFIX), TTL)
            barrier.wait()
            try:
                results.append(manager.acquire(DEST, f'run-{n}').token)
            except ls.LeaseHeld:
                results.append(None)

        threads = [threading.Thread(target=go, args=(n,)) for n in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual([r for r in results if r is not None], [1])
        self.assertEqual(len(self.port.objects), 1)


class ChainUnknownStateTest(ChainTestCase):
    def test_timeout_before_the_write_is_unconfirmed_and_nothing_is_held(self):
        self.port.fail_before_write = 1
        with self.assertRaises(ls.LeaseHeld):
            self.manager.acquire(DEST, 'run-1')
        self.assertEqual(self.port.objects, {})
        self.assertEqual(self.manager.acquire(DEST, 'run-1').token, 1)

    def test_a_takeover_with_a_lost_response_keeps_tokens_monotonic_for_the_next_holder(self):
        self.manager.acquire(DEST, 'run-1')
        self.advance(TTL)
        other = ls.LeaseManager(chain.CreateOnceChainLeaseStore(self.port, PREFIX), TTL)
        self.port.lose_response_after_write = 1
        self.assertEqual(other.acquire(DEST, 'run-2').token, 2)
        self.advance(TTL)
        self.assertEqual(self.manager.acquire(DEST, 'run-1').token, 3)

    def test_timeout_on_renewal_surfaces_as_unknown_and_the_record_is_unchanged(self):
        lease = self.manager.acquire(DEST, 'run-1')
        self.advance(10)
        self.port.fail_before_write = 1
        with self.assertRaises(ls.StoreIndeterminate):
            self.manager.renew(lease)
        self.assertEqual(ls.decode_lease(self.store.read(DEST)[0]).expires_at, TTL)
        self.assertEqual(self.manager.renew(lease).expires_at, 10 + TTL)

    def test_lost_response_on_renewal_took_effect_and_is_visible_on_read(self):
        lease = self.manager.acquire(DEST, 'run-1')
        self.advance(10)
        self.port.lose_response_after_write = 1
        with self.assertRaises(ls.StoreIndeterminate):
            self.manager.renew(lease)
        self.assertEqual(ls.decode_lease(self.store.read(DEST)[0]).expires_at, 10 + TTL)

    def test_a_connection_error_on_listing_is_unknown_not_empty(self):
        def boom(prefix):
            raise ConnectionError('reset')
        self.port.list_prefix = boom
        with self.assertRaises(ls.StoreIndeterminate):
            self.manager.acquire(DEST, 'run-1')
        self.assertEqual(self.port.objects, {})

    def test_a_clock_without_a_usable_value_is_unknown_and_nothing_is_written(self):
        for bad in (None, float('nan'), float('inf'), True, 'now'):
            self.port.now = bad
            with self.assertRaises(ls.StoreIndeterminate):
                self.manager.acquire(DEST, 'run-1')
        self.assertEqual(self.port.objects, {})

    def test_a_clock_that_goes_backwards_never_makes_the_token_go_backwards(self):
        self.manager.acquire(DEST, 'run-1')
        self.advance(TTL)
        self.assertEqual(self.manager.acquire(DEST, 'run-2').token, 2)
        self.port.now = 1.0                     # out-of-order reading: the new holder still holds
        with self.assertRaises(ls.LeaseHeld):
            self.manager.acquire(DEST, 'run-3')
        self.port.now = 10 * TTL
        self.assertEqual(self.manager.acquire(DEST, 'run-3').token, 3)


class ChainRecoveryTest(ChainTestCase):
    """A lost runner: the lease expires, another holder takes over, and reconciles before repeating."""

    def request(self):
        return rp.WriteRequest('op-1', 'state-0', 'state-1')

    def test_takeover_after_a_lost_runner_reconciles_before_writing(self):
        destination = ls.InMemoryFencedDestination()
        lost = self.manager.acquire(DEST, 'run-1')
        self.assertEqual(lost.token, 1)
        # run-1 is lost before it wrote anything: planned_from is still there
        self.advance(TTL)
        new = self.manager.acquire(DEST, 'run-2')
        self.assertEqual(new.token, 2)
        record = rp.OperationRecord(self.request(), rp.STARTED)
        self.assertEqual(rp.reconcile(self.request(), record, rp.Observed('state-0', True)), rp.NOT_APPLIED)
        decision = rp.decide_write(self.request(), record, rp.Observed('state-0', True))
        self.assertEqual(decision.action, rp.WRITE)
        ls.fenced_write(destination, new, 'k', b'state-1')
        with self.assertRaises(ls.StaleToken):
            ls.fenced_write(destination, lost, 'k', b'late')       # the late write of the lost runner

    def test_takeover_does_not_repeat_a_write_that_already_landed(self):
        lost = self.manager.acquire(DEST, 'run-1')
        self.advance(TTL)
        self.manager.acquire(DEST, 'run-2')
        record = rp.OperationRecord(self.request(), rp.STARTED)
        observed = rp.Observed('state-1', True)
        self.assertEqual(rp.reconcile(self.request(), record, observed), rp.COMPLETED)
        self.assertEqual(rp.decide_write(self.request(), record, observed).action, rp.SKIP_ALREADY_APPLIED)
        self.assertEqual(lost.token, 1)

    def test_takeover_holds_on_a_diverged_or_unread_destination(self):
        self.manager.acquire(DEST, 'run-1')
        self.advance(TTL)
        self.manager.acquire(DEST, 'run-2')
        record = rp.OperationRecord(self.request(), rp.STARTED)
        self.assertEqual(rp.reconcile(self.request(), record, rp.Observed('state-9', True)), rp.DIVERGED)
        self.assertEqual(rp.reconcile(self.request(), record, rp.Observed(None, False)), rp.INDETERMINATE)

    def test_a_destination_without_a_token_check_does_not_exclude_the_old_holder(self):
        """The limit: this lease alone does not fence a destination that cannot carry the token."""
        writes = []

        class Unfenced(ls.FencedDestination):
            def write(self, destination, key, payload, token):
                writes.append(token)

        old = self.manager.acquire(DEST, 'run-1')
        self.advance(TTL)
        new = self.manager.acquire(DEST, 'run-2')
        ls.fenced_write(Unfenced(), new, 'k', b'a')
        ls.fenced_write(Unfenced(), old, 'k', b'late')
        self.assertEqual(writes, [2, 1])


if __name__ == '__main__':
    unittest.main()
