"""Cycle lease scenarios (#235): leased_write over the F0 chain and the CAS destination, in memory.

Synthetic names, no sleep: the store clock is a number the tests advance. Nothing here proves that a real
store is atomic, that its clock is the one used here, or what a real runner loss looks like.
"""
import sys
from pathlib import Path
import threading
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'pipeline/scripts'))
import cycle_destination_lease as ls  # noqa: E402
import cycle_destination_lease_chain as chain  # noqa: E402
import cycle_lease_destination as ld  # noqa: E402
import cycle_leased_write as lw  # noqa: E402
import cycle_retry_policy as policy  # noqa: E402

KEY, TTL, BASE = 'record', 100, 'base'


class World:
    """One lease chain and one CAS destination, both in memory, sharing nothing but the test."""

    def __init__(self):
        self.lease_port = chain.InMemoryObjectPort()
        self.manager = ls.LeaseManager(chain.CreateOnceChainLeaseStore(self.lease_port, 'lease'), TTL)
        self.objects = ld.InMemoryVersionedObjectPort()
        self.dest = ld.CasFencedDestination(self.objects, 'fence')

    def accepted_puts(self):
        return [key for key, accepted in self.objects.puts if accepted and not key.endswith('/#fence')]

    def observe(self, destination):
        envelope = self.dest.read(destination, KEY)
        return policy.Observed(BASE if envelope is None else envelope.payload, True)

    def run(self, destination, holder, request, record=None, read=None):
        return lw.leased_write(self.manager, self.dest, read or (lambda: self.observe(destination)),
                               destination, holder, request, KEY, request.target, record)

    def stored(self, destination):
        envelope = self.dest.read(destination, KEY)
        return None if envelope is None else (envelope.payload, envelope.token)


def request(op_id='op-1', target='target-1'):
    return policy.WriteRequest(op_id, BASE, target)


class IdempotencyTest(unittest.TestCase):
    def test_retry_with_the_same_op_id_writes_once(self):
        world = World()
        first = world.run('unit-a', 'cycle-1', request())
        retry = world.run('unit-a', 'cycle-2', request())
        self.assertEqual((first.outcome, first.token), (lw.WRITTEN, 1))
        self.assertEqual((retry.outcome, retry.reason), (lw.ALREADY_APPLIED, 'TARGET_PRESENT'))
        self.assertEqual(len(world.accepted_puts()), 1)
        self.assertEqual(world.stored('unit-a'), ('target-1', 1))

    def test_duplicate_event_with_a_started_record_does_not_duplicate(self):
        world = World()
        record = policy.OperationRecord(request(), policy.STARTED)
        results = [world.run('unit-a', f'cycle-{i}', request(), record) for i in range(3)]
        self.assertEqual([r.outcome for r in results], [lw.WRITTEN, lw.ALREADY_APPLIED, lw.ALREADY_APPLIED])
        self.assertEqual(len(world.accepted_puts()), 1)

    def test_same_op_id_for_a_different_request_is_refused(self):
        world = World()
        record = policy.OperationRecord(request(), policy.STARTED)
        result = world.run('unit-a', 'cycle-1', request(target='target-other'), record)
        self.assertEqual((result.outcome, result.reason), (lw.REFUSED, 'OPERATION_REUSED'))
        self.assertEqual(world.accepted_puts(), [])

    def test_lease_is_released_so_the_next_cycle_can_run(self):
        world = World()
        world.run('unit-a', 'cycle-1', request())
        second = world.run('unit-a', 'cycle-2', request('op-2', 'target-2'))
        # the destination moved to target-1, so a plan made on base is stale, but the lease was free
        self.assertEqual((second.outcome, second.reason, second.token), (lw.REFUSED, 'DESTINATION_MOVED', 2))


class ConcurrencyTest(unittest.TestCase):
    def test_n_threads_one_write(self):
        world = World()
        count = 8
        barrier = threading.Barrier(count)
        results = [None] * count

        def worker(index):
            barrier.wait()
            results[index] = world.run('unit-a', f'cycle-{index}', request())

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(count)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)
        self.assertFalse(any(thread.is_alive() for thread in threads))
        outcomes = [r.outcome for r in results]
        self.assertEqual(outcomes.count(lw.WRITTEN), 1)
        self.assertTrue(set(outcomes) <= {lw.WRITTEN, lw.HOLD, lw.ALREADY_APPLIED})
        self.assertEqual(len(world.accepted_puts()), 1)
        self.assertEqual(world.stored('unit-a')[0], 'target-1')

    def test_holder_that_loses_the_race_for_the_lease_is_hold_present(self):
        world = World()
        seen = []

        def read_while_first_holds():
            seen.append(world.run('unit-a', 'cycle-b', request('op-b', 'target-b')))
            return world.observe('unit-a')

        first = world.run('unit-a', 'cycle-a', request(), read=read_while_first_holds)
        self.assertEqual((seen[0].outcome, seen[0].reason), (lw.HOLD, 'HOLD_PRESENT'))
        self.assertEqual(first.outcome, lw.WRITTEN)


class RunnerLossTest(unittest.TestCase):
    """Runner A takes the lease and dies. The lease expires, B takes over with a higher token and
    reconciles before it repeats anything."""

    def lose_runner(self, world, destination, written=False):
        lost = world.manager.acquire(destination, 'runner-a')
        if written:
            ls.fenced_write(world.dest, lost, KEY, 'target-1')
        world.lease_port.advance(TTL + 1)
        return lost

    def takeover(self, world, destination, record):
        """What the new holder must do: read, reconcile, and only then repeat."""
        req = request()
        verdict = policy.reconcile(req, record, world.observe(destination))
        if verdict in (policy.COMPLETED, policy.DIVERGED, policy.INDETERMINATE):
            return verdict, None
        return verdict, world.run(destination, 'runner-b', req, record)

    def test_completed_is_not_repeated(self):
        world = World()
        self.lose_runner(world, 'unit-a', written=True)
        verdict, result = self.takeover(world, 'unit-a', policy.OperationRecord(request(), policy.STARTED))
        self.assertEqual((verdict, result), (policy.COMPLETED, None))
        self.assertEqual(len(world.accepted_puts()), 1)
        # even if the takeover ran the write anyway, the destination decision stops it
        again = world.run('unit-a', 'runner-b', request(), policy.OperationRecord(request(), policy.STARTED))
        self.assertEqual((again.outcome, again.token), (lw.ALREADY_APPLIED, 2))
        self.assertEqual(len(world.accepted_puts()), 1)

    def test_not_applied_is_redone_with_the_same_op_id_and_a_higher_token(self):
        world = World()
        self.lose_runner(world, 'unit-a')
        verdict, result = self.takeover(world, 'unit-a', policy.OperationRecord(request(), policy.STARTED))
        self.assertEqual(verdict, policy.NOT_APPLIED)
        self.assertEqual((result.outcome, result.token), (lw.WRITTEN, 2))
        self.assertEqual(world.stored('unit-a'), ('target-1', 2))

    def test_diverged_is_hold_and_writes_nothing(self):
        world = World()
        self.lose_runner(world, 'unit-a')
        ls.fenced_write(world.dest, world.manager.acquire('unit-a', 'runner-c'), KEY, 'somebody-else')
        before = list(world.objects.puts)
        verdict, result = self.takeover(world, 'unit-a', policy.OperationRecord(request(), policy.STARTED))
        self.assertEqual((verdict, result), (policy.DIVERGED, None))
        self.assertEqual(world.objects.puts, before)
        self.assertEqual(world.stored('unit-a')[0], 'somebody-else')

    def test_indeterminate_is_hold_and_writes_nothing(self):
        world = World()
        self.lose_runner(world, 'unit-a')
        world.objects.fail_get = 1

        def unreadable():
            try:
                return world.observe('unit-a')
            except ls.StoreIndeterminate:
                return policy.Observed(None, False)
        verdict = policy.reconcile(request(), policy.OperationRecord(request(), policy.STARTED), unreadable())
        self.assertEqual(verdict, policy.INDETERMINATE)
        result = world.run('unit-a', 'runner-b', request(), policy.OperationRecord(request(), policy.STARTED),
                           read=lambda: policy.Observed(None, False))
        self.assertEqual((result.outcome, result.reason), (lw.HOLD, 'DESTINATION_NOT_READ'))
        self.assertEqual(world.accepted_puts(), [])

    def test_lease_not_yet_expired_blocks_the_takeover(self):
        world = World()
        world.manager.acquire('unit-a', 'runner-a')
        world.lease_port.advance(TTL - 1)
        result = world.run('unit-a', 'runner-b', request())
        self.assertEqual((result.outcome, result.reason), (lw.HOLD, 'HOLD_PRESENT'))

    def test_old_runner_that_wakes_up_is_fenced_by_the_destination(self):
        world = World()
        old = self.lose_runner(world, 'unit-a')
        new = world.run('unit-a', 'runner-b', request('op-2', 'target-2'))
        self.assertEqual((new.outcome, new.token), (lw.WRITTEN, 2))
        with self.assertRaises(ls.StaleToken):
            ls.fenced_write(world.dest, old, KEY, 'late-write-from-a')
        self.assertEqual(world.stored('unit-a'), ('target-2', 2))


class RefusedBeforeVersusDetectedAfterTest(unittest.TestCase):
    """B-1 to B-5 (P14): a refusal before any effect and a detection after a stored effect are different
    results, and a stored stale effect is preserved, never read as applied. The destination double has no
    single lock around the fence and the key, which is the case Codex B reproduced."""

    OTHER = 'other-key'

    def test_refused_before_the_write_has_zero_puts_and_is_refused(self):
        world = World()
        world.dest.write('unit-a', self.OTHER, 'newer', 9)       # a higher token is already accepted
        before = list(world.objects.puts)
        result = world.run('unit-a', 'runner-a', request())
        self.assertEqual((result.outcome, result.reason), (lw.REFUSED, 'LEASE_FENCED'))
        self.assertEqual(world.objects.puts, before)             # zero puts, not even a fence put
        self.assertIsNone(world.dest.read('unit-a', KEY))

    def test_detected_after_the_write_is_not_refused_and_the_effect_stays(self):
        world = World()
        # B (token 2) is accepted on a sibling key between A's fence check and A's key put
        world.objects.before_put = lambda: world.dest.write('unit-a', self.OTHER, 'b-wrote', 2)
        result = world.run('unit-a', 'runner-a', request())
        self.assertEqual(result.outcome, lw.PERSISTED_THEN_FENCED)
        self.assertNotIn(result.outcome, (lw.REFUSED, lw.WRITTEN, lw.ALREADY_APPLIED))
        self.assertEqual((result.reason, result.token, result.destination, result.key),
                         ('EFFECT_PERSISTED_LEASE_LOST', 1, 'unit-a', KEY))
        self.assertEqual(world.stored('unit-a'), ('target-1', 1))   # stored, below the fence of 2
        self.assertEqual(len(world.accepted_puts()), 2)             # B's key and A's key

    def test_stale_effect_is_preserved_and_the_next_holder_does_not_read_it_as_applied(self):
        world = World()
        world.objects.before_put = lambda: world.dest.write('unit-a', self.OTHER, 'b-wrote', 2)
        world.run('unit-a', 'runner-a', request())
        puts = list(world.objects.puts)
        again = world.run('unit-a', 'runner-b', request())
        self.assertEqual((again.outcome, again.reason), (lw.HOLD, 'STALE_EFFECT_PRESERVED'))
        self.assertEqual((again.destination, again.key), ('unit-a', KEY))
        self.assertEqual(world.objects.puts, puts)                  # no second automatic write
        self.assertEqual(world.stored('unit-a'), ('target-1', 1))   # preserved as found

    def test_a_legitimate_earlier_write_is_still_already_applied(self):
        world = World()
        first = world.run('unit-a', 'runner-a', request())
        self.assertEqual(first.outcome, lw.WRITTEN)
        world.lease_port.advance(TTL + 1)
        again = world.run('unit-a', 'runner-b', request())
        self.assertEqual((again.outcome, again.reason), (lw.ALREADY_APPLIED, 'TARGET_PRESENT'))

    def test_inspection_with_no_answer_gives_hold_not_applied(self):
        world = World()
        world.run('unit-a', 'runner-a', request())
        world.objects.fail_get = 0
        real = world.dest.inspect_effect

        def unreadable(destination, key):
            raise ls.StoreIndeterminate('no answer')
        world.dest.inspect_effect = unreadable
        result = world.run('unit-a', 'runner-b', request())
        self.assertEqual((result.outcome, result.reason), (lw.HOLD, 'DESTINATION_NOT_READ'))
        world.dest.inspect_effect = real

    def test_destination_that_cannot_inspect_gives_hold_not_applied(self):
        class Blind(ls.FencedDestination):
            def write(self, destination, key, payload, token):
                pass
        world = World()
        world.run('unit-a', 'runner-a', request())
        result = lw.leased_write(world.manager, Blind(), lambda: world.observe('unit-a'), 'unit-a',
                                 'runner-b', request(), KEY, 'target-1')
        self.assertEqual((result.outcome, result.reason), (lw.HOLD, 'STALE_EFFECT_NOT_INSPECTABLE'))


class ObservationBoundToTheStoredRecordTest(unittest.TestCase):
    """B-4 (P14): what ``decide_write`` acts on is the record the guard examined, not another read."""

    OTHER = 'other-key'

    def stale_world(self):
        world = World()
        world.objects.before_put = lambda: world.dest.write('unit-a', self.OTHER, 'b-wrote', 2)
        world.run('unit-a', 'runner-a', request())           # stores target-1 at token 1, below the fence of 2
        self.assertEqual(world.stored('unit-a'), ('target-1', 1))
        return world

    def test_a_plan_built_on_the_stale_value_does_not_write_over_the_effect(self):
        world = self.stale_world()
        puts = list(world.objects.puts)
        plan = policy.WriteRequest('op-2', 'target-1', 'target-2')       # planned_from IS the stale value
        result = world.run('unit-a', 'runner-b', plan)
        self.assertEqual((result.outcome, result.reason), (lw.HOLD, 'STALE_EFFECT_PRESERVED'))
        self.assertEqual((result.destination, result.key), ('unit-a', KEY))
        self.assertEqual(world.objects.puts, puts)                       # zero puts
        self.assertEqual(world.stored('unit-a'), ('target-1', 1))        # the effect to reconcile is intact

    def test_a_newer_holder_between_the_read_and_the_guard_is_not_read_as_applied(self):
        world = self.stale_world()
        seen = []

        def read_then_a_newer_holder_diverges():
            observed = world.observe('unit-a')                           # the stale target-1
            world.dest.write('unit-a', KEY, 'diverged', 3)               # a newer holder, other value
            seen.extend(world.objects.puts)
            return observed

        result = world.run('unit-a', 'runner-b', request(), read=read_then_a_newer_holder_diverges)
        self.assertEqual((result.outcome, result.reason), (lw.HOLD, 'DESTINATION_DIVERGED'))
        self.assertEqual(world.objects.puts, seen)                       # no put of the refused call
        self.assertEqual(world.stored('unit-a'), ('diverged', 3))

    def test_a_target_observed_but_not_stored_is_not_applied(self):
        world = World()
        result = world.run('unit-a', 'runner-a', request(), read=lambda: policy.Observed('target-1', True))
        self.assertEqual((result.outcome, result.reason), (lw.HOLD, 'DESTINATION_DIVERGED'))
        self.assertEqual(world.objects.puts, [])

    def test_a_write_from_a_value_that_moved_before_the_guard_stops_before_the_put(self):
        world = World()
        world.run('unit-a', 'runner-a', request())
        seen = []

        def read_then_it_moves():
            observed = world.observe('unit-a')                           # target-1
            world.dest.write('unit-a', KEY, 'moved', 5)
            seen.extend(world.objects.puts)
            return observed

        plan = policy.WriteRequest('op-2', 'target-1', 'target-2')
        result = world.run('unit-a', 'runner-b', plan, read=read_then_it_moves)
        self.assertEqual((result.outcome, result.reason), (lw.HOLD, 'DESTINATION_DIVERGED'))
        self.assertEqual(world.objects.puts, seen)

    def test_control_a_legitimate_observation_still_writes_and_still_skips(self):
        world = World()
        world.run('unit-a', 'runner-a', request())
        plan = policy.WriteRequest('op-2', 'target-1', 'target-2')       # planned_from is the stored value
        moved = world.run('unit-a', 'runner-b', plan)
        self.assertEqual((moved.outcome, moved.token), (lw.WRITTEN, 2))
        self.assertEqual(world.stored('unit-a'), ('target-2', 2))
        again = world.run('unit-a', 'runner-c', plan)
        self.assertEqual((again.outcome, again.reason), (lw.ALREADY_APPLIED, 'TARGET_PRESENT'))


class CasRetryAndFenceContentionTest(unittest.TestCase):
    """B-4 and B-1 (P14, third delta): the CAS retry does not write over an effect that arrived after the
    guard, and a fence that could not be raised is not reported as a confirmed loss of the lease."""

    def at_token(self, world, unit, token):
        """Burn tokens (an abandoned holder each time) so that the next acquire is ``token``."""
        for number in range(1, token):
            world.manager.acquire(unit, f'burn-{number}')
            world.lease_port.advance(TTL + 1)

    def test_cas_retry_does_not_write_over_a_stale_effect_that_arrived_after_the_guard(self):
        world = World()
        self.at_token(world, 'unit-a', 3)
        world.dest.write('unit-a', 'other-key', 'fence-at-3', 3)           # the destination fence is 3
        object_key = 'fence/unit-a/' + KEY
        stale = ld.encode_envelope(ld.Envelope('unit-a', KEY, 2, 'stale-effect'))

        def old_holder_lands():                                            # token 2, accepted earlier, now visible
            world.objects.objects[object_key] = (stale, 'e-old')
        world.objects.before_put = old_holder_lands
        before = list(world.objects.puts)
        result = world.run('unit-a', 'runner-a', request())
        self.assertEqual(result.token, 3)
        self.assertEqual((result.outcome, result.reason), (lw.HOLD, 'STALE_EFFECT_PRESERVED'))
        self.assertEqual((result.destination, result.key), ('unit-a', KEY))
        self.assertEqual(world.stored('unit-a'), ('stale-effect', 2))      # the effect to reconcile is intact
        self.assertEqual([p for p in world.objects.puts[len(before):] if p[1]], [])   # no accepted put of ours

    def test_stale_effect_that_arrives_after_the_guard_and_before_the_first_read_is_preserved(self):
        """B-4 residual (R144): guard accepts the initial state, the expired holder's effect lands, and the
        adapter's FIRST read already sees token 2 below the fence 3. No put may replace it."""
        world = World()
        self.at_token(world, 'unit-a', 3)
        world.dest.write('unit-a', 'other-key', 'fence-at-3', 3)           # the destination fence is 3
        object_key = 'fence/unit-a/' + KEY
        stale = ld.encode_envelope(ld.Envelope('unit-a', KEY, 2, 'stale-effect'))
        real = world.dest.inspect_effect
        landed = []

        def guard_sees_the_initial_state_then_the_old_holder_lands(destination, key):
            effect = real(destination, key)                                # the guard accepts: nothing stored
            world.objects.objects[object_key] = (stale, 'e-old')           # then the effect lands
            landed.append(effect)
            return effect
        world.dest.inspect_effect = guard_sees_the_initial_state_then_the_old_holder_lands
        before = list(world.objects.puts)
        result = world.run('unit-a', 'runner-a', request())
        self.assertEqual(len(landed), 1)
        self.assertIsNone(landed[0].value)
        self.assertEqual(result.token, 3)
        self.assertEqual((result.outcome, result.reason), (lw.HOLD, 'STALE_EFFECT_PRESERVED'))
        self.assertEqual((result.destination, result.key), ('unit-a', KEY))
        self.assertEqual(world.stored('unit-a'), ('stale-effect', 2))      # the effect to reconcile is intact
        self.assertEqual(world.objects.puts, before)                       # zero puts of the refused call

    def test_a_non_stale_change_between_the_guard_and_the_first_read_is_not_overwritten(self):
        """The same window, with a change that is not below the fence: the decision was made on another
        record, so it is not written over either (HOLD / DESTINATION_DIVERGED, no put of the refused call)."""
        world = World()
        world.run('unit-a', 'runner-a', request())                          # target-1 at token 1
        world.lease_port.advance(TTL + 1)
        real = world.dest.inspect_effect
        mark = []

        def guard_then_a_writer_of_the_same_token_moves_the_key(destination, key):
            effect = real(destination, key)
            world.dest.write('unit-a', KEY, 'moved', 2)                     # same token as ours: not stale
            mark.append(len(world.objects.puts))
            return effect
        world.dest.inspect_effect = guard_then_a_writer_of_the_same_token_moves_the_key
        plan = policy.WriteRequest('op-2', 'target-1', 'target-2')
        result = world.run('unit-a', 'runner-b', plan)
        self.assertEqual(result.token, 2)
        self.assertEqual((result.outcome, result.reason), (lw.HOLD, 'DESTINATION_DIVERGED'))
        self.assertEqual(world.stored('unit-a'), ('moved', 2))
        self.assertEqual(len(world.objects.puts), mark[0])                  # no put after the interleaving

    def test_cas_retry_after_a_non_stale_change_still_decides_again(self):
        world = World()
        world.run('unit-a', 'runner-a', request())                          # target-1 at token 1
        world.lease_port.advance(TTL + 1)
        other = ld.CasFencedDestination(world.objects, 'fence')
        world.objects.before_put = lambda: other.write('unit-a', KEY, 'same-holder', 2)
        plan = policy.WriteRequest('op-2', 'target-1', 'target-2')
        result = world.run('unit-a', 'runner-b', plan)
        self.assertEqual((result.outcome, result.token), (lw.WRITTEN, 2))
        self.assertEqual(world.stored('unit-a'), ('target-2', 2))

    def test_exhausted_fence_raise_without_evidence_of_loss_is_not_a_confirmed_loss(self):
        world = World()
        self.at_token(world, 'unit-a', 8)
        fence_key = 'fence/unit-a/#fence'
        counter = [0]

        def fence_conflicts():                                             # fence 4 is observed, never above 8
            counter[0] += 1
            world.objects.objects[fence_key] = (ld.encode_envelope(ld.Envelope('unit-a', '#fence', 4, '')),
                                                f'x{counter[0]}')
            world.objects.before_fence_put = fence_conflicts
        world.objects.before_fence_put = fence_conflicts
        result = world.run('unit-a', 'runner-a', request())
        self.assertEqual(result.token, 8)
        self.assertNotEqual(result.outcome, lw.PERSISTED_THEN_FENCED)
        self.assertEqual((result.outcome, result.reason),
                         (lw.PERSISTED_UNCONFIRMED, 'EFFECT_PERSISTED_FENCE_NOT_RAISED'))
        self.assertEqual((result.destination, result.key), ('unit-a', KEY))
        self.assertEqual(world.stored('unit-a'), ('target-1', 8))          # the persisted effect is kept
        self.assertFalse(world.dest.stale_effect('unit-a', KEY))           # and no inspection shows it stale


class NothingStartedAndLeaseUnavailableTest(unittest.TestCase):
    def test_no_record_and_target_absent_is_nothing_pending_and_the_write_runs(self):
        world = World()
        self.assertEqual(policy.reconcile(request(), None, world.observe('unit-a')), policy.NOTHING_PENDING)
        self.assertEqual(world.run('unit-a', 'cycle-1', request()).outcome, lw.WRITTEN)

    def test_hole_in_the_lease_chain_is_hold_and_writes_nothing(self):
        world = World()
        world.manager.acquire('unit-a', 'cycle-0')
        world.lease_port.objects.pop('lease/unit-a/000000000001.json')
        world.lease_port.objects['lease/unit-a/000000000002.json'] = ls.encode_lease(
            ls.LeaseRecord('unit-a', 'cycle-9', 2, 0.0, 0.0))   # readable, expired: only the hole refuses it
        result = world.run('unit-a', 'cycle-1', request())
        self.assertEqual((result.outcome, result.reason), (lw.HOLD, 'LEASE_UNAVAILABLE'))
        self.assertEqual(world.accepted_puts(), [])


class UnitIsolationTest(unittest.TestCase):
    def test_a_held_unit_does_not_block_another(self):
        world = World()
        world.manager.acquire('unit-a', 'cycle-x')
        blocked = world.run('unit-a', 'cycle-1', request())
        free = world.run('unit-b', 'cycle-1', request())
        self.assertEqual((blocked.outcome, blocked.reason), (lw.HOLD, 'HOLD_PRESENT'))
        self.assertEqual((free.outcome, free.token), (lw.WRITTEN, 1))
        self.assertIsNone(world.stored('unit-a'))
        self.assertEqual(world.stored('unit-b'), ('target-1', 1))

    def test_tokens_and_records_are_per_unit(self):
        world = World()
        world.run('unit-a', 'cycle-1', request())
        held = world.manager.acquire('unit-a', 'cycle-2')
        second = world.run('unit-b', 'cycle-1', request())
        self.assertEqual((held.token, second.token), (2, 1))
        self.assertEqual(world.stored('unit-b'), ('target-1', 1))
        self.assertEqual(world.stored('unit-a'), ('target-1', 1))

    def test_a_corrupt_record_in_one_unit_does_not_touch_another(self):
        world = World()
        world.objects.objects['fence/unit-a/record'] = (b'garbage', 'planted')
        stopped = lw.leased_write(world.manager, world.dest, lambda: policy.Observed(BASE, True),
                                  'unit-a', 'cycle-1', request(), KEY, 'target-1')
        self.assertEqual((stopped.outcome, stopped.reason), (lw.HOLD, 'DESTINATION_NOT_READ'))
        self.assertEqual(world.objects.puts, [])               # an unreadable record stops before any put
        free = world.run('unit-b', 'cycle-1', request())
        self.assertEqual(free.outcome, lw.WRITTEN)
        self.assertEqual(world.objects.objects['fence/unit-a/record'], (b'garbage', 'planted'))


class ExpiryDuringWriteTest(unittest.TestCase):
    def test_lease_expires_during_a_long_write_and_the_old_holder_is_fenced(self):
        world = World()

        class SlowDestination(ld.CasFencedDestination):
            """While A's write is in flight the lease expires and B writes with a higher token."""
            slow = True

            def write(inner, destination, key, payload, token):
                if inner.slow:
                    inner.slow = False
                    world.lease_port.advance(TTL + 1)
                    taker = world.manager.acquire(destination, 'runner-b')
                    ls.fenced_write(world.dest, taker, key, 'target-by-b')
                return super().write(destination, key, payload, token)

            def write_bound(inner, destination, key, payload, token, examined):
                if inner.slow:                       # leased_write writes through write_bound: same hook
                    inner.slow = False
                    world.lease_port.advance(TTL + 1)
                    taker = world.manager.acquire(destination, 'runner-b')
                    ls.fenced_write(world.dest, taker, key, 'target-by-b')
                return super().write_bound(destination, key, payload, token, examined)

        slow = SlowDestination(world.objects, 'fence')
        result = lw.leased_write(world.manager, slow, lambda: world.observe('unit-a'), 'unit-a', 'runner-a',
                                 request(), KEY, 'target-1')
        self.assertEqual((result.outcome, result.reason, result.token), (lw.REFUSED, 'LEASE_FENCED', 1))
        self.assertEqual(world.stored('unit-a'), ('target-by-b', 2))

    def test_renewing_before_expiry_keeps_the_holder_and_the_token(self):
        world = World()
        held = world.manager.acquire('unit-a', 'runner-a')
        world.lease_port.advance(TTL - 1)
        renewed = world.manager.renew(held)
        world.lease_port.advance(TTL - 1)
        with self.assertRaises(ls.LeaseHeld):
            world.manager.acquire('unit-a', 'runner-b')
        ls.fenced_write(world.dest, renewed, KEY, 'target-1')
        self.assertEqual(world.stored('unit-a'), ('target-1', 1))


if __name__ == '__main__':
    unittest.main()
