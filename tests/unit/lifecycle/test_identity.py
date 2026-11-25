"""Lifecycle identities: syntax, round trips, disjointness and producer-qualified order."""
from dataclasses import FrozenInstanceError
import unittest

from distroless_factory.catalog.model import ReleaseUnit
from distroless_factory.catalog.units import canonical_units
from distroless_factory.lifecycle.identity import (
    BuildTag, IdentityError, OperationAction, OperationId, ProducerIdentity,
    ProducerOrderUndefined, ReleaseId, ReleaseRef, RunAttempt, UnitId,
)

V1 = ProducerIdentity('alric-corp/alric-containers-image-base', 1360616627, 178685987)
# Illustrative repository id; the real V2 producer comes from the versioned policy.
V2 = ProducerIdentity('alric-corp/alric-containers-image-base-v2', 2000000001, 178685987)


def parses(parse, text):
    try:
        parse(text)
    except IdentityError:
        return False
    return True


class RunAttemptTests(unittest.TestCase):
    def test_run_and_attempt_are_positive_integers(self):
        for run, attempt in ((0, 1), (1, 0), (-1, 1), (True, 1), (1, False), ('1', 1), (1.0, 1), (None, 1)):
            with self.subTest(run=run, attempt=attempt), self.assertRaises(IdentityError):
                RunAttempt(run, attempt)

    def test_order_is_run_then_attempt(self):
        self.assertLess(RunAttempt(7, 9), RunAttempt(8, 1))
        self.assertLess(RunAttempt(8, 1), RunAttempt(8, 2))
        self.assertEqual(str(RunAttempt(38785513761, 1)), 'r38785513761-a1')


class ReleaseIdTests(unittest.TestCase):
    def test_round_trip(self):
        for text in ('r1-a1', 'r42-a3', 'r38785513761-a1'):
            with self.subTest(text=text):
                self.assertEqual(str(ReleaseId.parse(text)), text)
        self.assertEqual(ReleaseId.parse('r42-a3').build, RunAttempt(42, 3))

    def test_only_the_canonical_form_parses(self):
        for text in ('', 'r0-a1', 'r1-a0', 'r01-a1', 'r1-a01', 'R1-A1', 'r1a1', ' r1-a1', 'r1-a1 ',
                     'r1-a1-x', 'r-1-a1', '1-1', 'op-promote-r1-a1', '181026-0809-r1-a1',
                     None, 1, b'r1-a1'):
            with self.subTest(text=text), self.assertRaises(IdentityError):
                ReleaseId.parse(text)

    def test_construction_needs_the_build_run_attempt(self):
        with self.assertRaises(IdentityError):
            ReleaseId('r1-a1')


class BuildTagTests(unittest.TestCase):
    def test_round_trip_binds_the_release(self):
        tag = BuildTag.parse('181026-0809-r39152620135-a1')
        self.assertEqual(tag.stamp, '181026-0809')
        self.assertEqual(tag.release_id, ReleaseId.parse('r39152620135-a1'))
        self.assertEqual(str(tag), '181026-0809-r39152620135-a1')

    def test_only_the_canonical_form_parses(self):
        for text in ('18102-0809-r1-a1', '181026-809-r1-a1', '181026-0809-r1', '181026-0809',
                     'aaaaaa-0809-r1-a1', '181026-0809-r0-a1', 'r1-a1', 'op-promote-r1-a1', None):
            with self.subTest(text=text), self.assertRaises(IdentityError):
                BuildTag.parse(text)

    def test_construction_validates_the_stamp_and_release(self):
        with self.assertRaises(IdentityError):
            BuildTag('18-10', ReleaseId.parse('r1-a1'))
        with self.assertRaises(IdentityError):
            BuildTag('181026-0809', 'r1-a1')


class OperationIdTests(unittest.TestCase):
    def test_round_trip_for_every_action(self):
        for action in OperationAction:
            text = f'op-{action}-r39175586945-a2'
            with self.subTest(text=text):
                operation = OperationId.parse(text)
                self.assertEqual((operation.action, operation.run, str(operation)),
                                 (action, RunAttempt(39175586945, 2), text))

    def test_actions_are_frozen(self):
        self.assertEqual([action.value for action in OperationAction], ['promote', 'recover'])

    def test_only_known_actions_in_canonical_form_parse(self):
        for text in ('op-approve-r1-a1', 'op-PROMOTE-r1-a1', 'op--r1-a1', 'op-promote-r1',
                     'op-promote-r0-a1', 'op-promote-r01-a1', 'promote-r1-a1', 'op-promote-r1-a1 ',
                     'op-promote-hom-r1-a1', 'r1-a1', '181026-0809-r1-a1', None):
            with self.subTest(text=text), self.assertRaises(IdentityError):
                OperationId.parse(text)

    def test_construction_needs_an_action_and_a_run(self):
        for action, run in (('promote', RunAttempt(1, 1)), (OperationAction.PROMOTE, 'r1-a1')):
            with self.subTest(action=action, run=run), self.assertRaises(IdentityError):
                OperationId(action, run)

    def test_internal_retry_keeps_the_id_and_rerun_or_recovery_change_it(self):
        first = OperationId.parse('op-promote-r10-a1')
        self.assertEqual(first, OperationId.parse('op-promote-r10-a1'))
        self.assertNotEqual(first, OperationId.parse('op-promote-r10-a2'))
        self.assertNotEqual(first, OperationId(OperationAction.RECOVER, first.run))


class DisjointnessTests(unittest.TestCase):
    PARSERS = {'release': ReleaseId.parse, 'build tag': BuildTag.parse,
               'operation': OperationId.parse, 'unit': UnitId.parse}

    def test_every_identity_text_parses_as_exactly_one_kind(self):
        samples = {'r5-a1': 'release', '181026-0809-r5-a1': 'build tag', 'op-promote-r5-a1': 'operation',
                   'op-recover-r5-a1': 'operation', 'go1-26': 'unit', 'python3-14': 'unit'}
        for text, kind in samples.items():
            with self.subTest(text=text):
                self.assertEqual([name for name, parse in self.PARSERS.items() if parses(parse, text)], [kind])

    def test_the_same_numbers_never_make_equal_identities(self):
        run = RunAttempt(5, 1)
        release, operation = ReleaseId(run), OperationId(OperationAction.PROMOTE, run)
        self.assertEqual(release.build, operation.run)
        self.assertNotEqual(release, operation)
        self.assertNotEqual(str(release), str(operation))
        self.assertFalse(parses(ReleaseId.parse, str(operation)))
        self.assertFalse(parses(OperationId.parse, str(release)))


class UnitIdTests(unittest.TestCase):
    def test_every_canonical_unit_has_an_identity_in_order(self):
        identities = [UnitId.of(unit) for unit in canonical_units()]
        self.assertEqual([str(identity) for identity in identities],
                         ['dotnet10', 'go1-25', 'go1-26', 'go1-27', 'java21', 'java25', 'nodejs22', 'nodejs24',
                          'nodejs26', 'python3-13', 'python3-14', 'python3-15'])
        self.assertEqual([identity.position for identity in identities], list(range(12)))
        self.assertEqual(tuple(identity.unit for identity in identities), canonical_units())

    def test_only_the_runtime_of_a_canonical_unit_is_a_unit_id(self):
        for text in ('go1-26-dev', 'nodejs22-dev', 'ruby3', '', 'GO1-26', ' go1-26', None, 7):
            with self.subTest(text=text), self.assertRaises(IdentityError):
                UnitId.parse(text)

    def test_of_refuses_units_that_are_not_canonical(self):
        for unit in (ReleaseUnit('go1-26'), ReleaseUnit('ruby3'), 'go1-26'):
            with self.subTest(unit=unit), self.assertRaises(IdentityError):
                UnitId.of(unit)


class ProducerTests(unittest.TestCase):
    def test_repository_name_and_positive_ids(self):
        for repository, repository_id, owner_id in (
                ('alric-containers-image-base', 1, 1), ('alric-corp/', 1, 1), ('/x', 1, 1),
                ('a/b/c', 1, 1), ('alric-corp/x', 0, 1), ('alric-corp/x', 1, -1), ('alric-corp/x', '1', 1),
                ('alric-corp/x', True, 1), (None, 1, 1)):
            with self.subTest(repository=repository, repository_id=repository_id, owner_id=owner_id), \
                    self.assertRaises(IdentityError):
                ProducerIdentity(repository, repository_id, owner_id)

    def test_v1_and_v2_are_distinct_producers(self):
        self.assertNotEqual(V1, V2)
        self.assertNotEqual(V1, ProducerIdentity(V1.repository, V2.repository_id, V1.owner_id))


class ReleaseRefTests(unittest.TestCase):
    def test_order_holds_within_one_producer(self):
        older, newer = (ReleaseRef(V1, ReleaseId.parse(text)) for text in ('r100-a2', 'r101-a1'))
        self.assertTrue(older.precedes(newer))
        self.assertFalse(newer.precedes(older))
        self.assertFalse(older.precedes(older))
        self.assertEqual(str(older), 'alric-corp/alric-containers-image-base@r100-a2')

    def test_releases_of_different_producers_are_never_ordered(self):
        v1, v2 = ReleaseRef(V1, ReleaseId.parse('r1-a1')), ReleaseRef(V2, ReleaseId.parse('r2-a1'))
        for left, right in ((v1, v2), (v2, v1)):
            with self.subTest(left=str(left)), self.assertRaises(ProducerOrderUndefined):
                left.precedes(right)
        self.assertNotEqual(ReleaseRef(V1, v1.release_id), ReleaseRef(V2, v1.release_id))

    def test_order_needs_another_release_ref(self):
        with self.assertRaises(TypeError):
            ReleaseRef(V1, ReleaseId.parse('r1-a1')).precedes(ReleaseId.parse('r2-a1'))
        with self.assertRaises(IdentityError):
            ReleaseRef('alric-corp/x', ReleaseId.parse('r1-a1'))


class ImmutabilityTests(unittest.TestCase):
    def test_identities_are_frozen_values(self):
        release = ReleaseId.parse('r1-a1')
        for value, field in ((RunAttempt(1, 1), 'run'), (release, 'build'),
                             (BuildTag.parse('181026-0809-r1-a1'), 'stamp'),
                             (OperationId.parse('op-promote-r1-a1'), 'action'), (UnitId('go1-26'), 'value'),
                             (V1, 'repository_id'), (ReleaseRef(V1, release), 'producer')):
            with self.subTest(kind=type(value).__name__), self.assertRaises(FrozenInstanceError):
                setattr(value, field, None)
        self.assertEqual(len({ReleaseId.parse('r1-a1'), release}), 1)


if __name__ == '__main__':
    unittest.main()
