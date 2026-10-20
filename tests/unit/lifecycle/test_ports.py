"""Lifecycle ports: frozen surface, resolvable signatures and the error contract."""
import inspect
import typing
import unittest

from distroless_factory.lifecycle import ports
from distroless_factory.lifecycle.ports import (
    AccessDenied, CreateOutcome, Indeterminate, PortError, RecordConflict, RecordIntegrityError,
)

SURFACE = {
    ports.ReleaseRecords: {'release_ids', 'release', 'approval', 'v1_promotion'},
    ports.UnitStates: {'read', 'write'},
    ports.TerminalReceipts: {'create', 'read', 'history', 'record', 'evidence'},
    ports.ImageRegistry: {'read_stable', 'copy_image', 'write_stable'},
    ports.ArtifactVerifier: {'verify'},
    ports.Clock: {'now'},
    ports.PolicyProvider: {'promotion', 'accepted_producers', 'quarantined'},
}


def methods(protocol):
    return {name for name, value in vars(protocol).items() if inspect.isfunction(value) and not name.startswith('_')}


def stand_in(names):
    return type('StandIn', (), {name: (lambda self, *args: None) for name in names})()


class SurfaceTests(unittest.TestCase):
    def test_every_port_exposes_exactly_its_contract(self):
        for protocol, expected in SURFACE.items():
            with self.subTest(port=protocol.__name__):
                self.assertEqual(methods(protocol), expected)

    def test_every_signature_resolves_to_contract_types(self):
        for protocol in SURFACE:
            for name in methods(protocol):
                with self.subTest(port=protocol.__name__, method=name):
                    hints = typing.get_type_hints(getattr(protocol, name))
                    self.assertIn('return', hints)

    def test_a_stand_in_conforms_only_with_the_whole_surface(self):
        for protocol, expected in SURFACE.items():
            with self.subTest(port=protocol.__name__):
                self.assertIsInstance(stand_in(expected), protocol)
                self.assertNotIsInstance(stand_in(sorted(expected)[1:]), protocol)


class ErrorContractTests(unittest.TestCase):
    def test_port_errors_share_one_base_and_never_mean_absence(self):
        for error in (AccessDenied, RecordConflict, RecordIntegrityError, Indeterminate):
            with self.subTest(error=error.__name__):
                self.assertTrue(issubclass(error, PortError))
                self.assertFalse(issubclass(error, (LookupError, OSError, ValueError)))

    def test_outcomes_stay_distinct(self):
        kinds = (AccessDenied, RecordConflict, RecordIntegrityError, Indeterminate)
        for kind in kinds:
            for other in kinds:
                if kind is not other:
                    with self.subTest(kind=kind.__name__, other=other.__name__):
                        self.assertFalse(issubclass(kind, other))

    def test_create_outcomes_are_frozen(self):
        self.assertEqual([outcome.value for outcome in CreateOutcome], ['CREATED', 'ALREADY_PRESENT'])


if __name__ == '__main__':
    unittest.main()
