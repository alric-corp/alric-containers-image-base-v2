"""Matrix C of CL-08 §11.9: ``SystemClock`` and ``FixedClock``.

C01 brackets the system clock between two reads made by the test itself; it shows the
value is UTC and current, not that the host clock is synchronized, which no test can
show (CL-08 §10.1).
"""
from dataclasses import replace
from datetime import date, datetime, timedelta, timezone
import inspect
from pathlib import Path
import unittest
from zoneinfo import ZoneInfo

from distroless_factory.adapters.file_policies import FilePolicies
from distroless_factory.drivers import clock, policy_files
from distroless_factory.drivers.clock import FixedClock, SystemClock
from distroless_factory.lifecycle.ports import Clock
from distroless_factory.lifecycle.usecases import LifecyclePorts, plan_promotion
from tests.architecture.test_boundaries import clock_reads
from tests.unit.adapters.policy_sources import INITIAL_DOCUMENTS, MemoryPolicySource
from tests.unit.lifecycle.usecase_fakes import DEV, OP, World

INSTANT = datetime(2026, 11, 3, 1, 39, 37, tzinfo=timezone.utc)


class MatrixCTests(unittest.TestCase):
    def test_c01_system_clock_is_current_utc(self):
        before = datetime.now(timezone.utc)
        now = SystemClock().now()
        after = datetime.now(timezone.utc)
        self.assertIs(now.tzinfo, timezone.utc)
        self.assertEqual(now.utcoffset(), timedelta(0))
        self.assertLessEqual(before, now)
        self.assertLessEqual(now, after)

    def test_c01_edge_the_system_clock_reads_at_every_call(self):
        system = SystemClock()
        first = system.now()
        later = system.now()
        self.assertIsNot(first, later)
        self.assertLessEqual(first, later)

    def test_c02_both_clocks_conform_to_the_port(self):
        self.assertIsInstance(SystemClock(), Clock)
        self.assertIsInstance(FixedClock(INSTANT), Clock)
        self.assertEqual(SystemClock.__mro__, (SystemClock, object))
        self.assertEqual(FixedClock.__mro__, (FixedClock, object))

    def test_c03_fixed_clock_always_returns_the_same_object(self):
        fixed = FixedClock(INSTANT)
        for _ in range(3):
            self.assertIs(fixed.now(), INSTANT)

    def test_c04_fixed_clock_accepts_only_timezone_utc(self):
        refused = (datetime(2026, 11, 3, 1, 39),
                   datetime(2026, 11, 3, 1, 39, tzinfo=timezone(timedelta(hours=-3))),
                   datetime(2026, 11, 3, 1, 39, tzinfo=ZoneInfo('UTC')),
                   datetime(2026, 11, 3, 1, 39, tzinfo=timezone(timedelta(0), 'Z')),
                   date(2026, 11, 3), '2026-11-03T01:39:37Z', None, 1762133977)
        for value in refused:
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    FixedClock(value)
        self.assertIs(timezone(timedelta(0)), timezone.utc)
        accepted = datetime(2026, 11, 3, 1, 39, tzinfo=timezone(timedelta(0)))
        self.assertIs(FixedClock(accepted).now(), accepted)
        for edge in (datetime.min.replace(tzinfo=timezone.utc), datetime.max.replace(tzinfo=timezone.utc)):
            with self.subTest(edge=edge):
                self.assertIs(FixedClock(edge).now(), edge)

    def test_c05_lifecycle_ports_accept_the_clocks_and_the_file_policies(self):
        policies = FilePolicies(MemoryPolicySource(INITIAL_DOCUMENTS))
        for chosen in (SystemClock(), FixedClock(INSTANT)):
            with self.subTest(clock=chosen):
                ports = replace(World().ports, clock=chosen, policies=policies)
                self.assertIsInstance(ports, LifecyclePorts)
                self.assertIs(ports.clock, chosen)
        ports = replace(World().ports, clock=FixedClock(INSTANT), policies=policies)
        self.assertEqual(plan_promotion(ports, DEV, OP).now, INSTANT)     # time reaches the use case by the port


class ClockSurfaceTests(unittest.TestCase):
    def test_signatures_of_section_3(self):
        P, E = inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.empty
        for function, expected in ((SystemClock.now, [('self', P, E)]), (FixedClock.now, [('self', P, E)]),
                                   (FixedClock.__init__, [('self', P, E), ('instant', P, E)])):
            with self.subTest(function=function.__qualname__):
                parameters = inspect.signature(function).parameters.values()
                self.assertEqual([(item.name, item.kind, item.default) for item in parameters], expected)
        for function in (SystemClock.now, FixedClock.now):
            self.assertIs(inspect.signature(function, eval_str=True).return_annotation, datetime)

    def test_only_the_clock_module_reads_the_clock(self):
        # the positive control of the boundary rule: the reader it finds is this module's
        self.assertEqual(clock_reads(Path(clock.__file__)), ['datetime.now'])
        self.assertEqual(clock_reads(Path(policy_files.__file__)), [])


if __name__ == '__main__':
    unittest.main()
