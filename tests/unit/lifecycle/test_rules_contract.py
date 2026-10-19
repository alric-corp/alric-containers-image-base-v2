"""Executable CO-02 traceability and purity, without changing shared tests."""
import inspect
import re
import unittest

from tests.architecture.test_domain_import import probe
from tests.unit.lifecycle.test_co02_contract import classification
from tests.unit.lifecycle import test_rules
from distroless_factory.lifecycle.model import Release
from distroless_factory.lifecycle.rules import holds_for, next_phase, states_after_failure


def cases(suite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from cases(item)
        else:
            yield item


class RulesContractTests(unittest.TestCase):
    def test_transition_signatures_match_addendum_1dc5764(self):
        expected = (
            (next_phase, ('operation', 'phase', 'release', 'confirmed')),
            (holds_for, ('operation', 'observation', 'release')),
            (states_after_failure, ('operation', 'observation', 'detail', 'release')),
        )
        for function, names in expected:
            with self.subTest(function=function.__name__):
                signature = inspect.signature(function)
                self.assertEqual(tuple(signature.parameters), names)
                context = signature.parameters['release']
                self.assertEqual(context.kind, inspect.Parameter.KEYWORD_ONLY)
                self.assertIs(context.default, inspect.Parameter.empty)
                self.assertIs(context.annotation, Release)

    def test_executable_scenario_ids_are_exactly_the_43_assigned_by_cl04(self):
        expected = {scenario for group, scenarios in classification().items()
                    if '(CO-02)' in group for scenario in scenarios}
        tests = tuple(cases(unittest.defaultTestLoader.loadTestsFromModule(test_rules)))
        covered = set()
        for case in tests:
            match = re.search(r'\.test_((?:lc|a2|g01)_\d{2})_', case.id())
            if match:
                covered.add(match[1].upper().replace('_', '-'))
        self.assertEqual(len(expected), 43)
        self.assertEqual(covered, expected)
        self.assertTrue(all(not getattr(case, '__unittest_skip__', False) and not getattr(
            getattr(case, case._testMethodName), '__unittest_skip__', False) for case in tests))

    def test_rules_import_has_no_external_effect_in_a_fresh_interpreter(self):
        report, _ = probe('distroless_factory.lifecycle.rules')
        self.assertEqual(report['effects'], [])


if __name__ == '__main__':
    unittest.main()
