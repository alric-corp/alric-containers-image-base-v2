"""The composition rules on their own, at the edges: no part, one, two and three parts."""
import datetime
import itertools
import unittest

from tools.catalog_support import schema as s
from tools.catalog_support.validate import (ABSENT, CONFLICT, INCONCLUSIVE, NEGATIVE, POSITIVE, Evidence,
                                            combine_all, combine_any, kind_status, state_of)

STATUSES = (POSITIVE, NEGATIVE, INCONCLUSIVE, ABSENT, CONFLICT)


def evidence(minute, concluded=True, positive=True):
    at = datetime.datetime(2026, 10, 28, 17, minute, tzinfo=datetime.timezone.utc)
    return Evidence('$', 'download', at, concluded, positive, 'publico', 'pacote-a', '1.2.4-r0')


class KindStatusTest(unittest.TestCase):
    def test_no_reading_is_absent(self):
        self.assertEqual(kind_status([]), ABSENT)

    def test_only_failed_readings_are_inconclusive(self):
        self.assertEqual(kind_status([evidence(1, concluded=False)]), INCONCLUSIVE)
        self.assertEqual(kind_status([evidence(1, False), evidence(2, False)]), INCONCLUSIVE)

    def test_the_latest_concluded_reading_decides(self):
        self.assertEqual(kind_status([evidence(1, positive=True), evidence(2, positive=False)]), NEGATIVE)
        self.assertEqual(kind_status([evidence(2, positive=False), evidence(1, positive=True)]), NEGATIVE)
        self.assertEqual(kind_status([evidence(1, positive=False), evidence(2, positive=True)]), POSITIVE)
        self.assertEqual(kind_status([evidence(1, positive=True), evidence(2, concluded=False)]), POSITIVE)

    def test_opposite_results_at_the_same_latest_instant_conflict(self):
        self.assertEqual(kind_status([evidence(2, positive=True), evidence(2, positive=False)]), CONFLICT)
        self.assertEqual(kind_status([evidence(1, positive=True), evidence(1, positive=False),
                                      evidence(2, positive=True)]), POSITIVE)

    def test_the_same_result_twice_at_the_same_instant_is_not_a_conflict(self):
        self.assertEqual(kind_status([evidence(2), evidence(2)]), POSITIVE)


class CombineTest(unittest.TestCase):
    """combine_all for steps, packages and architectures; combine_any for the announcement sources."""

    def expected_all(self, parts):
        if CONFLICT in parts:
            return CONFLICT
        if NEGATIVE in parts:
            return NEGATIVE
        if parts and set(parts) == {POSITIVE}:
            return POSITIVE
        return INCONCLUSIVE if INCONCLUSIVE in parts else ABSENT

    def test_combine_all_for_zero_to_three_parts(self):
        self.assertEqual(combine_all([]), ABSENT)
        for size in (1, 2, 3):
            for parts in itertools.product(STATUSES, repeat=size):
                with self.subTest(parts=parts):
                    self.assertEqual(combine_all(parts), self.expected_all(parts))

    def test_combine_all_installable_only_when_every_part_is(self):
        self.assertEqual(combine_all([POSITIVE]), POSITIVE)
        self.assertEqual(combine_all([POSITIVE, POSITIVE]), POSITIVE)
        self.assertEqual(combine_all([POSITIVE, POSITIVE, POSITIVE]), POSITIVE)
        self.assertEqual(combine_all([POSITIVE, ABSENT]), ABSENT)
        self.assertEqual(combine_all([POSITIVE, POSITIVE, INCONCLUSIVE]), INCONCLUSIVE)
        self.assertEqual(combine_all([POSITIVE, NEGATIVE, INCONCLUSIVE]), NEGATIVE)

    def test_combine_any_for_zero_to_three_parts(self):
        self.assertEqual(combine_any([]), ABSENT)
        for size in (1, 2, 3):
            for parts in itertools.product(STATUSES, repeat=size):
                with self.subTest(parts=parts):
                    if CONFLICT in parts:
                        expected = CONFLICT
                    elif POSITIVE in parts:
                        expected = POSITIVE
                    elif INCONCLUSIVE in parts:
                        expected = INCONCLUSIVE
                    elif NEGATIVE in parts:
                        expected = NEGATIVE
                    else:
                        expected = ABSENT
                    self.assertEqual(combine_any(parts), expected)

    def test_state_of_maps_each_status(self):
        for channel in s.CHANNELS:
            positive, negative = s.CONCLUSIVE[channel]
            self.assertEqual([state_of(channel, x) for x in STATUSES],
                             [positive, negative, s.INCONCLUSIVE, s.NO_EVIDENCE, None])


if __name__ == '__main__':
    unittest.main()
