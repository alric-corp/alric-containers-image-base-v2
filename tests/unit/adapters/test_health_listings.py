"""Completeness of the listings a health reading consumes (KI-33 §7.3), KI-34 slice 1.

GitHub REST facts used, from the copies of KI-33 §2.3: at most 100 items per page (D01, D03);
the ``link`` header is omitted when every result fits in one page (D05); and the runs listing
with actor, branch, check_suite_id, created, event, head_sha or status returns up to 1,000
results (D01). Every row of the §7.3 table is one case of tests/fixtures/health/listing-edges.json.
The last paragraph of §7.3, the S3 receipts history over pages of 1, 2 and 1,000 entries, runs
here on the reviewed adapter and reference model, and its result feeds the classification.
"""
from datetime import timedelta
import json
from pathlib import Path
import unittest

from distroless_factory.adapters.health_classification import (
    ArtifactEntry, CatalogReading, Listing, Page, Read, ReadClass, WorkflowRun, classify, listing_read,
)
from distroless_factory.adapters.s3_receipts import S3TerminalReceipts
from distroless_factory.adapters.s3_states import S3UnitStates
from distroless_factory.lifecycle.identity import OperationId
from distroless_factory.lifecycle.model import TerminalReceipt, TerminalStatus
from tests.reference_s3.model import FakeBucket
from tests.unit.adapters.model_transport import ModelTransport
from tests.unit.adapters.test_health_fixtures import contract, observation
from tests.unit.lifecycle.usecase_fakes import DEV, GO, NOW, release

EDGES = json.loads((Path(__file__).resolve().parents[2] / 'fixtures' / 'health' / 'listing-edges.json')
                   .read_text(encoding='utf-8'))


def runs(pages, repeat=False):
    """Pages of distinct runs; with ``repeat`` the last item repeats the first."""
    built, number = [], 1
    for count, total, next_link in pages:
        items = []
        for _ in range(count):
            items.append(WorkflowRun(OperationId.parse(f'op-promote-r{number}-a1'), 'completed', 'success'))
            number += 1
        built.append(Page(tuple(items), total, next_link))
    if repeat:
        last = built[-1]
        built[-1] = Page(last.items[:-1] + (built[0].items[0],), last.total_count, last.next_link)
    return tuple(built)


class TableEdgeTests(unittest.TestCase):
    def test_every_row_of_the_table_is_a_case(self):
        self.assertEqual(sum(1 for row in EDGES if row['table']), 8)

    def test_each_edge_gives_the_expected_class(self):
        for row in EDGES:
            with self.subTest(case=row['case']):
                read = listing_read(Listing(runs(row['pages'], row.get('repeat', False)), row['filtered']))
                self.assertIs(read.status, ReadClass(row['expected']))
                if read.status is ReadClass.CONCLUDED:
                    self.assertEqual(len(read.value), row['items'])
                else:
                    self.assertIsNone(read.value)

    def test_a_failed_reading_passes_through(self):
        for read in (Read.unavailable(), Read.indeterminate()):
            self.assertIs(listing_read(read), read)

    def test_an_incomplete_runs_listing_is_never_healthy(self):
        # H-1 with the runs listing cut after a full page: SH-04, INCONCLUSIVE.
        base = observation('H-1')
        cut = Listing(runs([[100, 101, True]]), True)
        reading = classify(contract(), _replace_actions(base, runs=cut))
        self.assertEqual(reading.result.value, 'INCONCLUSIVE')
        self.assertIn(('SH-04', 'actions:runs'), {(item.signal, item.subject) for item in reading.findings})

    def test_an_incomplete_artifacts_listing_is_never_healthy(self):
        base = observation('H-1')
        op = OperationId.parse('op-promote-r200-a1')
        cut = Listing((Page((ArtifactEntry(1, 'operation-report', False),), 2, False),))
        reading = classify(contract(), _replace_actions(base, artifacts={op: cut}))
        self.assertEqual(reading.result.value, 'INCONCLUSIVE')
        self.assertIn(('SH-04', f'actions:artifacts:{op}'), {(item.signal, item.subject) for item in reading.findings})


def _replace_actions(base, **changes):
    from dataclasses import replace
    return replace(base, actions=replace(base.actions, **changes))


class ReceiptsHistoryEdgeTests(unittest.TestCase):
    """§7.3: the same number of receipts with pages of 1, 2 and 1,000 entries, for 0 to 3 receipts."""

    def history(self, page_size, count):
        receipts = S3TerminalReceipts(ModelTransport(FakeBucket(page_size=page_size)))
        ref = release(100, units=(GO,)).ref
        for index in range(count):
            receipts.create(TerminalReceipt(
                GO, OperationId.parse(f'op-promote-r{300 + index}-a1'), DEV, ref, TerminalStatus.PROMOTED,
                NOW + timedelta(minutes=index), tuple((name, f'sha256:{index + 1:064x}') for name in GO.unit.members)))
        return receipts.history(DEV, GO)

    def test_history_is_complete_on_every_page_size(self):
        for page_size in (1, 2, 1000):
            for count in (0, 1, 2, 3):
                with self.subTest(page_size=page_size, receipts=count):
                    self.assertEqual(len(self.history(page_size, count)), count)

    def test_a_state_never_written_is_confirmed_absent_on_both_page_sizes(self):
        for page_size in (1, 1000):
            with self.subTest(page_size=page_size):
                self.assertIsNone(S3UnitStates(ModelTransport(FakeBucket(page_size=page_size))).read(DEV, 'go1-26'))

    def test_every_page_size_gives_the_same_classification(self):
        # H-1 with the Go history replaced by the adapter's answer for one PROMOTED receipt of
        # r100 under another operation: the state is r100, so the unit stays COHERENT.
        base = observation('H-1')
        results = set()
        for page_size in (1, 2, 1000):
            histories = dict(base.catalog.histories)
            histories[GO] = Read.of(self.history(page_size, 1))
            reading = classify(contract(), _replace_catalog(base, histories=histories))
            results.add((reading.result.value, dict(reading.catalog)['go1-26']))
        self.assertEqual(results, {('HEALTHY', 'COHERENT')})


def _replace_catalog(base, **changes):
    from dataclasses import replace
    return replace(base, catalog=replace(base.catalog, **changes))


class ListingItemTests(unittest.TestCase):
    def test_items_without_identity_are_a_defect_of_the_reader(self):
        # The rule needs typed items to find repetitions; raw API objects are refused, never read.
        with self.assertRaises(ValueError):
            listing_read(Listing((Page(({'id': 1},), 1, False),)))

    def test_pages_and_listings_check_their_fields(self):
        for build in (lambda: Page([], 0, False), lambda: Page((), -1, False), lambda: Page((), 0, None),
                      lambda: Listing([]), lambda: Listing((), filtered=None)):
            with self.assertRaises((TypeError, ValueError)):
                build()


if __name__ == '__main__':
    unittest.main()
