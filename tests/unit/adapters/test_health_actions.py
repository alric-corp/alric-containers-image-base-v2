"""OS-2a-2 (KI-34): the offline Actions reader, A-6 to A-9, over an injected transport.

Every response here is a fake of the GitHub REST API built from the fields of the D01, D03, D04 and D05
copies of KI-33 §2.3; nothing reads a real service. The tests pin what the reader does with each answer:
the pages as received, the reading class of each failure, the budget, the bindings to the write workflow
and to the window, and when each source reads. They do not prove the API answers like this (N-04), the
permission of a real credential (N-05), a real transport or ``coherent``.

Test lines of the request: 0 the input contract (Response and parameters); 1 listings and continuation;
2 budget; 3 op_id and bindings; 4 HTTP classes and decoding; 5 each source reads when called;
6 composition with ``collect`` and HC-1; 7 static purity.
"""
import ast
from dataclasses import replace
from datetime import datetime, timezone
import json
from pathlib import Path
import socket
import unittest
from unittest.mock import patch

from distroless_factory.adapters import health_actions
from distroless_factory.adapters.health_actions import RUN_FILTERS, UNAVAILABLE, Response, actions_sources
from distroless_factory.adapters.health_capture import decode_capture, read_capture
from distroless_factory.adapters.health_classification import (
    ArtifactEntry, Listing, Page, Read, ReadClass, Result, RunStatus, WorkflowRun, WorkflowState, classify,
    listing_read,
)
from distroless_factory.adapters.health_collection import ActionsSources, collect
from distroless_factory.lifecycle.identity import OperationId
from tests.unit.adapters.test_health_collection import Doubles
from tests.unit.adapters.test_health_fixtures import contract, contract_bytes, observation
from tests.unit.adapters.test_health_listings import EDGES, runs as edge_runs

REPOSITORY = 'example-org/example-repo'
BASE = f'/repos/{REPOSITORY}/actions'
WRITE = '.github/workflows/promote-dev.yml'
WORKFLOW = 7
SHA = '0123456789abcdef0123456789abcdef01234567'
OTHER_SHA = 'f' * 40
OP = OperationId.parse('op-promote-r200-a1')
OTHER_OP = OperationId.parse('op-promote-r201-a1')
RECOVER_OP = OperationId.parse('op-recover-r200-a1')
READ_AT = datetime(2026, 10, 19, 12, 1, tzinfo=timezone.utc)
REPORT = 'operation-report'
FILTER = {'event': 'workflow_dispatch'}
FILTER_QUERY = '&event=workflow_dispatch'
WORKFLOWS = f'{BASE}/workflows'
RUNS = f'{BASE}/workflows/{WORKFLOW}/runs'
MODULE = Path(health_actions.__file__)


def run_path(run):
    return f'{BASE}/runs/{run}'


def attempt_path(run, attempt):
    return f'{BASE}/runs/{run}/attempts/{attempt}'


def artifacts_path(run):
    return f'{BASE}/runs/{run}/artifacts'


def page_path(path, number, query=''):
    return f'{path}?per_page=100&page={number}{query}'


class Unexpected(BaseException):
    """A request the fake must not receive. A BaseException, so no ``except Exception`` of the reader hides it."""


class Api:
    """A fake GitHub REST API: path -> Response, or an exception to raise. Every request is logged in order;
    a path it does not know, or a request after ``limit`` requests, raises ``Unexpected``."""

    def __init__(self, routes=None, log=None, limit=None):
        self.routes = dict(routes or {})
        self.log = [] if log is None else log
        self.limit = limit

    def __call__(self, path):
        if self.limit is not None and len(self.requests) >= self.limit:
            raise Unexpected(f'beyond the limit: {path}')
        self.log.append(path)
        if path not in self.routes:
            raise Unexpected(path)
        answer = self.routes[path]
        if isinstance(answer, BaseException):
            raise answer
        return answer() if callable(answer) else answer

    @property
    def requests(self):
        return [entry for entry in self.log if entry.startswith('/')]


def body(document):
    return json.dumps(document).encode('utf-8')


def link_to(number):
    """The ``link`` header of D05, under ``/repositories/<id>/``, with ``rel="next"`` to page ``number``."""
    return (f'<https://api.github.com/repositories/1/actions/runs?per_page=100&page={number}>; rel="next", '
            f'<https://api.github.com/repositories/1/actions/runs?per_page=100&page=99>; rel="last"')


def ok(document, next_page=None, link=None):
    headers = {}
    if next_page is not None:
        headers['link'] = link_to(next_page)
    if link is not None:
        headers['link'] = link
    return Response(200, headers, body(document))


def answer(status):
    """A non-200 answer whose body would decode as a valid answer of any of the endpoints: only the status
    may refuse it."""
    document = {'message': 'fake', 'total_count': 0, 'workflows': [], 'workflow_runs': [], 'artifacts': [],
                'id': 200, 'run_attempt': 1, 'status': 'completed', 'conclusion': 'failure', 'path': WRITE,
                'head_sha': SHA}
    return Response(status, {}, body(document))


def run_item(number, attempt=1, *, status='completed', conclusion='success', path=WRITE, head_sha=SHA, **extra):
    item = {'id': number, 'run_attempt': attempt, 'status': status, 'conclusion': conclusion, 'path': path,
            'head_sha': head_sha, 'workflow_id': WORKFLOW, 'event': 'workflow_dispatch', 'node_id': 'WFR_fake',
            'run_number': number, 'html_url': f'https://github.com/{REPOSITORY}/actions/runs/{number}'}
    item.update(extra)
    return item


def workflow_item(identifier=WORKFLOW, path=WRITE, state='active', **extra):
    item = {'id': identifier, 'path': path, 'state': state, 'name': 'promote', 'node_id': 'W_fake',
            'badge_url': f'https://github.com/{REPOSITORY}/workflows/promote/badge.svg'}
    item.update(extra)
    return item


def artifact_item(identifier, name=REPORT, expired=False, run=200, **extra):
    item = {'id': identifier, 'name': name, 'expired': expired, 'node_id': 'A_fake', 'size_in_bytes': 10,
            'digest': 'sha256:' + '0' * 64, 'workflow_run': {'id': run, 'head_sha': SHA}}
    item.update(extra)
    return item


def listing_routes(path, field, pages, query=''):
    """One listing: ``pages`` is a list of (items, total_count, next), ``next`` true for a ``rel="next"``."""
    return {page_path(path, number, query): ok({'total_count': total, field: items}, number + 1 if following else None)
            for number, (items, total, following) in enumerate(pages, start=1)}


def world(**changes):
    """The routes of one collection in the shape of F-2: the write workflow, one run r200-a1 completed with
    failure, its attempt and one report artifact. ``changes`` replaces routes by path."""
    routes = {}
    routes.update(listing_routes(WORKFLOWS, 'workflows', [([workflow_item()], 1, False)]))
    routes.update(listing_routes(RUNS, 'workflow_runs', [([run_item(200, conclusion='failure')], 1, False)],
                                 FILTER_QUERY))
    routes[run_path(200)] = ok(run_item(200, conclusion='failure'))
    routes[attempt_path(200, 1)] = ok(run_item(200, conclusion='failure'))
    routes.update(listing_routes(artifacts_path(200), 'artifacts', [([artifact_item(1)], 1, False)]))
    routes.update(changes)
    return routes


ORDER = [page_path(WORKFLOWS, 1), page_path(RUNS, 1, FILTER_QUERY), run_path(200), attempt_path(200, 1),
         page_path(artifacts_path(200), 1)]


def sources(api, **changes):
    arguments = {'repository': REPOSITORY, 'write_workflow_path': WRITE, 'report_artifact': REPORT, 'budget': 1000,
                 'moment': lambda: READ_AT, 'head_sha_of': {OP: SHA, OTHER_OP: SHA}.get, 'op_ids': lambda: (),
                 'run_filters': FILTER}
    arguments.update(changes)
    return actions_sources(api, **arguments)


def one_page(items, total=None, filtered=False):
    return Listing((Page(tuple(items), len(items) if total is None else total, False),), filtered)


EXPECTED_RUNS = one_page([WorkflowRun(OP, 'completed', 'failure')], filtered=True)
EXPECTED_WORKFLOWS = one_page([WorkflowState(WRITE, 'active')])
EXPECTED_ARTIFACTS = one_page([ArtifactEntry(1, REPORT, False)])
EXPECTED_STATUS = Read.of(RunStatus(OP, 'completed', READ_AT))


def read_all(actions):
    """The four sources in the order of the collector."""
    return actions.workflows(), actions.runs(), actions.run_status(), actions.artifacts()


class ContractTests(unittest.TestCase):
    """Line 0: the Response of the transport and the parameters; a defect of the caller is never a reading."""

    def test_the_reader_returns_the_actions_sources_of_the_collector(self):
        actions = sources(Api(world()))
        self.assertIs(type(actions), ActionsSources)
        self.assertEqual(actions.report_artifact, REPORT)

    def test_a_response_checks_its_fields(self):
        for build in (lambda: Response(True, {}, b''), lambda: Response(200.0, {}, b''), lambda: Response('200', {}, b''),
                      lambda: Response(200, [('link', 'x')], b''), lambda: Response(200, {'Link': 'x'}, b''),
                      lambda: Response(200, {'link': 1}, b''), lambda: Response(200, {1: 'x'}, b''),
                      lambda: Response(200, {}, '{}'), lambda: Response(200, {}, bytearray(b'{}'))):
            with self.assertRaises(ValueError):
                build()

    def test_a_transport_that_cannot_build_its_response_gives_indeterminate(self):
        def broken(path):
            return Response(200, {'Link': link_to(2)}, body({'total_count': 1, 'workflows': [workflow_item()]}))
        self.assertEqual(sources(broken).workflows(), Read.indeterminate())

    def test_parameters_out_of_the_contract_raise(self):
        cases = {'repository': ('example', 'a/b/c', '/repo', 'org/..', 'org/.', '', 1, None),
                 'write_workflow_path': ('a b', '', None, 'x' * 256),
                 'report_artifact': ('', None, 1),
                 'budget': (0, -1, True, 1.0, None),
                 'transport': (None, 'api'), 'moment': (None, READ_AT), 'head_sha_of': (None, {}),
                 'op_ids': (None, ()),
                 'run_filters': ({'actor': 'x'}, {'status': 'completed'}, {'event': ''}, {'event': 1}, ['event'])}
        for name, values in cases.items():
            for value in values:
                with self.subTest(parameter=name, value=value):
                    with self.assertRaises(ValueError):
                        if name == 'transport':
                            actions_sources(value, repository=REPOSITORY, write_workflow_path=WRITE,
                                            report_artifact=REPORT, budget=1, moment=lambda: READ_AT,
                                            head_sha_of=lambda op_id: None, op_ids=lambda: ())
                        else:
                            sources(Api(), **{name: value})

    def test_the_filters_are_the_three_of_the_request(self):
        self.assertEqual(RUN_FILTERS, {'event', 'branch', 'created'})

    def test_filter_values_are_percent_encoded_in_a_fixed_order(self):
        filters = {'event': 'workflow_dispatch', 'created': '>=2026-11-01', 'branch': 'feature/a b-ç'}
        query = '&branch=feature%2Fa%20b-%C3%A7&created=%3E%3D2026-11-01&event=workflow_dispatch'
        api = Api(world(**listing_routes(RUNS, 'workflow_runs', [([run_item(200)], 1, False)], query)))
        reading = sources(api, run_filters=filters).runs()
        self.assertEqual(api.requests[-1], page_path(RUNS, 1, query))
        self.assertTrue(reading.filtered)

    def test_without_filters_the_listing_is_not_filtered(self):
        for filters in (None, {}):
            with self.subTest(filters=filters):
                api = Api(world(**listing_routes(RUNS, 'workflow_runs', [([run_item(200)], 1, False)])))
                reading = sources(api, run_filters=filters).runs()
                self.assertEqual(api.requests[-1], page_path(RUNS, 1))
                self.assertFalse(reading.filtered)

    def test_exceptions_of_the_caller_callables_are_raised_not_read(self):
        class Defect(Exception):
            pass

        def raising():
            raise Defect()
        for change in ({'head_sha_of': lambda op_id: raising()}, {'op_ids': raising}, {'moment': raising}):
            with self.subTest(change=sorted(change)):
                with self.assertRaises(Defect):
                    sources(Api(world()), **change).run_status()

    def test_values_of_the_caller_callables_out_of_the_contract_raise(self):
        naive = datetime(2026, 10, 19, 12, 1)
        for change in ({'moment': lambda: naive}, {'moment': lambda: '2026-10-19T12:01:00Z'},
                       {'op_ids': lambda: [OTHER_OP]}, {'op_ids': lambda: ('op-promote-r201-a1',)},
                       {'head_sha_of': lambda op_id: 1}, {'head_sha_of': lambda op_id: ''}):
            with self.subTest(change=sorted(change)):
                with self.assertRaises(ValueError):
                    sources(Api(world()), **change).run_status()


class RunFilterCoverageTests(unittest.TestCase):
    """Isolated A-6 filters, their unfiltered controls and continuation, over the fake transport only."""

    FILTER_CASES = (
        ('created', '>=2026-11-01', '&created=%3E%3D2026-11-01'),
        ('branch', 'feature/a b-ç', '&branch=feature%2Fa%20b-%C3%A7'),
    )

    def _runs(self, filters, query, pages=None, budget=1000):
        if pages is None:
            pages = [([run_item(200)], 1, False)]
        api = Api(world(**listing_routes(RUNS, 'workflow_runs', pages, query)), limit=budget)
        return sources(api, run_filters=filters, budget=budget).runs(), api

    def test_created_alone_is_encoded_and_marks_the_listing_filtered(self):
        query = '&created=%3E%3D2026-11-01'
        reading, api = self._runs({'created': '>=2026-11-01'}, query)
        self.assertEqual(api.requests, [page_path(WORKFLOWS, 1), page_path(RUNS, 1, query)])
        self.assertEqual(reading, one_page([WorkflowRun(OP, 'completed', 'success')], filtered=True))
        self.assertIs(reading.filtered, True)

    def test_branch_alone_is_encoded_and_marks_the_listing_filtered(self):
        query = '&branch=feature%2Fa%20b-%C3%A7'
        reading, api = self._runs({'branch': 'feature/a b-ç'}, query)
        self.assertEqual(api.requests, [page_path(WORKFLOWS, 1), page_path(RUNS, 1, query)])
        self.assertEqual(reading, one_page([WorkflowRun(OP, 'completed', 'success')], filtered=True))
        self.assertIs(reading.filtered, True)

    def test_none_and_empty_filters_leave_the_same_listing_and_request_unfiltered(self):
        for filters in (None, {}):
            with self.subTest(filters=filters):
                reading, api = self._runs(filters, '')
                self.assertEqual(api.requests, [page_path(WORKFLOWS, 1), page_path(RUNS, 1)])
                self.assertEqual(reading, one_page([WorkflowRun(OP, 'completed', 'success')]))
                self.assertIs(reading.filtered, False)

    def test_singletons_and_pairs_have_the_same_query_in_either_insertion_order(self):
        event = ('event', 'workflow_dispatch')
        created = ('created', '>=2026-11-01')
        branch = ('branch', 'feature/a b-ç')
        vectors = (
            ((event,), '&event=workflow_dispatch'),
            ((created,), '&created=%3E%3D2026-11-01'),
            ((branch,), '&branch=feature%2Fa%20b-%C3%A7'),
            ((event, branch), '&branch=feature%2Fa%20b-%C3%A7&event=workflow_dispatch'),
            ((event, created), '&created=%3E%3D2026-11-01&event=workflow_dispatch'),
            ((created, branch), '&branch=feature%2Fa%20b-%C3%A7&created=%3E%3D2026-11-01'),
        )
        for items, query in vectors:
            for ordered in (items, tuple(reversed(items))):
                with self.subTest(filters=ordered):
                    reading, api = self._runs(dict(ordered), query)
                    self.assertEqual(api.requests, [page_path(WORKFLOWS, 1), page_path(RUNS, 1, query)])
                    self.assertEqual(reading, one_page([WorkflowRun(OP, 'completed', 'success')], filtered=True))
                    self.assertIs(reading.filtered, True)

    def test_each_filter_rejects_invalid_values_and_unknown_keys_before_any_request(self):
        invalid = [{name: value} for name in ('event', 'branch', 'created')
                   for value in ('', None, 1, True, b'branch', [], {})]
        invalid += [{'actor': 'example'}, {'status': 'completed'}, {'created': 'today', 'unknown': 'x'}]
        for filters in invalid:
            with self.subTest(filters=filters):
                api = Api(limit=0)
                with self.assertRaises(ValueError):
                    sources(api, run_filters=filters)
                self.assertEqual(api.requests, [])

    def test_each_isolated_filter_is_retained_on_both_pages(self):
        pages = [([run_item(number) for number in range(200, 300)], 101, True),
                 ([run_item(300)], 101, False)]
        for name, value, query in self.FILTER_CASES:
            with self.subTest(filter=name):
                reading, api = self._runs({name: value}, query, pages)
                self.assertIsInstance(reading, Listing)
                self.assertIs(reading.filtered, True)
                self.assertEqual(tuple(len(page.items) for page in reading.pages), (100, 1))
                self.assertEqual(tuple(page.total_count for page in reading.pages), (101, 101))
                self.assertEqual(tuple(page.next_link for page in reading.pages), (True, False))
                self.assertIs(listing_read(reading).status, ReadClass.CONCLUDED)
                self.assertEqual(api.requests, [page_path(WORKFLOWS, 1), page_path(RUNS, 1, query),
                                                page_path(RUNS, 2, query)])

    def test_each_isolated_filter_cut_by_the_budget_returns_no_partial_listing(self):
        pages = [([run_item(number) for number in range(200, 300)], 101, True),
                 ([run_item(300)], 101, False)]
        for name, value, query in self.FILTER_CASES:
            with self.subTest(filter=name):
                reading, api = self._runs({name: value}, query, pages, budget=2)
                self.assertEqual(reading, Read.indeterminate())
                self.assertEqual(api.requests, [page_path(WORKFLOWS, 1), page_path(RUNS, 1, query)])

    def test_each_isolated_filter_failing_on_the_second_page_returns_no_partial_listing(self):
        pages = [([run_item(number) for number in range(200, 300)], 101, True),
                 ([run_item(300)], 101, False)]
        for name, value, query in self.FILTER_CASES:
            for response, expected in ((answer(403), Read.unavailable()),
                                       (Response(200, {}, b'{'), Read.indeterminate())):
                with self.subTest(filter=name, response=response):
                    routes = world(**listing_routes(RUNS, 'workflow_runs', pages, query))
                    routes[page_path(RUNS, 2, query)] = response
                    api = Api(routes, limit=3)
                    reading = sources(api, run_filters={name: value}, budget=3).runs()
                    self.assertEqual(reading, expected)
                    self.assertEqual(api.requests, [page_path(WORKFLOWS, 1), page_path(RUNS, 1, query),
                                                    page_path(RUNS, 2, query)])

    def test_the_filtered_ceiling_and_unfiltered_controls_use_the_same_thousand_runs(self):
        items = [run_item(number) for number in range(200, 1200)]
        pages = [(items[offset:offset + 100], 1000, offset < 900) for offset in range(0, 1000, 100)]
        vectors = [(None, '', False, ReadClass.CONCLUDED), ({}, '', False, ReadClass.CONCLUDED)]
        vectors += [({name: value}, query, True, ReadClass.INDETERMINATE)
                    for name, value, query in self.FILTER_CASES]
        for filters, query, filtered, status in vectors:
            with self.subTest(filters=filters):
                reading, api = self._runs(filters, query, pages)
                self.assertIsInstance(reading, Listing)
                self.assertIs(reading.filtered, filtered)
                self.assertEqual(sum(len(page.items) for page in reading.pages), 1000)
                self.assertIs(listing_read(reading).status, status)
                self.assertEqual(api.requests, [page_path(WORKFLOWS, 1)]
                                 + [page_path(RUNS, number, query) for number in range(1, 11)])


class ListingEdgeTests(unittest.TestCase):
    """Line 1: every edge of tests/fixtures/health/listing-edges.json (the eight rows of the §7.3 table and
    the others), served as GitHub pages, read by the reader and given to ``listing_read``."""

    def test_the_table_rows_are_all_here(self):
        self.assertEqual(sum(1 for row in EDGES if row['table']), 8)

    def test_each_edge_read_from_pages(self):
        for row in EDGES:
            with self.subTest(case=row['case']):
                expected = edge_runs(row['pages'], row.get('repeat', False))
                served = [([run_item(item.op_id.run.run) for item in page.items], page.total_count, page.next_link)
                          for page in expected]
                query = FILTER_QUERY if row['filtered'] else ''
                routes = listing_routes(WORKFLOWS, 'workflows', [([workflow_item()], 1, False)])
                routes.update(listing_routes(RUNS, 'workflow_runs', served, query))
                follow = 1  # the pages the reader asks for when nothing stops it
                while follow <= len(expected) and expected[follow - 1].next_link:
                    follow += 1
                asked = min(follow, len(expected))
                api = Api(routes)
                reading = sources(api, budget=1 + asked, run_filters=FILTER if row['filtered'] else None).runs()
                if follow > len(expected):  # the last page served has rel="next": the next one is never asked
                    self.assertEqual(reading, Read.indeterminate())
                else:
                    self.assertEqual(reading, Listing(expected[:follow], row['filtered']))
                self.assertIs(listing_read(reading).status, ReadClass(row['expected']))
                self.assertEqual(api.requests, [page_path(WORKFLOWS, 1)]
                                 + [page_path(RUNS, number, query) for number in range(1, asked + 1)])

    def test_artifacts_and_workflows_over_two_pages(self):
        artifacts = [artifact_item(number) for number in range(1, 102)]
        workflows = [workflow_item(number, f'.github/workflows/w{number}.yml') for number in range(1, 101)]
        routes = world(**listing_routes(artifacts_path(200), 'artifacts', [(artifacts[:100], 101, True),
                                                                          (artifacts[100:], 101, False)]))
        routes.update(listing_routes(WORKFLOWS, 'workflows', [(workflows, 101, True), ([workflow_item()], 101, False)]))
        actions = sources(Api(routes))
        expected_workflows = Listing((Page(tuple(WorkflowState(f'.github/workflows/w{number}.yml', 'active')
                                                 for number in range(1, 101)), 101, True),
                                      Page((WorkflowState(WRITE, 'active'),), 101, False)))
        self.assertEqual(actions.workflows(), expected_workflows)
        expected_artifacts = Listing((Page(tuple(ArtifactEntry(number, REPORT, False) for number in range(1, 101)), 101,
                                           True), Page((ArtifactEntry(101, REPORT, False),), 101, False)))
        self.assertEqual(actions.artifacts(), {OP: expected_artifacts})
        self.assertIs(listing_read(actions.artifacts()[OP]).status, ReadClass.CONCLUDED)
        self.assertIs(listing_read(actions.workflows()).status, ReadClass.CONCLUDED)

    def test_an_artifacts_listing_cut_by_the_budget_is_indeterminate(self):
        routes = world(**listing_routes(artifacts_path(200), 'artifacts', [([artifact_item(1)], 2, True)]))
        api = Api(routes)
        actions = sources(api, budget=5)
        read_all(actions)
        self.assertEqual(actions.artifacts(), {OP: Read.indeterminate()})
        self.assertNotIn(page_path(artifacts_path(200), 2), api.requests)


class ContinuationTests(unittest.TestCase):
    """Line 1: the ``link`` header of D05; an absent, repeated or invalid continuation is never followed."""

    def workflows(self, link, second=None):
        routes = {page_path(WORKFLOWS, 1): ok({'total_count': 2, 'workflows': [workflow_item()]}, link=link)}
        if second is not None:
            routes[page_path(WORKFLOWS, 2)] = second
        api = Api(routes)
        return sources(api).workflows(), api

    def test_a_continuation_to_another_page_is_indeterminate_and_not_followed(self):
        page = 'https://api.github.com/repositories/1/actions/workflows?per_page=100&page='
        for link in (f'<{page}3>; rel="next"', f'<{page}1>; rel="next"', f'<{page}02>; rel="next"',
                     '<https://api.github.com/repositories/1/actions/workflows?per_page=100>; rel="next"',
                     f'<{page}2&page=2>; rel="next"', f'<{page}2>; rel="next", <{page}2>; rel="next"'):
            with self.subTest(link=link):
                reading, api = self.workflows(link, second=Unexpected('followed'))
                self.assertEqual(reading, Read.indeterminate())
                self.assertEqual(api.requests, [page_path(WORKFLOWS, 1)])

    def test_a_link_header_out_of_the_d05_form_is_indeterminate(self):
        for link in ('', 'garbage', '<https://x?page=2>; rel=next', 'https://x?page=2; rel="next"',
                     '<https://x?page=2>, rel="next"', '<https://x?page=2>; rel="next";'):
            with self.subTest(link=link):
                reading, _ = self.workflows(link)
                self.assertEqual(reading, Read.indeterminate())

    def test_a_link_without_next_ends_the_listing(self):
        page = 'https://api.github.com/repositories/1/actions/workflows?per_page=100&page='
        link = f'<{page}1>; rel="prev", <{page}1>; rel="first"'
        reading, _ = self.workflows(link)
        self.assertEqual(reading, one_page([WorkflowState(WRITE, 'active')], total=2))
        self.assertIs(listing_read(reading).status, ReadClass.INDETERMINATE)

    def test_the_next_link_in_a_list_of_relations_is_followed(self):
        page = 'https://api.github.com/repositories/1/actions/workflows?per_page=100&page='
        second = ok({'total_count': 2, 'workflows': [workflow_item(8, '.github/workflows/other.yml')]})
        reading, api = self.workflows(f'<{page}2>; rel="next last"', second)
        self.assertEqual(len(reading.pages), 2)
        self.assertEqual(api.requests, [page_path(WORKFLOWS, 1), page_path(WORKFLOWS, 2)])

    def test_a_repeated_page_is_delivered_as_received(self):
        items = [artifact_item(number) for number in range(1, 101)]
        routes = world(**listing_routes(artifacts_path(200), 'artifacts', [(items, 200, True), (items, 200, False)]))
        reading = sources(Api(routes)).artifacts()[OP]
        self.assertEqual([len(page.items) for page in reading.pages], [100, 100])
        self.assertEqual(reading.pages[0].items, reading.pages[1].items)
        self.assertIs(listing_read(reading).status, ReadClass.INDETERMINATE)

    def test_a_total_that_changes_between_pages_is_delivered_as_received(self):
        items = [artifact_item(number) for number in range(1, 102)]
        routes = world(**listing_routes(artifacts_path(200), 'artifacts', [(items[:100], 101, True),
                                                                          (items[100:], 102, False)]))
        reading = sources(Api(routes)).artifacts()[OP]
        self.assertEqual([page.total_count for page in reading.pages], [101, 102])
        self.assertIs(listing_read(reading).status, ReadClass.INDETERMINATE)

    def test_a_page_above_the_maximum_is_delivered_as_received(self):
        items = [artifact_item(number) for number in range(1, 102)]
        routes = world(**listing_routes(artifacts_path(200), 'artifacts', [(items, 101, False)]))
        reading = sources(Api(routes)).artifacts()[OP]
        self.assertEqual(len(reading.pages[0].items), 101)
        self.assertIs(listing_read(reading).status, ReadClass.INDETERMINATE)


class BudgetTests(unittest.TestCase):
    """Line 2: one instance is one collection; no request goes beyond ``budget``."""

    def test_each_budget_stops_at_its_request(self):
        expected = {
            1: (EXPECTED_WORKFLOWS, Read.indeterminate(), {}, {}),
            2: (EXPECTED_WORKFLOWS, EXPECTED_RUNS, {OP: Read.indeterminate()}, {OP: Read.indeterminate()}),
            3: (EXPECTED_WORKFLOWS, EXPECTED_RUNS, {OP: Read.indeterminate()}, {OP: Read.indeterminate()}),
            4: (EXPECTED_WORKFLOWS, EXPECTED_RUNS, {OP: EXPECTED_STATUS}, {OP: Read.indeterminate()}),
            5: (EXPECTED_WORKFLOWS, EXPECTED_RUNS, {OP: EXPECTED_STATUS}, {OP: EXPECTED_ARTIFACTS}),
        }
        for budget, readings in expected.items():
            with self.subTest(budget=budget):
                api = Api(world(), limit=budget)  # the fake fails the test if asked once more
                self.assertEqual(read_all(sources(api, budget=budget)), readings)
                self.assertEqual(api.requests, ORDER[:budget])

    def test_the_pages_of_a_listing_stop_at_the_budget(self):
        pages = [([workflow_item(number, f'.github/workflows/w{number}.yml') for number in range(1, 101)], 300, True)] * 3
        api = Api(listing_routes(WORKFLOWS, 'workflows', pages), limit=2)
        self.assertEqual(sources(api, budget=2).workflows(), Read.indeterminate())
        self.assertEqual(api.requests, [page_path(WORKFLOWS, 1), page_path(WORKFLOWS, 2)])

    def test_a_failed_request_counts(self):
        api = Api(world(**{attempt_path(200, 1): answer(403)}), limit=4)
        readings = read_all(sources(api, budget=4))
        self.assertEqual(readings, (EXPECTED_WORKFLOWS, EXPECTED_RUNS, {OP: Read.unavailable()},
                                    {OP: Read.indeterminate()}))
        self.assertEqual(api.requests, ORDER[:4])
        api = Api(world(**{page_path(WORKFLOWS, 1): answer(403)}), limit=1)
        self.assertEqual(read_all(sources(api, budget=1)), (Read.unavailable(), Read.indeterminate(), {}, {}))
        self.assertEqual(api.requests, [page_path(WORKFLOWS, 1)])

    def test_the_budget_is_shared_by_the_sources_of_one_instance_only(self):
        api = Api(world())
        first, second = sources(api, budget=5), sources(api, budget=5)
        self.assertEqual(read_all(first), read_all(second))
        self.assertEqual(api.requests, ORDER + ORDER)


class OperationIdTests(unittest.TestCase):
    """Line 3: ``op-promote-r<id>-a<run_attempt>`` and nothing else; which ``op_id`` each map consults."""

    def test_the_op_id_comes_from_the_run_and_its_attempt(self):
        second = OperationId.parse('op-promote-r200-a2')
        routes = world(**listing_routes(RUNS, 'workflow_runs', [([run_item(200, 2)], 1, False)], FILTER_QUERY))
        routes[run_path(200)] = ok(run_item(200, 2))
        routes[attempt_path(200, 2)] = ok(run_item(200, 2))
        api = Api(routes)
        actions = sources(api, head_sha_of={second: SHA}.get)
        self.assertEqual(actions.runs(), one_page([WorkflowRun(second, 'completed', 'success')], filtered=True))
        self.assertEqual(actions.run_status(), {second: Read.of(RunStatus(second, 'completed', READ_AT))})
        self.assertEqual(api.requests[-2:], [run_path(200), attempt_path(200, 2)])

    def test_a_run_without_its_attempt_has_no_op_id(self):
        # D01: ``run_attempt`` is not a required field of a workflow run.
        item = run_item(200)
        del item['run_attempt']
        for bad in (item, run_item(200, 0), run_item(200, '1'), run_item(200, True), run_item(True)):
            with self.subTest(item=bad):
                routes = world(**listing_routes(RUNS, 'workflow_runs', [([bad], 1, False)], FILTER_QUERY))
                self.assertEqual(sources(Api(routes)).runs(), Read.indeterminate())

    def test_an_op_id_that_is_not_a_promote_is_indeterminate_without_a_request(self):
        # The window would give a head_sha even to the recovery: the action alone stops the request.
        api = Api(world())
        actions = sources(api, op_ids=lambda: (RECOVER_OP,), head_sha_of=lambda op_id: SHA)
        self.assertEqual(actions.run_status(), {OP: EXPECTED_STATUS, RECOVER_OP: Read.indeterminate()})
        self.assertEqual(api.requests, ORDER[:4])

    def test_without_the_head_sha_of_the_window_nothing_is_asked(self):
        api = Api(world())
        actions = sources(api, head_sha_of=lambda op_id: None)
        self.assertEqual(actions.run_status(), {OP: Read.indeterminate()})
        self.assertEqual(api.requests, ORDER[:2])

    def test_run_status_consults_the_listing_then_op_ids_and_artifacts_only_the_listing(self):
        routes = world()
        routes[run_path(201)] = ok(run_item(201))
        routes[attempt_path(201, 1)] = ok(run_item(201, status='in_progress', conclusion=None))
        api = Api(routes)
        actions = sources(api, op_ids=lambda: (OTHER_OP, OP))
        self.assertEqual(list(actions.run_status()), [OP, OTHER_OP])
        self.assertEqual(actions.run_status()[OTHER_OP], Read.of(RunStatus(OTHER_OP, 'in_progress', READ_AT)))
        self.assertEqual(list(actions.artifacts()), [OP])
        self.assertNotIn(page_path(artifacts_path(201), 1), api.requests)

    def test_a_repeated_run_is_consulted_once(self):
        routes = world(**listing_routes(RUNS, 'workflow_runs', [([run_item(200), run_item(200)], 2, False)],
                                        FILTER_QUERY))
        api = Api(routes)
        actions = sources(api)
        self.assertEqual(len(actions.runs().pages[0].items), 2)
        self.assertEqual(list(actions.run_status()), [OP])
        self.assertEqual(list(actions.artifacts()), [OP])
        self.assertEqual(api.requests.count(run_path(200)), 1)

    def test_without_the_runs_listing_only_op_ids_are_consulted(self):
        routes = world(**{page_path(RUNS, 1, FILTER_QUERY): answer(500)})
        routes[run_path(201)] = ok(run_item(201))
        routes[attempt_path(201, 1)] = ok(run_item(201))
        actions = sources(Api(routes), op_ids=lambda: (OTHER_OP,))
        self.assertEqual(actions.run_status(), {OTHER_OP: Read.of(RunStatus(OTHER_OP, 'completed', READ_AT))})
        self.assertEqual(actions.artifacts(), {})


class ContextTests(unittest.TestCase):
    """Line 3: a record of another context is INDETERMINATE (KI-33 §9, A-6 to A-9)."""

    def test_a_run_of_another_workflow_in_the_listing(self):
        routes = world(**listing_routes(RUNS, 'workflow_runs', [([run_item(200, path='.github/workflows/x.yml')], 1,
                                                                  False)], FILTER_QUERY))
        self.assertEqual(sources(Api(routes)).runs(), Read.indeterminate())

    def test_a_run_or_attempt_of_another_context(self):
        changes = {'another run': {'id': 201}, 'another workflow': {'path': '.github/workflows/x.yml'},
                   'another head_sha': {'head_sha': OTHER_SHA}, 'no head_sha': {'head_sha': None},
                   'id as text': {'id': '200'}}
        for document in ('run', 'attempt'):
            for label, change in changes.items():
                with self.subTest(document=document, change=label):
                    item = run_item(200, conclusion='failure') | change
                    path = run_path(200) if document == 'run' else attempt_path(200, 1)
                    self.assertEqual(sources(Api(world(**{path: ok(item)}))).run_status(), {OP: Read.indeterminate()})

    def test_an_attempt_answer_of_another_attempt(self):
        routes = world(**{attempt_path(200, 1): ok(run_item(200, 2))})
        self.assertEqual(sources(Api(routes)).run_status(), {OP: Read.indeterminate()})

    def test_the_run_answer_may_carry_a_later_attempt(self):
        # A re-run makes the run's latest attempt 2; the status of r200-a1 comes from its own attempt.
        routes = world(**{run_path(200): ok(run_item(200, 2, status='in_progress', conclusion=None))})
        self.assertEqual(sources(Api(routes)).run_status(), {OP: EXPECTED_STATUS})

    def test_an_artifact_of_another_run(self):
        for origin in ({'id': 201}, {'id': '200'}, {'id': True}, {'id': None}, [], 'run', 200):
            with self.subTest(workflow_run=origin):
                routes = world(**listing_routes(artifacts_path(200), 'artifacts',
                                                [([artifact_item(1, workflow_run=origin)], 1, False)]))
                self.assertEqual(sources(Api(routes)).artifacts(), {OP: Read.indeterminate()})

    def test_an_artifact_without_its_run_is_bound_by_the_path_only(self):
        # D03: ``workflow_run`` is "object or null", and its ``id`` is not required.
        bare = artifact_item(1)
        del bare['workflow_run']
        for item in (artifact_item(1, workflow_run=None), artifact_item(1, workflow_run={}),
                     artifact_item(1, workflow_run={'head_sha': SHA}), bare):
            with self.subTest(item=item):
                routes = world(**listing_routes(artifacts_path(200), 'artifacts', [([item], 1, False)]))
                self.assertEqual(sources(Api(routes)).artifacts(), {OP: EXPECTED_ARTIFACTS})

    def test_the_write_workflow_must_be_read_once_with_one_id(self):
        cases = {'absent': [workflow_item(8, '.github/workflows/other.yml')],
                 'two ids': [workflow_item(7), workflow_item(8)]}
        for label, items in cases.items():
            with self.subTest(case=label):
                api = Api(world(**listing_routes(WORKFLOWS, 'workflows', [(items, len(items), False)])))
                actions = sources(api)
                self.assertEqual(actions.runs(), Read.indeterminate())
                self.assertEqual(api.requests, [page_path(WORKFLOWS, 1)])

    def test_the_same_id_twice_is_one_workflow(self):
        routes = world(**listing_routes(WORKFLOWS, 'workflows', [([workflow_item()], 2, True),
                                                                 ([workflow_item()], 2, False)]))
        self.assertEqual(sources(Api(routes)).runs(), EXPECTED_RUNS)

    def test_without_the_workflows_reading_the_runs_are_not_read(self):
        api = Api(world(**{page_path(WORKFLOWS, 1): answer(403)}))
        self.assertEqual(sources(api).runs(), Read.indeterminate())
        self.assertEqual(api.requests, [page_path(WORKFLOWS, 1)])


class RunStatusTests(unittest.TestCase):
    """Line 3: the status of the attempt and the instant it was read (lesson 6)."""

    def test_read_at_is_taken_after_the_answer_of_the_attempt(self):
        log = []

        def moment():
            log.append('moment')
            return READ_AT
        sources(Api(world(), log=log), moment=moment).run_status()
        self.assertEqual(log, ORDER[:4] + ['moment'])

    def test_no_instant_for_a_reading_that_did_not_conclude(self):
        calls = []
        for routes in (world(**{attempt_path(200, 1): answer(403)}), world(**{run_path(200): answer(500)})):
            sources(Api(routes), moment=lambda: calls.append(1) or READ_AT).run_status()
        sources(Api(world()), moment=lambda: calls.append(1) or READ_AT, head_sha_of=lambda op_id: None).run_status()
        self.assertEqual(calls, [])

    def test_the_status_is_the_attempt_one(self):
        routes = world(**{attempt_path(200, 1): ok(run_item(200, status='in_progress', conclusion=None))})
        self.assertEqual(sources(Api(routes)).run_status(), {OP: Read.of(RunStatus(OP, 'in_progress', READ_AT))})

    def test_a_null_status_is_delivered(self):
        routes = world(**{attempt_path(200, 1): ok(run_item(200, status=None, conclusion=None))})
        self.assertEqual(sources(Api(routes)).run_status(), {OP: Read.of(RunStatus(OP, None, READ_AT))})


class ErrorClassTests(unittest.TestCase):
    """Line 4: the classes of KI-33 §4.2; any other status, or no answer, is INDETERMINATE."""

    REQUESTS = {'A-9': page_path(WORKFLOWS, 1), 'A-6': page_path(RUNS, 1, FILTER_QUERY), 'A-7 run': run_path(200),
                'A-7 attempt': attempt_path(200, 1), 'A-8': page_path(artifacts_path(200), 1)}

    def reading(self, request, failed):
        workflows, runs, run_status, artifacts = read_all(sources(Api(world(**{self.REQUESTS[request]: failed}))))
        return {'A-9': workflows, 'A-6': runs, 'A-7 run': run_status.get(OP), 'A-7 attempt': run_status.get(OP),
                'A-8': artifacts.get(OP)}[request]

    def test_the_unavailable_statuses(self):
        self.assertEqual(UNAVAILABLE, {401, 403, 429})

    def test_401_403_and_429_are_unavailable(self):
        for request in self.REQUESTS:
            for status in (401, 403, 429):
                with self.subTest(request=request, status=status):
                    self.assertEqual(self.reading(request, answer(status)), Read.unavailable())

    def test_any_other_status_is_indeterminate(self):
        for request in self.REQUESTS:
            for status in (201, 204, 301, 304, 400, 404, 409, 422, 500, 502, 503):
                with self.subTest(request=request, status=status):
                    self.assertEqual(self.reading(request, answer(status)), Read.indeterminate())

    def test_a_transport_exception_or_a_strange_answer_is_indeterminate(self):
        for request in self.REQUESTS:
            for failed in (TimeoutError('t'), ConnectionResetError('c'), OSError('o'), ValueError('v'),
                           RuntimeError('r'), lambda: None, lambda: {'status': 200}, lambda: (200, {}, b'{}')):
                with self.subTest(request=request, answer=failed):
                    self.assertEqual(self.reading(request, failed), Read.indeterminate())

    def test_a_failure_in_the_middle_of_a_listing_classes_the_whole_listing(self):
        first = ok({'total_count': 2, 'workflows': [workflow_item()]}, next_page=2)
        for failed, expected in ((answer(403), Read.unavailable()), (answer(429), Read.unavailable()),
                                 (answer(500), Read.indeterminate()), (TimeoutError('t'), Read.indeterminate())):
            with self.subTest(failed=failed):
                api = Api({page_path(WORKFLOWS, 1): first, page_path(WORKFLOWS, 2): failed})
                self.assertEqual(sources(api).workflows(), expected)


class DecodingTests(unittest.TestCase):
    """Line 4: an answer that is not the expected JSON, a missing field or a value the types refuse is
    INDETERMINATE; unknown fields are ignored and values are delivered as received."""

    def workflows(self, document):
        return sources(Api({page_path(WORKFLOWS, 1): Response(200, {}, document)})).workflows()

    def test_a_body_that_is_not_the_json_of_a_page(self):
        for document in (b'', b'not json', b'\xff\xfe{}', b'[]', b'null', b'"text"', b'1',
                         b'{"total_count": 1, "total_count": 1, "workflows": []}',
                         b'{"total_count": 0, "workflows": [], "x": NaN}',
                         b'{"total_count": 0, "workflows": [], "x": Infinity}'):
            with self.subTest(body=document):
                self.assertEqual(self.workflows(document), Read.indeterminate())

    def test_a_page_without_its_items_or_total(self):
        for document in ({'workflows': []}, {'total_count': 0}, {'total_count': 0, 'workflows': {}},
                         {'total_count': 0, 'workflows': ''}, {'total_count': 0, 'workflows': None},
                         {'total_count': -1, 'workflows': []}, {'total_count': '0', 'workflows': []},
                         {'total_count': False, 'workflows': []}, {'total_count': 0.0, 'workflows': []}):
            with self.subTest(document=document):
                self.assertEqual(self.workflows(body(document)), Read.indeterminate())

    def test_items_without_a_field_or_with_a_refused_value(self):
        def without(item, name):
            item = dict(item)
            del item[name]
            return item
        cases = {
            'workflows': [without(workflow_item(), name) for name in ('id', 'path', 'state')]
            + [workflow_item(0), workflow_item('7'), workflow_item(True), workflow_item(path='a b'),
               workflow_item(state='Active'), workflow_item(state=None), 'item', None],
            'workflow_runs': [without(run_item(200), name) for name in ('id', 'path', 'status', 'conclusion')]
            + [run_item(200, status='In Progress'), run_item(200, conclusion=1), run_item(0)],
            'artifacts': [without(artifact_item(1), name) for name in ('id', 'name', 'expired')]
            + [artifact_item(0), artifact_item(1, name=''), artifact_item(1, expired='false'), artifact_item(1, name=1)],
        }
        paths = {'workflows': (WORKFLOWS, ''), 'workflow_runs': (RUNS, FILTER_QUERY),
                 'artifacts': (artifacts_path(200), '')}
        for field, items in cases.items():
            path, query = paths[field]
            for item in items:
                with self.subTest(field=field, item=item):
                    routes = world(**listing_routes(path, field, [([item], 1, False)], query))
                    workflows, runs, _, artifacts = read_all(sources(Api(routes)))
                    reading = {'workflows': workflows, 'workflow_runs': runs, 'artifacts': artifacts.get(OP)}[field]
                    self.assertEqual(reading, Read.indeterminate())

    def test_an_answer_of_a7_without_a_field(self):
        for name in ('id', 'run_attempt', 'status', 'path', 'head_sha'):
            with self.subTest(field=name):
                item = run_item(200)
                del item[name]
                routes = world(**{attempt_path(200, 1): ok(item)})
                self.assertEqual(sources(Api(routes)).run_status(), {OP: Read.indeterminate()})
        for document in (b'[]', b'not json'):
            with self.subTest(body=document):
                routes = world(**{run_path(200): Response(200, {}, document)})
                self.assertEqual(sources(Api(routes)).run_status(), {OP: Read.indeterminate()})

    def test_unknown_fields_are_ignored(self):
        minimal = {'id': WORKFLOW, 'path': WRITE, 'state': 'active'}
        rich = workflow_item(created_at='2026-01-01T00:00:00Z', future={'nested': [1, 2]})
        self.assertEqual(self.workflows(body({'total_count': 1, 'workflows': [minimal]})),
                         self.workflows(body({'total_count': 1, 'workflows': [rich], 'extra': True})))

    def test_values_are_delivered_as_received_for_the_classifier(self):
        # An unknown workflow state is a word the type accepts: the classifier, not the reader, decides it.
        routes = world(**listing_routes(WORKFLOWS, 'workflows', [([workflow_item(state='paused')], 1, False)]))
        reading = sources(Api(routes)).workflows()
        self.assertEqual(reading, one_page([WorkflowState(WRITE, 'paused')]))
        base = observation('H-1')
        report = classify(contract(), replace(base, actions=replace(base.actions, workflows=reading)))
        self.assertIsNot(report.result, Result.HEALTHY)

    def test_a_null_run_status_and_conclusion_are_delivered(self):
        routes = world(**listing_routes(RUNS, 'workflow_runs', [([run_item(200, status=None, conclusion=None)], 1,
                                                                  False)], FILTER_QUERY))
        self.assertEqual(sources(Api(routes)).runs(), one_page([WorkflowRun(OP, None, None)], filtered=True))


class LazyReadingTests(unittest.TestCase):
    """Line 5: no source reads before it is called; each reads its own pages once."""

    def test_building_the_sources_reads_nothing(self):
        calls = []
        api = Api(world())
        sources(api, moment=lambda: calls.append('moment'), head_sha_of=lambda op_id: calls.append('head'),
                op_ids=lambda: calls.append('op_ids'))
        self.assertEqual((api.log, calls), ([], []))

    def test_in_the_order_of_the_collector_each_source_reads_its_own_pages_when_called(self):
        api = Api(world())
        actions = sources(api)
        expected = {'workflows': ORDER[:1], 'runs': ORDER[:2], 'run_status': ORDER[:4], 'artifacts': ORDER}
        for name, requests in expected.items():
            with self.subTest(source=name):
                getattr(actions, name)()
                self.assertEqual(api.requests, requests)

    def test_a_source_called_again_reads_nothing_and_gives_the_same_reading(self):
        api = Api(world())
        actions = sources(api)
        first = read_all(actions)
        self.assertEqual(read_all(actions), first)
        self.assertEqual(api.requests, ORDER)

    def test_a_map_is_copied_for_each_caller(self):
        actions = sources(Api(world()))
        for name in ('run_status', 'artifacts'):
            with self.subTest(source=name):
                getattr(actions, name)().clear()
                self.assertEqual(list(getattr(actions, name)()), [OP])

    def test_a_source_called_first_reads_what_it_needs_first(self):
        cases = {'run_status': ORDER[:4], 'artifacts': ORDER[:2] + ORDER[4:], 'runs': ORDER[:2]}
        for name, requests in cases.items():
            with self.subTest(source=name):
                api = Api(world())
                actions = sources(api)
                getattr(actions, name)()
                self.assertEqual(api.requests, requests)
                read_all(actions)
                self.assertEqual(sorted(api.requests), sorted(ORDER))

    def test_op_ids_is_asked_once_per_collection(self):
        calls = []
        actions = sources(Api(world()), op_ids=lambda: calls.append(1) or ())
        actions.run_status()
        actions.run_status()
        actions.artifacts()
        self.assertEqual(calls, [1])


class CompositionTests(unittest.TestCase):
    """Line 6: the sources of the reader through ``collect`` with test doubles, back through HC-1."""

    def collected(self, name, api, **changes):
        doubles = Doubles(observation(name))
        return collect(**doubles.arguments(actions=sources(api, **changes)))

    def test_f2_from_github_pages_is_the_reviewed_scenario(self):
        api = Api(world())
        collection = self.collected('F-2', api)
        self.assertEqual(decode_capture(collection.capture, collection.resolve), observation('F-2'))
        self.assertEqual(read_capture(contract_bytes(), collection.capture, collection.resolve),
                         classify(contract(), observation('F-2')))
        self.assertEqual(api.requests, ORDER)

    def test_h1_keeps_its_health_with_the_status_of_its_run(self):
        routes = world(**listing_routes(RUNS, 'workflow_runs', [([run_item(200)], 1, False)], FILTER_QUERY))
        routes[run_path(200)] = ok(run_item(200))
        routes[attempt_path(200, 1)] = ok(run_item(200))
        collection = self.collected('H-1', Api(routes))
        expected = observation('H-1')
        expected = replace(expected, actions=replace(expected.actions, run_status={OP: EXPECTED_STATUS}))
        self.assertEqual(decode_capture(collection.capture, collection.resolve), expected)
        report = read_capture(contract_bytes(), collection.capture, collection.resolve)
        self.assertEqual(report.result, Result.HEALTHY)
        self.assertEqual(report, classify(contract(), observation('H-1')))

    def test_every_failure_class_goes_through_the_collector(self):
        cases = {'A-9 unavailable': {page_path(WORKFLOWS, 1): answer(403)},
                 'A-6 indeterminate': {page_path(RUNS, 1, FILTER_QUERY): answer(500)},
                 'A-7 unavailable': {attempt_path(200, 1): answer(429)},
                 'A-8 indeterminate': {page_path(artifacts_path(200), 1): TimeoutError('t')}}
        for label, change in cases.items():
            with self.subTest(case=label):
                collection = self.collected('F-2', Api(world(**change)))
                report = read_capture(contract_bytes(), collection.capture, collection.resolve)
                self.assertIsNot(report.result, Result.HEALTHY)
                decoded = decode_capture(collection.capture, collection.resolve).actions
                self.assertIn(ReadClass.UNAVAILABLE if 'unavailable' in label else ReadClass.INDETERMINATE,
                              {decoded.workflows.status if isinstance(decoded.workflows, Read) else None,
                               decoded.runs.status if isinstance(decoded.runs, Read) else None}
                              | {read.status for read in decoded.run_status.values()}
                              | {item.status for item in decoded.artifacts.values() if isinstance(item, Read)})


class StaticTests(unittest.TestCase):
    """Line 7: the module stays pure, as tests/architecture/test_boundaries.py requires of an adapter."""

    tree = ast.parse(MODULE.read_text(encoding='utf-8'))

    def test_imports(self):
        names = set()
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Import):
                names |= {alias.name for alias in node.names}
            elif isinstance(node, ast.ImportFrom):
                names.add(node.module)
        self.assertEqual(names, {'collections.abc', 'dataclasses', 'datetime', 'json', 're',
                                 'distroless_factory.adapters.health_classification',
                                 'distroless_factory.adapters.health_collection',
                                 'distroless_factory.lifecycle.identity'})

    def test_no_process_builtin_and_no_clock(self):
        calls = [node.func for node in ast.walk(self.tree) if isinstance(node, ast.Call)]
        self.assertFalse({call.id for call in calls if isinstance(call, ast.Name)}
                         & {'open', 'print', 'input', 'exec', 'eval', 'compile', '__import__', 'breakpoint'})
        self.assertFalse({call.attr for call in calls if isinstance(call, ast.Attribute)}
                         & {'now', 'utcnow', 'today', 'time', 'monotonic'})

    def test_no_authentication_text_outside_the_docstrings(self):
        docstrings = {id(node.body[0].value) for node in ast.walk(self.tree)
                      if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef)) and node.body
                      and isinstance(node.body[0], ast.Expr) and isinstance(node.body[0].value, ast.Constant)}
        texts = [node.value.lower() for node in ast.walk(self.tree)
                 if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docstrings]
        self.assertFalse([text for text in texts if any(word in text for word in ('authorization', 'bearer', 'token'))])

    def test_no_socket_is_opened(self):
        def refuse(*arguments, **keywords):
            raise AssertionError('a socket was opened')
        with patch.object(socket.socket, 'connect', refuse), patch.object(socket, 'create_connection', refuse):
            self.assertEqual(read_all(sources(Api(world()))),
                             (EXPECTED_WORKFLOWS, EXPECTED_RUNS, {OP: EXPECTED_STATUS}, {OP: EXPECTED_ARTIFACTS}))


if __name__ == '__main__':
    unittest.main()
