"""The certification view of the route units (#217, task 2 of OP 3): it reads through the readers that decide, never on its own."""
import contextlib
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import socket
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'pipeline/scripts/route_certification.py'
_spec = importlib.util.spec_from_file_location('route_certification_under_test', SCRIPT)
rc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rc)
cs = rc._cycle_schedule()
rcb = rc._route_ci_build()
READ = rc.checkout_reader(ROOT)


def reader(**changed):
    """The reader of the checkout with some paths replaced (bytes) or removed (None)."""
    def read(path):
        return changed[path] if path in changed else READ(path)
    return read


class RoutesInUseTests(unittest.TestCase):
    def test_the_answer_is_the_one_of_the_reader_of_the_schedule(self):
        view = rc.routes_in_use(READ)
        raw = READ(cs.ORIGINS_PATH)
        declaration = cs.route.parse_declaration(raw)
        routes = [unit for unit, (origin, _) in declaration.items() if origin == cs.route.ROTA]
        record, entries = cs.load_origins_evidence(READ, hashlib.sha256(raw).hexdigest(), routes,
                                                   {unit: pkgs for unit, (_, pkgs) in declaration.items()})
        self.assertEqual(set(view['units']), set(routes))
        self.assertTrue(routes)
        self.assertEqual((view['state'], view['evidence_sha256']), (record['state'], record['sha256']))
        for unit in routes:
            with self.subTest(unit=unit):
                row = view['units'][unit]
                self.assertEqual(row['evidence_state'], record['units'][unit]['state'])
                summary = cs.evidence_summary(entries[unit]) if unit in entries else None
                self.assertEqual(row['real_release'], summary and summary['real_release'])
                self.assertEqual(row['real_release_absent'], summary and summary['real_release_absent'])
                # a route in use is never certified: no proof equivalent to D36 exists for it (the Owner's rule, OP 1 on #417)
                self.assertIs(row['certified'], False)
                self.assertEqual(row['missing'][-len(rc.IN_USE_MISSING):], list(rc.IN_USE_MISSING))
        self.assertEqual(view['does_not_prove'][:len(record['does_not_prove'])], record['does_not_prove'])
        self.assertIn('the content of the route payload by SCAN: the scanner does not see a package of the Factory (#217/7453289346)',
                      view['does_not_prove'])

    def test_a_real_release_is_never_a_certificate_and_says_what_is_missing(self):
        evidence = json.loads(READ(cs.ORIGINS_EVIDENCE_PATH))
        units = evidence['units']
        released = next(unit for unit, entry in units.items() if entry['real_release'] is not None)
        absent = next(entry['real_release_absent'] for entry in units.values() if entry['real_release_absent'] is not None)
        row = rc.routes_in_use(READ)['units'][released]
        # a real release with the evidence whole: incomplete, never certified (OP 1 on #417; the gaps of #217/7453289346)
        self.assertEqual((row['status'], row['certified']), ('REAL_RELEASE_CERTIFICATION_INCOMPLETE', False))
        self.assertIsNotNone(row['real_release'])
        self.assertEqual(row['missing'], list(rc.IN_USE_MISSING))
        for gap in ('SCAN that sees the route payload', 'HOM promotion', 'parity and API comparison'):
            self.assertTrue(any(gap in item for item in row['missing']), gap)
        units[released] = dict(units[released], real_release=None, real_release_absent=absent)
        view = rc.routes_in_use(reader(**{cs.ORIGINS_EVIDENCE_PATH: json.dumps(evidence).encode()}))
        row = view['units'][released]
        self.assertEqual((row['status'], row['certified'], row['real_release'], row['real_release_absent']),
                         ('NO_REAL_RELEASE', False, None, absent['code']))
        self.assertEqual(row['missing'], ['a real release of the route', *rc.IN_USE_MISSING])

    def test_the_view_certifies_only_what_d36_validated_and_never_a_route_in_use(self):
        def readiness(evidence, root, unit, run, *, max_age, now=None):
            verdict = 'VALIDATED' if unit.startswith('go') else 'DELIVERED_NOT_VALIDATED'
            return {'unit': unit, 'verdict': verdict, 'validated': verdict == 'VALIDATED', 'evidence': {}, 'reasons': []}
        with mock.patch.object(rcb, 'route_readiness', side_effect=readiness):
            view = rc.certification(ROOT, Path('/evidence'), AlternativeRoutesTests.RUN, max_age=None)
        self.assertEqual(view['certified'], sorted(unit for unit in rcb.discover(ROOT) if unit.startswith('go')))
        self.assertTrue(any(row['real_release'] for row in view['in_use']['units'].values()))
        self.assertFalse(set(view['certified']) & set(view['in_use']['units']))
        # a validated flag without the VALIDATED verdict is not a certificate either
        with mock.patch.object(rcb, 'route_readiness', side_effect=lambda *args, **kwargs: dict(readiness(*args, **kwargs), validated=True)):
            view = rc.certification(ROOT, Path('/evidence'), AlternativeRoutesTests.RUN, max_age=None)
        self.assertEqual(view['certified'], sorted(unit for unit in rcb.discover(ROOT) if unit.startswith('go')))
        text = rc.markdown(view)
        released = next(unit for unit, row in view['in_use']['units'].items() if row['real_release'])
        self.assertIn(f'| {released} | REAL_RELEASE_CERTIFICATION_INCOMPLETE | no |', text)
        self.assertNotIn('| yes | FORM_AND_LOCAL_LINKS', text)

    def test_a_declaration_or_an_evidence_that_does_not_hold_is_the_stop_of_the_reader_as_it_is(self):
        raw = READ(cs.ORIGINS_PATH)
        cases = {
            'the evidence is not of this declaration (sha256 differs)': {cs.ORIGINS_PATH: raw.rstrip(b'\n') + b' \n'},
            'the evidence is absent': {cs.ORIGINS_EVIDENCE_PATH: None},
        }
        for reason, changed in cases.items():
            with self.subTest(reason=reason):
                view = rc.routes_in_use(reader(**changed))
                self.assertEqual((view['state'], view['code'], view['reason'], view['units']),
                                 ('STOP', 'ORIGINS_EVIDENCE_NOT_READ', reason, {}))
        for changed in ({cs.ORIGINS_PATH: None}, {cs.ORIGINS_PATH: b'{"schema_version": 1, "units": {}, "units": {}}'},
                        {cs.ORIGINS_PATH: b'not json'}):
            with self.subTest(changed=changed):
                view = rc.routes_in_use(reader(**changed))
                self.assertEqual((view['state'], view['code'], view['units']), ('STOP', 'DECLARATION_NOT_READ', {}))

    def test_only_the_units_on_the_route_are_read_from_the_evidence(self):
        """A unit the declaration keeps on Wolfi is not a route in use: the evidence holds only the route units (the reader's rule)."""
        declaration = json.loads(READ(cs.ORIGINS_PATH))
        declaration['units']['go1-26'] = {'origin': cs.route.WOLFI}
        raw = json.dumps(declaration).encode()
        evidence = json.loads(READ(cs.ORIGINS_EVIDENCE_PATH))
        evidence['declaration_sha256'] = hashlib.sha256(raw).hexdigest()
        view = rc.routes_in_use(reader(**{cs.ORIGINS_PATH: raw, cs.ORIGINS_EVIDENCE_PATH: json.dumps(evidence).encode()}))
        self.assertEqual(view['state'], cs.EVIDENCE_STATE)
        self.assertNotIn('go1-26', view['units'])
        self.assertEqual(set(view['units']), set(evidence['units']))

    def test_a_unit_whose_evidence_does_not_hold_keeps_the_code_of_the_reader_and_the_others_stay(self):
        evidence = json.loads(READ(cs.ORIGINS_EVIDENCE_PATH))
        broken = sorted(evidence['units'])[0]
        evidence['units'][broken]['deliveries'] = 'not a list'
        view = rc.routes_in_use(reader(**{cs.ORIGINS_EVIDENCE_PATH: json.dumps(evidence).encode()}))
        row = view['units'][broken]
        self.assertEqual((row['evidence_state'], row['certified'], row['status']), ('HOLD', False, 'EVIDENCE_HOLD'))
        self.assertEqual(row['missing'][0], 'an evidence of the origin that holds')
        self.assertIsNotNone(row['hold_code'])
        self.assertEqual(view['state'], 'PARTIAL')
        for unit in set(evidence['units']) - {broken}:
            self.assertEqual(view['units'][unit]['evidence_state'], cs.EVIDENCE_STATE)


class AlternativeRoutesTests(unittest.TestCase):
    RUN = {'path': '.github/workflows/ci.yml', 'event': 'push', 'head_branch': 'develop', 'head_sha': 'f' * 40, 'id': 7, 'attempt': 2,
           'completed_at': datetime(2026, 12, 6, 18, 41, tzinfo=timezone.utc)}

    def test_every_d36_route_is_the_answer_of_route_readiness_as_it_is(self):
        calls = []

        def readiness(evidence, root, unit, run, *, max_age, now=None):
            calls.append((unit, run['id'], max_age, now))
            return {'unit': unit, 'verdict': 'VALIDATED' if unit.startswith('go') else 'NO_EVIDENCE', 'validated': unit.startswith('go'),
                    'evidence': {'revision': run['head_sha']}, 'reasons': []}
        now = datetime(2026, 12, 6, 19, 0, tzinfo=timezone.utc)
        with mock.patch.object(rcb, 'route_readiness', side_effect=readiness):
            view = rc.alternative_routes(ROOT, Path('/evidence'), self.RUN, max_age=timedelta(hours=48), now=now)
        units = sorted(rcb.discover(ROOT))
        self.assertEqual(list(view['units']), units)
        self.assertEqual(calls, [(unit, 7, timedelta(hours=48), now) for unit in units])
        for unit, answer in view['units'].items():
            self.assertEqual(answer['validated'], unit.startswith('go'))
        self.assertEqual(view['does_not_prove'], list(rc.D36_NOT_PROVED))

    def test_without_a_run_every_route_is_no_evidence_and_a_tree_that_cannot_be_read_is_a_stop(self):
        view = rc.alternative_routes(ROOT, None, None, max_age=None)
        self.assertTrue(view['units'])
        self.assertTrue(all(answer['verdict'] == 'NO_EVIDENCE' and not answer['validated'] for answer in view['units'].values()))
        with mock.patch.object(rcb, 'discover', side_effect=rcb.Failure(rcb.CONTRACT, 'no anchors')):
            self.assertEqual(rc.alternative_routes(ROOT, None, None, max_age=None), {'state': 'STOP', 'reason': 'no anchors', 'units': {}})



class InUseComparisonTests(unittest.TestCase):
    """Cut 2 of #217/7471787107: the D36 comparison of a route in use is route_readiness(..., in_use=True) over the same run;
    a VALIDATED comparison closes only the parity gap, and a route in use is never certified."""
    RUN = AlternativeRoutesTests.RUN
    NOW = datetime(2026, 12, 6, 19, 0, tzinfo=timezone.utc)

    def with_legs(self):
        found = rcb.discover_in_use(ROOT)
        found['nodejs22'] = dict(found['nodejs22'], smoke='nodejs22')   # as once a smoke declares it (B4)
        return mock.patch.object(rcb, 'discover_in_use', return_value=found)

    def view(self, verdict, validated, evidence=Path('/evidence'), run=RUN):
        calls = []

        def readiness(evidence, root, unit, run, *, max_age, now=None, in_use=False):
            calls.append((unit, in_use, max_age, now))
            answer = (verdict, validated) if in_use else ('NO_EVIDENCE', False)
            return {'unit': unit, 'verdict': answer[0], 'validated': answer[1], 'evidence': {'revision': 'f' * 40},
                    'reasons': [] if answer[0] == 'VALIDATED' else ['a reason of the reader']}
        with self.with_legs(), mock.patch.object(rcb, 'route_readiness', side_effect=readiness):
            view = rc.certification(ROOT, evidence, run, max_age=timedelta(hours=48), now=self.NOW)
        return view, calls

    def test_a_route_in_use_with_legs_is_read_with_in_use_over_the_same_run_and_is_never_certified(self):
        view, calls = self.view('VALIDATED', True)
        self.assertEqual([call for call in calls if call[1]], [('nodejs22', True, timedelta(hours=48), self.NOW)])
        self.assertEqual(sorted(call[0] for call in calls if not call[1]), sorted(rcb.discover(ROOT)))
        row = view['in_use']['units']['nodejs22']
        self.assertEqual((row['d36']['verdict'], row['d36']['validated'], row['d36']['evidence']), ('VALIDATED', True, {'revision': 'f' * 40}))
        # the comparison with Wolfi is proved; the SCAN of the payload and HOM are not: never certified
        self.assertNotIn(rc.IN_USE_PARITY, row['missing'])
        self.assertEqual(row['missing'][-2:], list(rc.IN_USE_MISSING[:2]))
        self.assertIs(row['certified'], False)
        self.assertNotIn('nodejs22', view['certified'])
        self.assertEqual(view['in_use']['units']['dotnet10']['d36']['reason'], rc.IN_USE_COMPARISON['other_family'])
        self.assertIn(rc.IN_USE_PARITY, view['in_use']['units']['dotnet10']['missing'])
        line = next(line for line in rc.markdown(view).splitlines() if line.startswith('| nodejs22 |'))
        self.assertIn('| VALIDATED |', line)
        self.assertEqual(line.split(' | ')[2], 'no')

    def test_a_comparison_short_of_validated_keeps_the_parity_gap(self):
        for verdict, validated in (('DELIVERED_NOT_VALIDATED', False), ('FAILED', False), ('NO_EVIDENCE', False),
                                   ('NO_EVIDENCE', True), ('DELIVERED_NOT_VALIDATED', True)):
            with self.subTest(verdict=verdict, validated=validated):
                row = self.view(verdict, validated)[0]['in_use']['units']['nodejs22']
                self.assertEqual(row['d36']['verdict'], verdict)
                self.assertIn(rc.IN_USE_PARITY, row['missing'])
                self.assertIs(row['certified'], False)

    def test_without_a_run_a_route_in_use_with_legs_is_no_evidence_and_the_reader_is_not_called(self):
        view, calls = self.view('VALIDATED', True, evidence=None, run=None)
        self.assertEqual(calls, [])
        row = view['in_use']['units']['nodejs22']
        self.assertEqual((row['d36']['verdict'], row['d36']['reason']), ('NO_EVIDENCE', rc.IN_USE_COMPARISON['no_run']))
        self.assertIn(rc.IN_USE_PARITY, row['missing'])


class CommandLineTests(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.folder = Path(self._dir.name)

    def tearDown(self):
        self._dir.cleanup()

    def main(self, *argv):
        with contextlib.redirect_stderr(io.StringIO()):
            return rc.main(['--root', str(ROOT), '--out', str(self.folder / 'view.json'), *argv])

    def test_the_view_of_the_checkout_without_network_and_without_writing_elsewhere(self):
        before = {path: READ(path) for path in (cs.ORIGINS_PATH, cs.ORIGINS_EVIDENCE_PATH)}

        def refuse(*_args, **_kwargs):
            raise AssertionError('the view reached the network')
        with mock.patch.object(socket.socket, 'connect', refuse), mock.patch.object(socket, 'create_connection', refuse):
            self.assertEqual(self.main('--markdown', str(self.folder / 'view.md')), 0)
        view = json.loads((self.folder / 'view.json').read_text())
        self.assertEqual((view['schema'], view['run']), (rc.SCHEMA, None))
        self.assertTrue(all(answer['verdict'] == 'NO_EVIDENCE' for answer in view['alternative']['units'].values()))
        text = (self.folder / 'view.md').read_text()
        self.assertIn('| Route in use | Status | Certified | Evidence | Real release | Pinned versions | D36 comparison | Missing proofs |',
                      text)
        # cut 1 of #217/7471730903: nodejs22 has no smoke, so no leg (#217/7472482699); dotnet10 is cut 2
        self.assertEqual({unit: (row['d36']['verdict'], row['d36']['reason']) for unit, row in view['in_use']['units'].items()},
                         {'dotnet10': ('NO_EVIDENCE', rc.IN_USE_COMPARISON['other_family']),
                          'nodejs22': ('NO_EVIDENCE', rc.IN_USE_COMPARISON['no_smoke'])})
        self.assertTrue(all(row['certified'] is False for row in view['in_use']['units'].values()))
        self.assertEqual(view['certified'], [])          # no run: nothing is certified
        self.assertIn('Not proved by this view:', text)
        self.assertEqual(sorted(path.name for path in self.folder.iterdir()), ['view.json', 'view.md'])
        self.assertEqual({path: READ(path) for path in before}, before)

    def test_a_run_needs_its_evidence_and_an_age_the_caller_chooses(self):
        run = self.folder / 'run.json'
        run.write_text(json.dumps({'path': '.github/workflows/ci.yml', 'event': 'push', 'head_branch': 'develop', 'head_sha': 'f' * 40,
                                   'id': 7, 'run_attempt': 2, 'updated_at': '2026-12-06T18:41:08Z'}))
        for argv in (['--run', str(run)], ['--evidence', str(self.folder)], ['--run', str(run), '--evidence', str(self.folder)],
                     ['--run', str(run), '--evidence', str(self.folder), '--max-age-hours', 'x'],
                     ['--run', str(run), '--evidence', str(self.folder), '--max-age-hours', '0']):
            with self.subTest(argv=argv), self.assertRaises(SystemExit) as caught:
                self.main(*argv)
            self.assertEqual(caught.exception.code, 2)
        seen = []
        with mock.patch.object(rcb, 'route_readiness', side_effect=lambda evidence, root, unit, run, *, max_age, now=None:
                               seen.append((run, max_age, now)) or {'unit': unit, 'verdict': 'NO_EVIDENCE', 'validated': False,
                                                                    'evidence': {}, 'reasons': ['x']}):
            self.assertEqual(self.main('--run', str(run), '--evidence', str(self.folder), '--max-age-hours', 'none'), 0)
            self.assertEqual(self.main('--run', str(run), '--evidence', str(self.folder), '--max-age-hours', '48'), 0)
        first, second = seen[0], seen[-1]
        self.assertEqual(first[0], {'path': '.github/workflows/ci.yml', 'event': 'push', 'head_branch': 'develop', 'head_sha': 'f' * 40,
                                    'id': 7, 'attempt': 2, 'completed_at': datetime(2026, 12, 6, 18, 41, 8, tzinfo=timezone.utc)})
        self.assertEqual((first[1], first[2]), (None, None))
        self.assertEqual(second[1], timedelta(hours=48))
        self.assertIsNotNone(second[2].tzinfo)
        with self.assertRaises(ValueError):
            rc.run_of(['not', 'a', 'run'])


if __name__ == '__main__':
    unittest.main()
