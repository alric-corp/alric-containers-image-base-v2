"""Offline tests of pipeline/scripts/cycle_baseline.py (the reader) and cycle_baseline_produce.py (the producer): the baseline of a unit
that has no readable cycle record, from evidence kept in the repository (#239; D59 section 7, D60 section 10).

What is proven here, and how:

* the REAL data of the go1-26 release ``r44981190456-a1`` (the one the proof of #219 promoted to stable on 2026-11-22): the sanitized
  report of its independent read (artifact of run 45036145750) and the SBOM artifact of its build run (44981190456), kept in
  ``build_tests/baseline_real``; the producer makes from them the entry the reader accepts, with the digests, the release record sha256 and
  the 22 Wolfi packages of the real SBOM;
* each of the three evidences is mandatory (release record, independent read, SBOM) and a tag alone is not a baseline: an entry without one,
  or whose ``stable`` is not the digest of the release, is Invalid; every way an entry can fail the form is told by its own reason;
* the file: strict JSON, schema, declared age, order; one invalid entry is the error of its unit only;
* the producer refuses, with the reason and nothing written, a report that is not complete and coherent, a release record that was not read
  exactly once, members that are not exactly the unit and its -dev, a promotion that is not PROMOTED, an SBOM that is not the one of the
  unit or that does not hash to the digest given for it.

What is not proven here: that the evidence is true of the destination now (the evaluator has no AWS), and the integration with the
evaluator (``test_cycle_schedule.py``, BaselineEvidenceTests). No network, no AWS.
"""
import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import tempfile
import unittest
import unittest.mock
import zipfile

import support_signed_index as signed

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = Path(__file__).resolve().parent / 'baseline_real'


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / f'pipeline/scripts/{name}.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


produce = load('cycle_baseline_produce')
baseline = produce.baseline                  # the module the producer uses, so the exceptions are the same classes
route = baseline._sibling('route_select')
EXCLUDE = route.factory_packages()
REPORT_ZIP = (FIXTURES / 'independent-read-reports.zip').read_bytes()
SBOM_ZIP = (FIXTURES / 'sbom-and-build-inputs-1.zip').read_bytes()
SBOM_DIGEST = 'sha256:1541cd8933ba4520719ed73842726fa1d93447bccbb4e89f53fd658c7f87a198'
REPORT = produce._report(REPORT_ZIP)
CLOCK = baseline.epoch_of('2026-11-23T00:00:00Z')              # the day after the independent read of the fixtures
UNITS = ['dotnet10', 'go1-25', 'go1-26', 'python3-13']


def real_entry(unit='go1-26'):
    return produce.entry_of(unit, copy.deepcopy(REPORT), SBOM_ZIP, SBOM_DIGEST, CLOCK)


def retouched(data, changes):
    """The zip ``data`` with the files in ``changes`` replaced (bytes) or removed (None), and the digest it now hashes to."""
    out = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(data)) as source, zipfile.ZipFile(out, 'w') as target:
        for info in source.infolist():
            if info.filename in changes:
                if changes[info.filename] is not None:
                    target.writestr(info, changes[info.filename])
            else:
                target.writestr(info, source.read(info))
    made = out.getvalue()
    return made, 'sha256:' + hashlib.sha256(made).hexdigest()


def edited_index(member, change):
    with zipfile.ZipFile(io.BytesIO(SBOM_ZIP)) as archive:
        index = json.loads(archive.read(f'{member}.oci/validated-index.json'))
    change(index)
    return json.dumps(index, indent=2).encode()


def sample_entry(unit='go1-25', run=44000000001):
    """An entry of another unit with packages of the fixture index, valid by the form (the producer is tested on the real data)."""
    listed = [{'package': name, 'arch': arch, 'version': version} for name, version in sorted(signed.REAL_RUNTIME.items())
              for arch in signed.ARCHES]
    listed.sort(key=lambda item: (item['package'], item['arch']))
    members = {unit: 'sha256:' + '1' * 64, unit + '-dev': 'sha256:' + '2' * 64}
    return {'unit': unit, 'release': f'r{run}-a1', 'build_run': run, 'build_sha': 'a' * 40,
            'release_record': {'object_sha256': 'b' * 64},
            'independent_read': {'record': 'independent-read-dev', 'collector_run': 'r44000000002-a1', 'completed_at': '2026-11-22T15:03:45Z',
                                 'members': dict(members), 'stable': dict(members)},
            'sbom': {'sha256': 'c' * 64, 'packages_sha256': baseline.packages_hash(listed), 'packages': listed}}


def document(entries, max_age_days=80):
    return {'schema_version': 1, 'kind': 'cycle-baselines', 'max_age_days': max_age_days, 'baselines': entries}


def text(value):
    return json.dumps(value, indent=2).encode()


class RealEvidenceTests(unittest.TestCase):
    def test_the_producer_makes_the_entry_of_the_real_release_from_the_real_report_and_sbom(self):
        entry = real_entry()
        self.assertEqual((entry['unit'], entry['release'], entry['build_run'], entry['build_sha']),
                         ('go1-26', 'r44981190456-a1', 44981190456, '362ff428d6eaf0e5f9ce226e51bed2e5c523d135'))
        self.assertEqual(entry['release_record'], {'object_sha256': 'e1e077ef9798a2562662720c49e55d0b946d1afeaa95be768488ca15d598618e'})
        members = {'go1-26': 'sha256:47903382fce8f760b0639f974427a8003c489d6aa39309f49ee19143c37b34c9',
                   'go1-26-dev': 'sha256:946a3830aa8d3ed6d0cb0d9065d9255bdc9bacc87ada80d7c846d38e398e56e6'}
        read = entry['independent_read']
        self.assertEqual((read['record'], read['collector_run'], read['completed_at'], read['members'], read['stable']),
                         ('independent-promotion-observation-dev', 'r45036145750-a1', '2026-11-22T15:03:45Z', members, members))
        self.assertEqual(entry['sbom']['sha256'], SBOM_DIGEST[len('sha256:'):])
        self.assertEqual(len(entry['sbom']['packages']), 22)
        self.assertEqual(entry['sbom']['packages_sha256'], baseline.packages_hash(entry['sbom']['packages']))
        self.assertEqual(entry['sbom']['packages'][0], {'package': 'busybox', 'arch': 'aarch64', 'version': '1.38.0-r3'})
        self.assertFalse({item['package'] for item in entry['sbom']['packages']} & EXCLUDE)      # only the Wolfi packages

    def test_the_reader_accepts_it_and_gives_the_packages_the_second_source_compares(self):
        loaded = baseline.load(text(document([real_entry()])), UNITS, EXCLUDE)
        self.assertEqual((loaded['errors'], list(loaded['entries'])), ({}, ['go1-26']))
        entry = loaded['entries']['go1-26']
        self.assertEqual(len(entry['packages']), 22)
        self.assertEqual(entry['packages'][('busybox', 'x86_64')], '1.38.0-r3')
        self.assertEqual((entry['completed_at'], baseline.age_days(entry, entry['completed'] + 3 * 86400 + 5)), ('2026-11-22T15:03:45Z', 3))
        self.assertEqual(baseline.AGE_FROM, 'independent_read.completed_at')                  # the age is counted from the independent read
        self.assertEqual(loaded['sha256'], hashlib.sha256(text(document([real_entry()]))).hexdigest())

    def test_the_real_data_is_what_the_tests_say_it_is(self):
        self.assertEqual(hashlib.sha256(SBOM_ZIP).hexdigest(), SBOM_DIGEST[len('sha256:'):])
        self.assertEqual((REPORT['release_id'], REPORT['units'], REPORT['complete'], REPORT['exit_code']), ('r44981190456-a1', ['go1-26'], True, 0))
        self.assertTrue(all(item['matches'] for item in REPORT['checks']))
        self.assertNotRegex(json.dumps(REPORT), r'arn:aws|(?<![0-9a-f])[0-9]{12}(?![0-9a-f])')       # the report is sanitized


class EntryTests(unittest.TestCase):
    def invalid(self, change, expected, unit='go1-25'):
        entry = sample_entry(unit)
        change(entry)
        with self.assertRaises(baseline.Invalid) as caught:
            baseline.validate_entry(unit, entry, EXCLUDE)
        self.assertIn(expected, str(caught.exception))

    def test_a_valid_entry_is_accepted(self):
        entry = baseline.validate_entry('go1-25', sample_entry(), EXCLUDE)
        self.assertEqual((entry['release'], entry['members'], entry['sbom']['count']),
                         ('r44000000001-a1', sample_entry()['independent_read']['members'], len(signed.REAL_RUNTIME) * 2))

    def test_each_of_the_three_evidences_is_mandatory_and_a_tag_alone_is_nothing(self):
        for name in ('release_record', 'independent_read', 'sbom'):
            with self.subTest(missing=name):
                self.invalid(lambda e: e.pop(name), f'lacks {name}')
        self.invalid(lambda e: e['independent_read']['stable'].update({'go1-25': 'sha256:' + '9' * 64}), 'stable of the unit is not the digest of the release')
        self.invalid(lambda e: e['independent_read'].pop('stable'), 'independent read evidence is not of the form')
        self.invalid(lambda e: e['release_record'].update(object_sha256='zz'), 'release record evidence')
        self.invalid(lambda e: e['release_record'].pop('object_sha256'), 'release record evidence')
        self.invalid(lambda e: e['sbom'].pop('sha256'), 'SBOM evidence is not of the form')
        self.invalid(lambda e: e['sbom'].update(packages=[]), 'SBOM evidence is not of the form')

    def test_every_way_the_form_fails_is_told_by_its_own_reason(self):
        cases = (
            ('an object that is not one', lambda e: None, None),
            ('a field more', lambda e: e.update(extra=1), 'a field that is not of the form'),
            ('another unit', lambda e: e.update(unit='go1-26'), 'another unit'),
            ('a release that is not of its build run', lambda e: e.update(release='r44000000009-a1'), 'not a release id of its build run'),
            ('a release id out of form', lambda e: e.update(release='44000000001'), 'not a release id of its build run'),
            ('a build run that is a bool', lambda e: e.update(build_run=True), 'not a release id of its build run'),
            ('a short build sha', lambda e: e.update(build_sha='abc'), 'not a full sha'),
            ('an upper-case build sha', lambda e: e.update(build_sha='A' * 40), 'not a full sha'),
            ('another kind of record', lambda e: e['independent_read'].update(record='x'), 'independent read evidence is not of the form'),
            ('a collector run out of form', lambda e: e['independent_read'].update(collector_run='44'), 'independent read evidence is not of the form'),
            ('an instant with a zone', lambda e: e['independent_read'].update(completed_at='2026-11-22T15:03:45+00:00'), 'no instant'),
            ('an instant that does not exist', lambda e: e['independent_read'].update(completed_at='2026-13-45T15:03:45Z'), 'no instant'),
            ('members of another unit', lambda e: e['independent_read'].update(members={'x': 'sha256:' + '1' * 64, 'x-dev': 'sha256:' + '2' * 64}),
             'not exactly the digests'),
            ('the unit alone', lambda e: e['independent_read'].update(members={'go1-25': 'sha256:' + '1' * 64}), 'not exactly the digests'),
            ('a member more', lambda e: e['independent_read']['members'].update({'go1-25-x': 'sha256:' + '1' * 64}), 'not exactly the digests'),
            ('a digest out of form', lambda e: e['independent_read']['members'].update({'go1-25': 'sha256:12'}), 'not exactly the digests'),
            ('a sbom hash out of form', lambda e: e['sbom'].update(sha256='abc'), 'SBOM evidence is not of the form'),
            ('a package hash out of form', lambda e: e['sbom'].update(packages_sha256='abc'), 'SBOM evidence is not of the form'),
            ('a package with a field more', lambda e: e['sbom']['packages'][0].update(extra=1), 'package of the SBOM is not of the form'),
            ('a package that is not a string', lambda e: e['sbom']['packages'][0].update(version=3), 'package of the SBOM is not of the form'),
            ('a package name out of grammar', lambda e: e['sbom']['packages'][0].update(package='a b'), 'grammar'),
            ('an architecture that is not one', lambda e: e['sbom']['packages'][0].update(arch='riscv'), 'grammar'),
            ('a version out of grammar', lambda e: e['sbom']['packages'][0].update(version='not a version'), 'grammar'),
            ('a package of the Factory', lambda e: e['sbom']['packages'].insert(0, {'package': 'factory-aspnet-10', 'arch': 'aarch64', 'version': '1.0-r0'}),
             'one of the Factory'),
            ('packages out of order', lambda e: e['sbom']['packages'].reverse(), 'not unique and in order'),
            ('a repeated package', lambda e: e['sbom']['packages'].append(dict(e['sbom']['packages'][0])), 'not unique and in order'),
            ('no package of an architecture', lambda e: e['sbom'].update(packages=[p for p in e['sbom']['packages'] if p['arch'] == 'x86_64']),
             'no package of an architecture'),
            ('a package list that does not hash to its value', lambda e: e['sbom']['packages'][0].update(version='9.9.9-r0'), 'do not hash'))
        for name, change, expected in cases:
            with self.subTest(name):
                if expected is None:
                    with self.assertRaises(baseline.Invalid):
                        baseline.validate_entry('go1-25', [], EXCLUDE)
                    continue
                self.invalid(change, expected)

    def test_instants_are_exact(self):
        self.assertEqual(baseline.epoch_of('2026-11-22T15:03:45Z'), 1795359825)
        self.assertEqual(baseline.instant(1795359825), '2026-11-22T15:03:45Z')
        for bad in ('2026-02-30T00:00:00Z', '2026-11-22 15:03:45Z', '2026-11-22T15:03:45', 5, None, '2026-11-22T24:00:00Z', '2026-00-10T00:00:00Z'):
            with self.subTest(bad=bad):
                self.assertIsNone(baseline.epoch_of(bad))


class FileTests(unittest.TestCase):
    def test_the_file_is_read_strictly_and_a_bad_one_is_unread(self):
        good = document([sample_entry('go1-25'), real_entry()])
        loaded = baseline.load(text(good), UNITS, EXCLUDE)
        self.assertEqual((sorted(loaded['entries']), loaded['errors'], loaded['max_age_days']), (['go1-25', 'go1-26'], {}, 80))
        self.assertEqual(baseline.load(text(document([])), UNITS, EXCLUDE)['entries'], {})
        cases = (
            ('absent', None),
            ('not JSON', b'{'),
            ('not UTF-8', b'\xff\xfe'),
            ('a repeated key', b'{"schema_version": 1, "schema_version": 1, "kind": "cycle-baselines", "max_age_days": 80, "baselines": []}'),
            ('NaN', b'{"schema_version": NaN, "kind": "cycle-baselines", "max_age_days": 80, "baselines": []}'),
            ('a list', b'[]'),
            ('another schema', text(dict(document([]), schema_version=2))),
            ('a bool schema', text(dict(document([]), schema_version=True))),
            ('another kind', text(dict(document([]), kind='x'))),
            ('a field more', text(dict(document([]), extra=1))),
            ('a field less', text({k: v for k, v in document([]).items() if k != 'max_age_days'})),
            ('an age of zero', text(document([], max_age_days=0))),
            ('an age above the bound', text(document([], max_age_days=181))),
            ('an age that is a bool', text(document([], max_age_days=True))),
            ('baselines that are not a list', text(dict(document([]), baselines={}))),
            ('entries out of order', text(document([real_entry(), sample_entry('go1-25')]))),
            ('a repeated unit', text(document([real_entry(), real_entry()]))),
            ('an entry that is not an object', text(document([5]))))
        for name, data in cases:
            with self.subTest(name), self.assertRaises(baseline.Unread):
                baseline.load(data, UNITS, EXCLUDE)

    def test_an_invalid_entry_is_the_error_of_its_unit_only(self):
        broken = sample_entry('go1-25')
        broken['independent_read']['stable'] = {'go1-25': 'sha256:' + '9' * 64, 'go1-25-dev': 'sha256:' + '2' * 64}
        loaded = baseline.load(text(document([broken, real_entry()])), UNITS, EXCLUDE)
        self.assertEqual(list(loaded['entries']), ['go1-26'])
        self.assertEqual(list(loaded['errors']), ['go1-25'])
        self.assertIn('stable', loaded['errors']['go1-25'])
        unknown = baseline.load(text(document([sample_entry('zzz-1')])), UNITS, EXCLUDE)
        self.assertEqual((unknown['entries'], unknown['errors']), ({}, {'zzz-1': 'the unit is not in the catalog'}))

    def test_the_proves_and_the_limits_are_said(self):
        self.assertTrue(any('three evidences' in line or 'release record' in line for line in baseline.PROVES))
        joined = ' '.join(baseline.DOES_NOT_PROVE)
        self.assertIn('are what the entry says now', joined)
        self.assertIn('a tag alone is enough', joined)
        self.assertIn('COMPLETE cycle record of the unit always wins', joined)


class ProducerTests(unittest.TestCase):
    def refused(self, change=None, expected='', sbom=SBOM_ZIP, digest=SBOM_DIGEST, unit='go1-26', now=CLOCK):
        report = copy.deepcopy(REPORT)
        if change:
            change(report)
        with self.assertRaises(produce.Refused) as caught:
            produce.entry_of(unit, report, sbom, digest, now)
        self.assertIn(expected, str(caught.exception))

    def test_a_report_that_is_not_complete_and_coherent_is_refused(self):
        self.refused(lambda r: r.update(complete=False), 'not complete and coherent')
        self.refused(lambda r: r.update(exit_code=1), 'not complete and coherent')
        self.refused(lambda r: r.update(account_matches_expected=False), 'not complete and coherent')
        self.refused(lambda r: r['collection'].update(coherent=False), 'not complete and coherent')
        self.refused(lambda r: r.update(record='other'), 'not an independent read')
        self.refused(lambda r: r.update(environment='HOM'), 'not an independent read')
        self.refused(lambda r: r.update(checks=[]), 'check of the independent read does not match')
        self.refused(lambda r: r['checks'][3].update(matches=False), 'check of the independent read does not match')
        self.refused(lambda r: r.update(checks=[c for c in r['checks'] if c['check'] != 'stable_links:go1-26']), 'lacks the checks stable_links:go1-26')
        self.refused(lambda r: r.update(checks=[c for c in r['checks'] if c['check'] != 'release_source_sha']), 'lacks the checks release_source_sha')

    def test_report_evidence_binds_exact_members_and_terminal_promotion_before_reading_an_sbom(self):
        expected = real_entry()
        expected.pop('sbom')
        self.assertEqual(produce.report_evidence('go1-26', REPORT), expected)
        for change in (lambda r: r['promotion']['units'][0]['members'].append(r['promotion']['units'][0]['members'][0]),
                       lambda r: r['promotion']['units'][0]['members'].pop(),
                       lambda r: r['checks'].remove(next(x for x in r['checks'] if x['check'] == 'receipt_links:go1-26')),
                       lambda r: r['reads'].remove(next(x for x in r['reads'] if x['subject'].endswith('/COMPLETED.json'))),
                       lambda r: r['collector'].update(sha='malformed')):
            report = copy.deepcopy(REPORT)
            change(report)
            with self.assertRaises(produce.Refused):
                produce.report_evidence('go1-26', report)

    def test_the_instant_and_the_collector_of_the_read_are_of_the_form(self):
        for value in ('2026-11-22T15:03:45+02:00', '2026-11-22T15:03:45', '2026-11-22T15:03:45Z', '2026-13-22T15:03:45+00:00', None, 5):
            with self.subTest(completed_at=value):
                self.refused(lambda r: r.update(completed_at=value), 'no instant or collector run')
        self.refused(lambda r: r.pop('collector'), 'no instant or collector run')
        self.refused(lambda r: r['collector'].update(run=5), 'no instant or collector run')
        self.assertEqual(produce.entry_of('go1-26', dict(copy.deepcopy(REPORT), completed_at='2026-11-22T15:03:45+00:00'), SBOM_ZIP, SBOM_DIGEST, CLOCK)
                         ['independent_read']['completed_at'], '2026-11-22T15:03:45Z')                                  # no fraction is fine too

    def test_an_independent_read_dated_in_the_future_is_refused_by_the_producer_and_the_reader(self):
        """P2-2 of the review of #294: an instant in the future would never expire."""
        edge = baseline.epoch_of('2026-11-22T15:03:45Z')
        for completed, now, ok in (('2099-01-01T00:00:00+00:00', CLOCK, False), ('2026-11-22T15:03:46+00:00', edge - 86400, False),
                                   ('2026-11-22T15:03:45+00:00', edge - 86400, True), ('2026-11-22T15:03:45+00:00', edge, True),
                                   ('2026-11-22T15:03:45+00:00', edge - 86401, False)):
            with self.subTest(completed=completed, now=now - edge):
                if ok:
                    self.assertEqual(produce.entry_of('go1-26', dict(copy.deepcopy(REPORT), completed_at=completed), SBOM_ZIP, SBOM_DIGEST, now)['unit'], 'go1-26')
                else:
                    self.refused(lambda r: r.update(completed_at=completed), 'dated in the future', now=now)
        entry = sample_entry('go1-25')
        for at, now, ok in (('2026-11-22T15:03:45Z', baseline.epoch_of('2026-11-21T15:03:45Z'), True), ('2026-11-22T15:03:46Z', baseline.epoch_of('2026-11-21T15:03:45Z'), False),
                            ('2099-01-01T00:00:00Z', CLOCK, False), ('2026-11-22T15:03:45Z', None, True), ('2099-01-01T00:00:00Z', None, True)):
            with self.subTest(read_at=at, reader_now=now):
                entry['independent_read']['completed_at'] = at
                if ok:
                    checked = baseline.validate_entry('go1-25', entry, EXCLUDE, now)
                    self.assertEqual(baseline.age_days(checked, checked['completed'] - 5), 0)            # a skew of a day has age 0
                else:
                    with self.assertRaises(baseline.Invalid) as caught:
                        baseline.validate_entry('go1-25', entry, EXCLUDE, now)
                    self.assertIn('dated in the future', str(caught.exception))
        loaded = baseline.load(text(document([dict(sample_entry('go1-25'), independent_read=dict(sample_entry('go1-25')['independent_read'],
                                                                                         completed_at='2099-01-01T00:00:00Z'))])), UNITS, EXCLUDE, CLOCK)
        self.assertEqual((loaded['entries'], list(loaded['errors'])), ({}, ['go1-25']))

    def test_verify_recomputes_every_entry_from_its_artifacts_and_refuses_a_file_that_says_more(self):
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            (folder / 'go1-26').mkdir()
            (folder / 'go1-26' / 'report.zip').write_bytes(REPORT_ZIP)
            (folder / 'go1-26' / 'sbom.zip').write_bytes(SBOM_ZIP)
            good = text(document([real_entry()]))
            self.assertEqual(produce.verified(good, folder, CLOCK), '1 entries proven from their artifacts')
            self.assertEqual(produce.verified(text(document([])), folder, CLOCK), '0 entries proven from their artifacts')
            forged = real_entry()
            forged['sbom']['packages'][0]['version'] = '9.9.9-r0'
            forged['sbom']['packages_sha256'] = baseline.packages_hash(forged['sbom']['packages'])        # a list and a hash that agree, and are not the SBOM's
            for name, data in (('a package edited with its hash recomputed', text(document([forged]))),
                               ('a release record hash edited', text(document([dict(real_entry(), release_record={'object_sha256': 'f' * 64})]))),
                               ('a stable edited', text(document([dict(real_entry(), build_sha='a' * 40)])))):
                with self.subTest(name), self.assertRaises(produce.Refused) as caught:
                    produce.verified(data, folder, CLOCK)
                self.assertIn('not the one its artifacts give', str(caught.exception))
            with self.assertRaises(produce.Refused):
                produce.verified(text(document([sample_entry('go1-25')])), folder, CLOCK)          # no artifacts for the unit
            for name, data in (('an age out of the bounds', text(document([real_entry()], max_age_days=500))),
                               ('entries out of order', text(document([real_entry(), dict(real_entry(), unit='go1-25')])))):
                with self.subTest(name), self.assertRaises((produce.Refused, baseline.Unread)):
                    produce.verified(data, folder, CLOCK)                                          # the file is read back with the reader of the evaluator
            (folder / 'go1-26' / 'report.json').write_bytes(b'{}')
            with self.assertRaises(produce.Refused):
                produce.verified(good, folder, CLOCK)                                              # two reports: which one?
            (folder / 'go1-26' / 'report.json').unlink()
            (folder / 'go1-26' / 'sbom.zip').write_bytes(retouched(SBOM_ZIP, {'go1-26.oci/sbom/sbom-x86_64.spdx.json': b'{}'})[0])
            with self.assertRaises(produce.Refused):
                produce.verified(good, folder, CLOCK)                                              # the artifacts are not the entry's
            (folder / 'go1-26' / 'sbom.zip').write_bytes(SBOM_ZIP)
            (folder / 'file.json').write_bytes(good)
            with unittest.mock.patch('sys.stdout', io.StringIO()) as out, unittest.mock.patch('time.time', return_value=CLOCK):
                self.assertEqual(produce.main(['verify', '--file', str(folder / 'file.json'), '--evidence', str(folder)]), 0)
            self.assertIn('1 entries proven', out.getvalue())
            (folder / 'file.json').write_bytes(text(document([forged])))
            with unittest.mock.patch('sys.stderr', io.StringIO()) as errors, unittest.mock.patch('time.time', return_value=CLOCK):
                self.assertEqual(produce.main(['verify', '--file', str(folder / 'file.json'), '--evidence', str(folder)]), 2)
            self.assertIn('refused:', errors.getvalue())

    def test_the_release_the_stable_points_to_needs_the_release_record_read_exactly_once(self):
        self.refused(lambda r: r.update(reads=[x for x in r['reads'] if x['service'] != 's3' or x['operation'] != 'GetObject']), 'release record')
        self.refused(lambda r: r['reads'].append(copy.deepcopy(next(x for x in r['reads'] if x['subject'].startswith('v2/DEV/releases/')))), 'exactly once')
        self.refused(lambda r: next(x for x in r['reads'] if x['subject'].startswith('v2/DEV/releases/')).update(result='ABSENT'), 'release record')
        self.refused(lambda r: next(x for x in r['reads'] if x['subject'].startswith('v2/DEV/releases/')).pop('sha256'), 'release record')
        self.refused(lambda r: r.update(release_id='r44981190457-a1'), 'release record')       # the read is of another release
        self.refused(lambda r: r.update(release_id='44981190456'), 'release id or source commit')
        self.refused(lambda r: r.update(source_sha='abc'), 'release id or source commit')

    def test_the_members_are_exactly_the_unit_and_its_dev_and_the_unit_is_the_one_asked(self):
        self.refused(lambda r: r.update(units=['go1-26', 'go1-25']), 'not of exactly this unit')
        self.refused(None, 'not of exactly this unit', unit='go1-25')
        self.refused(lambda r: r['members'].pop(), 'digests of exactly')
        self.refused(lambda r: r['members'].append(dict(r['members'][0])), 'repeated')
        self.refused(lambda r: r['members'][0].update(digest='sha256:1'), 'digests of exactly')

    def test_a_promotion_that_is_not_the_digest_of_the_release_is_refused(self):
        self.refused(lambda r: r['promotion'].update(attestation_result='PARTIAL'), 'not a PROMOTED')
        self.refused(lambda r: r['promotion'].update(successful=False), 'not a PROMOTED')
        self.refused(lambda r: r['promotion']['units'][0].update(outcome='FAILED'), 'not a PROMOTED')
        self.refused(lambda r: r['promotion']['units'][0]['members'][0].update(candidate_digest='sha256:' + '9' * 64), 'not the digest of the release')
        self.refused(lambda r: r['promotion']['units'][0]['members'][0].update(hold={'code': 'X'}), 'has a hold')
        # the stable of the entry is what the promotion says: a stable that is another digest is an entry the reader refuses
        report = copy.deepcopy(REPORT)
        report['promotion']['units'][0]['members'][0]['stable_digest'] = 'sha256:' + '9' * 64
        with self.assertRaises(produce.Refused) as caught:
            produce.entry_of('go1-26', report, SBOM_ZIP, SBOM_DIGEST)
        self.assertIn('stable of the unit is not the digest of the release', str(caught.exception))

    def test_the_sbom_is_the_one_of_the_unit_and_hashes_to_the_digest_given(self):
        self.refused(None, 'does not hash to the digest given', digest='sha256:' + '0' * 64)
        self.refused(None, 'digest of its listing is mandatory', digest=None)               # the digest of the listing is not optional
        other = signed.sbom_zip(members=('python3-13', 'python3-13-dev'))
        self.refused(None, 'no validated-index.json', sbom=other, digest='sha256:' + hashlib.sha256(other).hexdigest())
        self.refused(None, 'not a readable zip', sbom=b'not a zip', digest='sha256:' + hashlib.sha256(b'not a zip').hexdigest())

    def test_the_sbom_has_to_be_the_one_of_the_build_of_the_release_not_only_one_of_the_unit(self):
        """P2-1 of the review of #294: the validated-index.json of each member carries the digests the independent read saw and the sha256 of its
        SBOM files; an SBOM that only looks like the unit's is refused, whatever digest the listing would give it."""
        index, other = 'go1-26.oci/validated-index.json', 'sha256:' + '9' * 64
        with zipfile.ZipFile(io.BytesIO(SBOM_ZIP)) as archive:
            sbom_x64 = archive.read('go1-26.oci/sbom/sbom-x86_64.spdx.json')
            sbom_index = archive.read('go1-26-dev.oci/sbom/sbom-index.spdx.json')
        cases = (
            ('the digest of the member is another build', {index: edited_index('go1-26', lambda d: d.update(digest=other))}, 'not of the build of this release'),
            ('a platform is another build', {index: edited_index('go1-26', lambda d: d['platforms'].update({'linux/amd64': other}))},
             'not of the build of this release'),
            ('a platform less', {index: edited_index('go1-26', lambda d: d['platforms'].pop('linux/arm64'))}, 'not of the build of this release'),
            ('the validated index of a member is absent', {index: None}, 'no validated-index.json of go1-26'),
            ('an SBOM file with a package version edited', {'go1-26.oci/sbom/sbom-x86_64.spdx.json': sbom_x64.replace(b'ca-certificates-bundle@20261020-r0', b'ca-certificates-bundle@20261020-r9')},
             'not the one the build attested'),
            ('an SBOM file of another image', {'go1-26.oci/sbom/sbom-x86_64.spdx.json': sbom_index}, 'not the one the build attested'),
            ('the index SBOM of the dev member edited', {'go1-26-dev.oci/sbom/sbom-index.spdx.json': sbom_index + b' '}, 'not the one the build attested'),
            ('an SBOM file absent', {'go1-26.oci/sbom/sbom-aarch64.spdx.json': None}, 'no sbom/sbom-aarch64.spdx.json of go1-26'),
            ('a listed SBOM less', {index: edited_index('go1-26', lambda d: d['sboms'].pop())}, 'does not list exactly'),
            ('a listed SBOM twice', {index: edited_index('go1-26', lambda d: d['sboms'].append(dict(d['sboms'][0])))}, 'or twice'),
            ('a listed SBOM that is not an object', {index: edited_index('go1-26', lambda d: d['sboms'].__setitem__(0, 5))}, 'or twice'),
            ('a subject that is another digest', {index: edited_index('go1-26', lambda d: d['sboms'][1].update(subject=other))}, 'not the one the build attested'),
            ('a hash that is another', {index: edited_index('go1-26', lambda d: d['sboms'][2].update(sha256='0' * 64))}, 'not the one the build attested'),
            ('sboms that is not a list', {index: edited_index('go1-26', lambda d: d.update(sboms={}))}, 'does not list exactly'),
            ('a validated index that is not an object', {index: b'[]'}, 'not of the build of this release'),
            ('a validated index with a repeated key', {index: b'{"digest": "a", "digest": "b"}'}, 'not strict JSON'))
        for name, changes, expected in cases:
            with self.subTest(name):
                made, digest = retouched(SBOM_ZIP, changes)
                self.refused(None, expected, sbom=made, digest=digest)
        self.refused(lambda r: r['members'][0].pop('platforms'), 'digests of the two platforms')
        self.refused(lambda r: r['members'][0]['platforms'].pop('linux/arm64'), 'digests of the two platforms')
        self.refused(lambda r: r['members'][0]['platforms'].update({'linux/amd64': 'sha256:12'}), 'digests of the two platforms')
        self.assertEqual(real_entry()['unit'], 'go1-26')                                       # the real pair is bound

    def test_the_report_is_read_from_its_json_or_from_the_zip_of_the_artifact(self):
        with zipfile.ZipFile(io.BytesIO(REPORT_ZIP)) as archive:
            raw = archive.read('independent-read.json')
        self.assertEqual(produce._report(raw), REPORT)
        for data in (b'PKnot a zip', b'{', b'{"a": 1, "a": 2}'):
            with self.subTest(data=data[:6]), self.assertRaises(produce.Refused):
                produce._report(data)
        two = io.BytesIO()
        with zipfile.ZipFile(two, 'w') as archive:
            archive.writestr('independent-read.json', raw)
            archive.writestr('x/independent-read.json', raw)
        self.assertEqual(produce._report(two.getvalue()), REPORT)         # only the file at the root counts
        none = io.BytesIO()
        with zipfile.ZipFile(none, 'w') as archive:
            archive.writestr('other.json', raw)
        with self.assertRaises(produce.Refused):
            produce._report(none.getvalue())

    def test_merge_keeps_the_file_in_order_replaces_an_entry_and_reads_it_back_with_the_reader(self):
        first = produce.merged(None, sample_entry('go1-25'))
        self.assertEqual(json.loads(first)['max_age_days'], produce.DEFAULT_MAX_AGE_DAYS)
        second = produce.merged(first.encode(), real_entry(), 60)
        loaded = baseline.load(second.encode(), UNITS, EXCLUDE)
        self.assertEqual((sorted(loaded['entries']), loaded['max_age_days'], loaded['errors']), (['go1-25', 'go1-26'], 60, {}))
        again = sample_entry('go1-25', run=44000000003)
        third = produce.merged(second.encode(), again)
        self.assertEqual([item['release'] for item in json.loads(third)['baselines']], ['r44000000003-a1', 'r44981190456-a1'])
        self.assertTrue(third.endswith('\n') and third == json.dumps(json.loads(third), indent=2, ensure_ascii=True) + '\n')
        broken = json.loads(first)
        broken['baselines'][0]['independent_read']['stable'] = {'go1-25': 'sha256:' + '9' * 64, 'go1-25-dev': 'sha256:' + '2' * 64}
        with self.assertRaises(produce.Refused):
            produce.merged(text(broken), real_entry())
        with self.assertRaises(baseline.Unread):
            produce.merged(b'{', real_entry())

    def test_renew_uses_the_preserved_sbom_and_a_new_promoted_destination_read(self):
        old = real_entry()
        catalog = text(document([old]))
        report = copy.deepcopy(REPORT)
        report.update(record='independent-read-dev', collector={'run': 'r46000000001-a1', 'sha': 'a' * 40},
                      completed_at='2026-11-23T00:05:00+00:00')
        report.pop('promotion')
        report['checks'] = [dict(c, check=c['check'].replace('promoted_state:', 'state_links:').replace('event_links:', 'derived_completed_event:'))
                            for c in report['checks']]
        report['reads'] = [r for r in report['reads'] if r['service'] != 'artifact' and (r['service'] != 'github' or r['operation'] == 'GET')]
        repo = {'id': 1424800881, 'full_name': 'alric-corp/alric-containers-image-base-v2', 'owner': {'id': 178685987}}
        run = {'id': 46000000001, 'run_attempt': 1, 'event': 'workflow_dispatch', 'head_branch': 'develop',
               'path': '.github/workflows/independent-read-dev.yml', 'status': 'completed', 'conclusion': 'success', 'head_sha': 'a' * 40,
               'head_repository': repo, 'repository': repo, 'run_started_at': '2026-11-23T00:00:00Z', 'updated_at': '2026-11-23T00:06:00Z'}
        artifact = {'id': 221, 'name': 'factory-v2-dev-independent-read-reports-r46000000001-a1', 'workflow_run': {
            'id': run['id'], 'head_sha': run['head_sha'], 'head_branch': 'develop', 'repository_id': repo['id'], 'head_repository_id': repo['id']}}
        def candidate(current=report, details=run, meta=artifact, sbom=SBOM_ZIP, now=CLOCK + 3600):
            stream = io.BytesIO()
            with zipfile.ZipFile(stream, 'w') as z:
                z.writestr('independent-read.json', text(current))
            archive = stream.getvalue()
            listing = {'size_in_bytes': len(archive), 'digest': 'sha256:' + hashlib.sha256(archive).hexdigest(), **meta}
            return produce.renewed('go1-26', catalog, REPORT, sbom, archive, details, listing, now)
        new = candidate()
        self.assertEqual(new['independent_read']['collector_run'], report['collector']['run'])
        self.assertEqual((new['release_record'], new['sbom']), (old['release_record'], old['sbom']))
        cases = [dict(current=REPORT), dict(meta=dict(artifact, digest='sha256:' + '0' * 64)), dict(sbom=b'changed'),
                 dict(details=dict(run, head_branch='feature')), dict(details=dict(run, head_sha='d' * 40)),
                 dict(details=dict(run, run_attempt=2)), dict(current=dict(report, operation='op-promote-r2-a1')),
                 dict(current=dict(report, completed_at='2026-11-22T15:03:45+00:00')), dict(now=CLOCK + 82 * 86400),
                 dict(current=dict(report, reads=[r for r in report['reads'] if '/COMPLETED.json' not in r['subject']])),
                 dict(current=dict(report, reads=[dict(r, sha256='d' * 64) if '/receipts/' in r['subject'] else r for r in report['reads']])),
                 dict(current=dict(report, checks=[c for c in report['checks'] if c['check'] != 'operation_github_origin_sha_attempt_workflow'])),
                 dict(current=dict(report, checks=[c for c in report['checks'] if c['check'] != 'receipt_links:go1-26']))]
        for index, kwargs in enumerate(cases):
            with self.subTest(index=index), self.assertRaises(produce.Refused):
                candidate(**kwargs)

    def test_the_command_line_writes_only_what_it_made_and_refuses_with_exit_2(self):
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            (folder / 'report.zip').write_bytes(REPORT_ZIP)
            (folder / 'sbom.zip').write_bytes(SBOM_ZIP)
            out = io.StringIO()
            with unittest.mock.patch('sys.stdout', out), unittest.mock.patch('time.time', return_value=CLOCK):
                self.assertEqual(produce.main(['entry', '--unit', 'go1-26', '--report', str(folder / 'report.zip'), '--sbom', str(folder / 'sbom.zip'),
                                               '--sbom-digest', SBOM_DIGEST]), 0)
            entry = json.loads(out.getvalue())
            self.assertEqual(entry, real_entry())
            (folder / 'entry.json').write_text(out.getvalue(), encoding='utf-8')
            target = folder / 'cycle-baselines.json'
            with unittest.mock.patch('sys.stdout', io.StringIO()):
                self.assertEqual(produce.main(['merge', '--file', str(target), '--entry', str(folder / 'entry.json')]), 0)
            self.assertEqual(sorted(baseline.load(target.read_bytes(), UNITS, EXCLUDE)['entries']), ['go1-26'])
            before = target.read_bytes()
            (folder / 'bad.json').write_text('{"unit": "go1-26"}', encoding='utf-8')
            errors = io.StringIO()
            with unittest.mock.patch('sys.stderr', errors):
                self.assertEqual(produce.main(['merge', '--file', str(target), '--entry', str(folder / 'bad.json')]), 2)
                self.assertEqual(produce.main(['entry', '--unit', 'go1-25', '--report', str(folder / 'report.zip'), '--sbom', str(folder / 'sbom.zip'),
                                               '--sbom-digest', SBOM_DIGEST]), 2)
                self.assertEqual(produce.main(['entry', '--unit', 'go1-26', '--report', str(folder / 'missing'), '--sbom', str(folder / 'sbom.zip'),
                                               '--sbom-digest', SBOM_DIGEST]), 2)
                with self.assertRaises(SystemExit):                                               # the digest of the listing is not optional
                    produce.main(['entry', '--unit', 'go1-26', '--report', str(folder / 'report.zip'), '--sbom', str(folder / 'sbom.zip')])
            self.assertEqual(target.read_bytes(), before)                                 # nothing was written
            self.assertIn('refused:', errors.getvalue())

    def test_the_producer_reads_no_network_and_calls_no_cloud(self):
        source = (ROOT / 'pipeline/scripts/cycle_baseline_produce.py').read_text(encoding='utf-8') + \
            (ROOT / 'pipeline/scripts/cycle_baseline.py').read_text(encoding='utf-8')
        for word in ('urllib', 'http.client', 'socket', 'boto3', 'subprocess', 'requests', 'os.environ'):
            self.assertNotIn(word, source)


class RepositoryFileTests(unittest.TestCase):
    def test_the_file_of_the_repository_is_readable_and_has_no_entry_that_is_not_a_baseline(self):
        from distroless_factory.catalog.units import canonical_units
        loaded = baseline.load((ROOT / baseline.PATH).read_bytes(), [unit.runtime for unit in canonical_units()], EXCLUDE)     # the units of the catalog
        self.assertEqual(loaded['errors'], {})
        self.assertTrue(1 <= loaded['max_age_days'] <= 180)
        # every entry the repository carries is of the form (an entry is a decision of eligibility: the file is protected like the table)
        for unit, entry in loaded['entries'].items():
            self.assertEqual(entry['release'].split('-')[0], f"r{entry['build_run']}")


if __name__ == '__main__':
    import unittest.mock
    unittest.main()
