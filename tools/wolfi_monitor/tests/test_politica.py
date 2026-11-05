"""Slice 1b: the missing-recipe clause of notice 78666 and the estimated removal date, offline.

The sources are the texts recorded in the session H addendum (``fixtures/politica``), the real
index, tree, list and lock excerpts of 2026-11-04 (``*-receita-ausente*``) and, for the rename
cases, synthetic records whose fields follow the real ones (see ``fixtures/PROVENIENCIA.md``).
"""
import base64
import contextlib
import copy
import datetime
import email.message
import hashlib
import io
import json
import os
import re
import tempfile
import unittest

from tools.wolfi_monitor import apkindex, fetch, policy, recipes, report
from tools.wolfi_monitor import __main__ as cli
from tools.wolfi_monitor.tests import fixture, read_fixture

UTC = datetime.timezone.utc
D = datetime.date
LIST_URL = 'https://github.com/user-attachments/files/34030887/wolfi-withdrawn-packages-20261111.txt'
KEY_SHA = hashlib.sha256(read_fixture('chave-teste-1b.rsa.pub')).hexdigest()
READ_1104 = {'started_at': '2026-11-04T07:19:47.070019Z', 'finished_at': '2026-11-04T07:19:49.276578Z',
             'declared': None}
MONTHS = {m: i for i, m in enumerate(('January', 'February', 'March', 'April', 'May', 'June', 'July', 'August',
                                      'September', 'October', 'November', 'December'), 1)}


def at(text):
    return datetime.datetime.strptime(text, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=UTC)


def text(name):
    return read_fixture(f'politica/{name}').decode('utf-8')


def index_of(arch):
    return apkindex.Index(apkindex.parse_records(read_fixture(f'APKINDEX-receita-ausente-{arch}.txt').decode()), arch)


def tree_1104():
    return recipes.root_recipes(json.loads(read_fixture('arvore-receita-ausente.json')))


def six_months_before(day):
    year, month = (day.year, day.month - 6) if day.month > 6 else (day.year - 1, day.month + 6)
    return D(year, month, day.day)


class SourcesTest(unittest.TestCase):
    """Every quote of policy.py is in the text recorded by GET in the addendum."""

    def test_clause_and_its_exceptions_come_from_notice_78666(self):
        body = text('78666.txt')
        self.assertTrue(body.endswith('\n'))
        self.assertEqual(hashlib.sha256(body[:-1].encode()).hexdigest(), policy.CLAUSE['read']['text_sha256'])
        for key in ('quote', 'non_latest_quote', 'start_quote', 'cadence_quote'):
            self.assertIn(policy.CLAUSE[key], body, key)

    def test_no_monthly_notice_repeats_the_clause(self):
        self.assertEqual(len(policy.MONTHLY_NOTICES['numbers']), 16)
        for number in policy.MONTHLY_NOTICES['numbers']:
            whole = text(f'{number}.txt')
            body = whole.split('=== corpo ===')[1]  # the notice itself; the comments of the thread follow
            self.assertNotIn(policy.CLAUSE['quote'], whole, number)
            self.assertNotIn('latest version of a package', body, number)
            self.assertNotIn('package definition', body, number)
            if number != 78713:  # the June update only moves the date
                self.assertIn('non-latest versions of Wolfi APK packages older than', body, number)
                self.assertTrue(policy.MONTHLY_NOTICES['cadence_quote'] in body
                                or 'second Wednesday of' in body, number)

    def test_age_is_counted_from_the_build_in_the_six_month_notices(self):
        first = policy.MONTHLY_NOTICES['first_six_month_notice']
        for number in policy.MONTHLY_NOTICES['numbers']:
            body = text(f'{number}.txt')
            if number >= first:
                self.assertIn(policy.MONTHLY_NOTICES['age_quote'], body, number)
                self.assertIn(policy.MONTHLY_NOTICES['scope_quote'], body, number)
        self.assertIn('Were built more than 12 months ago', text('78705.txt'))  # June 2026: still 12 months

    def test_moved_dates_are_quoted_from_their_notices(self):
        for moved in policy.MONTHLY_NOTICES['moved']:
            self.assertIn(moved['quote'], text(f'{moved["notice"]}.txt'))

    def test_faq_quote_and_its_blob(self):
        raw = read_fixture('politica/faq-profile-README.json')
        self.assertEqual(hashlib.sha256(raw).hexdigest(), policy.FAQ['read']['body_sha256'])
        document = json.loads(raw)
        readme = base64.b64decode(document['content'])
        self.assertEqual(hashlib.sha1(b'blob %d\0' % len(readme) + readme).hexdigest(), document['sha'])
        self.assertIn(document['sha'], policy.FAQ['source'])
        self.assertEqual(hashlib.sha256(readme).hexdigest(), policy.FAQ['read']['decoded_sha256'])
        for key in ('quote', 'move_quote'):
            self.assertIn(policy.FAQ[key], readme.decode('utf-8'), key)

    def test_build_time_field_from_apk_package_5(self):
        raw = read_fixture('politica/apk-package.5.scd')
        self.assertEqual(hashlib.sha256(raw).hexdigest(), policy.BUILD_TIME['sha256'])
        section = raw.decode().split('*build-time* (*builddate*, *t*)', 1)[1]
        self.assertIn(policy.BUILD_TIME['quote'], ' '.join(section.split()[:8]))

    def test_planned_dates_of_every_notice_follow_the_second_wednesday(self):
        seen = 0
        for number in policy.MONTHLY_NOTICES['numbers']:
            for month, day, year, which in re.findall(r'Wednesday, (\w+) (\d+), (\d{4}) \((second|third) Wednesday',
                                                      text(f'{number}.txt')):
                date = D(int(year), MONTHS[month], int(day))
                expected = policy.second_wednesday(date.year, date.month)
                self.assertEqual(date, expected if which == 'second' else expected + datetime.timedelta(days=7))
                seen += 1
        self.assertGreaterEqual(seen, 16)

    def test_observed_cut_matches_the_recorded_records(self):
        for arch in ('x86_64', 'aarch64'):
            index = index_of(arch)
            youngest = index.exact('py3.14-cryptography', '46.0.7-r3')
            following = index.exact('libcmis', '0.6.2-r8')
            self.assertEqual(policy.iso(policy.build_time(youngest)[0]),
                             policy.OBSERVED_CUT['youngest_listed_build']['at'])
            self.assertEqual(policy.iso(policy.build_time(following)[0]),
                             policy.OBSERVED_CUT['next_build_after_it']['at'])
        listed = read_fixture('lista-1111-receita-ausente.txt').decode().split()
        self.assertIn(policy.OBSERVED_CUT['youngest_listed_build']['apk'], listed)
        self.assertNotIn(policy.OBSERVED_CUT['next_build_after_it']['apk'], listed)

    def test_offset_and_the_11_11_cut(self):
        self.assertEqual(policy.OFFSET, datetime.timedelta(days=182, hours=10, minutes=9, seconds=2))
        self.assertEqual(policy.cut_of(D(2026, 11, 11)), at('2026-05-12T13:50:58Z'))


class DatesTest(unittest.TestCase):
    def test_second_wednesday_for_every_first_weekday(self):
        firsts = set()
        for year in (2026, 2027):
            for month in range(1, 13):
                day = policy.second_wednesday(year, month)
                self.assertEqual((day.weekday(), day.year, day.month), (2, year, month))
                self.assertTrue(8 <= day.day <= 14)
                firsts.add(D(year, month, 1).weekday())
        self.assertEqual(firsts, set(range(7)))
        self.assertEqual(policy.second_wednesday(2026, 7), D(2026, 7, 8))   # the 1st is a Wednesday
        self.assertEqual(policy.second_wednesday(2026, 10), D(2026, 10, 14))  # the 1st is a Thursday

    def test_planned_removals_start_with_the_six_month_window(self):
        planned = policy.planned_removals()
        self.assertEqual([next(planned) for _ in range(10)],
                         [D(2026, 7, 8), D(2026, 8, 12), D(2026, 9, 9), D(2026, 10, 14), D(2026, 11, 11),
                          D(2026, 12, 9), D(2027, 1, 13), D(2027, 2, 10), D(2027, 3, 10), D(2027, 4, 14)])

    def test_cut_boundary_of_every_removal_for_ten_years(self):
        planned = policy.planned_removals()
        removals = [next(planned) for _ in range(121)]
        for removal, following in zip(removals, removals[1:]):
            cut = policy.cut_of(removal)
            self.assertEqual(policy.estimate(cut)['removal'], removal.isoformat())
            self.assertEqual(policy.estimate(cut + datetime.timedelta(seconds=1))['removal'], following.isoformat())

    def test_estimates_never_go_back_as_the_build_gets_younger(self):
        built, last = at('2026-01-01T00:00:00Z'), None
        while built < at('2029-03-01T00:00:00Z'):
            removal = policy.estimate(built)['removal']
            self.assertTrue(last is None or removal >= last)
            last = removal
            built += datetime.timedelta(hours=7, minutes=13)

    def test_year_turn_and_leap_day(self):
        self.assertEqual(policy.estimate(at('2026-07-22T17:15:35Z'))['removal'], '2027-02-10')
        leap = policy.estimate(at('2028-02-29T12:00:00Z'))
        self.assertEqual((leap['removal'], leap['previous_removal']), ('2028-09-13', '2028-08-09'))
        self.assertEqual(leap['cut'], '2028-03-14T13:50:58Z')  # 2028-09-13 minus 182 days 10:09:02

    def test_a_build_older_than_the_window_gets_the_first_six_month_removal(self):
        old = policy.estimate(at('1970-01-01T00:00:00Z'))
        self.assertEqual((old['removal'], old['previous_removal'], old['previous_cut'],
                          old['days_after_previous_cut']), ('2026-07-08', None, None, None))

    def test_calendar_reading_never_moves_the_cut_earlier_and_at_most_three_days_later(self):
        # six calendar months, calibrated on the 11/11 cut, against the fixed distance of policy.OFFSET
        self.assertEqual((D(2026, 11, 11) - six_months_before(D(2026, 11, 11))).days, 184)
        planned, spans = policy.planned_removals(), set()
        for _ in range(180):
            removal = next(planned)
            span = (removal - six_months_before(removal)).days
            spans.add(span)
            shift = datetime.timedelta(days=184 - span)
            self.assertTrue(datetime.timedelta(0) <= shift <= policy.CALENDAR_SPREAD, removal)
        self.assertEqual(spans, {181, 182, 183, 184})

    def test_margins_of_the_addendum_cases(self):
        node = policy.estimate(at('2026-08-07T16:30:52Z'))
        self.assertEqual(node, {'kind': 'inferência', 'removal': '2027-02-10', 'cut': '2026-08-11T13:50:58Z',
                                'days_before_cut': 3.89, 'previous_removal': '2027-01-13',
                                'previous_cut': '2026-07-14T13:50:58Z', 'days_after_previous_cut': 24.11})
        go = policy.estimate(at('2026-07-22T17:15:35Z'))
        self.assertEqual((go['days_before_cut'], go['days_after_previous_cut']), (19.86, 8.14))


class BuildTimeTest(unittest.TestCase):
    def test_invalid_build_times(self):
        for value in (None, '', 'abc', '-5', '1e9', ' 17', '1.5', '\u0661\u0662', '99999999999999999999',
                      '253402300800', '221876928000'):  # the last two: years 10000 and 9001
            built, reason = policy.build_time({'t': value} if value is not None else {})
            self.assertIsNone(built, value)
            self.assertTrue(reason, value)

    def test_valid_build_times(self):
        self.assertEqual(policy.build_time({'t': '0'})[0], at('1970-01-01T00:00:00Z'))
        self.assertEqual(policy.build_time({'t': '1784740535'})[0], at('2026-07-22T17:15:35Z'))
        self.assertEqual(policy.build_time({'t': '221845392000'})[0], at('9000-01-01T00:00:00Z'))  # the last year kept


class StatusTest(unittest.TestCase):
    def status(self, start, end=None, declared=None):
        return policy.status_at_read('2027-02-10', {'started_at': start, 'finished_at': end or start,
                                                    'declared': declared})

    def test_observed_read_against_the_removal_day(self):
        self.assertEqual(self.status('2027-02-09T23:59:58Z', '2027-02-09T23:59:59Z'),
                         {'status': 'futura', 'basis': 'leitura observada'})
        self.assertEqual(self.status('2027-02-09T23:59:59Z', '2027-02-10T00:00:00Z')['status'], 'no_dia')
        self.assertEqual(self.status('2027-02-10T23:59:59Z', '2027-02-11T00:00:05Z')['status'], 'no_dia')
        self.assertEqual(self.status('2027-02-11T00:00:00Z')['status'], 'ja_passou')

    def test_declared_and_unreadable_reads(self):
        self.assertEqual(policy.status_at_read('2027-02-10', {'declared': '2027-03-01T00:00:00Z'}),
                         {'status': 'ja_passou', 'basis': 'data declarada'})
        self.assertEqual(policy.status_at_read('2027-02-10', {'declared': 'ontem'})['status'], None)
        self.assertEqual(policy.status_at_read('2027-02-10', {'declared': '2027-03-01T00:00:00'})['status'], None)
        self.assertEqual(policy.status_at_read('2027-02-10', {}), {'status': None, 'basis': None})


class RowsTest(unittest.TestCase):
    """The clause on mapping rows, over the real excerpts of 2026-11-04 and synthetic rename cases."""

    def setUp(self):
        self.tree = tree_1104()

    def row(self, name, version, arch='x86_64', index=None, tree=None):
        index = index or index_of(arch)
        row = recipes.map_package(name, version, index, tree or self.tree)
        return row, policy.assess(row, index, READ_1104)

    def test_go_1_25_latest_without_recipe(self):
        for arch in ('x86_64', 'aarch64'):
            row, block = self.row('go-1.25', '1.25.12-r1', arch)
            self.assertEqual((row['recipe_state'], row['level']), ('not_found', 'inconclusive'))
            self.assertEqual((block['version_rule'], block['build_time'], block['newer_builds_of_name'],
                              block['action']), ('versao_mais_nova', '2026-07-22T17:15:35Z', [], 'escalar_ao_owner'))
            self.assertEqual((block['estimate']['removal'], block['estimate']['previous_removal'],
                              block['estimate']['status'], block['estimate']['kind']),
                             ('2027-02-10', '2027-01-13', 'futura', 'inferência'))
            self.assertEqual(block['clause'], policy.CLAUSE['url'])
            self.assertIn('possível, não certa', block['certainty'])

    def test_nodejs_22_latest_without_recipe(self):
        for arch in ('x86_64', 'aarch64'):
            row, block = self.row('nodejs-22', '22.23.2-r1', arch)
            self.assertEqual(row['recipe_state'], 'not_found')
            self.assertEqual((block['version_rule'], block['build_time'], block['estimate']['removal'],
                              block['estimate']['days_before_cut']),
                             ('versao_mais_nova', '2026-08-07T16:30:52Z', '2027-02-10', 3.89))

    def test_older_version_without_recipe_follows_the_general_rule(self):
        row, block = self.row('go-1.25', '1.25.12-r0')
        self.assertEqual((row['recipe_state'], block['version_rule']), ('not_found', 'versao_anterior'))
        self.assertEqual(block['newer_builds_of_name'], [{'version': '1.25.12-r1', 'build_time': '2026-07-22T17:15:35Z'}])
        self.assertEqual((block['build_time'], block['estimate']['removal'], block['estimate']['days_before_cut'],
                          block['estimate']['days_after_previous_cut']),
                         ('2026-07-08T06:45:28Z', '2027-01-13', 6.3, 28.7))
        node_row, node_block = self.row('nodejs-22', '22.23.2-r0')
        self.assertEqual((node_block['version_rule'], node_block['estimate']['removal']), ('versao_anterior', '2027-02-10'))

    def test_subpackage_of_an_origin_without_recipe(self):
        row, block = self.row('go-1.25-doc', '1.25.12-r1')
        self.assertEqual((row['origin'], row['recipe_state'], row['name_recipe_present']), ('go-1.25', 'not_found', False))
        self.assertEqual((block['version_rule'], block['estimate']['removal']), ('versao_mais_nova', '2027-02-10'))

    def test_controls_with_recipe_get_no_clause(self):
        for name, version, state in (('nodejs-24', '24.21.0-r4', 'direct'), ('nodejs-24', '24.22.2-r0', 'direct'),
                                     ('ca-certificates-bundle', '20260909-r2', 'subpackage')):
            for arch in ('x86_64', 'aarch64'):
                row, block = self.row(name, version, arch)
                self.assertEqual((row['recipe_state'], row['level'], block), (state, 'ok', None), (name, version))

    def test_proven_rename_gets_the_clause_but_no_escalation(self):
        # synthetic: fields as in the real npm/npm-12 records of fixtures/APKINDEX-amostra.txt
        index = apkindex.Index(apkindex.parse_records(
            'P:old\nV:2.0-r3\nA:x86_64\no:old\nt:1784740535\n\n'
            'P:new\nV:2.0-r3\nA:x86_64\no:new\nt:1786120252\np:old=2.0-r3 cmd:old=2.0-r3\n\n'), 'x86_64')
        row, block = self.row('old', '2.0-r3', index=index, tree={'tree_sha': 't', 'truncated': False,
                                                                   'recipes': {'new'}})
        self.assertEqual((row['recipe_state'], row['level']), ('successor_by_provides', 'ok'))
        self.assertEqual((block['action'], block['version_rule'], block['estimate']['removal']),
                         ('refazer_lock_pelo_sucessor', 'versao_mais_nova', '2027-02-10'))

    def test_provider_without_link_gets_the_clause_like_not_found(self):
        # real npm 12.0.2-r0 and npm-12 12.2.1-r1 (index and tree of 2026-11-03, slice 1 fixtures)
        index = apkindex.Index(apkindex.parse_records(read_fixture('APKINDEX-amostra.txt').decode()), 'x86_64')
        tree = recipes.root_recipes(json.loads(read_fixture('arvore-amostra.json')))
        row, block = self.row('npm', '12.0.2-r0', index=index, tree=tree)
        self.assertEqual((row['recipe_state'], row['level']), ('successor_unproven', 'inconclusive'))
        self.assertEqual((block['action'], block['build_time'], block['estimate']['removal'],
                          block['estimate']['days_after_previous_cut']),
                         ('escalar_ao_owner', '2026-07-30T19:08:38Z', '2027-02-10', 16.22))

    def test_states_without_a_proven_absence_get_no_clause(self):
        index = index_of('x86_64')
        truncated = {**self.tree, 'truncated': True}
        cases = [(recipes.map_package('go-1.25', '1.25.12-r1', index, truncated), 'tree_truncated'),
                 (recipes.map_package('go-1.25', '1.25.12-r1', index, None), 'tree_unavailable'),
                 (recipes.map_package('go-1.25', '1.25.12-r1', None, self.tree), 'index_unavailable'),
                 (recipes.map_package('ghost', '1-r0', index, self.tree), 'origin_unknown')]
        for row, state in cases:
            self.assertEqual((row['recipe_state'], row['level']), (state, 'inconclusive'))
            self.assertIsNone(policy.assess(row, index, READ_1104), state)

    def test_locked_version_out_of_the_index_gets_the_clause_without_a_date(self):
        row, block = self.row('go-1.25', '1.25.9-r0')
        self.assertEqual((row['index_presence'], row['recipe_state']), ('version_absent', 'not_found'))
        self.assertEqual((block['build_time'], block['build_time_reason'], block['estimate']),
                         (None, 'versão travada fora do índice lido', None))

    def test_record_without_build_time(self):
        index = apkindex.Index(apkindex.parse_records('P:gone\nV:1-r0\no:gone\n\nP:gone\nV:2-r0\no:gone\nt:17\n\n'),
                               'x86_64')
        row = recipes.map_package('gone', '1-r0', index, self.tree)
        block = policy.assess(row, index, READ_1104)
        self.assertEqual((block['build_time'], block['build_time_reason'], block['estimate']),
                         (None, 'registro sem t: numérico', None))
        row = recipes.map_package('gone', '2-r0', index, self.tree)
        block = policy.assess(row, index, READ_1104)
        self.assertEqual((block['version_rule'], block['newer_builds_of_name'], block['estimate']['removal']),
                         (None, [{'version': '1-r0', 'build_time': None}], '2026-07-08'))

    def test_assess_never_changes_the_row(self):
        row, _ = self.row('go-1.25', '1.25.12-r1')
        before = copy.deepcopy(row)
        policy.assess(row, index_of('x86_64'), READ_1104)
        self.assertEqual(row, before)

    def test_every_recipe_state_has_a_rule(self):
        self.assertEqual(set(policy.RULE_BY_STATE),
                         {'direct', 'subpackage', 'successor_by_provides', 'successor_unproven', 'not_found',
                          'origin_unknown', 'tree_truncated', 'tree_unavailable', 'index_unavailable'})
        self.assertEqual({s for s, (rule, _) in policy.RULE_BY_STATE.items() if rule == policy.APPLIES},
                         {'not_found', 'successor_unproven', 'successor_by_provides'})
        self.assertTrue(recipes.OK_STATES <= set(policy.RULE_BY_STATE))


class EndToEndTest(unittest.TestCase):
    """verificar over a collection of the real 2026-11-04 excerpts, signed by the throwaway key."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = self.tmp.name

    def path(self, *parts):
        return os.path.join(self.root, *parts)

    def collection(self, name='coleta', truncated=False, observed=False):
        directory = self.path(name)
        clock = lambda: datetime.datetime(2026, 11, 4, 7, 19, tzinfo=UTC)  # noqa: E731
        collector = fetch.Collector(directory, clock=clock, opener_factory=_Serving.factory if observed else None)
        sources = [('lista', 'withdrawal_list', 'lista-1111-receita-ausente.txt', LIST_URL, {'discussions': [78775]}),
                   ('discussao', 'discussion', 'discussao-78775-amostra.html',
                    'https://github.com/orgs/wolfi-dev/discussions/78775', {'number': 78775}),
                   ('chave', 'signing_key', 'chave-teste-1b.rsa.pub',
                    'https://packages.wolfi.dev/os/wolfi-signing.rsa.pub', {}),
                   ('ramo', 'recipe_branch', 'ramo-receita-ausente.json',
                    'https://api.github.com/repos/wolfi-dev/os/branches/main', {}),
                   ('arvore', 'recipe_tree', 'arvore-receita-ausente.json',
                    'https://api.github.com/repos/wolfi-dev/os/git/trees/d919784baef03d1a3a0b8649bc2f4f1feea8fbaa', {})]
        for arch in ('x86_64', 'aarch64'):
            sources.append((f'indice-{arch}', 'apkindex', f'APKINDEX-receita-ausente-{arch}.tar.gz',
                            f'https://packages.wolfi.dev/os/{arch}/APKINDEX.tar.gz', {'arch': arch}))
        for label, kind, name_, url, meta in sources:
            source = fixture(name_)
            if label == 'arvore' and truncated:
                tree = json.loads(read_fixture(name_))
                tree['truncated'] = True
                source = self.path(f'{name}-arvore.json')
                with open(source, 'w', encoding='utf-8') as handle:
                    json.dump(tree, handle)
            if observed and kind == 'apkindex':
                _Serving.body = read_fixture(name_)
                collector.get(label, kind, url, meta)
                continue
            with open(source, 'rb') as handle:
                digest = hashlib.sha256(handle.read()).hexdigest()
            collector.add_declared(label, kind, source, url, '2026-11-04T07:19:47Z', digest, meta)
        collector.save()
        return directory

    def manifest(self, names=('lock-go1-25-dev-amostra.json', 'lock-nodejs22-amostra.json',
                              'lock-nodejs24-amostra.json'), out='locks.json'):
        entries = []
        for n, name in enumerate(names):
            data = read_fixture(name)
            target = self.path(name)
            with open(target, 'wb') as handle:
                handle.write(data)
            image = name.split('-amostra')[0][len('lock-'):]
            entries.append({'image': image, 'variant': 'dev' if 'dev' in image else 'prod',
                            'build': {'artifact_id': n + 1, 'commit': 'c0ffee'}, 'path': name,
                            'expected_sha256': hashlib.sha256(data).hexdigest()})
        target = self.path(out)
        with open(target, 'w', encoding='utf-8') as handle:
            json.dump({'schema': 1, 'locks': entries}, handle)
        return target

    def verify(self, collections, manifest, out='saida'):
        return report.verify(collections, manifest, self.path(out), key_path=fixture('chave-teste-1b.rsa.pub'),
                             key_sha=KEY_SHA, clock=lambda: datetime.datetime(2026, 11, 5, tzinfo=UTC))

    def clause_rows(self, result):
        return {(r['name'], r['version'], r['architecture']): r['missing_recipe']
                for r in result['mapping']['rows'] if 'missing_recipe' in r}

    def test_go_1_25_and_nodejs_22_in_the_report_with_unchanged_verdict(self):
        result = self.verify([self.collection()], self.manifest())
        self.assertEqual(result['verdict'], {'overall': 'INCONCLUSIVO', 'withdrawal': 'SEM_ACHADO',
                                             'mapping': 'INCONCLUSIVO'})
        rows = self.clause_rows(result)
        self.assertEqual(sorted(rows), [('go-1.25', '1.25.12-r1', 'aarch64'), ('go-1.25', '1.25.12-r1', 'x86_64'),
                                        ('nodejs-22', '22.23.2-r1', 'aarch64'), ('nodejs-22', '22.23.2-r1', 'x86_64')])
        for block in rows.values():
            self.assertEqual((block['estimate']['removal'], block['estimate']['status'], block['estimate']['basis']),
                             ('2027-02-10', 'futura', 'data declarada'))
        rule = result['mapping']['missing_recipe_rule']
        self.assertEqual(rule['rows'], 4)
        self.assertEqual(rule['clause']['quote'], policy.CLAUSE['quote'])
        self.assertEqual(rule['by_state']['successor_unproven']['rule'], policy.APPLIES)
        self.assertEqual(len(result['mapping']['inconclusive']), 4)
        self.assertEqual(result['withdrawal']['hits'], [])
        states = {(r['name'], r['architecture']): r['recipe_state'] for r in result['mapping']['rows']}
        self.assertEqual(states[('nodejs-24', 'x86_64')], 'direct')
        self.assertEqual(states[('ca-certificates-bundle', 'aarch64')], 'subpackage')
        markdown = report.render_markdown(result)
        self.assertIn('## Receita ausente: cláusula do aviso 78666', markdown)
        self.assertIn(policy.CLAUSE['quote'], markdown)
        self.assertIn('| go-1.25 | 1.25.12-r1 | x86_64 | not_found | 2026-07-22T17:15:35Z | versao_mais_nova | '
                      '2027-02-10 | 8.14 | futura | escalar_ao_owner |', markdown)
        self.assertIn('estimativa (inferência)', markdown)

    def test_control_lock_with_recipe_only(self):
        result = self.verify([self.collection()], self.manifest(names=('lock-nodejs24-amostra.json',)))
        self.assertEqual(result['verdict']['overall'], 'SEM_ACHADO')
        self.assertEqual((self.clause_rows(result), result['mapping']['missing_recipe_rule']['rows']), ({}, 0))
        self.assertIn('Nenhum pacote travado nesta situação.', report.render_markdown(result))

    def test_truncated_tree_stays_inconclusive_without_clause(self):
        result = self.verify([self.collection(truncated=True)], self.manifest())
        self.assertEqual(result['verdict']['mapping'], 'INCONCLUSIVO')
        self.assertIn('árvore de receitas truncada', result['mapping']['reasons'])
        self.assertEqual(self.clause_rows(result), {})
        self.assertEqual({r['recipe_state'] for r in result['mapping']['rows']}, {'tree_truncated'})

    def test_observed_index_read_gives_the_status_basis(self):
        result = self.verify([self.collection(observed=True)], self.manifest())
        block = self.clause_rows(result)[('go-1.25', '1.25.12-r1', 'x86_64')]
        self.assertEqual((block['estimate']['status'], block['estimate']['basis']), ('futura', 'leitura observada'))

    def test_output_is_deterministic(self):
        first = self.verify([self.collection('a')], self.manifest(), out='um')
        names = ('lock-nodejs24-amostra.json', 'lock-nodejs22-amostra.json', 'lock-go1-25-dev-amostra.json')
        second = self.verify([self.collection('b')], self.manifest(names=names, out='outro.json'), out='dois')
        dump = lambda r: json.dumps(r['mapping']['rows'], sort_keys=True, ensure_ascii=False)  # noqa: E731
        self.assertEqual(dump(first), dump(second))
        self.assertEqual(json.dumps(first['mapping']['missing_recipe_rule'], sort_keys=True),
                         json.dumps(second['mapping']['missing_recipe_rule'], sort_keys=True))
        section = lambda r: report.render_markdown(r).split('## Receita ausente')[1].split('\n## ')[0]  # noqa: E731
        self.assertEqual(section(first), section(second))

    def test_command_line_exit_status_is_unchanged(self):
        out = self.path('cli')
        with contextlib.redirect_stdout(io.StringIO()):
            code = cli.main(['verificar', '--coleta', self.collection(), '--locks', self.manifest(), '--saida', out,
                             '--chave', fixture('chave-teste-1b.rsa.pub'), '--chave-sha256', KEY_SHA])
        self.assertEqual(code, 11)
        with open(os.path.join(out, 'relatorio.json'), encoding='utf-8') as handle:
            self.assertEqual(json.load(handle)['mapping']['missing_recipe_rule']['rows'], 4)
        with open(os.path.join(out, 'relatorio.md'), encoding='utf-8') as handle:
            self.assertIn('| nodejs-22 | 22.23.2-r1 | aarch64 | not_found |', handle.read())


class _Serving:
    """An opener that answers the GET of an index with the fixture bytes set in ``body``."""

    body = b''

    @classmethod
    def factory(cls, redirects):
        return cls()

    def open(self, request, timeout=None):
        response = io.BytesIO(self.body)
        response.url, response.status, response.headers = request.full_url, 200, email.message.Message()
        response.geturl = lambda: response.url
        return response


if __name__ == '__main__':
    unittest.main()
