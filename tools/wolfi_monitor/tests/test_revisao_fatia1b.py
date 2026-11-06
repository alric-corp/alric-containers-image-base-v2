"""F1-F3 regressions over saved signed fixtures and explicit synthetic observations.

The RUNBOOK checks are executed on the actual report rows, not on invented
``repeated`` fields. Synthetic index doubles replace only ``_verified_index``;
the ordinary end-to-end cases still verify the delivered signed fixtures.
No fixture is changed and the package audit guard blocks network and processes.
"""
import copy
import datetime as dt
import hashlib
import json
from pathlib import Path
import re
import unittest
from unittest.mock import patch

from tools.wolfi_monitor import apkindex, policy, report
from tools.wolfi_monitor.tests import test_politica as cases

UTC = dt.timezone.utc
RUNBOOK = Path(__file__).resolve().parents[1] / 'RUNBOOK.md'


def operator_checks():
    """Run the documented local comparisons, with no I/O inside the example."""
    blocks = re.findall(r'```python\n(.*?)\n```', RUNBOOK.read_text(), re.S)
    selected = [b for b in blocks if b.startswith('# KI17-1B: local checks on saved reports.')]
    if len(selected) != 1:
        raise AssertionError('expected the unique documented operator checks')
    namespace = {}
    exec(compile(selected[0], 'RUNBOOK.md:operator-checks', 'exec'), namespace)
    return namespace


def observed_windows(directory, start):
    """Mark fixture bodies with explicitly synthetic, successive observed windows."""
    path = Path(directory) / 'coleta.json'
    document = json.loads(path.read_text())
    instant = dt.datetime.fromisoformat(start).replace(tzinfo=UTC)
    for n, row in enumerate(document['records']):
        row.update(method='GET', outcome='ok', status=200,
                   started_at=policy.iso(instant + dt.timedelta(seconds=2 * n)),
                   finished_at=policy.iso(instant + dt.timedelta(seconds=2 * n + 1)))
        row.pop('obtained_at_declared', None)
    path.write_text(json.dumps(document))


def successor_index(provider='new'):
    """Synthetic exact-version provides, with a real fixture recipe origin."""
    return apkindex.Index(apkindex.parse_records(
        'P:old\nV:2.0-r3\nA:x86_64\no:old\nt:1784740535\n\n'
        f'P:{provider}\nV:2.0-r3\nA:x86_64\no:nodejs-24\nt:1786120252\np:old=2.0-r3\n\n'), 'x86_64')


class CorrectionsTest(unittest.TestCase):
    def setUp(self):
        self.helper = cases.EndToEndTest()
        self.helper.setUp()
        self.addCleanup(self.helper.doCleanups)

    def manifest(self, name, version, label='lock'):
        lock = Path(self.helper.path(f'{label}.json'))
        lock.write_text(json.dumps({'contents': {'packages': [{
            'name': name, 'version': version, 'architecture': 'x86_64',
            'url': f'https://packages.wolfi.dev/os/x86_64/{name}-{version}.apk'}]}}))
        path = Path(self.helper.path(f'{label}-manifest.json'))
        path.write_text(json.dumps({'schema': 1, 'locks': [{
            'image': 'synthetic-regression', 'variant': 'dev', 'build': {'commit': 'synthetic'},
            'path': lock.name, 'expected_sha256': hashlib.sha256(lock.read_bytes()).hexdigest()}]}))
        return path

    def collection(self, name='collection', start='2026-11-04T10:00:00'):
        directory = self.helper.collection(name)
        observed_windows(directory, start)
        return directory

    def verify(self, collection, manifest, label, previous=None, index=None):
        destination = Path(self.helper.path(label))
        arguments = dict(key_path=cases.fixture('chave-teste-1b.rsa.pub'), key_sha=cases.KEY_SHA,
                         previous_path=str(previous) if previous else None,
                         clock=lambda: dt.datetime(2026, 11, 6, tzinfo=UTC))
        if index is None:
            result = report.verify([collection], str(manifest), str(destination), **arguments)
        else:
            with patch.object(report, '_verified_index', return_value=index):
                result = report.verify([collection], str(manifest), str(destination), **arguments)
        (destination / 'relatorio.json').write_text(json.dumps(result, ensure_ascii=False))
        (destination / 'relatorio.md').write_text(report.render_markdown(result))
        return result, destination / 'relatorio.json'

    def assert_evidence_limits(self, result):
        serialized = json.dumps(result, ensure_ascii=False)
        markdown = report.render_markdown(result)
        for text in (serialized, markdown):
            self.assertNotIn('só a lista publicada confirma a remoção', text.lower())
            self.assertIn('anúncio e a data planejada, não a execução', text)
            self.assertIn('não comprova execução, exceção ou causa da permanência', text)
        method = result['mapping']['missing_recipe_rule']['method']
        self.assertIn('só se esse seguinte não for exceção', method['can_move_earlier'][0])
        self.assertIn('hipótese do modelo', markdown)
        self.assertIn('o modelo supõe o mesmo corte', result['mapping']['missing_recipe_rule']['version_rule']['reading'])

    def test_future_announcement_with_apk_still_present_is_finding_not_execution(self):
        manifest = self.manifest('py3.14-cryptography', '46.0.7-r3')
        result, _ = self.verify(self.collection(), manifest, 'future')
        row = result['mapping']['rows'][0]
        self.assertEqual(row['index_presence'], 'exact')
        self.assertTrue(result['withdrawal']['hits'])
        self.assertEqual((result['verdict']['overall'], report.EXIT[result['verdict']['overall']]), ('ACHADO', 10))
        self.assertLess(result['source_window']['observed_end'], '2026-11-11T00:00:00Z')
        self.assert_evidence_limits(result)

    def test_expired_estimate_with_apk_present_does_not_explain_its_cause(self):
        manifest = self.manifest('go-1.25', '1.25.12-r1')
        result, _ = self.verify(self.collection(start='2027-03-01T10:00:00'), manifest, 'expired')
        row = result['mapping']['rows'][0]
        self.assertEqual((row['index_presence'], row['missing_recipe']['estimate']['status']), ('exact', 'ja_passou'))
        self.assertEqual((result['withdrawal']['hits'], report.EXIT[result['verdict']['overall']]), ([], 11))
        self.assert_evidence_limits(result)
        runbook = RUNBOOK.read_text()
        self.assertIn('ja_passou` significa apenas leitura posterior ao dia estimado', runbook)
        self.assertNotIn('quer dizer que uma exceção ou a lista o poupou', runbook)

    def test_successor_ok_reaches_its_action_without_repeated_and_needs_new_lock(self):
        manifest = self.manifest('old', '2.0-r3')
        one, previous = self.verify(self.collection('first'), manifest, 'first-report', index=successor_index())
        two, _ = self.verify(self.collection('later', '2026-11-05T10:00:00'), manifest, 'later-report',
                             previous=previous, index=successor_index())
        earlier, later = one['mapping']['rows'][0], two['mapping']['rows'][0]
        for row in (earlier, later):
            self.assertEqual((row['recipe_state'], row['level']), ('successor_by_provides', 'ok'))
            self.assertNotIn('repeated', row)
            self.assertEqual(row['missing_recipe']['action'], 'refazer_lock_pelo_sucessor')
            self.assertTrue(row['successors'][0]['link_demonstrated'])
        self.assertFalse(one['mapping']['first_seen'])
        self.assertFalse(two['mapping']['first_seen'])
        self.assertEqual(report.EXIT[two['verdict']['overall']], 0)
        checks = operator_checks()
        self.assertTrue(checks['confirmed_missing_recipe'](one, two, earlier, later))
        self.assertFalse(checks['confirmed_missing_recipe'](one, one, earlier, earlier))
        # Provides alone has not rewritten the original lock.
        self.assertEqual(two['mapping']['rows'][0]['name'], 'old')
        new_manifest = self.manifest('new', '2.0-r3', 'resulting-lock')
        selected, _ = self.verify(self.collection('lock-readback', '2026-11-06T10:00:00'), new_manifest,
                                  'lock-readback-report', index=successor_index())
        selected_row = selected['mapping']['rows'][0]
        self.assertEqual((selected_row['name'], selected_row['recipe_state']), ('new', 'subpackage'))
        self.assertNotIn('missing_recipe', selected_row)
        self.assertIn('Só concluir a substituição depois de ler o lock resultante', RUNBOOK.read_text())

    def test_changed_successor_link_is_not_confirmed_by_a_later_window_alone(self):
        manifest = self.manifest('old', '2.0-r3')
        one, previous = self.verify(self.collection('first'), manifest, 'first-report', index=successor_index())
        two, _ = self.verify(self.collection('later', '2026-11-05T10:00:00'), manifest, 'later-report',
                             previous=previous, index=successor_index('different'))
        earlier, later = one['mapping']['rows'][0], two['mapping']['rows'][0]
        self.assertEqual((earlier['level'], later['level']), ('ok', 'ok'))
        self.assertNotEqual(earlier['successors'], later['successors'])
        self.assertFalse(operator_checks()['confirmed_missing_recipe'](one, two, earlier, later))

    def test_not_found_needs_repeated_and_a_strictly_later_observed_window(self):
        manifest = self.manifest('go-1.25', '1.25.12-r1')
        first_collection = self.collection('first')
        one, previous = self.verify(first_collection, manifest, 'first-report')
        same, _ = self.verify(first_collection, manifest, 'same-report', previous=previous)
        two, _ = self.verify(self.collection('later', '2026-11-05T10:00:00'), manifest, 'later-report', previous=previous)
        earlier, later = one['mapping']['rows'][0], two['mapping']['rows'][0]
        self.assertEqual((earlier['recipe_state'], later['recipe_state']), ('not_found', 'not_found'))
        self.assertEqual((earlier['repeated'], later['repeated']), (False, True))
        self.assertEqual(later['missing_recipe']['action'], 'escalar_ao_owner')
        self.assertEqual(report.EXIT[two['verdict']['overall']], 11)
        check = operator_checks()['confirmed_missing_recipe']
        self.assertFalse(check(one, same, earlier, same['mapping']['rows'][0]))
        self.assertTrue(check(one, two, earlier, later))
        not_repeated = copy.deepcopy(later)
        not_repeated['repeated'] = False
        self.assertFalse(check(one, two, earlier, not_repeated))
        declared_only = copy.deepcopy(two)
        declared_only['source_window']['observed_start'] = None
        self.assertFalse(check(one, declared_only, earlier, later))

    def test_exact_three_day_boundary_is_independent_of_rounded_display_and_other_triggers(self):
        previous = dt.date(2027, 3, 10)
        previous_cut = policy.cut_of(previous)
        check = operator_checks()['margin_below_three_days']
        collection = self.collection(start='2027-02-01T00:00:00')
        for seconds, expected in ((-1, True), (0, False), (1, False)):
            with self.subTest(seconds=seconds):
                built = previous_cut + dt.timedelta(days=3, seconds=seconds)
                index = apkindex.Index(apkindex.parse_records(
                    f'P:gone\nV:1-r0\nA:x86_64\no:gone\nt:{int(built.timestamp())}\n\n'), 'x86_64')
                manifest = self.manifest('gone', '1-r0', f'margin-{seconds}')
                result, _ = self.verify(collection, manifest, f'margin-report-{seconds}', index=index)
                block = result['mapping']['rows'][0]['missing_recipe']
                estimate = block['estimate']
                self.assertEqual((estimate['previous_removal'], estimate['removal']), ('2027-03-10', '2027-04-14'))
                self.assertEqual(estimate['days_after_previous_cut'], 3.0)
                self.assertEqual(estimate['status'], 'futura')
                read_day = dt.date.fromisoformat(result['source_window']['observed_end'][:10])
                self.assertGreater((dt.date.fromisoformat(estimate['removal']) - read_day).days, 35)
                self.assertEqual(check(block), expected)
                self.assertEqual(report.EXIT[result['verdict']['overall']], 11)
                self.assertIn('build_time < previous_cut + 72 horas', report.render_markdown(result))
        self.assertIn('exatamente três dias e um segundo acima não disparam este gatilho específico', RUNBOOK.read_text())

    def test_margin_without_build_or_previous_cut_cannot_be_evaluated(self):
        check = operator_checks()['margin_below_three_days']
        self.assertIsNone(check({'build_time': None, 'estimate': None}))
        oldest = policy.estimate(cases.at('1970-01-01T00:00:00Z'))
        self.assertIsNone(check({'build_time': '1970-01-01T00:00:00Z', 'estimate': oldest}))


if __name__ == '__main__':
    unittest.main()
