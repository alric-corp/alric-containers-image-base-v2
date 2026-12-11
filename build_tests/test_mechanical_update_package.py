"""Contraprovas do pacote do abridor (#218), incluindo a árvore protegida local de uma troca de origem."""
import base64
import copy
from datetime import datetime, timezone
import hashlib
import io
import json
from contextlib import redirect_stdout
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'pipeline' / 'scripts'))
sys.path.insert(0, str(ROOT / 'build_tests'))
import mechanical_update_eligibility as elig  # noqa: E402
import mechanical_update_open as opener  # noqa: E402
import mechanical_update_package as package_mod  # noqa: E402
import resumo_diario_publicacao as summary  # noqa: E402
import route_ci_build as d36  # noqa: E402
import route_select as selector  # noqa: E402
import self_healing_route_inputs as planner  # noqa: E402
from test_mechanical_update_contract import SPEC, TRUST, VERSION, contract  # noqa: E402
from test_mechanical_update_eligibility import POLICY  # noqa: E402
from test_mechanical_update_open import CTX, FakeApi  # noqa: E402
from test_resumo_diario_publicacao import AttemptsGitHub, artifact_metadata, run_of, zipped  # noqa: E402

MANIFEST = b'manifest'          # the fixture contract pins h('manifest') as the manifest hash
SIGNATURE = b'\x89signature\x00'
ORIGIN_NOW = datetime(2026, 12, 7, 8, tzinfo=timezone.utc)
# The gates of before the gate cut of #31: the node gate answered only for image-base-nodejs-22.
GATES_WITHOUT_NODE24 = tuple((name, script, packages - {'image-base-nodejs-24'}) for name, script, packages in selector.GATES)


def produced_tree(root, unit='nodejs24', version=VERSION, pins=None, extra=()):
    c = contract(unit, version)
    folder = Path(root) / f'v{version}'
    folder.mkdir(parents=True)
    pins_text = pins if pins is not None else next(a for a in c['artifacts'] if a['kind'] == 'release_pins')['content']
    (folder / 'PINS').write_text(pins_text)
    (folder / 'SHASUMS256.txt').write_bytes(MANIFEST)
    (folder / 'SHASUMS256.txt.sig').write_bytes(SIGNATURE)
    for name in extra:
        (folder / name).write_text('x')
    return c


class OriginFixture:
    """Uma rota pequena com arquivos em um commit local e um plano vindo da interface autenticada."""

    def __init__(self, root, unit='nodejs22', *, runtime_swap=True):
        self.root, self.unit = Path(root), unit
        major = unit[-2:]
        policy = json.loads(POLICY)
        policy['contract']['route_active_units'] = []
        self.policy = json.dumps(policy).encode()
        self.runtime = f'pipeline/frameworks/{unit}.yaml'
        self.dev = f'pipeline/frameworks/{unit}-dev.yaml'
        self.origins = package_mod.ORIGIN_DECLARATION
        self.before = {
            self.runtime: ('contents:\n  packages:\n    - ' + (f'nodejs-{major}' if runtime_swap else 'ca-certificates') + '\n').encode(),
            self.dev: f'contents:\n  packages:\n    - nodejs-{major}\n    - busybox\n'.encode(),
            self.origins: b'{"schema_version":1,"units":{"dotnet10":{"origin":"rota-alternativa","packages":["factory-aspnet-10"]}}}',
        }
        route_inputs = {
            **self.before,
            'pipeline/mechanical-update/D19.json': self.policy,
            **{f'pipeline/scripts/{Path(script.__file__).name}': Path(script.__file__).read_bytes()
               for script in (d36, selector, planner)},
            f'pipeline/melange/image-base-nodejs-{major}.yaml': (
                f'package:\n  name: image-base-nodejs-{major}\n  version: "{major}.1.2"\n  epoch: 0\n'
                f'pipeline:\n  - uses: fetch\n    with:\n      uri: https://example.invalid/release\n'
                f'      expected-sha256: {"b" * 64}\n'
            ).encode(),
            f'pipeline/release/{unit}/check-recipe-pins.sh': b'# fixture\n',
            f'pipeline/release/{unit}/PINS': b'# fixture\n',
            f'pipeline/release/{unit}/IMAGE_ENV': b'NODE_OPTIONS --use-openssl-ca\n',
            'tools/smoke/node/units': (unit + '\n').encode(),
        }
        for path, data in route_inputs.items():
            destination = self.root / path
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(data)
        self.git('init', '-q')
        self.git('add', '--', 'pipeline', 'tools')
        self.git('commit', '-qm', 'fixture')
        self.base = self.git('rev-parse', 'HEAD').strip()
        self.pin = {'run': 102, 'tentativa': 2, 'id': 999, 'nome': 'self-healing-detection-r102-a2',
                    'source_sha': self.base, 'digest': 'sha256:' + 'a' * 64}
        declaration_sha = elig.sha256(self.before[self.origins])
        self.evidence = {'detector': self.pin, 'revisao': self.base, 'run_id': 103, 'attempt': 1,
                         'summary_sha256': 'c' * 64, 'origens_sha256': declaration_sha,
                         'inputs_sha256': d36.inputs_digest(self.root, d36.discover(self.root)[unit]),
                         'd36_artifacts': [{'id': index, 'nome': name, 'digest': 'sha256:' + 'd' * 64} for index, name in (
                             (21, 'factory-v2-route-ci-summary-r103-a1'),
                             (22, f'factory-v2-route-ci-leg-{unit}-x86_64-r103-a1'),
                             (23, f'factory-v2-route-ci-leg-{unit}-aarch64-r103-a1'))]}
        self.plan = {'unidade': unit, 'evidencia': 'VALIDATED', 'decisao': {'decisao': 'TROCAR'},
                     'proveniencia': self.evidence,
                     'proposta': {'change_class': package_mod.ORIGIN_TRANSITION, 'unidade': unit, 'base_sha': self.base,
                                  'origem': 'wolfi', 'destino': 'rota-alternativa', 'origens_sha256': declaration_sha}}
        self.github = object()

    def git(self, *arguments):
        return subprocess.run(
            ['git', '-C', str(self.root), '-c', 'commit.gpgsign=false', '-c', 'user.name=Origin Fixture',
             '-c', 'user.email=origin-fixture@example.invalid', *arguments],
            check=True, capture_output=True, text=True, env=package_mod.cov.minimal_env()).stdout

    def replay(self):
        return mock.patch.object(planner, 'plan_daily', return_value={'planos': [self.plan]})

    def build(self, pin=None):
        return package_mod.build_origin_transition_package(self.root, self.policy, self.base, self.unit,
                                                          self.pin if pin is None else pin, self.github, ORIGIN_NOW)


class OriginPackageTests(unittest.TestCase):
    def test_exact_pair_declaration_and_pins_are_prepared_for_the_current_base(self):
        with tempfile.TemporaryDirectory() as root:
            fixture = OriginFixture(root)
            with fixture.replay() as replay:
                prepared = fixture.build()
        self.assertEqual((prepared['class'], prepared['state'], prepared['unit'], prepared['base_sha']),
                         (package_mod.ORIGIN_TRANSITION, 'HOLD', fixture.unit, fixture.base))
        self.assertEqual((prepared['origin'], prepared['destination']), ('wolfi', 'rota-alternativa'))
        self.assertEqual(prepared['origins_sha256'], elig.sha256(fixture.before[fixture.origins]))
        self.assertEqual(prepared['detector'], fixture.pin)
        self.assertEqual(prepared['d36']['artifacts'], fixture.evidence['d36_artifacts'])
        self.assertEqual((prepared['d36']['run'], prepared['d36']['attempt']), (103, 1))
        self.assertEqual(prepared['changed'], sorted(fixture.before))
        self.assertEqual(replay.call_args.args[1], {
            'run': 102, 'tentativa': 2, 'source_sha': fixture.base, 'artifact_id': 999, 'zip_digest': fixture.pin['digest'],
        })
        self.assertEqual(replay.call_args.kwargs['revisao'], fixture.base)
        for item in prepared['files']:
            path = item['path']
            after = base64.b64decode(item['content_b64'])
            self.assertEqual(item['before_sha256'], elig.sha256(fixture.before[path]))
            self.assertEqual(item['sha256'], elig.sha256(after))
            if path == fixture.origins:
                expected = json.loads(fixture.before[path])
                expected['units'][fixture.unit] = {'origin': 'rota-alternativa', 'packages': ['image-base-nodejs-22']}
                self.assertEqual(json.loads(after), expected)
            else:
                self.assertEqual(after, fixture.before[path].replace(b'nodejs-22', b'image-base-nodejs-22')
                                 + b'\nenvironment:\n  NODE_OPTIONS: "--use-openssl-ca"\n')

    def test_dirty_checkout_cannot_change_bytes_rendered_from_the_git_snapshot(self):
        with tempfile.TemporaryDirectory() as root:
            fixture = OriginFixture(root, runtime_swap=False)
            with fixture.replay():
                before = fixture.build()
                (fixture.root / fixture.dev).write_text('# dirty checkout\n')
                after = fixture.build()
        self.assertEqual(after, before)
        self.assertNotIn(fixture.runtime, after['changed'])
        runtime = next(item for item in after['files'] if item['path'] == fixture.runtime)
        self.assertEqual(runtime['before_sha256'], runtime['sha256'])

    def test_tampered_inputs_stale_plan_or_unadmitted_destination_are_held(self):
        with tempfile.TemporaryDirectory() as root:
            fixture = OriginFixture(root)
            cases = (
                (fixture.plan, 'evidencia', 'NO_EVIDENCE', 'ORIGIN_SWITCH_NOT_PROVED'),
                (fixture.evidence, 'inputs_sha256', '0' * 64, 'ORIGIN_D36_INPUTS_DIVERGED'),
                (fixture.evidence, 'detector', dict(fixture.pin, tentativa=3), 'ORIGIN_SWITCH_NOT_PROVED'),
            )
            with fixture.replay() as replay:
                for target, key, value, code in cases:
                    with self.subTest(code=code), mock.patch.dict(target, {key: value}):
                        with self.assertRaises(elig.Hold) as caught:
                            fixture.build()
                        self.assertEqual(caught.exception.code, code)
                with self.assertRaises(elig.Hold) as caught:
                    fixture.build(dict(fixture.pin, source_sha='e' * 40))
                self.assertEqual(caught.exception.code, 'ORIGIN_DETECTOR_PIN_INVALID')
                self.assertEqual(replay.call_count, len(cases))
        # A destination package without a gate is held. Since the gate cut of #31 the node gate answers for
        # image-base-nodejs-24, and nodejs26 is outside the D19 policy (ORIGIN_UNIT_OUTSIDE_POLICY first), so the
        # absence of the gate is the GATES of before the cut.
        with tempfile.TemporaryDirectory() as root:
            fixture = OriginFixture(root, unit='nodejs24')
            with fixture.replay(), mock.patch.object(selector, 'GATES', GATES_WITHOUT_NODE24), \
                    self.assertRaises(elig.Hold) as caught:
                fixture.build()
            self.assertEqual(caught.exception.code, 'ORIGIN_DESTINATION_GATE_MISSING')

    def test_since_the_gate_cut_the_destination_of_nodejs24_has_the_node_gate(self):
        # The same fixture as the held case above, with the real GATES: the package is prepared (and stays HOLD),
        # declaring nodejs24 on the route with its official package.
        with tempfile.TemporaryDirectory() as root:
            fixture = OriginFixture(root, unit='nodejs24')
            with fixture.replay():
                package = fixture.build()
        self.assertEqual((package['class'], package['state'], package['unit']), ('origin_transition', 'HOLD', 'nodejs24'))
        declaration = next(item for item in package['files'] if item['path'] == package_mod.ORIGIN_DECLARATION)
        units = json.loads(base64.b64decode(declaration['content_b64']))['units']
        self.assertEqual(units['nodejs24'], {'origin': 'rota-alternativa', 'packages': ['image-base-nodejs-24']})

    def test_even_the_complete_package_causes_no_write_in_the_existing_opener(self):
        with tempfile.TemporaryDirectory() as root:
            fixture = OriginFixture(root)
            with fixture.replay():
                package = fixture.build()
        api = FakeApi(fixture.unit)
        result = opener.execute_open(package, fixture.policy, api, expected_package_sha256=package_mod.package_sha256(package),
                                     run_context={**CTX, 'trusted_sha': fixture.base})
        self.assertEqual((result['result'], result['reasons'][0]['code']), ('HOLD', 'PACKAGE_INVALID'))
        self.assertEqual(api.calls, [])

    def test_a_different_renderer_in_the_protected_commit_is_held(self):
        with tempfile.TemporaryDirectory() as root:
            fixture = OriginFixture(root)
            path = 'pipeline/scripts/route_ci_build.py'
            with (fixture.root / path).open('a') as handle:
                handle.write('\n# other renderer\n')
            fixture.git('add', '--', path)
            fixture.git('commit', '-qm', 'change renderer')
            fixture.base = fixture.git('rev-parse', 'HEAD').strip()
            fixture.pin['source_sha'] = fixture.base
            with fixture.replay() as replay, self.assertRaises(elig.Hold) as caught:
                fixture.build()
            self.assertEqual(caught.exception.code, 'ORIGIN_CODE_NOT_THE_BASE')
            replay.assert_not_called()


class D49OriginTests(unittest.TestCase):
    RUN, ATTEMPT, ARTIFACT = 401, 2, 402

    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.fixture = OriginFixture(root.name)

    def record(self, fixture):
        plan = copy.deepcopy(fixture.plan)
        plan.update(registro='self-healing-route-plan/v1', estado='HOLD', codigo='CHANGE_CLASS_NOT_SUPPORTED')
        plan['decisao'].update(unidade=fixture.unit, origem_atual='wolfi', origem_destino='rota-alternativa')
        pin = fixture.pin
        return {'deteccao': {'estado': 'PARCIAL', 'run': pin['run'], 'tentativa': pin['tentativa'],
                             'source_sha': pin['source_sha'], 'artifact_id': pin['id'], 'zip_digest': pin['digest']},
                'plano_rota': {'estado': 'HOLD', 'codigo': 'PLANOS_EM_HOLD', 'planos': [plan]}}

    def github(self, document, fixture, *, row_changes=None, archive=None):
        row = run_of(self.RUN, attempt=self.ATTEMPT, workflow='resumo-diario.yml',
                     created='2026-12-07T07:20:00Z', updated='2026-12-07T07:25:00Z')
        row.update(head_sha=fixture.base)
        row.update(row_changes or {})
        raw = zipped(document, name='record.json')
        item = artifact_metadata(row, {'id': self.ARTIFACT, 'expired': False,
                                       'name': f'resumo-diario-record-r{self.RUN}-a{self.ATTEMPT}'}, raw)
        api = AttemptsGitHub({self.ATTEMPT: (row, item, raw if archive is None else archive),
                              3: (dict(row, run_attempt=3), None, None)}, current=3)
        return api, item['digest']

    def prepare(self, document, *, fixture=None, row_changes=None, archive=None, **override):
        fixture = fixture or self.fixture
        api, digest = self.github(document, fixture, row_changes=row_changes, archive=archive)
        pin = {'run_id': self.RUN, 'attempt': self.ATTEMPT, 'artifact_id': self.ARTIFACT, 'zip_digest': digest}
        pin.update(override)
        return package_mod.build_origin_transition_from_summary(
            fixture.root, fixture.base, fixture.unit, api, ORIGIN_NOW, **pin)

    def test_the_origin_mode_reuses_the_attempt_and_package_and_stays_in_hold(self):
        fixture = self.fixture
        api, digest = self.github(self.record(fixture), fixture)
        (fixture.root / 'pipeline/mechanical-update/D19.json').write_bytes(b'{}')
        out = io.StringIO()
        with fixture.replay(), mock.patch.object(summary, '_github', return_value=api), redirect_stdout(out):
            expected = fixture.build()
            code = package_mod.main(['origin-from-summary', '--trusted-dir', str(fixture.root), '--base-sha', fixture.base,
                                     '--unit', fixture.unit, '--summary-run', str(self.RUN),
                                     '--summary-attempt', str(self.ATTEMPT), '--summary-artifact-id', str(self.ARTIFACT),
                                     '--summary-zip-digest', digest])
        prepared = json.loads(out.getvalue())
        self.assertEqual((code, prepared['result'], prepared['code']), (2, 'HOLD', 'CHANGE_CLASS_NOT_SUPPORTED'))
        self.assertEqual(prepared['summary'], {'run': self.RUN, 'tentativa': self.ATTEMPT, 'artifact_id': self.ARTIFACT,
                                                'source_sha': fixture.base, 'zip_digest': digest})
        self.assertEqual(prepared['package'], expected)
        self.assertEqual(prepared['package_sha256'], package_mod.package_sha256(expected))
        self.assertEqual(api.calls, [('GET', f'/actions/runs/{self.RUN}'),
                                     ('GET', f'/actions/runs/{self.RUN}/attempts/{self.ATTEMPT}'),
                                     ('GET', f'/actions/runs/{self.RUN}/artifacts'),
                                     ('GET', f'/actions/artifacts/{self.ARTIFACT}/zip')])
        writer = FakeApi(fixture.unit)
        result = opener.execute_open(prepared['package'], fixture.policy, writer,
                                     expected_package_sha256=prepared['package_sha256'],
                                     run_context={**CTX, 'trusted_sha': fixture.base})
        self.assertEqual(result['result'], 'HOLD')
        self.assertEqual(writer.calls, [])

    def test_invalid_summary_identity_or_bytes_cannot_reach_the_replay(self):
        cases = [
            ({'attempt': True}, 'D49_SUMMARY_PIN_INVALID'),
            ({'artifact_id': self.ARTIFACT + 1}, 'D49_SUMMARY_PIN_MISMATCH'),
            ({'zip_digest': 'sha256:' + '0' * 64}, 'D49_SUMMARY_PIN_MISMATCH'),
            ({'attempt': 3}, 'D49_SUMMARY_UNREADABLE'),
            ({'row_changes': {'head_sha': 'b' * 40}}, 'D49_RUN_NOT_THE_BASE'),
            ({'row_changes': {'event': 'pull_request'}}, 'D49_SUMMARY_UNREADABLE'),
            ({'row_changes': {'path': '.github/workflows/ci.yml'}}, 'D49_SUMMARY_UNREADABLE'),
            ({'row_changes': {'conclusion': 'failure'}}, 'D49_RUN_NOT_SUCCESSFUL'),
            ({'archive': b'ZIP adulterado'}, 'D49_SUMMARY_UNREADABLE'),
        ]
        with self.fixture.replay() as replay:
            for kwargs, code in cases:
                with self.subTest(kwargs=kwargs), self.assertRaises(elig.Hold) as raised:
                    self.prepare(self.record(self.fixture), **kwargs)
                self.assertEqual(raised.exception.code, code)
            with self.assertRaises(elig.Hold) as raised:
                self.prepare('{"plano_rota": {}, "plano_rota": {}}')
            self.assertEqual(raised.exception.code, 'D49_SUMMARY_UNREADABLE')
            replay.assert_not_called()

    def test_ambiguous_absent_or_unvalidated_switches_cannot_reach_the_replay(self):
        record = self.record(self.fixture)
        daily = record['plano_rota']
        plan = daily['planos'][0]
        wrong_revision = dict(plan['proveniencia'], revisao='0' * 40)
        cases = [
            ({}, 'D49_PLAN_UNAVAILABLE'),
            (dict(record, plano_rota=dict(daily, planos=[])), 'D49_PLAN_NOT_UNIQUE'),
            (dict(record, plano_rota=dict(daily, planos=[plan, plan])), 'D49_PLAN_NOT_UNIQUE'),
            (dict(record, plano_rota=dict(daily, codigo='DETECCAO_JA_PUBLICADA')), 'D49_SWITCH_NOT_PROVED'),
            (dict(record, plano_rota=dict(daily, planos=[dict(plan, evidencia='NO_EVIDENCE')])), 'D49_SWITCH_NOT_PROVED'),
            (dict(record, plano_rota=dict(daily, planos=[dict(plan, decisao={'decisao': 'AVISAR'})])), 'D49_SWITCH_NOT_PROVED'),
            (dict(record, plano_rota=dict(daily, planos=[dict(plan, estado='PRONTO')])), 'D49_SWITCH_NOT_PROVED'),
            (dict(record, plano_rota=dict(daily, planos=[dict(plan, proveniencia=wrong_revision)])), 'D49_SWITCH_NOT_PROVED'),
        ]
        with self.fixture.replay() as replay:
            for value, code in cases:
                with self.subTest(code=code), self.assertRaises(elig.Hold) as raised:
                    self.prepare(value)
                self.assertEqual(raised.exception.code, code)
            replay.assert_not_called()

    def test_detector_pin_must_match_the_capture_by_type_and_value(self):
        with self.fixture.replay() as replay:
            for changes in ({'id': float(self.fixture.pin['id'])}, {'tentativa': 3}, {'source_sha': 'b' * 40}):
                record = self.record(self.fixture)
                record['plano_rota']['planos'][0]['proveniencia']['detector'].update(changes)
                with self.subTest(changes=changes), self.assertRaises(elig.Hold) as raised:
                    self.prepare(record)
                self.assertEqual(raised.exception.code, 'D49_DETECTOR_PIN_MISMATCH')
            replay.assert_not_called()

    def test_replay_refuses_d36_and_proposal_divergence_in_an_authenticated_summary(self):
        cases = [
            ('proveniencia', 'attempt', True, 'D49_D36_PIN_MISMATCH'),
            ('proveniencia', 'attempt', 1.0, 'D49_D36_PIN_MISMATCH'),
            ('proveniencia', 'summary_sha256', '0' * 64, 'D49_D36_PIN_MISMATCH'),
            ('proveniencia', 'd36_artifacts', [], 'D49_D36_PIN_MISMATCH'),
            ('proveniencia', 'origens_sha256', '0' * 64, 'D49_SWITCH_MISMATCH'),
            ('proposta', 'origens_sha256', '0' * 64, 'D49_SWITCH_MISMATCH'),
            ('decisao', 'origem_destino', 'wolfi', 'D49_SWITCH_MISMATCH'),
        ]
        with self.fixture.replay():
            for section, key, value, code in cases:
                record = self.record(self.fixture)
                record['plano_rota']['planos'][0][section][key] = value
                with self.subTest(section=section, key=key, value=value), self.assertRaises(elig.Hold) as raised:
                    self.prepare(record)
                self.assertEqual(raised.exception.code, code)

    def test_d49_cannot_override_the_gate_for_the_destination(self):
        with tempfile.TemporaryDirectory() as root:
            fixture = OriginFixture(root, unit='nodejs24')
            with fixture.replay(), mock.patch.object(selector, 'GATES', GATES_WITHOUT_NODE24), \
                    self.assertRaises(elig.Hold) as raised:
                self.prepare(self.record(fixture), fixture=fixture)
        self.assertEqual(raised.exception.code, 'ORIGIN_DESTINATION_GATE_MISSING')


class PackageTests(unittest.TestCase):
    def build(self, c, root, base=TRUST):
        return package_mod.build_package(json.dumps(c).encode(), root, POLICY, base)

    def test_a_contract_and_its_produced_folder_make_the_closed_package(self):
        for unit, count in (('nodejs24', 4), ('nodejs22', 6)):
            with self.subTest(unit=unit), tempfile.TemporaryDirectory() as root:
                c = produced_tree(root, unit)
                package = self.build(c, root)
                self.assertEqual((package['unit'], package['version'], package['base_sha'], len(package['files'])), (unit, VERSION, TRUST, count))
                self.assertEqual([f['path'] for f in package['files']], sorted(f['path'] for f in package['files']))
                self.assertEqual(set(package), opener.PACKAGE_KEYS)

    def test_the_package_is_accepted_by_the_opener_and_opens_the_pr(self):
        for unit in ('nodejs24', 'nodejs22'):
            with self.subTest(unit=unit), tempfile.TemporaryDirectory() as root:
                version = f'{unit[-2:]}.1.4'  # the opener takes only a version of the line of the unit
                c = produced_tree(root, unit, version)
                package = self.build(c, root)
                api = FakeApi(unit)
                out = opener.execute_open(package, POLICY, api, expected_package_sha256=package_mod.package_sha256(package),
                                          run_context={**CTX, 'trusted_sha': TRUST})
                self.assertEqual((out['result'], out['branch']), ('OPENED', f'mechanical/{unit}-{version}'), out)

    def test_the_package_hash_is_the_one_the_opener_computes(self):
        with tempfile.TemporaryDirectory() as root:
            package = self.build(produced_tree(root), root)
            self.assertEqual(package_mod.package_sha256(package), hashlib.sha256(
                json.dumps(package, sort_keys=True, separators=(',', ':')).encode()).hexdigest())

    def test_the_contract_is_judged_for_the_observed_base(self):
        with tempfile.TemporaryDirectory() as root:
            c = produced_tree(root)
            with self.assertRaises(elig.Hold) as caught:
                self.build(c, root, base='c' * 40)
            self.assertEqual(caught.exception.code, 'TRUST_COMMIT_MISMATCH')
            c['eligibility']['status'] = 'HOLD'
            with self.assertRaises(elig.Hold):
                self.build(c, root)

    def test_the_pins_of_the_producer_must_be_the_pins_of_the_contract(self):
        with tempfile.TemporaryDirectory() as root:
            c = produced_tree(root, pins='pins of something else\n')
            with self.assertRaises(elig.Hold) as caught:
                self.build(c, root)
            self.assertEqual(caught.exception.code, 'PINS_NOT_THE_CONTRACT')

    def test_the_manifest_must_be_the_one_the_lock_pins_and_the_signature_is_not_judged_here(self):
        with tempfile.TemporaryDirectory() as root:
            c = produced_tree(root)
            (Path(root) / f'v{VERSION}' / 'SHASUMS256.txt').write_bytes(b'another manifest')
            with self.assertRaises(elig.Hold) as caught:
                self.build(c, root)
            self.assertEqual(caught.exception.code, 'PACKAGE_FILE_NOT_THE_CONTRACT')
        with tempfile.TemporaryDirectory() as root:
            c = produced_tree(root)
            (Path(root) / f'v{VERSION}' / 'SHASUMS256.txt.sig').write_bytes(b'a different signature')
            self.assertEqual(self.build(c, root)['version'], VERSION)  # no hash of the contract pins it: the producer verified it

    def test_the_produced_folder_has_exactly_the_three_files(self):
        for label, extra in (('an extra file', ('EXTRA',)), ('a second file', ('PINS.bak', 'notes'))):
            with self.subTest(case=label), tempfile.TemporaryDirectory() as root:
                c = produced_tree(root, extra=extra)
                with self.assertRaises(elig.Hold) as caught:
                    self.build(c, root)
                self.assertEqual(caught.exception.code, 'PRODUCED_FOLDER_NOT_THE_RELEASE')
        for victim in package_mod.RELEASE_NAMES:
            with self.subTest(missing=victim), tempfile.TemporaryDirectory() as root:
                c = produced_tree(root)
                (Path(root) / f'v{VERSION}' / victim).unlink()
                with self.assertRaises(elig.Hold) as caught:
                    self.build(c, root)
                self.assertEqual(caught.exception.code, 'PRODUCED_FOLDER_NOT_THE_RELEASE')
        with tempfile.TemporaryDirectory() as root:
            c = contract()
            with self.assertRaises(elig.Hold):
                self.build(c, root)  # no folder at all

    def test_a_link_in_the_produced_folder_is_never_followed(self):
        with tempfile.TemporaryDirectory() as root:
            c = produced_tree(root)
            target = Path(root) / 'elsewhere'
            target.write_bytes(MANIFEST)
            sig = Path(root) / f'v{VERSION}' / 'SHASUMS256.txt.sig'
            sig.unlink()
            sig.symlink_to(target)
            with self.assertRaises(elig.Hold) as caught:
                self.build(c, root)
            self.assertEqual(caught.exception.code, 'PRODUCED_FILE_UNREADABLE')
        with tempfile.TemporaryDirectory() as root:
            c = produced_tree(root)
            real = Path(root) / f'v{VERSION}'
            moved = Path(root) / 'real'
            real.rename(moved)
            real.symlink_to(moved)
            with self.assertRaises(elig.Hold) as caught:
                self.build(c, root)
            self.assertEqual(caught.exception.code, 'PRODUCED_FOLDER_NOT_THE_RELEASE')

    def test_an_artifact_the_contract_does_not_pin_to_its_hash_is_refused_by_the_consumer(self):
        with tempfile.TemporaryDirectory() as root:
            c = produced_tree(root)
            c['artifacts'][0]['content'] = 'changed'
            with self.assertRaises(elig.Hold) as caught:
                self.build(c, root)
            self.assertEqual(caught.exception.code, 'ARTIFACT_HASH_MISMATCH')

    def test_a_file_too_large_or_empty_is_refused(self):
        with tempfile.TemporaryDirectory() as root:
            c = produced_tree(root)
            (Path(root) / f'v{VERSION}' / 'SHASUMS256.txt.sig').write_bytes(b'')
            with self.assertRaises(elig.Hold) as caught:
                self.build(c, root)
            self.assertEqual(caught.exception.code, 'PACKAGE_TOO_LARGE')
        with tempfile.TemporaryDirectory() as root:
            c = produced_tree(root)
            (Path(root) / f'v{VERSION}' / 'SHASUMS256.txt.sig').write_bytes(b'x' * (opener.MAX_BYTES + 1))
            with self.assertRaises(elig.Hold) as caught:
                self.build(c, root)
            self.assertEqual(caught.exception.code, 'PACKAGE_TOO_LARGE')


class MainTests(unittest.TestCase):
    def run_main(self, root, c, base=TRUST):
        (Path(root) / 'contract.json').write_text(json.dumps(c))
        (Path(root) / 'policy.json').write_bytes(POLICY)
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = package_mod.main(['--contract', str(Path(root) / 'contract.json'), '--produced', str(Path(root) / 'produced'),
                                     '--policy', str(Path(root) / 'policy.json'), '--base-sha', base, '--out-dir', str(Path(root) / 'out')])
        return code, json.loads(buffer.getvalue())

    def test_the_outputs_are_the_package_and_the_hash_the_open_job_checks(self):
        with tempfile.TemporaryDirectory() as root:
            c = produced_tree(Path(root) / 'produced')
            code, printed = self.run_main(root, c)
            self.assertEqual((code, printed['result']), (0, 'PACKAGE'), printed)
            package = json.loads((Path(root) / 'out/package.json').read_text())
            self.assertEqual((Path(root) / 'out/package.sha256').read_text().strip(), package_mod.package_sha256(package))
            self.assertEqual(printed['package_sha256'], package_mod.package_sha256(package))

    def test_a_hold_writes_nothing_and_exits_nonzero(self):
        with tempfile.TemporaryDirectory() as root:
            c = produced_tree(Path(root) / 'produced', pins='other\n')
            code, printed = self.run_main(root, c)
            self.assertEqual((code, printed['result'], printed['reasons'][0]['code']), (2, 'HOLD', 'PINS_NOT_THE_CONTRACT'))
            self.assertFalse((Path(root) / 'out').exists())
        with tempfile.TemporaryDirectory() as root:
            (Path(root) / 'contract.json').write_text('{"a": 1, "a": 2}')
            (Path(root) / 'policy.json').write_bytes(POLICY)
            buffer = io.StringIO()
            with redirect_stdout(buffer):
                code = package_mod.main(['--contract', str(Path(root) / 'contract.json'), '--produced', str(root), '--policy', str(Path(root) / 'policy.json'),
                                         '--base-sha', TRUST, '--out-dir', str(Path(root) / 'out')])
            self.assertEqual(code, 2)


if __name__ == '__main__':
    unittest.main()
