"""The link of the self-healing (#214, #216): ``pipeline/scripts/self_healing_route_inputs.py``.

The module turns the finding of one unit (the report of the detector, #215) and the evidence of the D36 job (the artifacts of one
run, #406/#415) into the two inputs of ``route_decision.decide``, and delivers evidence only with a provenance that can be checked.
These tests run the real detector, the real D36 reader (``route_readiness``, over artifacts made by the real ``Leg`` with its
stages replaced, as ``test_route_ci_build.py`` does) and the real ``decide`` on both sides of the link. Nothing here reimplements a
selector or the verifier. No network, no clock, no AWS, nothing outside a temporary folder.
SELF_HEALING_ROUTE_INPUTS_SOURCE swaps the file under test (used by the script of mutants).
"""
import contextlib
import copy
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SOURCE = Path(os.environ.get('SELF_HEALING_ROUTE_INPUTS_SOURCE', ROOT / 'pipeline/scripts/self_healing_route_inputs.py'))
sys.path.insert(0, str(ROOT))


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


fx = _load('route_ci_build_fixtures_for_the_link', ROOT / 'build_tests' / 'test_route_ci_build.py')
rcb = fx.rcb
link = _load('self_healing_route_inputs_under_test', SOURCE)
rd = link._rd()
from tools.wolfi_monitor import dado_seletor as ds  # noqa: E402
from tools.wolfi_monitor import detecta_diaria as dd  # noqa: E402
from tools.wolfi_monitor import sbom_dono  # noqa: E402
from tools.wolfi_monitor import severidade as sv  # noqa: E402

FEED = json.loads((ROOT / 'tools/wolfi_monitor/tests/fixtures/feed-vigente-amostra.json').read_text(encoding='utf-8'))
AGORA = ds.instante('2026-11-19T16:00:00Z')      # the instant of the detector report (the vendor documents are < 24 h old)
NOW = AGORA + timedelta(hours=1)                 # the instant of the caller
UNIT = 'go1-26'
SUB_OK = {'estado': 'AVALIADO', 'apks_com_origem_diferente': 0, 'derivados': 0, 'problemas': [], 'mapa': []}
MAX_AGE = timedelta(hours=24)
RUN = dict(fx.RUN, completed_at=AGORA - timedelta(hours=2))
REVISION = fx.ENV['GITHUB_SHA']
DAY = 86400


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


# --- the real detector over one finding of go1-26 (the helpers of the chain, as they are) -------------
class Classe:
    def __init__(self, classe):
        self.classe = classe

    def classificar(self, membro, arquitetura, itens, sistema=None):
        return tuple((self.classe, None) for _ in itens)


def oficial(valor):
    return {'estado': sv.LIDA, 'valor': valor, 'nivel': 'CNA', 'provedor': 'teste', 'metrica': 'cvssV3_1',
            'pontuacao': {'CRITICAL': 9.8, 'HIGH': 7.5, 'MEDIUM': 5.0, 'LOW': 2.0}[valor], 'vetor': None, 'motivo': None,
            'fonte': {'url': 'https://cveawg.mitre.org/api/cve/x', 'sha256': '0' * 64, 'obtido_em': '2026-11-19T15:00:00Z'},
            'outras': []}


def apk(spdx, nome, versao, origem):
    return {'SPDXID': spdx, 'name': nome, 'versionInfo': versao, 'externalRefs': [
        {'referenceType': 'purl', 'referenceLocator': f'pkg:apk/wolfi/{nome}@{versao}?arch=x86_64&origin={origem}'}]}


def trivy(*vulns):
    return {'SchemaVersion': 2, 'Trivy': {'Version': '0.76.2'}, 'ArtifactType': 'spdx', 'ArtifactName': 'x',
            'CreatedAt': '2026-11-19T12:00:00Z', 'Metadata': {'OS': {'Family': 'wolfi', 'Name': '20230201'}},
            'Results': [{'Target': 'x', 'Class': 'os-pkgs', 'Type': 'wolfi', 'Vulnerabilities': list(vulns)}]}


def detect(severity, *, released='2026-11-10', wolfi='ANUNCIADA_NAO_INSTALAVEL', fixed='1.26.11-r0', recipe='present',
           first_seen=None, removal_commit=None, supported=None):
    """``avaliar_unidade`` of the real detector for one runtime finding of go1-26."""
    docs = copy.deepcopy(FEED['fornecedores'])
    if released is not None:
        docs['go']['historico']['documento'] += f' go1.26.11 (released {released}) includes security fixes to net/http.'
    installed = '1.26.10-r0'
    vulnerability = {'VulnerabilityID': 'CVE-1', 'PkgName': 'go-1.26', 'InstalledVersion': installed, 'FixedVersion': fixed,
                     'Status': 'fixed' if fixed else 'affected', 'Severity': 'HIGH',
                     'PkgIdentifier': {'PURL': f'pkg:apk/wolfi/go-1.26@{installed}'}}
    report = trivy(vulnerability)
    platform = dd.Plataforma({'membro': UNIT, 'digest': 'sha256:' + '0' * 64, 'tag': 't'}, 'x86_64',
                             sbom_dono.IndiceSbom({'spdxVersion': 'SPDX-2.3', 'name': 's', 'relationships': [],
                                                   'packages': [apk('G', 'go-1.26', installed, 'go-1.26')]}),
                             tuple(dd.achados(report, '0.76.2')), dd.sistema(report), SUB_OK)
    row = {'architecture': 'x86_64', 'name': 'go-1.26', 'origin': 'go-1.26', 'recipe_state': recipe, 'version': installed}
    if first_seen:
        row['first_seen'] = first_seen
    monitor = {'generated_at': '2026-11-19T10:39:10Z', 'mapping': {'rows': [row]}}
    line = dd.linha_do_fornecedor('go', '1.26', docs['go'], AGORA)
    if supported is not None:
        line = dict(line, suportada=supported)
    return dd.avaliar_unidade(UNIT, 'r1-a1', (platform,), Classe(wolfi), FEED['secdb'], line, monitor,
                              {'go-1.26': removal_commit} if removal_commit else None, AGORA, {'CVE-1': oficial(severity)})


def report_of(*units, agora=AGORA):
    return {'esquema': 1, 'formato_dados': dd.FORMATO_DADOS, 'ferramenta': 'tools/wolfi_monitor/detecta_diaria',
            'agora': ds._iso(agora), 'fontes': {}, 'unidades': list(units), 'resumo': {}}


def raw_of(document):
    return json.dumps(document).encode('utf-8')


# --- the real evidence of the D36 --------------------------------------------------------------------
class Link(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        self.root = fx.make_tree(Path(self._dir.name) / 'tree')
        self.evidence = Path(self._dir.name) / 'evidence'

    def declare(self, name, text):
        fx.write(self.root, {f'pipeline/release/{UNIT}/{name}': text})

    def build(self, unit=UNIT, **stages):
        """The artifacts of one run of the D36 job: the real ``Leg`` with the stages after ``route`` replaced."""
        legs = [dict(leg, unit=unit, family=rcb.discover(self.root)[unit]['family']) for leg in fx.LEGS]
        with contextlib.ExitStack() as stack:
            for name in rcb.STAGES[1:]:
                stack.enter_context(mock.patch.object(rcb.Leg, f'stage_{name}', autospec=True,
                                                      side_effect=stages.get(name, lambda leg: 'ok')))
            for arch in rcb.ARCHES:
                rcb.Leg(self.root, unit, arch, Path('/bin/false'), Path(self._dir.name) / 'w',
                        self.evidence / f'factory-v2-route-ci-leg-{unit}-{arch}-r7-a2', 'm', 'a', env=dict(fx.ENV)).execute()
        summary, _ = rcb.summarize(legs, None, {'route-build': {'result': 'success'}}, self.evidence, fx.ENV)
        folder = self.evidence / 'factory-v2-route-ci-summary-r7-a2'
        folder.mkdir(parents=True, exist_ok=True)
        (folder / 'summary.json').write_text(json.dumps(summary))

    def summary_sha(self):
        return sha((self.evidence / 'factory-v2-route-ci-summary-r7-a2' / 'summary.json').read_bytes())

    def inputs(self, unit_report, *, raw=None, detection_sha=None, run=RUN, now=NOW, max_age=MAX_AGE, summary_sha=None,
               revision=REVISION, **extra):
        raw = raw_of(report_of(unit_report)) if raw is None else raw
        return link.route_inputs(UNIT, detection=raw, detection_sha256=detection_sha or sha(raw), evidence=self.evidence,
                                 root=self.root, run=run, summary_sha256=summary_sha or (
                                     self.summary_sha() if (self.evidence / 'factory-v2-route-ci-summary-r7-a2').exists() else '0' * 64),
                                 revisao=revision, max_age=max_age, now=now, **extra)

    def decide(self, found, origin=rd.WOLFI):
        self.assertEqual(found['estado'], link.PRONTO, found)
        return rd.decide(UNIT, origin, found['entradas']['achado'], found['entradas']['rota'])

    def validated(self, unit_report, **extra):
        self.build()
        found = self.inputs(unit_report, **extra)
        self.assertEqual((found['evidencia'], found['entradas']['rota']['evidencia_validacao'], found['razoes']), ('VALIDATED', True, []))
        return found

    def assertWarns_(self, answer, reason, missing=None):
        self.assertEqual((answer['decisao'], answer['motivo'], answer['origem_destino']), (rd.AVISAR, reason, None), answer)
        self.assertTrue(answer['registrar'])
        for part in missing or ():
            self.assertIn(part, answer['detalhe'])

    def assertSwitch(self, answer, reason, rule):
        self.assertEqual((answer['decisao'], answer['motivo'], answer['regra'], answer['origem_destino'], answer['registrar']),
                         (rd.TROCAR, reason, rule, rd.ROTA, True), answer)

    def assertNoEvidence(self, found, reason_part):
        self.assertEqual(found['estado'], link.PRONTO, found)
        self.assertEqual(found['entradas']['rota']['evidencia_validacao'], False)
        self.assertNotEqual(found['evidencia'], 'VALIDATED')
        self.assertTrue(any(reason_part in reason for reason in found['razoes']), found['razoes'])


class ScenariosTests(Link):
    """The 14 scenarios of the chain, now through the link (the glue fixtures of the chain are gone)."""

    def test_01_high_with_a_vendor_fix_and_none_in_wolfi_switches_to_a_validated_route(self):
        unit = detect('HIGH')
        self.assertEqual((unit['acao'], [g['regra'] for g in unit['gatilhos_seletor']]), (dd.ROTA_ALTERNATIVA, ['imediata']))
        found = self.validated(unit)
        self.assertEqual(found['entradas']['achado']['gatilho'], rd.CORRECAO_SO_NO_FORNECEDOR)
        answer = self.decide(found)
        self.assertSwitch(answer, 'CORRECAO_SO_NO_FORNECEDOR_HIGH', rd.IMEDIATA)
        self.assertEqual(self.decide(self.inputs(unit)), answer)       # the same input, the same answer
        self.assertEqual(found['proveniencia']['run_id'], 7)
        self.assertEqual(len(found['proveniencia']['inputs_sha256']), 64)

    def test_01b_the_answer_after_the_switch_keeps_the_unit_on_the_route(self):
        found = self.validated(detect('HIGH'))
        again = self.decide(found, origin=rd.ROTA)
        self.assertEqual((again['decisao'], again['motivo']), (rd.MANTER, 'JA_NA_ROTA'))

    def test_02_critical_with_a_route_that_is_not_validated_warns_and_never_switches(self):
        unit = detect('CRITICAL')
        none = self.inputs(unit)                                       # no artifacts at all
        self.assertNoEvidence(none, 'summary.json')
        self.assertWarns_(self.decide(none), 'ROTA_NAO_VALIDADA', ['EVIDENCIA_DA_D36'])

        def parity(leg):
            if leg.arch == 'aarch64':
                raise rcb.Failure(rcb.CONTRACT, 'the route differs')
            return 'ok'
        self.build(parity=parity)
        failed = self.inputs(unit)
        self.assertEqual((failed['evidencia'], failed['entradas']['rota']['evidencia_validacao']), ('FAILED', False))
        self.assertWarns_(self.decide(failed), 'ROTA_NAO_VALIDADA', ['EVIDENCIA_DA_D36'])

    def test_03_medium_before_72_hours_waits(self):
        unit = detect('MEDIUM', released='2026-11-19')
        answer = self.decide(self.validated(unit))
        self.assertEqual((answer['decisao'], answer['motivo'], answer['regra']), (rd.MANTER, 'AGUARDANDO_72H', rd.JANELA))

    def test_03b_a_window_that_is_started_but_not_decided_keeps_the_unit(self):
        unit = detect('LOW', released='2026-11-16')
        self.assertEqual(unit['gatilhos_seletor'][0]['prazo_72h'], 'INDETERMINADO')
        answer = self.decide(self.validated(unit))
        self.assertEqual((answer['decisao'], answer['motivo']), (rd.MANTER, 'JANELA_INDETERMINADA'))

    def test_04_medium_and_low_after_72_hours_with_a_proven_start_switch(self):
        self.build()
        for severity in ('MEDIUM', 'LOW'):
            with self.subTest(severity):
                unit = detect(severity, released='2026-11-10')
                self.assertEqual((unit['gatilhos_seletor'][0]['janela'], unit['gatilhos_seletor'][0]['prazo_72h']),
                                 ('INICIADA', 'VENCIDO'))
                self.assertSwitch(self.decide(self.inputs(unit)), f'CORRECAO_SO_NO_FORNECEDOR_{severity}_72H', rd.JANELA)
        self.assertWarns_(self.decide(self.inputs(detect('MEDIUM'), run=dict(RUN, id=9))), 'ROTA_NAO_VALIDADA')

    def test_04b_the_deadline_is_met_at_exactly_72_hours(self):
        self.build()
        for start, expected in (('2026-11-16T16:00:00Z', rd.TROCAR), ('2026-11-16T16:00:01Z', rd.MANTER)):
            with self.subTest(start):
                trigger = ds.contagem(ds.CORRECAO_SO_NO_FORNECEDOR, ds.inicio_do_fornecedor(start, 'v'), AGORA, '72h')
                unit = dict(detect('MEDIUM'), gatilhos_seletor=[dict(detect('MEDIUM')['gatilhos_seletor'][0], **trigger)])
                self.assertEqual(self.decide(self.inputs(unit))['decisao'], expected)

    def test_05_medium_with_only_an_upper_bound_of_the_start_never_switches(self):
        self.build()
        base = detect('MEDIUM')
        late = ds.contagem(ds.CORRECAO_SO_NO_FORNECEDOR, ds.Inicio(None, AGORA - timedelta(hours=100), 'primeira observação'), AGORA, '72h')
        self.assertEqual((late['janela'], late['prazo_72h']), ('LIMITE_SUPERIOR', 'VENCIDO'))
        unit = dict(base, gatilhos_seletor=[dict(base['gatilhos_seletor'][0], **late)])
        self.assertWarns_(self.decide(self.inputs(unit)), 'PRAZO_VENCIDO_SEM_INICIO_COMPROVADO')
        recent = ds.contagem(ds.CORRECAO_SO_NO_FORNECEDOR, ds.Inicio(None, AGORA - timedelta(hours=10), 'primeira observação'), AGORA, '72h')
        unit = dict(base, gatilhos_seletor=[dict(base['gatilhos_seletor'][0], **recent)])
        kept = self.decide(self.inputs(unit))
        self.assertEqual((kept['decisao'], kept['motivo']), (rd.MANTER, 'JANELA_SEM_INICIO_COMPROVADO'))

    def test_05b_a_window_whose_start_the_vendor_does_not_date_is_not_started(self):
        answer = self.decide(self.validated(detect('MEDIUM', released=None)))
        self.assertEqual((answer['decisao'], answer['motivo']), (rd.MANTER, 'JANELA_NAO_INICIADA'))
        self.assertSwitch(self.decide(self.inputs(detect('HIGH', released=None))), 'CORRECAO_SO_NO_FORNECEDOR_HIGH', rd.IMEDIATA)

    def test_06_a_fix_already_in_wolfi_keeps_the_unit(self):
        unit = detect('HIGH', wolfi='ANUNCIADA_INSTALAVEL')
        self.assertEqual((unit['acao'], unit['gatilhos_seletor']), (dd.RELEASE_NOVA, []))
        answer = self.decide(self.validated(unit))
        self.assertEqual((answer['decisao'], answer['motivo'], answer['registrar']), (rd.MANTER, 'WOLFI_CORRIGIU', False))

    def test_07_a_recipe_removed_from_wolfi_switches_at_once_and_only_with_the_evidence(self):
        unit = detect('HIGH', recipe='not_found', fixed='', wolfi='SEM_CORRECAO', removal_commit='2026-11-18T10:00:00Z')
        self.assertEqual([g['tipo'] for g in unit['gatilhos_seletor']], ['RECEITA_REMOVIDA'])
        found = self.validated(unit)
        self.assertEqual(set(found['entradas']['achado']), {'gatilho', 'contagem'})
        self.assertSwitch(self.decide(found), 'RECEITA_REMOVIDA', rd.IMEDIATA)
        self.assertWarns_(self.decide(self.inputs(unit, run=dict(RUN, id=9))), 'ROTA_NAO_VALIDADA')
        # shortcut of the integrated code (D21): a first sighting alone also moves a removal at once
        bounded = detect('HIGH', recipe='not_found', fixed='', wolfi='SEM_CORRECAO', first_seen='2026-11-19T10:39:10Z')
        self.assertEqual(self.decide(self.inputs(bounded))['motivo'], 'RECEITA_REMOVIDA')

    def test_08_a_declared_api_diff_blocks_the_switch_even_with_the_evidence(self):
        self.declare('API_DIFF', '# differences\na.x absent present\n')
        self.build(api=lambda leg: setattr(leg, 'known', {'a.x': ['absent', 'present']}) or 'ok')
        found = self.inputs(detect('CRITICAL'))
        self.assertEqual((found['evidencia'], found['entradas']['rota']['evidencia_validacao']), ('DELIVERED_NOT_VALIDATED', False))
        self.assertWarns_(self.decide(found), 'ROTA_NAO_VALIDADA', ['API_DIFF', 'EVIDENCIA_DA_D36'])

    def test_09_an_image_env_proved_by_the_d36_is_a_validated_configuration(self):
        self.declare('IMAGE_ENV', '# the variables the switch needs\nGOTOOLCHAIN local\n')
        found = self.validated(detect('HIGH'))
        self.assertEqual(found['entradas']['rota']['pendencias'], ('IMAGE_ENV',))
        self.assertSwitch(self.decide(found), 'CORRECAO_SO_NO_FORNECEDOR_HIGH', rd.IMEDIATA)
        self.assertWarns_(self.decide(self.inputs(detect('HIGH'), run=dict(RUN, id=9))), 'ROTA_NAO_VALIDADA', ['IMAGE_ENV', 'EVIDENCIA_DA_D36'])

    def test_10_the_evidence_of_one_architecture_missing_is_no_evidence(self):
        self.build()
        leg = self.evidence / f'factory-v2-route-ci-leg-{UNIT}-aarch64-r7-a2'
        for path in leg.iterdir():
            path.unlink()
        leg.rmdir()
        found = self.inputs(detect('HIGH'))
        self.assertEqual((found['evidencia'], found['entradas']['rota']['evidencia_validacao']), ('NO_EVIDENCE', False))
        self.assertWarns_(self.decide(found), 'ROTA_NAO_VALIDADA', ['EVIDENCIA_DA_D36'])

    def test_11_evidence_older_than_max_age_is_no_evidence(self):
        self.build()
        unit = detect('HIGH')
        end = RUN['completed_at']
        edge = self.inputs(unit, now=end + MAX_AGE)                  # exactly the age admitted
        self.assertEqual(self.decide(edge)['decisao'], rd.TROCAR)
        over = self.inputs(unit, now=end + MAX_AGE + timedelta(seconds=1))
        self.assertNoEvidence(over, 'age')
        self.assertWarns_(self.decide(over), 'ROTA_NAO_VALIDADA', ['EVIDENCIA_DA_D36'])
        old = self.inputs(unit, run=dict(RUN, completed_at=NOW - MAX_AGE - timedelta(seconds=1)))
        self.assertNoEvidence(old, 'age')
        self.assertWarns_(self.decide(old), 'ROTA_NAO_VALIDADA', ['EVIDENCIA_DA_D36'])

    def test_12_inputs_modified_after_the_certification_leave_no_evidence(self):
        self.build()
        unit = detect('HIGH')
        self.assertEqual(self.inputs(unit)['evidencia'], 'VALIDATED')
        recipe = self.root / 'pipeline/melange/image-base-go-1-26.yaml'
        recipe.write_text(recipe.read_text() + '# changed after the run\n')
        changed = self.inputs(unit)
        self.assertNoEvidence(changed, 'inputs of the route changed')
        self.assertWarns_(self.decide(changed), 'ROTA_NAO_VALIDADA', ['EVIDENCIA_DA_D36'])
        recipe.write_text(recipe.read_text().replace('# changed after the run\n', ''))
        self.assertEqual(self.inputs(unit)['evidencia'], 'VALIDATED')
        self.declare('IMAGE_ENV', 'GOTOOLCHAIN local\n')
        self.assertEqual(self.inputs(unit)['entradas']['rota']['evidencia_validacao'], False)

    def test_13_the_evidence_of_another_unit_proves_nothing_for_this_one(self):
        self.build(unit='java21')
        found = self.inputs(detect('HIGH'), summary_sha=self.summary_sha())
        self.assertNoEvidence(found, '')
        self.assertWarns_(self.decide(found), 'ROTA_NAO_VALIDADA', ['EVIDENCIA_DA_D36'])
        for path in sorted(self.evidence.rglob('*java21*'), reverse=True):
            path.rename(path.with_name(path.name.replace('java21', UNIT)))
        forged = self.inputs(detect('HIGH'), summary_sha=self.summary_sha())
        self.assertEqual(forged['entradas']['rota']['evidencia_validacao'], False)

    def test_14_no_fix_in_either_origin_keeps_the_stable_and_warns_only_after_30_days(self):
        unit = detect('HIGH', fixed='', wolfi='SEM_CORRECAO')
        self.assertEqual((unit['acao'], unit['gatilhos_seletor']), (dd.REGISTRAR, []))
        self.build()
        for seconds, decision, reason in ((0, rd.MANTER, 'SEM_CORRECAO'), (30 * DAY, rd.MANTER, 'SEM_CORRECAO'),
                                          (30 * DAY + 1, rd.AVISAR, 'SEM_CORRECAO_ALEM_DE_30_DIAS')):
            with self.subTest(seconds=seconds):
                found = self.inputs(unit, sem_correcao_desde=AGORA - timedelta(seconds=seconds))
                self.assertEqual(found['entradas']['achado']['segundos_sem_correcao'], seconds)
                answer = self.decide(found)
                self.assertEqual((answer['decisao'], answer['motivo'], answer['registrar']), (decision, reason, True))


class EvidenceProvenanceTests(Link):
    """Evidence without a verifiable provenance is never evidence, and so never a switch."""

    def assertNeverSwitches(self, found):
        self.assertEqual(found['entradas']['rota']['evidencia_validacao'], False)
        self.assertEqual(self.decide(found)['decisao'], rd.AVISAR)

    def test_the_evidence_of_a_run_that_is_not_a_push_on_develop_authorizes_nothing(self):
        self.build()
        unit = detect('CRITICAL')
        self.assertEqual(self.decide(self.inputs(unit))['decisao'], rd.TROCAR)
        for change in (dict(event='pull_request'), dict(event='workflow_dispatch'), dict(head_branch='v2-216/feature'),
                       dict(path='.github/workflows/other.yml')):
            with self.subTest(change=change):
                found = self.inputs(unit, run=dict(RUN, **change))
                self.assertNoEvidence(found, 'push run of ci.yml on develop')
                self.assertNeverSwitches(found)

    def test_a_leg_that_states_no_direction_is_no_evidence_of_a_switch(self):
        """#217/7490539779, the reviewer's counter-proof through the link and decide: a leg whose in_use is neither true nor false
        (nor absent, as before the routes in use) is no evidence, so a HIGH finding warns and never switches. False and the
        absent field are the controls that still switch."""
        self.build()
        unit = detect('HIGH')
        report = self.evidence / f'factory-v2-route-ci-leg-{UNIT}-x86_64-r7-a2' / f'route-ci-{UNIT}-x86_64.json'
        original = json.loads(report.read_text())
        for value in (True, 'true', 1, 1.0, None):
            with self.subTest(value=value):
                report.write_text(json.dumps(dict(original, in_use=value)))
                found = self.inputs(unit)
                self.assertNoEvidence(found, 'x86_64: the leg compared the other way round' if value is True
                                      else f'x86_64: the leg states no direction (in_use {value!r}')
                self.assertNeverSwitches(found)
        for data in (dict(original, in_use=False), {key: value for key, value in original.items() if key != 'in_use'}):
            with self.subTest(control=data.get('in_use', 'absent')):
                report.write_text(json.dumps(data))
                self.assertSwitch(self.decide(self.inputs(unit)), 'CORRECAO_SO_NO_FORNECEDOR_HIGH', rd.IMEDIATA)

    def test_the_run_must_be_at_the_revision_of_the_tree(self):
        self.build()
        found = self.inputs(detect('CRITICAL'), revision='a' * 40)
        self.assertNoEvidence(found, 'revisão')
        self.assertNeverSwitches(found)

    def test_a_summary_whose_sha_256_is_not_the_authenticated_one_is_no_evidence(self):
        self.build()
        found = self.inputs(detect('CRITICAL'), summary_sha='1' * 64)
        self.assertNoEvidence(found, 'SHA-256 do summary.json')
        self.assertNeverSwitches(found)
        path = self.evidence / 'factory-v2-route-ci-summary-r7-a2' / 'summary.json'
        authenticated = self.summary_sha()
        path.write_text(path.read_text() + ' ')                       # altered after the authentication
        self.assertNoEvidence(self.inputs(detect('CRITICAL'), summary_sha=authenticated), 'SHA-256 do summary.json')

    def test_a_run_without_id_or_attempt_is_no_evidence(self):
        self.build()
        for bad in (dict(RUN, id=0), dict(RUN, attempt=None), dict(RUN, id='7'), None):
            with self.subTest(bad=bad):
                found = self.inputs(detect('CRITICAL'), run=bad, summary_sha='0' * 64)
                self.assertNoEvidence(found, 'id e tentativa')
                self.assertNeverSwitches(found)

    def test_an_attempt_that_is_not_the_one_of_the_artifacts_is_no_evidence(self):
        self.build()
        self.assertNeverSwitches(self.inputs(detect('CRITICAL'), run=dict(RUN, attempt=3), summary_sha='0' * 64))

    def test_an_answer_of_the_reader_that_is_not_for_this_unit_run_and_both_architectures_is_not_trusted(self):
        """The link does not rest on the reader alone: an answer that says VALIDATED but is not for this unit, this run or both
        architectures passing gives no evidence (a drift of the reader's contract must not become a switch)."""
        self.build()
        unit = detect('CRITICAL')
        genuine = self.inputs(unit)
        self.assertEqual(genuine['evidencia'], 'VALIDATED')
        answer = rcb.route_readiness(self.evidence, self.root, UNIT, RUN, max_age=MAX_AGE, now=NOW)
        legs = answer['evidence']['legs']
        forged = {'other unit': dict(answer, unit='java21'),
                  'other run': dict(answer, evidence=dict(answer['evidence'], run_id=8)),
                  'other attempt': dict(answer, evidence=dict(answer['evidence'], attempt=9)),
                  'one architecture': dict(answer, evidence=dict(answer['evidence'], legs={'x86_64': legs['x86_64']})),
                  'a leg that did not pass': dict(answer, evidence=dict(answer['evidence'], legs=dict(
                      legs, aarch64=dict(legs['aarch64'], result='FAIL')))),
                  'validated is not True': dict(answer, validated=1)}
        for name, fake in forged.items():
            with self.subTest(name), mock.patch.object(link._rcb(), 'route_readiness', return_value=fake):
                found = self.inputs(unit)
                self.assertNeverSwitches(found)
                self.assertNotEqual(found['evidencia'], 'VALIDATED')
        with mock.patch.object(link._rcb(), 'route_readiness', return_value=dict(answer)):
            self.assertEqual(self.decide(self.inputs(unit))['decisao'], rd.TROCAR)

    def test_a_symlinked_summary_is_no_evidence(self):
        self.build()
        path = self.evidence / 'factory-v2-route-ci-summary-r7-a2' / 'summary.json'
        real = path.with_name('real.json')
        path.rename(real)
        path.symlink_to(real)
        self.assertNoEvidence(self.inputs(detect('CRITICAL'), summary_sha=sha(real.read_bytes())), 'summary.json')

    def test_max_age_and_now_are_required_and_have_no_default(self):
        self.build()
        unit = detect('HIGH')
        for bad in (None, timedelta(0), timedelta(hours=-1), 24, '24h'):
            with self.subTest(max_age=bad), self.assertRaises(ValueError):
                self.inputs(unit, max_age=bad)
        for bad in (None, datetime(2026, 11, 19, 17, 0), '2026-11-19T17:00:00Z'):
            with self.subTest(now=bad), self.assertRaises(ValueError):
                self.inputs(unit, now=bad)
        with self.assertRaises(TypeError):
            link.route_inputs(UNIT, detection=b'', detection_sha256=sha(b''), evidence=self.evidence, root=self.root, run=RUN,
                              summary_sha256='0' * 64, revisao=REVISION, now=NOW)

    def test_the_authenticated_digests_and_the_revision_are_required_in_form(self):
        unit = detect('HIGH')
        for key, bad in (('detection_sha', 'abc'), ('summary_sha', 'G' * 64), ('revision', 'abc'), ('revision', 'A' * 40)):
            with self.subTest(key=key, bad=bad), self.assertRaises(ValueError):
                self.inputs(unit, **{key: bad})
        with self.assertRaises(ValueError):
            link.route_inputs('Go1.26', detection=b'', detection_sha256='0' * 64, evidence=self.evidence, root=self.root, run=RUN,
                              summary_sha256='0' * 64, revisao=REVISION, max_age=MAX_AGE, now=NOW)

    def test_a_naive_now_in_another_zone_is_read_as_that_instant(self):
        self.build()
        zone = timezone(timedelta(hours=-3))
        found = self.inputs(detect('HIGH'), now=NOW.astimezone(zone))
        self.assertEqual(found['entradas']['rota']['evidencia_validacao'], True)

    def test_reading_writes_nothing(self):
        self.build()
        before = sorted((str(p), p.stat().st_size) for base in (self.root, self.evidence) for p in base.rglob('*') if p.is_file())
        with mock.patch('socket.socket', side_effect=AssertionError('network')):
            self.inputs(detect('HIGH'))
        after = sorted((str(p), p.stat().st_size) for base in (self.root, self.evidence) for p in base.rglob('*') if p.is_file())
        self.assertEqual(before, after)


class FindingProvenanceTests(Link):
    """A finding without a verifiable provenance is a HOLD: ``decide`` is not called with a guess."""

    def assertHold(self, found, part):
        self.assertEqual((found['estado'], found['entradas'], found['evidencia']), (link.HOLD, None, 'NO_EVIDENCE'), found)
        self.assertTrue(any(part in reason for reason in found['razoes']), found['razoes'])

    def test_a_report_whose_sha_256_is_not_the_authenticated_one_is_held(self):
        self.build()
        raw = raw_of(report_of(detect('HIGH')))
        self.assertHold(self.inputs(None, raw=raw, detection_sha='2' * 64), 'SHA-256 do relatório')
        self.assertHold(self.inputs(None, raw=raw + b' ', detection_sha=sha(raw)), 'SHA-256 do relatório')

    def test_a_report_that_is_not_strict_json_or_not_the_detector_is_held(self):
        self.build()
        for raw, part in ((b'{"esquema": 1, "esquema": 1}', 'JSON estrito'), (b'\xff', 'JSON estrito'), (b'[]', 'detector'),
                          (raw_of(dict(report_of(detect('HIGH')), esquema=2)), 'detector'),
                          (raw_of(dict(report_of(detect('HIGH')), ferramenta='x')), 'detector'),
                          (raw_of(dict(report_of(detect('HIGH')), agora='ontem')), 'dentro de')):
            with self.subTest(raw=raw[:30]):
                self.assertHold(self.inputs(None, raw=raw), part)
        self.assertHold(self.inputs(None, raw='x', detection_sha='0' * 64), 'bytes')

    def test_a_report_of_another_unit_or_with_the_unit_twice_is_held(self):
        self.build()
        other = dict(detect('HIGH'), unidade='java21')
        self.assertHold(self.inputs(None, raw=raw_of(report_of(other))), 'exatamente uma vez')
        self.assertHold(self.inputs(None, raw=raw_of(report_of(detect('HIGH'), detect('MEDIUM')))), 'exatamente uma vez')

    def test_a_stale_or_future_report_is_held(self):
        self.build()
        unit = detect('HIGH')
        self.assertHold(self.inputs(None, raw=raw_of(report_of(unit, agora=NOW - MAX_AGE - timedelta(seconds=1)))), 'dentro de')
        self.assertHold(self.inputs(None, raw=raw_of(report_of(unit, agora=NOW + timedelta(seconds=1)))), 'dentro de')

    def test_a_count_that_is_not_of_the_instant_of_the_report_is_held(self):
        self.build()
        unit = detect('HIGH')
        shifted = dict(unit, gatilhos_seletor=[dict(unit['gatilhos_seletor'][0], agora='2026-11-19T15:00:00Z')])
        self.assertHold(self.inputs(shifted), 'instante do relatório')

    def test_a_unit_whose_action_the_link_does_not_map_is_held_and_never_no_finding(self):
        self.build()
        for action in (dd.INDETERMINADO, 'OUTRA'):
            with self.subTest(action=action):
                unit = dict(detect('HIGH', wolfi='ANUNCIADA_INSTALAVEL'), acao=action)
                self.assertHold(self.inputs(dict(unit, gatilhos_seletor=[])), 'ação da unidade')

    def test_a_trigger_the_link_does_not_know_or_without_its_data_is_held(self):
        self.build()
        unit = detect('HIGH')
        trigger = unit['gatilhos_seletor'][0]
        self.assertHold(self.inputs(dict(unit, gatilhos_seletor=[dict(trigger, tipo='OUTRO')])), 'gatilho')
        self.assertHold(self.inputs(dict(unit, gatilhos_seletor=[{k: v for k, v in trigger.items() if k != 'base'}])), 'contagem')
        self.assertHold(self.inputs(dict(unit, gatilhos_seletor=[dict(trigger, severidade_oficial='SEVERE')])), 'severidade')
        self.assertHold(self.inputs(dict(unit, gatilhos_seletor='x')), 'formato')

    def test_no_fix_anywhere_without_a_start_instant_is_held(self):
        self.build()
        unit = detect('HIGH', fixed='', wolfi='SEM_CORRECAO')
        self.assertHold(self.inputs(unit), 'sem_correcao_desde')
        self.assertHold(self.inputs(unit, sem_correcao_desde=NOW + timedelta(seconds=1)), 'sem_correcao_desde')
        self.assertHold(self.inputs(unit, sem_correcao_desde=datetime(2026, 11, 1)), 'sem_correcao_desde')
        self.assertHold(self.inputs(unit, sem_correcao_desde='2026-11-01T00:00:00Z'), 'sem_correcao_desde')

    def test_a_pending_item_that_is_not_the_lack_of_a_fix_is_held(self):
        self.build()
        unit = detect('HIGH', fixed='', wolfi='SEM_CORRECAO')
        item = dict(unit['achados'][0], wolfi='SO_EM_OUTRA_LINHA')
        self.assertHold(self.inputs(dict(unit, achados=[item]), sem_correcao_desde=NOW), 'REGISTRAR')

    def test_an_unknown_severity_of_a_finding_is_held(self):
        self.build()
        unit = detect('HIGH', wolfi='ANUNCIADA_INSTALAVEL')
        self.assertHold(self.inputs(dict(unit, achados=[dict(unit['achados'][0], severidade_politica='INDETERMINADA')])),
                        'severidade oficial')

    def test_a_unit_with_nothing_to_act_on_has_no_finding(self):
        self.build()
        unit = dict(detect('HIGH', wolfi='ANUNCIADA_INSTALAVEL'), acao='NENHUMA', achados=[], gatilhos_seletor=[])
        found = self.inputs(unit)
        self.assertEqual(found['entradas']['achado'], None)
        self.assertEqual(self.decide(found)['motivo'], 'SEM_ACHADO')

    def test_a_finding_that_does_not_validate_in_decide_is_refused_there(self):
        self.build()
        unit = detect('MEDIUM')
        found = self.inputs(dict(unit, gatilhos_seletor=[dict(unit['gatilhos_seletor'][0], horas_min=99.0)]))
        with self.assertRaises(ValueError):
            self.decide(found)


class MostUrgentTriggerTests(Link):
    """With several triggers the link hands ``decide`` the most urgent one, not the first (D21-R1)."""

    def trigger_of(self, severity, released):
        return detect(severity, released=released)['gatilhos_seletor'][0]

    def test_a_critical_fix_wins_over_a_medium_window_whatever_the_order(self):
        self.build()
        medium, high = self.trigger_of('MEDIUM', '2026-11-19'), self.trigger_of('HIGH', '2026-11-10')
        for order in ((medium, high), (high, medium)):
            unit = dict(detect('HIGH'), gatilhos_seletor=list(order))
            self.assertSwitch(self.decide(self.inputs(unit)), 'CORRECAO_SO_NO_FORNECEDOR_HIGH', rd.IMEDIATA)

    def test_a_removed_recipe_wins_over_a_vendor_fix_of_a_medium_window(self):
        self.build()
        removal = detect('HIGH', recipe='not_found', fixed='', wolfi='SEM_CORRECAO', removal_commit='2026-11-18T10:00:00Z')['gatilhos_seletor'][0]
        unit = dict(detect('HIGH'), gatilhos_seletor=[self.trigger_of('MEDIUM', '2026-11-19'), removal])
        self.assertSwitch(self.decide(self.inputs(unit)), 'RECEITA_REMOVIDA', rd.IMEDIATA)

    def test_a_started_expired_window_wins_over_a_bound_only_one(self):
        self.build()
        started = self.trigger_of('MEDIUM', '2026-11-10')
        bounded = dict(started, **ds.contagem(ds.CORRECAO_SO_NO_FORNECEDOR, ds.Inicio(None, AGORA - timedelta(hours=100), 'x'), AGORA, '72h'))
        for order in ((bounded, started), (started, bounded)):
            unit = dict(detect('MEDIUM'), gatilhos_seletor=list(order))
            self.assertSwitch(self.decide(self.inputs(unit)), 'CORRECAO_SO_NO_FORNECEDOR_MEDIUM_72H', rd.JANELA)

    def test_an_expired_window_wins_over_one_that_waits(self):
        self.build()
        waiting, expired = self.trigger_of('MEDIUM', '2026-11-19'), self.trigger_of('MEDIUM', '2026-11-10')
        for order in ((waiting, expired), (expired, waiting)):
            unit = dict(detect('MEDIUM'), gatilhos_seletor=list(order))
            self.assertEqual(self.decide(self.inputs(unit))['decisao'], rd.TROCAR)

    def test_the_highest_severity_of_the_findings_is_the_one_reported(self):
        self.build()
        unit = detect('HIGH', wolfi='ANUNCIADA_INSTALAVEL')
        low = dict(unit['achados'][0], severidade_politica='LOW')
        crit = dict(unit['achados'][0], severidade_politica='CRITICAL')
        for items in ([low, crit], [crit, low]):
            found = self.inputs(dict(unit, achados=items))
            self.assertEqual(found['entradas']['achado']['severidade'], 'CRITICAL')


class UnsupportedVersionTests(Link):
    def test_a_vendor_version_without_support_is_kept(self):
        unit = detect('HIGH', supported=False)
        found = self.validated(unit)
        self.assertIs(found['entradas']['achado']['versao_sem_suporte'], True)
        answer = self.decide(found)
        self.assertEqual((answer['decisao'], answer['motivo']), (rd.MANTER, 'VERSAO_SEM_SUPORTE'))

    def test_a_supported_version_carries_no_flag(self):
        found = self.validated(detect('HIGH', supported=True))
        self.assertNotIn('versao_sem_suporte', found['entradas']['achado'])


SUMMARY = 'factory-v2-route-ci-summary-r7-a2'
DEEP = b'[' * 200000 + b']' * 200000       # nested past the recursion limit of the JSON parser


class SummarySnapshotTests(Link):
    """The bytes authenticated by the link are the bytes the D36 verifier parses."""

    def test_a_restored_swap_cannot_turn_the_authenticated_summary_into_a_valid_one(self):
        self.build()
        path = self.evidence / SUMMARY / 'summary.json'
        valid = path.read_bytes()
        document = json.loads(valid)
        document['legs'][0]['result'] = 'FAIL'
        original = json.dumps(document).encode()
        path.write_bytes(original)
        verifier = rcb.route_readiness

        def swap(evidence, *args, snapshot, **kwargs):
            self.assertIsNone(evidence)
            self.assertEqual(snapshot[f'{SUMMARY}/summary.json'], original)
            path.write_bytes(valid)
            try:
                return verifier(evidence, *args, snapshot=snapshot, **kwargs)
            finally:
                path.write_bytes(original)

        with mock.patch.object(rcb, 'route_readiness', side_effect=swap):
            found = self.inputs(detect('HIGH'), summary_sha=sha(original))
        self.assertNoEvidence(found, 'does not say what the legs')
        self.assertEqual(self.summary_sha(), sha(original))

    def test_verification_does_not_reopen_the_summary_or_a_leg_after_capture(self):
        self.build()
        path = self.evidence / SUMMARY / 'summary.json'
        authenticated = self.summary_sha()
        leg = next(self.evidence.glob(f'factory-v2-route-ci-leg-{UNIT}-x86_64-r7-a2/route-ci-{UNIT}-x86_64.json'))
        verifier = rcb.route_readiness

        def remove(evidence, *args, snapshot, **kwargs):
            self.assertIsNone(evidence)
            self.assertEqual(sha(snapshot[f'{SUMMARY}/summary.json']), authenticated)
            path.unlink()
            leg.unlink()
            return verifier(evidence, *args, snapshot=snapshot, **kwargs)

        with mock.patch.object(rcb, 'route_readiness', side_effect=remove):
            self.assertEqual(self.inputs(detect('HIGH'), summary_sha=authenticated)['evidencia'], 'VALIDATED')

    def test_an_identical_replacement_between_stat_and_open_is_refused(self):
        self.build()
        path = self.evidence / SUMMARY / 'summary.json'
        replacement = path.with_suffix('.replacement')
        replacement.write_bytes(path.read_bytes())
        real_open = os.open

        def replace(name, flags, *args, **kwargs):
            if name == 'summary.json':
                replacement.replace(path)
            return real_open(name, flags, *args, **kwargs)

        with mock.patch.object(link.os, 'open', side_effect=replace):
            self.assertNoEvidence(self.inputs(detect('HIGH')), 'mudou antes')

    def test_a_write_during_capture_is_refused(self):
        self.build()
        path = self.evidence / SUMMARY / 'summary.json'
        authenticated = self.summary_sha()
        inode = path.stat().st_ino
        real_fstat = os.fstat
        checks = 0

        def change(fd):
            nonlocal checks
            info = real_fstat(fd)
            if info.st_ino == inode:
                checks += 1
                if checks == 2:
                    path.write_bytes(path.read_bytes() + b' ')
                    info = real_fstat(fd)
            return info

        with mock.patch.object(link.os, 'fstat', side_effect=change):
            self.assertNoEvidence(self.inputs(detect('HIGH'), summary_sha=authenticated), 'mudou durante')

    def test_a_missing_member_and_a_symlinked_artifact_directory_are_refused(self):
        self.build()
        path = self.evidence / SUMMARY / 'summary.json'
        original = path.read_bytes()
        path.unlink()
        self.assertNoEvidence(self.inputs(detect('HIGH'), summary_sha=sha(original)), 'FileNotFoundError')
        path.write_bytes(original)
        real = path.parent.with_name('original')
        path.parent.rename(real)
        path.parent.symlink_to(real, target_is_directory=True)
        self.assertNeverInvokesVerifier(sha(original))

    def assertNeverInvokesVerifier(self, authenticated):
        with mock.patch.object(rcb, 'route_readiness') as verify:
            found = self.inputs(detect('HIGH'), summary_sha=authenticated)
        self.assertEqual(found['evidencia'], link.NO_EVIDENCE)
        verify.assert_not_called()


class NoEscapeTests(Link):
    """R22 P2-2: what the files hold never raises out of the link; the finding is a HOLD and the route is NO_EVIDENCE."""

    def assertHold(self, found, part):
        self.assertEqual((found['estado'], found['entradas'], found['evidencia']), (link.HOLD, None, 'NO_EVIDENCE'), found)
        self.assertTrue(any(part in reason for reason in found['razoes']), found['razoes'])

    def test_a_supplier_that_is_not_an_object_is_a_hold(self):
        self.build()
        for supplier in (['x'], 'text', 5, True, 0, ''):
            with self.subTest(supplier=supplier):
                self.assertHold(self.inputs(dict(detect('HIGH'), fornecedor=supplier)), 'fornecedor')
        unit = detect('HIGH')
        self.assertEqual(self.inputs(dict(unit, fornecedor=None))['estado'], link.PRONTO)
        self.assertEqual(self.inputs(dict(unit, fornecedor={}))['estado'], link.PRONTO)

    def test_a_detector_report_nested_past_the_recursion_limit_is_a_hold(self):
        self.build()
        raw = json.dumps(report_of(detect('HIGH'))).encode()
        self.assertHold(self.inputs(None, raw=raw[:-1] + b', "x": ' + DEEP + b'}'), 'JSON estrito')

    def test_a_summary_or_a_leg_report_nested_past_the_recursion_limit_is_no_evidence(self):
        self.build()
        summary = self.evidence / SUMMARY / 'summary.json'
        original = summary.read_bytes()
        summary.write_bytes(DEEP)
        found = self.inputs(detect('HIGH'), summary_sha=sha(DEEP))
        self.assertNoEvidence(found, 'RecursionError')
        summary.write_bytes(original)
        leg = next(self.evidence.glob(f'factory-v2-route-ci-leg-{UNIT}-x86_64-r7-a2/route-ci-{UNIT}-x86_64.json'))
        leg.write_bytes(DEEP)
        self.assertNoEvidence(self.inputs(detect('HIGH'), summary_sha=sha(original)), 'RecursionError')

    def test_an_api_diff_that_is_not_utf_8_is_not_a_crash(self):
        self.build()
        self.declare('API_DIFF', 'x\n')
        (self.root / f'pipeline/release/{UNIT}/API_DIFF').write_bytes(b'\xff\xfe\n')
        found = self.inputs(detect('HIGH'))
        self.assertNotEqual(found['evidencia'], 'VALIDATED')
        self.assertTrue(found['razoes'])
        if found['estado'] == link.PRONTO:
            self.assertFalse(found['entradas']['rota']['evidencia_validacao'])

    def test_a_programming_error_is_not_swallowed(self):
        self.build()
        with mock.patch.object(link._rcb(), 'route_readiness', side_effect=NameError('bug')), self.assertRaises(NameError):
            self.inputs(detect('HIGH'))

    def test_a_time_that_cannot_be_converted_is_a_hold_or_a_caller_error_never_an_overflow(self):
        self.build()
        unit = detect('HIGH', fixed='', wolfi='SEM_CORRECAO')
        early = datetime(1, 1, 1, tzinfo=timezone(timedelta(hours=5)))
        self.assertHold(self.inputs(unit, sem_correcao_desde=early), 'sem_correcao_desde')


class StrictFindingTests(Link):
    """R21 P3 and R22 P3: values that pass ``== 1`` or ``decide``'s arithmetic without being what they must be."""

    def test_a_schema_that_is_true_is_not_the_schema_1(self):
        self.build()
        raw = raw_of(dict(report_of(detect('HIGH')), esquema=True))
        found = self.inputs(None, raw=raw)
        self.assertEqual((found['estado'], found['entradas']), (link.HOLD, None))
        self.assertTrue(any('detector' in reason for reason in found['razoes']))

    def test_a_count_with_hours_that_are_not_finite_numbers_is_a_hold(self):
        self.build()
        unit = detect('MEDIUM')
        good = unit['gatilhos_seletor'][0]
        self.assertEqual(self.inputs(unit)['estado'], link.PRONTO)
        for text in ('NaN', 'Infinity', '-Infinity', '"208"', 'true'):
            for key in ('horas_min', 'horas_max'):
                if good[key] is None:
                    continue
                with self.subTest(text=text, key=key):
                    raw = json.dumps(report_of(unit)).replace(f'"{key}": {json.dumps(good[key])}', f'"{key}": {text}').encode()
                    self.assertIn(text.encode(), raw)
                    found = self.inputs(None, raw=raw)
                    self.assertEqual((found['estado'], found['entradas']), (link.HOLD, None), found)
                    self.assertTrue(any('contagem' in reason for reason in found['razoes']), found['razoes'])

    def test_a_report_of_the_detector_exactly_max_age_old_is_accepted_and_one_second_more_is_not(self):
        self.build()
        unit = detect('HIGH')
        raw = raw_of(report_of(unit))
        for extra, state in ((0, link.PRONTO), (1, link.HOLD)):
            now = AGORA + MAX_AGE + timedelta(seconds=extra)
            run = dict(RUN, completed_at=now - timedelta(hours=1))
            found = self.inputs(None, raw=raw, now=now, run=run)
            self.assertEqual(found['estado'], state, found)
        self.assertTrue(any('dentro de' in reason for reason in found['razoes']))

    def test_a_boolean_is_not_the_id_or_the_attempt_of_the_run(self):
        self.build()
        unit = detect('HIGH')
        for change in (dict(id=True), dict(attempt=True), dict(id=False), dict(attempt=False)):
            with self.subTest(change=change):
                found = self.inputs(unit, run=dict(RUN, **change), summary_sha='0' * 64)
                self.assertNoEvidence(found, 'id e tentativa')


class BoundaryTests(unittest.TestCase):
    def test_the_module_reads_no_clock_starts_no_process_and_opens_no_connection(self):
        import ast
        tree = ast.parse(SOURCE.read_text(encoding='utf-8'))
        imported = {n.names[0].name.split('.')[0] for n in ast.walk(tree) if isinstance(n, ast.Import)}
        imported |= {n.module.split('.')[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
        self.assertFalse(imported & {'socket', 'subprocess', 'urllib', 'requests', 'boto3', 'time'}, imported)
        calls = {ast.unparse(n.func) for n in ast.walk(tree) if isinstance(n, ast.Call)}
        for forbidden in ('datetime.now', 'datetime.utcnow', 'time.time', 'open'):
            self.assertNotIn(forbidden, calls)
        writes = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
        self.assertFalse(writes & {'write_text', 'write_bytes', 'mkdir', 'unlink', 'rename', 'touch'}, writes)

    def test_the_decision_and_the_d36_reader_are_called_not_copied(self):
        text = SOURCE.read_text(encoding='utf-8')
        for name in ('route_readiness', 'estado_da_rota'):
            self.assertIn(name, text)
        self.assertNotIn('def decide', text)
        self.assertNotIn('def route_readiness', text)


if __name__ == '__main__':
    unittest.main()
