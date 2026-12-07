"""The chain of the self-healing of CVE (#214, D21 and D21-R1), exercised end to end over the real integrated code (#217, #216).

The chain is: detector (``tools/wolfi_monitor/detecta_diaria.py``, #215) -> evidence of the route (``route_readiness``, D36,
``pipeline/scripts/route_ci_build.py``) -> state of the route (``route_decision.estado_da_rota``) -> decision of the source
(``route_decision.decide``) -> the declaration of the origin that the build reads (``route_decision.ler_declaracao`` and
``origem_de``). Every function of the chain is the integrated one. This file reimplements none of them: it is no second selector
and no copy of the D36 verifier.

What is NOT integrated yet is the consumer that turns the output of the detector and the verdict of the readiness into the
arguments of ``decide`` (the work of ``self_healing_route_inputs``, #214/#216). Two small fixtures stand in for it, and only
for it, so that the tests can run the real functions on both sides of that join:

- ``achado_do_detector``: projects the real output of ``avaliar_unidade`` (a trigger of the selector, or an action) into the
  ``achado`` that ``decide`` takes. When the consumer is published, replace this one function with it.
- ``Chain.rota``: passes ``route_readiness(...)['validated']`` as ``evidencia_validacao`` to ``estado_da_rota``, the way the
  docstring of ``route_decision`` says the caller does.

No test here proves that consumer, the application of ``TROCAR`` (a reviewed change of ``pipeline/route-origins.json``, D42),
the gates by family or a real run of the D36 job: the evidence of the D36 is built by the real ``Leg`` of the job with its
stages replaced, as ``build_tests/test_route_ci_build.py`` does. No network, no clock, no AWS, nothing outside a temporary folder.
"""
import contextlib
import copy
from datetime import datetime, timedelta, timezone
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# the fixtures of the D36 evidence (the synthetic tree of the route job and its run): reused, never copied
fx = _load('route_ci_build_fixtures_for_the_chain', ROOT / 'build_tests' / 'test_route_ci_build.py')
rcb = fx.rcb
rd = _load('route_decision_under_the_chain', ROOT / 'pipeline' / 'scripts' / 'route_decision.py')
from tools.wolfi_monitor import dado_seletor as ds  # noqa: E402
from tools.wolfi_monitor import detecta_diaria as dd  # noqa: E402
from tools.wolfi_monitor import sbom_dono  # noqa: E402
from tools.wolfi_monitor import severidade as sv  # noqa: E402

FEED = json.loads((ROOT / 'tools/wolfi_monitor/tests/fixtures/feed-vigente-amostra.json').read_text(encoding='utf-8'))
AGORA = ds.instante('2026-11-19T16:00:00Z')      # the instant of the capture of the vendor documents (they must be < 24 h old)
UNIT = 'go1-26'                                  # the unit of the route tree of the D36 fixtures
SUB_OK = {'estado': 'AVALIADO', 'apks_com_origem_diferente': 0, 'derivados': 0, 'problemas': [], 'mapa': []}
MAX_AGE = timedelta(hours=24)
RUN = fx.RUN
RUN_END = RUN['completed_at']
DAY = 86400


# --- the real detector over one finding of go1-26 ---------------------------------------------------
class Classe:
    """The classifier of #111 replaced by a fixed class (the real adapter is not part of this chain)."""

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
           first_seen=None, removal_commit=None):
    """``avaliar_unidade`` of the real detector for one runtime finding of go1-26: the vendor (the Go history of the
    fixtures plus the release 1.26.11 dated ``released``, or undated when None) and Wolfi (``wolfi``, a class of #111)."""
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
    return dd.avaliar_unidade(UNIT, 'r1-a1', (platform,), Classe(wolfi), FEED['secdb'], line, monitor,
                              {'go-1.26': removal_commit} if removal_commit else None, AGORA,
                              {'CVE-1': oficial(severity)})


def count_of(trigger):
    """The count of a trigger of the detector in the fields ``decide`` checks (it drops what only the detector adds)."""
    return {key: trigger[key] for key in rd.CONTAGEM_CHAVES}


def achado_do_detector(unit, seconds_without_fix=None):
    """The ``achado`` for ``decide`` from the real output of the detector (fixture standing in for the consumer of #214)."""
    item = unit['achados'][0]
    triggers = unit['gatilhos_seletor']
    severity = item['severidade_politica']
    if triggers:
        trigger = triggers[0]
        return {'gatilho': trigger['tipo'], 'severidade': severity, 'contagem': count_of(trigger)}
    if unit['acao'] == dd.RELEASE_NOVA:
        return {'gatilho': rd.WOLFI_CORRIGIU, 'severidade': severity}
    if unit['acao'] == dd.REGISTRAR and item['wolfi'] == dd.SEM_CORRECAO:
        return {'gatilho': rd.SEM_CORRECAO, 'severidade': severity, 'segundos_sem_correcao': seconds_without_fix}
    raise AssertionError(f'a unit the fixture does not map: {unit["acao"]}')


def removal(unit):
    trigger = next(g for g in unit['gatilhos_seletor'] if g['tipo'] == dd.dado_seletor.RECEITA_REMOVIDA)
    return {'gatilho': rd.RECEITA_REMOVIDA, 'contagem': count_of(trigger)}


# --- the real evidence of the D36 --------------------------------------------------------------------
class Chain(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        self.root = fx.make_tree(Path(self._dir.name) / 'tree')
        self.evidence = Path(self._dir.name) / 'evidence'

    def declare(self, name, text):
        fx.write(self.root, {f'pipeline/release/{UNIT}/{name}': text})

    def build(self, unit=UNIT, **stages):
        """The artifacts of one run of the D36 job for ``unit`` (its two legs and the summary): the real ``Leg`` with the
        stages after ``route`` replaced (``stages``: name -> side effect), as the tests of the job do."""
        legs = [leg for leg in fx.LEGS]
        legs = [dict(leg, unit=unit, family=rcb.discover(self.root)[unit]['family']) for leg in legs]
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

    def readiness(self, unit=UNIT, run=RUN, now=None, max_age=MAX_AGE):
        return rcb.route_readiness(self.evidence, self.root, unit, run, max_age=max_age,
                                   now=RUN_END + timedelta(hours=1) if now is None else now)

    def rota(self, readiness, unit=UNIT):
        """The ``rota`` input of ``decide``: the folder of the release read by ``estado_da_rota``, the evidence from the D36."""
        return rd.estado_da_rota(self.root, unit, evidencia_validacao=readiness['validated'])

    def decide(self, achado, readiness, origin=rd.WOLFI, unit=UNIT):
        return rd.decide(unit, origin, achado, self.rota(readiness, unit))

    def validated(self):
        self.build()
        found = self.readiness()
        self.assertEqual((found['verdict'], found['validated'], found['reasons']), ('VALIDATED', True, []))
        return found

    def assertWarns_(self, answer, reason, missing=None):
        self.assertEqual((answer['decisao'], answer['motivo'], answer['origem_destino']), (rd.AVISAR, reason, None), answer)
        self.assertTrue(answer['registrar'])
        for part in missing or ():
            self.assertIn(part, answer['detalhe'])

    def assertSwitch(self, answer, reason, rule):
        self.assertEqual((answer['decisao'], answer['motivo'], answer['regra'], answer['origem_destino'], answer['registrar']),
                         (rd.TROCAR, reason, rule, rd.ROTA, True), answer)


class DetectorToDecisionTests(Chain):
    """The scenarios of the chain with the real detector, the real readiness and the real decision."""

    def test_01_high_with_a_vendor_fix_and_none_in_wolfi_switches_to_a_validated_route(self):
        unit = detect('HIGH')
        self.assertEqual((unit['acao'], [g['regra'] for g in unit['gatilhos_seletor']]), (dd.ROTA_ALTERNATIVA, ['imediata']))
        achado = achado_do_detector(unit)
        ready = self.validated()
        answer = self.decide(achado, ready)
        self.assertSwitch(answer, 'CORRECAO_SO_NO_FORNECEDOR_HIGH', rd.IMEDIATA)
        self.assertEqual(answer['unidade'], UNIT)
        # the same input gives the same answer, and the answer does not depend on the order of the calls
        self.assertEqual(self.decide(achado, ready), answer)
        self.assertEqual(self.decide(achado, ready), answer)

    def test_01b_applying_the_switch_makes_the_origin_the_route_and_the_next_answer_keeps_it(self):
        achado = achado_do_detector(detect('HIGH'))
        ready = self.validated()
        declaration = self.root / 'pipeline/route-origins.json'
        # before: the unit is not named, so it is wolfi, as route_select reads it
        declaration.write_text(json.dumps({'schema_version': 1, 'units': {}}))
        self.assertEqual(rd.origem_de(rd.ler_declaracao(declaration), UNIT), rd.WOLFI)
        self.assertEqual(self.decide(achado, ready)['decisao'], rd.TROCAR)
        # the reviewed change of the declaration that TROCAR asks for
        declaration.write_text(json.dumps({'schema_version': 1, 'units': {
            UNIT: {'origin': rd.ROTA, 'packages': ['image-base-go-1-26']}}}))
        origin = rd.origem_de(rd.ler_declaracao(declaration), UNIT)
        self.assertEqual(origin, rd.ROTA)
        again = self.decide(achado, ready, origin=origin)
        self.assertEqual((again['decisao'], again['motivo'], again['origem_destino']), (rd.MANTER, 'JA_NA_ROTA', None))
        # not even a later finding or a lost evidence takes the unit back to Wolfi
        lost = rd.decide(UNIT, origin, None, self.rota(self.readiness(run=dict(RUN, id=9))))
        self.assertEqual((lost['decisao'], lost['motivo']), (rd.MANTER, 'JA_NA_ROTA'))

    def test_02_critical_with_a_route_that_is_not_validated_warns_and_never_switches(self):
        achado = achado_do_detector(detect('CRITICAL'))
        self.assertEqual(achado['severidade'], 'CRITICAL')
        # no evidence at all
        none = self.readiness()
        self.assertEqual((none['verdict'], none['validated']), ('NO_EVIDENCE', False))
        self.assertWarns_(self.decide(achado, none), 'ROTA_NAO_VALIDADA', ['EVIDENCIA_DA_D36'])
        # a route whose legs failed is not validated either
        def parity(leg):
            if leg.arch == 'aarch64':
                raise rcb.Failure(rcb.CONTRACT, 'the route differs')
            return 'ok'
        self.build(parity=parity)
        failed = self.readiness()
        self.assertEqual((failed['verdict'], failed['validated']), ('FAILED', False))
        self.assertWarns_(self.decide(achado, failed), 'ROTA_NAO_VALIDADA', ['EVIDENCIA_DA_D36'])

    def test_03_medium_before_72_hours_waits(self):
        unit = detect('MEDIUM', released='2026-11-19')       # the whole UTC day of the capture: at most 16 hours
        trigger = unit['gatilhos_seletor'][0]
        self.assertEqual((trigger['regra'], trigger['janela'], trigger['prazo_72h']), ('72h', 'INICIADA', 'NAO_VENCIDO'))
        answer = self.decide(achado_do_detector(unit), self.validated())
        self.assertEqual((answer['decisao'], answer['motivo'], answer['regra'], answer['origem_destino']),
                         (rd.MANTER, 'AGUARDANDO_72H', rd.JANELA, None))
        self.assertTrue(answer['registrar'])

    def test_03b_a_window_that_is_started_but_not_decided_keeps_the_unit(self):
        unit = detect('LOW', released='2026-11-16')          # 64 to 88 hours: the deadline is neither past nor in course
        self.assertEqual(unit['gatilhos_seletor'][0]['prazo_72h'], 'INDETERMINADO')
        answer = self.decide(achado_do_detector(unit), self.validated())
        self.assertEqual((answer['decisao'], answer['motivo']), (rd.MANTER, 'JANELA_INDETERMINADA'))

    def test_04_medium_after_72_hours_with_a_proven_start_switches_to_a_validated_route(self):
        ready = self.validated()
        for severity in ('MEDIUM', 'LOW'):
            with self.subTest(severity):
                unit = detect(severity, released='2026-11-10')
                trigger = unit['gatilhos_seletor'][0]
                self.assertEqual((trigger['janela'], trigger['prazo_72h']), ('INICIADA', 'VENCIDO'))
                self.assertSwitch(self.decide(achado_do_detector(unit), ready), f'CORRECAO_SO_NO_FORNECEDOR_{severity}_72H', rd.JANELA)
        # the same window over a route that is not validated is a warning
        self.assertWarns_(self.decide(achado_do_detector(detect('MEDIUM')), self.readiness(run=dict(RUN, id=9))),
                          'ROTA_NAO_VALIDADA')

    def test_04b_the_deadline_is_met_at_exactly_72_hours(self):
        now = ds.instante('2026-11-19T12:00:00Z')
        ready = self.validated()
        for start, state, expected in (('2026-11-16T12:00:00Z', 'VENCIDO', rd.TROCAR),
                                       ('2026-11-16T12:00:01Z', 'NAO_VENCIDO', rd.MANTER)):
            with self.subTest(start):
                count = ds.contagem(ds.CORRECAO_SO_NO_FORNECEDOR, ds.inicio_do_fornecedor(start, 'v'), now, '72h')
                self.assertEqual((count['janela'], count['prazo_72h']), ('INICIADA', state))
                answer = self.decide({'gatilho': rd.CORRECAO_SO_NO_FORNECEDOR, 'severidade': 'MEDIUM', 'contagem': count}, ready)
                self.assertEqual(answer['decisao'], expected)

    def test_05_medium_with_an_expired_upper_bound_and_no_proven_start_never_switches(self):
        now = ds.instante('2026-11-19T12:00:00Z')
        ready = self.validated()
        # only the upper bound of the start (a first sighting): the deadline is proved past, the start is not
        late = ds.contagem(ds.CORRECAO_SO_NO_FORNECEDOR, ds.Inicio(None, now - timedelta(hours=100), 'primeira observação'), now, '72h')
        self.assertEqual((late['janela'], late['prazo_72h']), ('LIMITE_SUPERIOR', 'VENCIDO'))
        answer = self.decide({'gatilho': rd.CORRECAO_SO_NO_FORNECEDOR, 'severidade': 'MEDIUM', 'contagem': late}, ready)
        self.assertWarns_(answer, 'PRAZO_VENCIDO_SEM_INICIO_COMPROVADO')
        self.assertEqual(answer['regra'], rd.JANELA)
        # an upper bound that does not prove the deadline keeps the unit, without a warning of a deadline
        recent = ds.contagem(ds.CORRECAO_SO_NO_FORNECEDOR, ds.Inicio(None, now - timedelta(hours=10), 'primeira observação'), now, '72h')
        self.assertEqual((recent['janela'], recent['prazo_72h']), ('LIMITE_SUPERIOR', 'INDETERMINADO'))
        kept = self.decide({'gatilho': rd.CORRECAO_SO_NO_FORNECEDOR, 'severidade': 'LOW', 'contagem': recent}, ready)
        self.assertEqual((kept['decisao'], kept['motivo']), (rd.MANTER, 'JANELA_SEM_INICIO_COMPROVADO'))

    def test_05b_a_window_whose_start_the_vendor_does_not_date_is_not_started(self):
        unit = detect('MEDIUM', released=None)
        trigger = unit['gatilhos_seletor'][0]
        self.assertEqual((trigger['janela'], trigger['prazo_72h'], trigger['instante_estado']), ('NAO_INICIADA', 'INDETERMINADO', 'SEM_PROVA'))
        answer = self.decide(achado_do_detector(unit), self.validated())
        self.assertEqual((answer['decisao'], answer['motivo'], answer['origem_destino']), (rd.MANTER, 'JANELA_NAO_INICIADA', None))
        # D21-R1: a CRITICAL or HIGH finding needs no window, so the missing date does not hold it
        high = detect('HIGH', released=None)
        self.assertSwitch(self.decide(achado_do_detector(high), self.validated()), 'CORRECAO_SO_NO_FORNECEDOR_HIGH', rd.IMEDIATA)

    def test_06_a_fix_already_in_wolfi_keeps_the_unit(self):
        unit = detect('HIGH', wolfi='ANUNCIADA_INSTALAVEL')
        self.assertEqual((unit['acao'], unit['gatilhos_seletor']), (dd.RELEASE_NOVA, []))
        answer = self.decide(achado_do_detector(unit), self.validated())
        self.assertEqual((answer['decisao'], answer['motivo'], answer['origem_destino'], answer['registrar']),
                         (rd.MANTER, 'WOLFI_CORRIGIU', None, False))

    def test_07_a_recipe_removed_from_wolfi_switches_at_once_to_a_validated_route(self):
        unit = detect('HIGH', recipe='not_found', fixed='', wolfi='SEM_CORRECAO', removal_commit='2026-11-18T10:00:00Z')
        self.assertEqual([g['tipo'] for g in unit['gatilhos_seletor']], ['RECEITA_REMOVIDA'])
        self.assertEqual((unit['acao'], unit['gatilhos_seletor'][0]['regra']), (dd.ROTA_ALTERNATIVA, 'imediata'))
        ready = self.validated()
        self.assertSwitch(self.decide(removal(unit), ready), 'RECEITA_REMOVIDA', rd.IMEDIATA)
        # the removal with a route that is not validated is a warning, never a switch
        self.assertWarns_(self.decide(removal(unit), self.readiness(run=dict(RUN, id=9))), 'ROTA_NAO_VALIDADA')
        # shortcut: with only the monitor's first sighting (an upper bound) the module also switches, because D21 makes the
        # removal immediate; this documents what the integrated code does today, it is not a statement of the Owner
        bounded = detect('HIGH', recipe='not_found', fixed='', wolfi='SEM_CORRECAO', first_seen='2026-11-19T10:39:10Z')
        self.assertEqual(bounded['gatilhos_seletor'][0]['janela'], 'NAO_SE_APLICA')
        self.assertEqual(self.decide(removal(bounded), ready)['motivo'], 'RECEITA_REMOVIDA')

    def test_08_a_declared_api_diff_blocks_the_switch_even_with_the_evidence(self):
        self.declare('API_DIFF', '# differences\na.x absent present\n')
        self.build(api=lambda leg: setattr(leg, 'known', {'a.x': ['absent', 'present']}) or 'ok')
        ready = self.readiness()
        self.assertEqual((ready['verdict'], ready['validated']), ('DELIVERED_NOT_VALIDATED', False))
        achado = achado_do_detector(detect('CRITICAL'))
        answer = self.decide(achado, ready)
        self.assertWarns_(answer, 'ROTA_NAO_VALIDADA', ['API_DIFF', 'EVIDENCIA_DA_D36'])
        # a caller that wrongly said the route is validated still gets the block: API_DIFF always blocks
        forced = rd.decide(UNIT, rd.WOLFI, achado, rd.estado_da_rota(self.root, UNIT, evidencia_validacao=True))
        self.assertWarns_(forced, 'ROTA_NAO_VALIDADA', ['API_DIFF'])
        self.assertNotIn('EVIDENCIA_DA_D36', forced['detalhe'])

    def test_09_an_image_env_proved_by_the_d36_is_a_validated_configuration(self):
        self.declare('IMAGE_ENV', '# the variables the switch needs\nGOTOOLCHAIN local\n')
        self.build()
        ready = self.readiness()
        self.assertEqual((ready['verdict'], ready['validated']), ('VALIDATED', True))
        self.assertEqual(self.rota(ready)['pendencias'], ('IMAGE_ENV',))
        achado = achado_do_detector(detect('HIGH'))
        self.assertSwitch(self.decide(achado, ready), 'CORRECAO_SO_NO_FORNECEDOR_HIGH', rd.IMEDIATA)
        # without the evidence the same declaration is a pending item, with its own words
        pending = self.decide(achado, self.readiness(run=dict(RUN, id=9)))
        self.assertWarns_(pending, 'ROTA_NAO_VALIDADA', ['IMAGE_ENV', 'EVIDENCIA_DA_D36'])

    def test_10_the_evidence_of_one_architecture_missing_is_no_evidence(self):
        self.build()
        leg = self.evidence / f'factory-v2-route-ci-leg-{UNIT}-aarch64-r7-a2'
        for path in leg.iterdir():
            path.unlink()
        leg.rmdir()
        ready = self.readiness()
        self.assertEqual((ready['verdict'], ready['validated']), ('NO_EVIDENCE', False))
        self.assertWarns_(self.decide(achado_do_detector(detect('HIGH')), ready), 'ROTA_NAO_VALIDADA', ['EVIDENCIA_DA_D36'])

    def test_11_evidence_older_than_the_age_the_caller_admits_is_no_evidence(self):
        self.build()
        achado = achado_do_detector(detect('HIGH'))
        edge = self.readiness(now=RUN_END + MAX_AGE)               # exactly the age admitted
        self.assertTrue(edge['validated'])
        self.assertEqual(self.decide(achado, edge)['decisao'], rd.TROCAR)
        old = self.readiness(now=RUN_END + MAX_AGE + timedelta(seconds=1))
        self.assertEqual((old['verdict'], old['validated']), ('NO_EVIDENCE', False))
        self.assertWarns_(self.decide(achado, old), 'ROTA_NAO_VALIDADA', ['EVIDENCIA_DA_D36'])

    def test_12_inputs_modified_after_the_certification_leave_no_evidence(self):
        self.build()
        achado = achado_do_detector(detect('HIGH'))
        self.assertTrue(self.readiness()['validated'])
        recipe = self.root / 'pipeline/melange/image-base-go-1-26.yaml'
        recipe.write_text(recipe.read_text() + '# changed after the run\n')
        changed = self.readiness()
        self.assertEqual((changed['verdict'], changed['validated']), ('NO_EVIDENCE', False))
        self.assertIn('the inputs of the route changed since the run', changed['reasons'][0])
        self.assertWarns_(self.decide(achado, changed), 'ROTA_NAO_VALIDADA', ['EVIDENCIA_DA_D36'])
        # a declaration added after the run (here an IMAGE_ENV) is an input too
        recipe.write_text(recipe.read_text().replace('# changed after the run\n', ''))
        self.assertTrue(self.readiness()['validated'])
        self.declare('IMAGE_ENV', 'GOTOOLCHAIN local\n')
        self.assertFalse(self.readiness()['validated'])

    def test_13_the_evidence_of_another_unit_proves_nothing_for_this_one(self):
        self.build(unit='java21')
        achado = achado_do_detector(detect('HIGH'))
        own = self.readiness(unit='java21')
        self.assertTrue(own['validated'])                          # the evidence is good for its own unit
        other = self.readiness(unit=UNIT)
        self.assertEqual((other['unit'], other['verdict'], other['validated']), (UNIT, 'NO_EVIDENCE', False))
        self.assertWarns_(self.decide(achado, other), 'ROTA_NAO_VALIDADA', ['EVIDENCIA_DA_D36'])
        # the files of one unit presented under the name of another are not accepted either
        for path in sorted(self.evidence.rglob('*java21*'), reverse=True):
            target = path.with_name(path.name.replace('java21', UNIT))
            path.rename(target)
        forged = self.readiness(unit=UNIT)
        self.assertEqual((forged['verdict'], forged['validated']), ('NO_EVIDENCE', False))

    def test_14_no_fix_in_either_origin_keeps_the_stable_and_warns_only_after_30_days(self):
        unit = detect('HIGH', fixed='', wolfi='SEM_CORRECAO')
        self.assertEqual((unit['acao'], unit['gatilhos_seletor']), (dd.REGISTRAR, []))
        ready = self.validated()
        for seconds, decision, reason in ((0, rd.MANTER, 'SEM_CORRECAO'), (30 * DAY, rd.MANTER, 'SEM_CORRECAO'),
                                          (30 * DAY + 1, rd.AVISAR, 'SEM_CORRECAO_ALEM_DE_30_DIAS')):
            with self.subTest(seconds=seconds):
                answer = self.decide(achado_do_detector(unit, seconds), ready)
                self.assertEqual((answer['decisao'], answer['motivo'], answer['origem_destino'], answer['registrar']),
                                 (decision, reason, None, True))


class EvidenceOfAPullRequestTests(Chain):
    """The evidence of a pull request or of another branch never authorizes a switch (D36: a push run of ci.yml on develop)."""

    def test_the_evidence_of_a_run_that_is_not_a_push_on_develop_authorizes_nothing(self):
        self.build()
        achado = achado_do_detector(detect('CRITICAL'))
        self.assertEqual(self.decide(achado, self.readiness())['decisao'], rd.TROCAR)       # the same files, the right run
        for change in (dict(event='pull_request'), dict(event='workflow_dispatch'), dict(head_branch='v2-216/feature'),
                       dict(path='.github/workflows/other.yml')):
            with self.subTest(change=change):
                ready = self.readiness(run=dict(RUN, **change))
                self.assertEqual((ready['verdict'], ready['validated']), ('NO_EVIDENCE', False))
                self.assertWarns_(self.decide(achado, ready), 'ROTA_NAO_VALIDADA', ['EVIDENCIA_DA_D36'])


class UnsupportedAndRefusedTests(Chain):
    def test_a_vendor_version_without_support_is_kept_and_a_finding_the_chain_does_not_know_is_refused(self):
        ready = self.validated()
        answer = self.decide({'gatilho': rd.CORRECAO_SO_NO_FORNECEDOR, 'severidade': 'HIGH', 'versao_sem_suporte': True}, ready)
        self.assertEqual((answer['decisao'], answer['motivo']), (rd.MANTER, 'VERSAO_SEM_SUPORTE'))
        achado = achado_do_detector(detect('MEDIUM'))
        for bad in (dict(achado, severidade='SEVERE'), dict(achado, gatilho='OUTRO'), dict(achado, extra=1),
                    dict(achado, contagem=dict(achado['contagem'], horas_min=1.0))):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    self.decide(bad, ready)


if __name__ == '__main__':
    unittest.main()
