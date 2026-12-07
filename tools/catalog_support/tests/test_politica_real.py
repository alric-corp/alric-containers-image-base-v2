"""Slice 2 (KI-18, #31): the real support policy of the twelve catalog units, on fixed dates.

Every test passes the reference date explicitly; none reads the clock, so none fails with the
passage of time (the CL-08 lesson). The real file is ``politica-unidades.json``. The offline
audit hook of the package forbids network and processes here as in every other test.
"""
import ast
import copy
import datetime
import json
import os
import unittest

from tools.catalog_support import schema as s
from tools.catalog_support.validate import validate_document, validate_text

PACKAGE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.dirname(os.path.dirname(PACKAGE))
POLICY = os.path.join(PACKAGE, 'politica-unidades.json')
UNITS_PY = os.path.join(ROOT, 'src', 'distroless_factory', 'catalog', 'units.py')

READ_DAY = datetime.date(2026, 12, 7)   # the day every reading of the real file was taken
DUE = datetime.date(2027, 1, 6)         # review_by of every unit
AFTER_DUE = datetime.date(2027, 1, 7)
DAY_BEFORE_READING = datetime.date(2026, 12, 6)


def load():
    with open(POLICY, encoding='utf-8') as handle:
        return json.load(handle)


def unit_of(document, name):
    return next(unit for unit in document['units'] if unit['unit'] == name)


def problems(document, day=READ_DAY):
    return validate_document(document, day).problems


def catalog_units():
    """The unit names of the catalog, read from the syntax tree without importing the package."""
    with open(UNITS_PY, encoding='utf-8') as handle:
        tree = ast.parse(handle.read())
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and any(getattr(t, 'id', '') == '_CANONICAL_UNITS' for t in node.targets):
            names = [c.value for c in ast.walk(node.value) if isinstance(c, ast.Constant) and isinstance(c.value, str)]
            return [name for name in names if name != '']
    raise AssertionError('_CANONICAL_UNITS not found')


class ArquivoRealTest(unittest.TestCase):
    def test_valido_na_data_efetiva(self):
        with open(POLICY, encoding='utf-8') as handle:
            result = validate_text(handle.read(), READ_DAY)
        self.assertEqual(result.problems, ())
        self.assertEqual(len(result.units), 12)

    def test_cobre_exatamente_as_unidades_do_catalogo(self):
        names = [unit['unit'] for unit in load()['units']]
        self.assertEqual(names, [n for n in catalog_units() if not n.endswith('-dev')])
        self.assertEqual(len(names), 12)

    def test_um_so_repositorio_autorizado_em_toda_unidade(self):
        document = load()
        self.assertEqual(list(document['repositories']), ['wolfi-publico'])
        for unit in document['units']:
            self.assertEqual(unit['authorized_repositories'], ['wolfi-publico'], unit['unit'])

    def test_nenhuma_unidade_declara_excecao_vex_ou_correcao(self):
        for unit in load()['units']:
            self.assertEqual(set(unit), set(s.UNIT_FIELDS), unit['unit'])
            channels = unit['channels']
            self.assertEqual(channels['fix_available']['state'], s.NO_EVIDENCE, unit['unit'])
            self.assertEqual(channels['fix_available']['evidence'], [], unit['unit'])
            self.assertEqual(channels['fix_installable']['state'], s.NO_EVIDENCE, unit['unit'])
            for arch in channels['fix_installable']['architectures'].values():
                self.assertEqual((arch['state'], arch['evidence']), (s.NO_EVIDENCE, []), unit['unit'])
        self.assertNotIn('exception', json.dumps(load()).lower())
        self.assertNotIn('vex', json.dumps(load()).lower())


class EstadosPorUnidadeTest(unittest.TestCase):
    """What each reading of 2026-12-07 sustains; a counter-proof flips each decisive state."""

    EXPECTED = {
        'dotnet10': (s.UPSTREAM_MAINTAINED, s.NO_EVIDENCE),
        'go1-25': (s.UPSTREAM_ENDED, s.CHANNEL_WITHDRAWN),
        'go1-26': (s.UPSTREAM_MAINTAINED, s.CHANNEL_MAINTAINED),
        'go1-27': (s.UPSTREAM_MAINTAINED, s.CHANNEL_MAINTAINED),
        'java21': (s.NO_EVIDENCE, s.CHANNEL_MAINTAINED),
        'java25': (s.NO_EVIDENCE, s.CHANNEL_MAINTAINED),
        'nodejs22': (s.UPSTREAM_MAINTAINED, s.CHANNEL_WITHDRAWN),
        'nodejs24': (s.UPSTREAM_MAINTAINED, s.CHANNEL_WITHDRAWN),
        'nodejs26': (s.UPSTREAM_MAINTAINED, s.CHANNEL_MAINTAINED),
        'python3-13': (s.UPSTREAM_MAINTAINED, s.CHANNEL_MAINTAINED),
        'python3-14': (s.UPSTREAM_MAINTAINED, s.CHANNEL_MAINTAINED),
        'python3-15': (s.UPSTREAM_MAINTAINED, s.CHANNEL_MAINTAINED),
    }

    def test_estados_declarados(self):
        document = load()
        for name, (upstream, public) in self.EXPECTED.items():
            channels = unit_of(document, name)['channels']
            self.assertEqual(channels['upstream_support']['state'], upstream, name)
            self.assertEqual(channels['wolfi_public_channel']['state'], public, name)

    def test_estados_derivados_pelo_validador(self):
        derived = {row['unit']: row['states'] for row in validate_document(load(), READ_DAY).units}
        for name, (upstream, public) in self.EXPECTED.items():
            self.assertEqual(derived[name]['upstream_support'], upstream, name)
            self.assertEqual(derived[name]['wolfi_public_channel'], public, name)

    def test_contraprova_inverter_o_estado_recusa(self):
        for name, channel_name, wrong in (
                ('go1-25', 'upstream_support', s.UPSTREAM_MAINTAINED),
                ('go1-26', 'upstream_support', s.UPSTREAM_ENDED),
                ('nodejs22', 'wolfi_public_channel', s.CHANNEL_MAINTAINED),
                ('nodejs24', 'wolfi_public_channel', s.CHANNEL_MAINTAINED),
                ('nodejs26', 'wolfi_public_channel', s.CHANNEL_WITHDRAWN)):
            document = load()
            unit_of(document, name)['channels'][channel_name]['state'] = wrong
            found = problems(document)
            self.assertTrue(found, (name, channel_name))
            self.assertTrue(all(p.path.startswith('$.units[') for p in found))

    def test_nodejs22_e_go1_25_nao_sao_retirados_pelo_arquivo(self):
        """The file records readings; it never encodes an exit, a route or an exception."""
        document = load()
        names = [unit['unit'] for unit in document['units']]
        self.assertIn('nodejs22', names)
        self.assertIn('go1-25', names)
        self.assertEqual(unit_of(document, 'nodejs22')['review_decision'], None)
        self.assertEqual(unit_of(document, 'go1-25')['review_decision'], None)


class SemEvidenciaTest(unittest.TestCase):
    """Criterion 2: a state without evidence is refused."""

    def test_estado_concluido_sem_evidencia_e_recusado_em_todo_canal_com_leitura(self):
        base = load()
        checked = 0
        for unit in base['units']:
            for channel_name in (s.UPSTREAM_SUPPORT, s.PUBLIC_CHANNEL):
                if unit['channels'][channel_name]['state'] == s.NO_EVIDENCE:
                    continue
                document = copy.deepcopy(base)
                unit_of(document, unit['unit'])['channels'][channel_name]['evidence'] = []
                found = problems(document)
                self.assertTrue(found, (unit['unit'], channel_name))
                checked += 1
        self.assertEqual(checked, 10 + 11)  # 10 upstream readings (not the Java units) + 11 recipe readings

    def test_sem_evidencia_e_aceito_quando_nao_ha_leitura(self):
        document = load()
        self.assertEqual(unit_of(document, 'java21')['channels']['upstream_support']['evidence'], [])
        self.assertEqual(problems(document), ())

    def test_declarar_estado_sem_leitura_na_unidade_java_e_recusado(self):
        document = load()
        unit_of(document, 'java21')['channels']['upstream_support']['state'] = s.UPSTREAM_MAINTAINED
        self.assertTrue(problems(document))
        document = load()
        unit_of(document, 'dotnet10')['channels']['wolfi_public_channel']['state'] = s.CHANNEL_WITHDRAWN
        self.assertTrue(problems(document))

    def test_correcao_declarada_sem_evidencia_e_recusada(self):
        document = load()
        fix = unit_of(document, 'python3-13')['channels']['fix_available']
        fix['state'] = s.FIX_ANNOUNCED
        fix['version'] = '3.13.99-r0'
        self.assertTrue(problems(document))
        document = load()
        installable = unit_of(document, 'python3-13')['channels']['fix_installable']
        installable['state'] = s.INSTALLABLE
        for arch in installable['architectures'].values():
            arch['state'] = s.INSTALLABLE
        self.assertTrue(problems(document))


class EvidenciaAusenteOuVencidaTest(unittest.TestCase):
    """Criterion 2: absent, future or lapsed evidence, always on a fixed date."""

    def test_leitura_depois_do_dia_de_referencia_e_recusada(self):
        found = problems(load(), DAY_BEFORE_READING)
        self.assertTrue(found)
        self.assertTrue(any('read_at' in p.path for p in found))

    def test_leitura_no_proprio_dia_e_aceita(self):
        self.assertEqual(problems(load(), READ_DAY), ())

    def test_toda_leitura_e_do_dia_da_coleta_e_antes_do_prazo(self):
        for unit in load()['units']:
            for channel_name in (s.UPSTREAM_SUPPORT, s.PUBLIC_CHANNEL):
                for item in unit['channels'][channel_name]['evidence']:
                    self.assertTrue(item['read_at'].startswith('2026-12-07T'), item)
                    self.assertEqual(len(item['sha256']), 64)
                    self.assertLessEqual(datetime.date.fromisoformat(item['read_at'][:10]), DUE)

    def test_evidencia_vencida_pelo_review_by_sem_decisao_e_recusada(self):
        found = problems(load(), AFTER_DUE)
        self.assertEqual(len(found), 12)
        for problem in found:
            self.assertIn('review_by vencido em 2027-01-06', problem.message)
            self.assertTrue(problem.path.endswith('.review_by.due'))

    def test_prazo_no_proprio_dia_ainda_nao_venceu(self):
        self.assertEqual(problems(load(), DUE), ())

    def test_decisao_registrada_no_prazo_ou_depois_cobre_o_vencimento(self):
        document = load()
        for unit in document['units']:
            unit['review_decision'] = {'by': 'Owner', 'recorded_on': '2027-01-06', 'reference': 'registro de teste',
                                       'summary': 'prazo renovado em teste'}
        self.assertEqual(problems(document, AFTER_DUE), ())

    def test_decisao_anterior_ao_prazo_nao_cobre(self):
        document = load()
        for unit in document['units']:
            unit['review_decision'] = {'by': 'Owner', 'recorded_on': '2027-01-05', 'reference': 'registro de teste',
                                       'summary': 'anterior ao prazo'}
        self.assertEqual(len(problems(document, AFTER_DUE)), 12)

    def test_renovar_o_prazo_descarta_a_decisao_antiga(self):
        document = load()
        for unit in document['units']:
            unit['review_decision'] = {'by': 'Owner', 'recorded_on': '2027-01-06', 'reference': 'registro de teste',
                                       'summary': 'prazo renovado em teste'}
            unit['review_by']['due'] = '2027-02-05'
        self.assertEqual(len(problems(document, datetime.date(2027, 2, 6))), 12)

    def test_leitura_com_falha_nao_sustenta_estado_concluido(self):
        document = load()
        item = unit_of(document, 'go1-26')['channels']['upstream_support']['evidence'][0]
        item.update({'failure': 'timeout', 'result': None, 'http_status': None, 'sha256': None})
        self.assertTrue(problems(document))
        unit_of(document, 'go1-26')['channels']['upstream_support']['state'] = s.INCONCLUSIVE
        self.assertEqual(problems(document), ())

    def test_status_503_registrado_como_ausencia_e_recusado(self):
        document = load()
        item = unit_of(document, 'nodejs24')['channels']['wolfi_public_channel']['evidence'][0]
        item['http_status'] = 503
        self.assertTrue(problems(document))


if __name__ == '__main__':
    unittest.main()
