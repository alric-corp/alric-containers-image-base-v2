"""Paridade entre o catálogo e as definições de build em pipeline/frameworks/ (KI-22, #37, critério 2).

Fecha a lacuna deixada por `test_pipeline_frameworks.py`, que compara as definições com uma lista literal
própria e não com o catálogo. Aqui o conjunto de definições é comparado com `infra/catalog/artifacts.json`,
a fonte do catálogo: uma definição sem artefato, ou um artefato sem definição, faz o teste falhar.
Sem rede e sem AWS; só a biblioteca padrão.
"""
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CATALOG = ROOT / 'infra' / 'catalog' / 'artifacts.json'
FRAMEWORKS = ROOT / 'pipeline' / 'frameworks'


def divergence(catalog, definitions):
    """Return (artifacts without a definition, definitions without an artifact), both sorted."""
    catalog, definitions = set(catalog), set(definitions)
    return sorted(catalog - definitions), sorted(definitions - catalog)


def catalog_names():
    names = json.loads(CATALOG.read_text(encoding='utf-8'))
    if not (isinstance(names, list) and names and all(isinstance(name, str) for name in names)):
        raise AssertionError('the catalog must be a non-empty list of artifact names')
    if len(names) != len(set(names)):
        raise AssertionError('the catalog lists an artifact name twice')
    return names


def definition_names():
    return [path.name[:-len('.yaml')] for path in FRAMEWORKS.iterdir()]


class CatalogParityTests(unittest.TestCase):
    def test_every_artifact_has_one_definition_and_no_definition_is_extra(self):
        self.assertEqual(divergence(catalog_names(), definition_names()), ([], []))

    def test_every_definition_file_is_a_yaml_named_after_an_artifact(self):
        self.assertTrue(all(path.name.endswith('.yaml') and path.is_file() for path in FRAMEWORKS.iterdir()))

    def test_each_unit_has_its_run_and_dev_members_in_the_catalog(self):
        names = set(catalog_names())
        runs = {name for name in names if not name.endswith('-dev')}
        self.assertEqual({f'{name}-dev' for name in runs}, names - runs)


class DivergenceDetectionTests(unittest.TestCase):
    """The comparison itself must fail on a divergence, in both directions."""

    def test_a_missing_definition_is_reported(self):
        self.assertEqual(divergence(['a', 'a-dev'], ['a']), (['a-dev'], []))

    def test_an_extra_definition_is_reported(self):
        self.assertEqual(divergence(['a'], ['a', 'b']), ([], ['b']))

    def test_equal_sets_report_nothing(self):
        self.assertEqual(divergence(['a', 'b'], ['b', 'a']), ([], []))


if __name__ == '__main__':
    unittest.main()
