"""Package -> origin -> recipe: the REPORT §11.6 cases and the edge cases of the request."""
import json
import unittest

from tools.wolfi_monitor import apkindex, recipes
from tools.wolfi_monitor.tests import read_fixture


def index_from(text, arch='x86_64'):
    return apkindex.Index(apkindex.parse_records(text), arch)


def tree_of(*stems, truncated=False):
    return {'tree_sha': 't', 'truncated': truncated, 'recipes': set(stems)}


class RealFixturesTest(unittest.TestCase):
    """Real index and tree excerpts (collection of 2026-11-03)."""

    def setUp(self):
        self.index = index_from(read_fixture('APKINDEX-amostra.txt').decode())
        self.tree = recipes.root_recipes(json.loads(read_fixture('arvore-amostra.json')))

    def test_tree_keeps_root_recipes_only(self):
        self.assertEqual(self.tree['recipes'],
                         {'ca-certificates', 'npm-12', 'openjdk-21', 'tzdata', 'wolfi-baselayout'})
        self.assertFalse(self.tree['truncated'])

    def test_openjdk_21_jre_is_a_subpackage_not_an_alarm(self):
        row = recipes.map_package('openjdk-21-jre', '21.0.12.1-r2', self.index, self.tree)
        self.assertFalse(row['name_recipe_present'])  # openjdk-21-jre.yaml: the "404"
        self.assertEqual((row['origin'], row['recipe_state'], row['recipe'], row['level']),
                         ('openjdk-21', 'subpackage', 'openjdk-21.yaml', 'ok'))

    def test_npm_maps_to_its_successor_not_an_alarm(self):
        row = recipes.map_package('npm', '12.0.2-r0', self.index, self.tree)
        self.assertFalse(row['name_recipe_present'])  # npm.yaml: the "404"
        self.assertEqual((row['origin'], row['recipe_state'], row['recipe'], row['level']),
                         ('npm', 'successor_by_provides', 'npm-12.yaml', 'ok'))
        self.assertEqual(row['successors'], [{'package': 'npm-12', 'origin': 'npm-12', 'recipe': 'npm-12.yaml'}])

    def test_recipe_gone_and_no_successor_is_inconclusive(self):
        # nodejs-22.yaml is not in the tree of 2026-11-03; nothing in the excerpt provides nodejs-22
        row = recipes.map_package('nodejs-22', '22.23.2-r1', self.index, self.tree)
        self.assertEqual((row['recipe_state'], row['level']), ('not_found', 'inconclusive'))
        self.assertIn('receita não encontrada — investigar', row['reasons'])

    def test_direct_recipe(self):
        row = recipes.map_package('tzdata', '2026e-r0', self.index, self.tree)
        self.assertEqual((row['recipe_state'], row['recipe'], row['level']), ('direct', 'tzdata.yaml', 'ok'))


class EdgeCasesTest(unittest.TestCase):
    INDEX = ('P:jre\nV:1.0-r0\no:jdk\n\n'
             'P:old\nV:2.0-r3\no:old\n\n'
             'P:new\nV:3.0-r0\no:new\np:old=3.0-r0 cmd:old=3.0-r0\n\n'
             'P:lonely\nV:1-r0\no:lonely\n\n'
             'P:twin\nV:1-r0\no:a\n\nP:twin\nV:2-r0\no:b\n\n'
             'P:stream\nV:1-r0\no:stream\n\n')

    def setUp(self):
        self.index = index_from(self.INDEX)

    def test_subpackage_with_origin_different_from_name(self):
        row = recipes.map_package('jre', '1.0-r0', self.index, tree_of('jdk'))
        self.assertEqual((row['recipe_state'], row['level'], row['name_recipe_present']), ('subpackage', 'ok', False))

    def test_renamed_package(self):
        row = recipes.map_package('old', '2.0-r3', self.index, tree_of('new'))
        self.assertEqual((row['recipe_state'], row['recipe'], row['level']), ('successor_by_provides', 'new.yaml', 'ok'))

    def test_renamed_package_whose_successor_lost_its_recipe(self):
        row = recipes.map_package('old', '2.0-r3', self.index, tree_of('other'))
        self.assertEqual((row['recipe_state'], row['level']), ('not_found', 'inconclusive'))

    def test_cmd_provides_is_not_a_successor(self):
        index = index_from('P:old\nV:2.0-r3\no:old\n\nP:new\nV:3.0-r0\no:new\np:cmd:old=3.0-r0\n\n')
        row = recipes.map_package('old', '2.0-r3', index, tree_of('new'))
        self.assertEqual(row['recipe_state'], 'not_found')

    def test_recipe_404_with_origin_found(self):
        row = recipes.map_package('jre', '1.0-r0', self.index, tree_of('jdk'))
        self.assertFalse(row['name_recipe_present'])
        self.assertEqual(row['level'], 'ok')

    def test_recipe_404_with_origin_not_found(self):
        row = recipes.map_package('ghost', '1-r0', self.index, tree_of('jdk'))
        self.assertEqual((row['index_presence'], row['recipe_state'], row['level']),
                         ('name_absent', 'origin_unknown', 'inconclusive'))
        self.assertIn('origem não mapeada', row['reasons'])

    def test_package_out_of_the_index_with_a_provider_is_still_inconclusive(self):
        index = index_from('P:new\nV:3.0-r0\no:new\np:gone=3.0-r0\n\n')
        row = recipes.map_package('gone', '1-r0', index, tree_of('new'))
        self.assertEqual((row['recipe_state'], row['level']), ('origin_unknown', 'inconclusive'))
        self.assertEqual(row['successors'][0]['recipe'], 'new.yaml')

    def test_locked_version_out_of_the_index(self):
        row = recipes.map_package('lonely', '0.9-r0', self.index, tree_of('lonely'))
        self.assertEqual((row['index_presence'], row['origin'], row['recipe_state'], row['level']),
                         ('version_absent', 'lonely', 'direct', 'inconclusive'))

    def test_version_absent_with_ambiguous_origins(self):
        row = recipes.map_package('twin', '3-r0', self.index, tree_of('a', 'b'))
        self.assertEqual((row['origin'], row['recipe_state']), (None, 'origin_unknown'))

    def test_stream_candidates_are_listed_but_not_trusted(self):
        row = recipes.map_package('stream', '1-r0', self.index, tree_of('stream-2', 'stream-2.1', 'streamx'))
        self.assertEqual((row['recipe_state'], row['level']), ('not_found', 'inconclusive'))
        self.assertEqual(row['candidates'], ['stream-2.yaml', 'stream-2.1.yaml'])

    def test_sources_unavailable(self):
        self.assertEqual(recipes.map_package('jre', '1.0-r0', None, tree_of('jdk'))['recipe_state'],
                         'index_unavailable')
        self.assertEqual(recipes.map_package('jre', '1.0-r0', self.index, None)['recipe_state'], 'tree_unavailable')
        row = recipes.map_package('jre', '1.0-r0', self.index, tree_of('jdk', truncated=True))
        self.assertEqual((row['recipe_state'], row['level'], row['name_recipe_present']),
                         ('tree_truncated', 'inconclusive', None))

    def test_bad_tree_response(self):
        with self.assertRaises(ValueError):
            recipes.root_recipes({'message': 'Not Found'})


if __name__ == '__main__':
    unittest.main()
