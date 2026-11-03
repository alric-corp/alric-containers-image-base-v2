"""Package -> origin -> recipe mapping over the public ``wolfi-dev/os`` tree.

A recipe is ``<origin>.yaml`` at the root of the repository. The origin comes
from the ``o:`` field of the signed APKINDEX, never from the package name, so
``openjdk-21-jre`` maps to ``openjdk-21.yaml`` and a missing
``openjdk-21-jre.yaml`` is not a signal (REPORT §11.6).

When ``<origin>.yaml`` is gone, a rename is stated only when the index shows
it. apk-package(5) (apk-tools ``doc/apk-package.5.scd`` at commit
``84f46aecf4100b943c55eeab327da9ba28aff1d1``) defines *origin* as "Package's
source package name". It says a provided name with a version makes "the solver
... treat it as-if a real package with the provided name is installed" and the
provider "the single possible owner for the provided name". Without a version,
"the package is not considered to own provided name", and the name is "a
virtual package name". So a successor is accepted only when one source package
owns the locked package itself: a package of the same index provides
``<name>=<locked version>``, and its own origin has a recipe in the tree, and
no other origin does the same.

These links are kept as candidates, and the row stays inconclusive ("recipe
not found, investigate", never "support ended", and never a finding):

- a provider of the origin name only (a binary name, not the source package);
- a non-versioned (virtual) item;
- an item of another version;
- a provider whose origin has no recipe;
- several origins that qualify.

The tree is the root listing of one commit, read in a single request; a
truncated listing makes every mapping inconclusive.
"""
import re

RECIPE_SUFFIX = '.yaml'
OK_STATES = frozenset({'direct', 'subpackage', 'successor_by_provides'})
_RELATION_TEXT = {
    'same_version': 'provê o nome travado na versão travada',
    'other_version': 'provê o nome travado em outra versão',
    'virtual': 'provê o nome travado sem versão (nome virtual)',
    'origin_only': 'provê só o nome da origem, não o pacote travado',
}


def root_recipes(tree):
    """Recipe stems at the root of a GitHub git tree response."""
    entries = tree.get('tree') if isinstance(tree, dict) else None
    if not isinstance(entries, list):
        raise ValueError('resposta de árvore sem a lista tree')
    stems = set()
    for entry in entries:
        path = entry.get('path', '')
        if entry.get('type') == 'blob' and '/' not in path and path.endswith(RECIPE_SUFFIX) \
                and not path.startswith('.'):
            stems.add(path[:-len(RECIPE_SUFFIX)])
    return {'tree_sha': tree.get('sha'), 'truncated': bool(tree.get('truncated')), 'recipes': stems}


def _providers(index, tree, name, version, origin):
    """Every package of the index that provides the locked name or its origin, with the kind of link."""
    found = {}
    for key in dict.fromkeys(k for k in (name, origin) if k):
        for package, package_version, package_origin, provided_version in index.providers.get(key, ()):
            if package_origin is not None and package_origin == origin:
                continue  # same source package as the locked one: its recipe is the one that is gone
            if key == name:
                relation = ('virtual' if provided_version is None else
                            'same_version' if provided_version == version else 'other_version')
            else:
                relation = 'origin_only'
            entry = {'package': package, 'version': package_version, 'origin': package_origin,
                     'provides': key if provided_version is None else f'{key}={provided_version}',
                     'relation': relation,
                     'recipe': package_origin + RECIPE_SUFFIX
                     if package_origin and package_origin in tree['recipes'] else None}
            entry['link_demonstrated'] = relation == 'same_version' and entry['recipe'] is not None
            found[(package, package_version, entry['provides'])] = entry
    return [found[k] for k in sorted(found)]


def _describe(provider):
    recipe = provider['recipe'] or f'{provider["origin"]}{RECIPE_SUFFIX} ausente'
    return f'{provider["package"]} {provider["version"]} ({provider["provides"]}; ' \
           f'{_RELATION_TEXT[provider["relation"]]}; receita {recipe})'


def _stream_candidates(origin, recipes):
    pattern = re.compile(re.escape(origin) + r'-[0-9][0-9.]*$')
    return sorted(r for r in recipes if pattern.match(r))


def map_package(name, version, index, tree):
    """Mapping record of one locked public-channel package on one architecture.

    ``index`` is an ``apkindex.Index`` for the package architecture (or None when
    the index is unavailable or unverified); ``tree`` is ``root_recipes`` output
    (or None when unavailable).
    """
    record = {'name': name, 'version': version, 'index_presence': None, 'origin': None,
              'recipe_state': None, 'recipe': None, 'name_recipe_present': None,
              'successors': [], 'providers': [], 'candidates': [], 'level': 'inconclusive', 'reasons': []}
    if tree is not None and not tree['truncated']:
        record['name_recipe_present'] = name in tree['recipes']
    if index is None:
        record.update(index_presence='not_checked', recipe_state='index_unavailable',
                      reasons=['índice indisponível ou não verificado'])
        return record
    exact = index.exact(name, version)
    if exact is not None:
        record['index_presence'] = 'exact'
        record['origin'] = exact.get('o')
    elif index.has_name(name):
        record['index_presence'] = 'version_absent'
        origins = index.origins_of(name)
        record['origin'] = origins[0] if len(origins) == 1 else None
        record['reasons'].append('versão travada fora do índice atual (retirada executada, '
                                 'atraso de sincronização ou erro: investigar)')
    else:
        record['index_presence'] = 'name_absent'
        record['reasons'].append('pacote fora do índice atual')
    if tree is None:
        record.update(recipe_state='tree_unavailable')
        record['reasons'].append('árvore de receitas indisponível')
        return record
    if tree['truncated']:
        record.update(recipe_state='tree_truncated')
        record['reasons'].append('árvore de receitas truncada')
        return record
    origin = record['origin']
    if origin is None:
        record['recipe_state'] = 'origin_unknown'
        record['providers'] = _providers(index, tree, name, version, None)
        record['reasons'].append('origem não mapeada')
        return record
    if origin in tree['recipes']:
        record['recipe_state'] = 'direct' if origin == name else 'subpackage'
        record['recipe'] = origin + RECIPE_SUFFIX
    else:
        providers = _providers(index, tree, name, version, origin)
        proven = [p for p in providers if p['link_demonstrated']]
        origins = sorted({p['origin'] for p in proven})
        record['providers'] = providers
        if len(origins) == 1:
            record['recipe_state'] = 'successor_by_provides'
            record['successors'] = proven
            record['recipe'] = proven[0]['recipe']
        else:
            record['recipe_state'] = 'successor_unproven' if providers else 'not_found'
            record['candidates'] = [c + RECIPE_SUFFIX for c in _stream_candidates(origin, tree['recipes'])]
            record['reasons'].append('receita não encontrada — investigar')
            if len(origins) > 1:
                record['reasons'].append(f'vários provedores de {name}={version} com receitas distintas '
                                         f'({", ".join(o + RECIPE_SUFFIX for o in origins)}): '
                                         f'sucessor não determinado')
            elif providers:
                record['reasons'].append('provedor sem vínculo demonstrado com o pacote travado: '
                                         + '; '.join(_describe(p) for p in providers))
    if record['recipe_state'] in OK_STATES and record['index_presence'] == 'exact':
        record['level'] = 'ok'
    return record
