"""Package -> origin -> recipe mapping over the public ``wolfi-dev/os`` tree.

A recipe is ``<origin>.yaml`` at the root of the repository; the origin comes
from the ``o:`` field of the signed APKINDEX, never from the package name. So
``openjdk-21-jre`` maps to ``openjdk-21.yaml`` and the missing
``openjdk-21-jre.yaml`` is not a signal (REPORT §11.6). When ``<origin>.yaml``
is gone, a package in the same index that *provides* the locked name and whose
own origin has a recipe is a successor (``npm`` -> ``npm-12``, which declares
``provides: npm=...``). Anything else stays inconclusive: "recipe not found,
investigate", never "support ended".

The tree is the root listing of one commit, read in a single request; a
truncated listing makes every mapping inconclusive.
"""
import re

RECIPE_SUFFIX = '.yaml'
OK_STATES = frozenset({'direct', 'subpackage', 'successor_by_provides'})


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


def _successors(index, tree, names, origin):
    """Packages of the index that provide one of ``names`` and whose origin has a recipe."""
    found = {(provider, provider_origin) for key in names for provider, provider_origin in index.providers.get(key, ())
             if provider_origin and provider_origin != origin and provider_origin in tree['recipes']}
    return [{'package': p, 'origin': o, 'recipe': o + RECIPE_SUFFIX} for p, o in sorted(found)]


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
              'successors': [], 'candidates': [], 'level': 'inconclusive', 'reasons': []}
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
        record['successors'] = _successors(index, tree, {name}, None)
        record['reasons'].append('origem não mapeada')
        return record
    if origin in tree['recipes']:
        record['recipe_state'] = 'direct' if origin == name else 'subpackage'
        record['recipe'] = origin + RECIPE_SUFFIX
    else:
        successors = _successors(index, tree, {name, origin}, origin)
        if successors:
            record['recipe_state'] = 'successor_by_provides'
            record['successors'] = successors
            record['recipe'] = successors[0]['recipe']
        else:
            record['recipe_state'] = 'not_found'
            record['candidates'] = [c + RECIPE_SUFFIX for c in _stream_candidates(origin, tree['recipes'])]
            record['reasons'].append('receita não encontrada — investigar')
    if record['recipe_state'] in OK_STATES and record['index_presence'] == 'exact':
        record['level'] = 'ok'
    return record
