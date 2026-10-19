"""Command line: ``distroless-factory`` and ``python -m distroless_factory``.

The only layer that touches the process (arguments, streams, exit status). It
renders catalog results; every rule, including an empty selection, is decided
by the catalog domain.
"""
import argparse
import json
import sys

from distroless_factory import __version__
from distroless_factory.catalog.model import SelectionError

SCHEMA_VERSION = 1
ACCEPTED, REFUSED = 0, 1  # argparse exits 2 on usage errors


def parser():
    root = argparse.ArgumentParser(prog='distroless-factory', description='Factory Distroless V2.')
    root.add_argument('--version', action='version', version=f'%(prog)s {__version__}')
    commands = root.add_subparsers(dest='command', required=True, metavar='COMMAND')
    units = commands.add_parser('units', help='release units of the catalog')
    actions = units.add_subparsers(dest='action', required=True, metavar='ACTION')
    listing = actions.add_parser('list', help='list the canonical release units')
    validate = actions.add_parser('validate', help='validate a selection of catalog artifacts')
    validate.add_argument('names', nargs='*', metavar='ARTIFACT')
    for command in (listing, validate):
        command.add_argument('--format', choices=('text', 'json'), default='text')
    return root


def unit_document(unit):
    return {'unit_id': unit.unit_id, 'runtime': unit.runtime, 'dev': unit.dev,
            'members': list(unit.members)}


def write_json(document):
    print(json.dumps({'schema_version': SCHEMA_VERSION, **document}, indent=2))


def write_units(units):
    width = max(len(unit.unit_id) for unit in units)
    for unit in units:
        print(f'{unit.unit_id:<{width}}  {" ".join(unit.members)}')


def list_units(catalog, output):
    units = catalog.canonical_units()
    if output == 'json':
        write_json({'units': [unit_document(unit) for unit in units]})
    else:
        write_units(units)
        print(f'{len(units)} units, {sum(len(unit.members) for unit in units)} artifacts')
    return ACCEPTED


def validate_units(catalog, names, output):
    try:
        selection = catalog.validate_selection(list(names))
    except SelectionError as refused:
        if output == 'json':
            write_json({'valid': False, 'issues': [
                {'code': str(issue.code), 'subject': issue.subject, 'detail': issue.detail}
                for issue in refused.issues]})
        else:
            print(f'refused: {len(refused.issues)} issue(s)', file=sys.stderr)
            for issue in refused.issues:
                print(f'{issue.code}: {issue.detail}', file=sys.stderr)
        return REFUSED
    if output == 'json':
        write_json({'valid': True, 'units': [unit_document(unit) for unit in selection.units],
                    'artifacts': list(selection.artifacts)})
    else:
        print(f'accepted: {len(selection.units)} units, {len(selection.artifacts)} artifacts')
        write_units(selection.units)
    return ACCEPTED


def main(argv=None, *, catalog=None):
    """Run one command and return its exit status.

    ``catalog`` defaults to the catalog domain module; tests pass a stand-in.
    """
    args = parser().parse_args(argv)
    if catalog is None:
        from distroless_factory.catalog import units as catalog
    if args.action == 'list':
        return list_units(catalog, args.format)
    return validate_units(catalog, args.names, args.format)
