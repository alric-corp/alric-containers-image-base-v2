"""The release unit of a dispatch and its members, read from the catalog of the installed CLI.

The DEV workflows write no unit and no member: they take the ``unit`` of the dispatch and ask the
installed ``distroless-factory`` what its members are. This script never imports the catalog. It
runs ``<cli> units list --format json`` and ``<cli> units validate <names> --format json`` and reads
their JSON, so the answer is the one of the CLI of the dispatched commit, the same catalog ``plan``
reads. Standard library only, no network, no file written.

Usage:

    catalog_unit.py members <cli> <unit>
        The members of the unit, one per line, in catalog order.

    catalog_unit.py digests <cli> <unit> <pairs>
        <pairs> is the text of a dispatch: NAME=sha256:<64 lowercase hex>, separated by blanks.
        Prints NAME=DIGEST, one per line, in catalog order, when the names are exactly the members
        of the unit.

    catalog_unit.py digests <cli> - <pairs>
        The same for a dispatch that names no unit: the unit is the one whose members are exactly
        the names given.

Exit 0 with the lines on standard output; 1 with one line on standard error when the dispatch is
refused or the CLI does not answer as expected; 2 on a usage error.

What a refusal covers: an empty unit, more than one name (one unit per release), any character
outside ``[a-z0-9-]``, a name that is not the ``unit_id`` of a unit (a member such as a ``-dev``
image is not a unit), a unit ``units validate`` does not return as exactly that one unit with the
same members, a member with no digest, a name that is not a member, a name given twice, a digest
that is not ``sha256:`` and 64 lowercase hexadecimal digits, and a pair without ``=``.

What it does not cover: the catalog is the one of the CLI given; a different catalog in another
job or run is not seen here.
"""
import json
import re
import subprocess
import sys

NAME = re.compile(r'[a-z0-9][a-z0-9-]{0,62}')
PAIR = re.compile(r'([a-z0-9][a-z0-9-]{0,62})=(sha256:[0-9a-f]{64})')
SCHEMA_VERSION = 1
CLI_TIMEOUT = 120


class Refused(Exception):
    """The dispatch does not name one unit of the catalog and exactly its member digests."""


def ask_cli(cli):
    """A function that runs ``<cli> units <arguments> --format json`` and returns (exit code, JSON)."""
    def ask(arguments):
        command = [cli, 'units', *arguments, '--format', 'json']
        try:
            done = subprocess.run(command, capture_output=True, text=True, timeout=CLI_TIMEOUT, check=False)
        except (OSError, subprocess.TimeoutExpired) as error:
            raise Refused(f'the CLI could not be run: {type(error).__name__}') from error
        try:
            document = json.loads(done.stdout)
        except ValueError as error:
            raise Refused(f'units {arguments[0]} did not answer JSON (exit {done.returncode})') from error
        return done.returncode, document
    return ask


def _document(ask, arguments):
    code, document = ask(arguments)
    if not isinstance(document, dict) or document.get('schema_version') != SCHEMA_VERSION:
        raise Refused(f'units {arguments[0]} did not answer a schema {SCHEMA_VERSION} document')
    return code, document


def _units(value, what):
    """The (unit_id, members) pairs of a ``units`` list of the CLI, refused unless well formed."""
    if not isinstance(value, list):
        raise Refused(f'{what} has no list of units')
    units = []
    for item in value:
        unit_id, members = (item.get('unit_id'), item.get('members')) if isinstance(item, dict) else (None, None)
        if not isinstance(unit_id, str) or NAME.fullmatch(unit_id) is None or not isinstance(members, list) \
                or not members or any(not isinstance(name, str) or NAME.fullmatch(name) is None for name in members):
            raise Refused(f'{what} has a unit that is not a unit_id with its members')
        units.append((unit_id, tuple(members)))
    names = [name for _, members in units for name in members]
    if len({unit_id for unit_id, _ in units}) != len(units) or len(set(names)) != len(names):
        raise Refused(f'{what} repeats a unit or a member')
    return units


def catalog(ask):
    """The units of the catalog, in catalog order, as (unit_id, members) pairs."""
    code, document = _document(ask, ['list'])
    if code != 0:
        raise Refused(f'units list ended with exit {code}')
    units = _units(document.get('units'), 'units list')
    if not units:
        raise Refused('units list has no unit')
    return units


def validated(ask, names):
    """The single unit ``units validate`` returns for exactly ``names``; any other answer is refused."""
    code, document = _document(ask, ['validate', *names])
    if code != 0 or document.get('valid') is not True:
        issues = document.get('issues')
        codes = sorted({str(issue.get('code')) for issue in issues if isinstance(issue, dict)}) \
            if isinstance(issues, list) else []
        raise Refused(f'units validate refused {" ".join(names)}: {", ".join(codes) or f"exit {code}"}')
    units = _units(document.get('units'), 'units validate')
    if len(units) != 1 or document.get('artifacts') != list(units[0][1]):
        raise Refused(f'units validate did not return exactly one unit for {" ".join(names)}')
    return units[0]


def members_of(ask, unit):
    """The members of ``unit``, in catalog order; the name is checked before any other use."""
    if not isinstance(unit, str) or NAME.fullmatch(unit) is None:
        raise Refused(f'the unit must be one name matching {NAME.pattern}, one unit per release')
    known = catalog(ask)
    members = dict(known).get(unit)
    if members is None:
        owner = [unit_id for unit_id, names in known if unit in names]
        raise Refused(f'{unit} is a member of the unit {owner[0]}, not a unit' if owner
                      else f'{unit} is not a unit of the catalog')
    if validated(ask, members) != (unit, members):
        raise Refused(f'units validate does not return the unit {unit} for its own members')
    return members


def pairs_of(text):
    """The (name, digest) pairs of a dispatch text, refused unless every one is well formed and no name repeats."""
    if not isinstance(text, str):
        raise Refused('the digests must be text')
    pairs = []
    for token in text.split():
        match = PAIR.fullmatch(token)
        if match is None:
            raise Refused('a digest pair is not NAME=sha256:<64 lowercase hex>')
        pairs.append((match[1], match[2]))
    names = [name for name, _ in pairs]
    repeated = sorted({name for name in names if names.count(name) > 1})
    if repeated:
        raise Refused(f'the digests name {", ".join(repeated)} more than once')
    return pairs


def digests_of(members, text):
    """The digest of every member, in catalog order, from the text of a dispatch."""
    given = dict(pairs_of(text))
    missing = [name for name in members if name not in given]
    unknown = [name for name in given if name not in members]
    if missing or unknown:
        raise Refused(f'the digests must name exactly {" ".join(members)}: missing {missing}, not a member {unknown}')
    return [(name, given[name]) for name in members]


def unit_of(ask, text):
    """The unit whose members are exactly the names of a dispatch text that names no unit."""
    names = [name for name, _ in pairs_of(text)]
    if not names:
        raise Refused('the digests name no member')
    unit, members = validated(ask, names)
    if dict(catalog(ask)).get(unit) != members:
        raise Refused(f'units list does not have the unit {unit} with the members units validate returned')
    return unit, members


def main(argv, ask=None, stdout=sys.stdout, stderr=sys.stderr):
    usage = 'usage: catalog_unit.py members <cli> <unit> | digests <cli> <unit or -> <pairs>'
    if len(argv) < 2 or (argv[0], len(argv)) not in (('members', 3), ('digests', 4)):
        print(usage, file=stderr)
        return 2
    ask = ask or ask_cli(argv[1])
    try:
        if argv[0] == 'members':
            lines = list(members_of(ask, argv[2]))
        else:
            members = unit_of(ask, argv[3])[1] if argv[2] == '-' else members_of(ask, argv[2])
            lines = [f'{name}={digest}' for name, digest in digests_of(members, argv[3])]
    except Refused as refused:
        print(f'catalog_unit: {refused}', file=stderr)
        return 1
    stdout.write(''.join(f'{line}\n' for line in lines))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
