"""The release units of a dispatch and their members, read from the catalog of the installed CLI.

The DEV workflows write no unit and no member: they take the ``unit`` of the dispatch, or the
``units`` of a release of two or more units, and ask the installed ``distroless-factory`` what the
members are. This script never imports the catalog. It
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
        The same for a dispatch that names no unit: the names given must be exactly the members
        of one whole unit of the catalog, or of several (a release of two or more units, CL-12
        recorte DEV §4.4). The lines come in catalog order.

    catalog_unit.py members-of-units <cli> <units>
        <units> is the text of a dispatch: two or more unit ids, separated by blanks. Prints the
        members of all of them, one per line, in catalog order, whatever the order given.

    catalog_unit.py signatures <cli> <units> <pairs>
        <pairs> is the text of a dispatch: UNIT=REFERENCE or UNIT=null, separated by blanks, one
        per unit of <units>. REFERENCE is 1 to 512 printable ASCII characters with no blank; null
        says the dispatch names no signature run for that unit (CL-12 recorte DEV §4.3), so the
        text ``null`` is never a reference. Prints UNIT=REFERENCE or UNIT=null, one per line, in
        catalog order.

Exit 0 with the lines on standard output; 1 with one line on standard error when the dispatch is
refused or the CLI does not answer as expected; 2 on a usage error.

What a refusal covers, for one unit: an empty unit, more than one name in ``members`` or in
``digests <unit>`` (one unit is dispatched alone), any character outside ``[a-z0-9-]``, a name that
is not the ``unit_id`` of a unit (a member such as a ``-dev`` image is not a unit), a unit ``units
validate`` does not return as exactly that one unit with the same members, a member with no digest,
a name that is not a member, a name given twice, a digest that is not ``sha256:`` and 64 lowercase
hexadecimal digits, and a pair without ``=``.

For two or more units it also covers: fewer than two units in ``members-of-units`` (one unit is
dispatched with ``members``), a unit given twice, a unit selected in part (``digests -``), units
that ``units validate`` does not return whole with the same members, a signature pair of a name
that is not one of the units, a unit without a pair, a pair given twice, a reference that is not
printable ASCII, and signatures that are all ``null``.

What it does not say: a reference is the run the dispatch names, never a proof that a signature
exists or is valid; that is decided by the TRUST gate of the promotion, digest by digest.

What it does not cover: the catalog is the one of the CLI given; a different catalog in another
job or run is not seen here.
"""
import json
import re
import subprocess
import sys

NAME = re.compile(r'[a-z0-9][a-z0-9-]{0,62}')
PAIR = re.compile(r'([a-z0-9][a-z0-9-]{0,62})=(sha256:[0-9a-f]{64})')
SIGNATURE = re.compile(r'([a-z0-9][a-z0-9-]{0,62})=([\x21-\x7e]{1,512})')
NO_SIGNATURE = 'null'
SCHEMA_VERSION = 1
CLI_TIMEOUT = 120


class Refused(Exception):
    """The dispatch does not name whole units of the catalog and exactly what each mode asks of them."""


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


def _validation(ask, names):
    """The units and the artifacts ``units validate`` answers for ``names``; a refusal of the CLI is refused."""
    code, document = _document(ask, ['validate', *names])
    if code != 0 or document.get('valid') is not True:
        issues = document.get('issues')
        codes = sorted({str(issue.get('code')) for issue in issues if isinstance(issue, dict)}) \
            if isinstance(issues, list) else []
        raise Refused(f'units validate refused {" ".join(names)}: {", ".join(codes) or f"exit {code}"}')
    return _units(document.get('units'), 'units validate'), document.get('artifacts')


def validated(ask, names):
    """The single unit ``units validate`` returns for exactly ``names``; any other answer is refused."""
    units, artifacts = _validation(ask, names)
    if len(units) != 1 or artifacts != list(units[0][1]):
        raise Refused(f'units validate did not return exactly one unit for {" ".join(names)}')
    return units[0]


def validated_units(ask, names):
    """The whole units ``units validate`` returns for exactly ``names``, one or more, in catalog order."""
    units, artifacts = _validation(ask, names)
    members = [name for _, unit_members in units for name in unit_members]
    if not units or artifacts != members or sorted(members) != sorted(names):
        raise Refused(f'units validate did not return whole units for exactly {" ".join(names)}')
    return units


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


def units_of(ask, text):
    """The whole units whose members are exactly the names of a dispatch text that names no unit.

    One unit or several, in catalog order: a release of two or more units is approved with the
    digest of every member of every unit (CL-12 recorte DEV §4.4). A unit named in part is refused.
    """
    names = [name for name, _ in pairs_of(text)]
    if not names:
        raise Refused('the digests name no member')
    units = validated_units(ask, names)
    known = dict(catalog(ask))
    for unit, members in units:
        if known.get(unit) != members:
            raise Refused(f'units list does not have the unit {unit} with the members units validate returned')
    return units


def named_units(ask, text):
    """The two or more units a dispatch text names, in catalog order, as (unit_id, members) pairs."""
    if not isinstance(text, str):
        raise Refused('the units must be text')
    names = text.split()
    if not names or any(NAME.fullmatch(name) is None for name in names):
        raise Refused(f'the units must be unit ids matching {NAME.pattern}, separated by blanks')
    if len(names) < 2:
        raise Refused('a release of one unit is dispatched with its unit, not as units')
    repeated = sorted({name for name in names if names.count(name) > 1})
    if repeated:
        raise Refused(f'the units name {", ".join(repeated)} more than once')
    known = catalog(ask)
    for name in names:
        if name not in dict(known):
            owner = [unit_id for unit_id, members in known if name in members]
            raise Refused(f'{name} is a member of the unit {owner[0]}, not a unit' if owner
                          else f'{name} is not a unit of the catalog')
    chosen = [(unit, members) for unit, members in known if unit in names]
    if validated_units(ask, [name for _, members in chosen for name in members]) != chosen:
        raise Refused(f'units validate does not return the units {" ".join(unit for unit, _ in chosen)} '
                      'for their own members')
    return chosen


def signatures_of(units, text):
    """The signature reference of every unit, or ``null``, in the order of ``units``, from a dispatch text."""
    if not isinstance(text, str):
        raise Refused('the signatures must be text')
    pairs = []
    for token in text.split():
        match = SIGNATURE.fullmatch(token)
        if match is None:
            raise Refused('a signature pair is not UNIT=REFERENCE or UNIT=null, the reference in printable ASCII')
        pairs.append((match[1], match[2]))
    names = [name for name, _ in pairs]
    repeated = sorted({name for name in names if names.count(name) > 1})
    if repeated:
        raise Refused(f'the signatures name {", ".join(repeated)} more than once')
    given = dict(pairs)
    missing = [unit for unit in units if unit not in given]
    unknown = [name for name in given if name not in units]
    if missing or unknown:
        raise Refused(f'the signatures must name exactly {" ".join(units)}: missing {missing}, not a unit {unknown}')
    if all(given[unit] == NO_SIGNATURE for unit in units):
        raise Refused('the signatures name no reference: at least one unit must name its signature run')
    return [(unit, given[unit]) for unit in units]


def main(argv, ask=None, stdout=sys.stdout, stderr=sys.stderr):
    usage = ('usage: catalog_unit.py members <cli> <unit> | digests <cli> <unit or -> <pairs> | '
             'members-of-units <cli> <units> | signatures <cli> <units> <pairs>')
    if len(argv) < 2 or (argv[0], len(argv)) not in (('members', 3), ('digests', 4), ('members-of-units', 3),
                                                     ('signatures', 4)):
        print(usage, file=stderr)
        return 2
    ask = ask or ask_cli(argv[1])
    try:
        if argv[0] == 'members':
            lines = list(members_of(ask, argv[2]))
        elif argv[0] == 'members-of-units':
            lines = [name for _, members in named_units(ask, argv[2]) for name in members]
        elif argv[0] == 'signatures':
            units = [unit for unit, _ in named_units(ask, argv[2])]
            lines = [f'{unit}={reference}' for unit, reference in signatures_of(units, argv[3])]
        else:
            members = ([name for _, unit_members in units_of(ask, argv[3]) for name in unit_members]
                       if argv[2] == '-' else members_of(ask, argv[2]))
            lines = [f'{name}={digest}' for name, digest in digests_of(members, argv[3])]
    except Refused as refused:
        print(f'catalog_unit: {refused}', file=stderr)
        return 1
    stdout.write(''.join(f'{line}\n' for line in lines))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
