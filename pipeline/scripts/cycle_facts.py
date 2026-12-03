#!/usr/bin/env python3
"""Material facts of one unit at a commit (#179): what is built, what is declared, what was asked.

Usage (reads the files of one checkout, writes three files into a folder, builds nothing)::

    python pipeline/scripts/cycle_facts.py produce --cli CLI --root CHECKOUT --unit UNIT --out-dir FOLDER \
        --repository OWNER/NAME --run-id N --run-attempt N --sha SHA --ref REF --workflow-ref TEXT --workflow-sha SHA
    python pipeline/scripts/cycle_facts.py validate --dir FOLDER

`produce` writes `cycle-facts.json` (the facts of the unit at the commit, with no run, time or host: the
same commit gives the same bytes), `cycle-facts-origin.json` (what the caller declares of its run, and the
SHA-256 of the facts) and `SHA256SUMS`. `validate` reads a folder and checks the three files against each
other and each fact against what it is the hash of.

The plan resolver takes three facts of a unit that nothing produced: `source`, `components` and
`reevaluation`. This module computes them from the files of a checkout, with pure functions. Only the
command line opens a file, and only it starts a process: the installed CLI given in `--cli`, asked for
the catalog through `catalog_unit.py`, as the build does. Nothing here reads a network, a service, a
clock or the environment. The seven values of the origin are arguments: whoever calls says which run it
is, and this module checks their form and writes them down.

What each fact is, and what it is not:

* source: SHA-256 of the materials the build of the unit uses at this commit, by path and content: the
  recipe of each member (`pipeline/frameworks/<member>.yaml`), every file its chain of `include:`
  reaches, the melange recipe, its certificates and the signing key of the package source, and the
  digests of the apko and melange images the build workflow pins. It is NOT the hash of the checkout.
* components: SHA-256 of what the recipes DECLARE for each member along the same chain: repositories,
  keyring and packages, in order. It is the same before and after a build.
* reevaluation: SHA-256 of the requests of a new assessment recorded for the unit in
  `pipeline/reevaluation.json`, by the id of each request. (The document is not under `policies/`:
  that folder is exactly the files the core reads, and a promotion compares every file below it
  with what the core read, so a file there that the core does not read would fail that check.)
  A policy read with no request for the unit is a fact: none was asked. A policy that is absent
  or not valid is NOT that fact: the unit gets `NOT_READ` with the reason, the facts are written
  with that gap and are not complete. One entry out of the form makes the whole policy not valid,
  for every unit: an entry that cannot be read may be a request for any of them. The policy is
  checked against the whole catalog, whichever unit is asked for. What describes a request (who,
  when, why, where it was decided) stays in the document and is not in the hash: correcting a
  description is not a new request; a new request is a new entry with a new id.

What the facts do not cover is written in every document (`not_covered`): the versions of the packages
the source serves, which no file here pins, so the hash of `source` does not change when an external
package changes; the steps and flags of the build workflow other than the two pinned images; the
resolved components of a build (its SBOM) and what upstream published (the Wolfi monitor), which are
other evidence, read by other tools; and whether the checkout read is the commit declared, which is
the caller's to check.

Exit codes. `produce`: 0 the facts are complete; 3 the facts were refused (a unit outside the catalog,
a material that is absent, a form this reader does not know) or have a gap, and the three files are
written all the same, so the refusal or the gap is on record and nobody may label them as complete
facts; 2 wrong usage (an argument outside its form, a folder that does not exist or is not empty),
nothing written; 1 the files could not be written, and none of them is left behind. `validate`: 0 the folder is coherent
and the facts are complete; 3 the folder is not coherent, or is coherent with a refusal or a gap
(standard output says which); 2 wrong usage; 1 the folder could not be read.
"""
import argparse
import hashlib
import json
import re
import sys

SCHEMA_VERSION = 1
RECORD = 'cycle-material-facts'
PIPELINE = 'pipeline'
FRAMEWORKS = 'pipeline/frameworks'
# Materials every unit shares: the package the build makes with melange, and what signs the source.
SHARED = ('pipeline/melange/image-base-ca-certificates.yaml', 'pipeline/melange/certificates/manifest.json',
          'pipeline/melange/keys/wolfi-signing.rsa.pub')
SHARED_FOLDERS = ('pipeline/melange/certificates/anchors',)
BUILD_WORKFLOW = '.github/workflows/build-scan-publish-dev.yml'
TOOLS = ('APKO_IMAGE', 'MELANGE_IMAGE')
ROLES = ('RECIPE', 'INCLUDED', 'SHARED')
POLICY = 'pipeline/reevaluation.json'
POLICY_NAME = 'reevaluation'
POLICY_FIELDS = ('policy', 'schema_version', 'entries')
REQUEST_FIELDS = ('id', 'unit', 'requested_on', 'requested_by', 'reason', 'reference')
NOT_READ = ('POLICY_ABSENT', 'POLICY_NOT_VALID')
DECLARED = ('repositories', 'keyring', 'packages')
MAX_INCLUDES = 8
MAX_OUTPUT_BYTES = 4 * 1024 * 1024
# mmap takes `trackfd` from Python 3.13 on. On 3.12 a mapping always keeps a duplicate of its descriptor,
# read-only like it, and only closing the mapping closes that duplicate.
UNTRACKED = {'trackfd': False} if sys.version_info >= (3, 13) else {}
NOT_COVERED = (
    'the versions of the packages the source serves: they are resolved at build time and pinned by no file, '
    'so the hash of source does not change when an external package changes',
    'the steps and flags of the build workflow and the scripts it runs, other than the two pinned images',
    'the resolved components of a build (its SBOM) and what upstream published (the Wolfi monitor)',
    'whether the checkout read is the commit declared: the caller says which commit it is',
)

ORIGIN_RECORD = 'cycle-facts-origin'
ORIGIN_FIELDS = ('repository', 'run_id', 'run_attempt', 'sha', 'ref', 'workflow_ref', 'workflow_sha')
OUTPUT = ('cycle-facts.json', 'cycle-facts-origin.json', 'SHA256SUMS')

SHA = re.compile(r'[0-9a-f]{40}')
HASH = re.compile(r'[0-9a-f]{64}')
NUMBER = re.compile(r'[1-9][0-9]{0,18}')
REPOSITORY = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,99}/[A-Za-z0-9][A-Za-z0-9._-]{0,99}')
REFERENCE = re.compile(r'[\x21-\x7e]{1,512}')
NAME = re.compile(r'[a-z0-9][a-z0-9-]{0,62}')
PATH = re.compile(r'[A-Za-z0-9._][A-Za-z0-9._/-]{0,511}')
CODE = re.compile(r'[A-Z][A-Z0-9_]{0,63}')
REQUEST = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}')
DATE = re.compile(r'[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])')
TEXT = re.compile(r'[\x20-\x7e\u00a0-\ud7ff\ue000-\ufffd]{1,512}')
# What YAML reads as a line break or a mark and this reader does not: a file that has one is refused.
BREAKS = re.compile('[\x00\r\x85\u2028\u2029\ufeff]')
TOP = re.compile(r'([A-Za-z][A-Za-z0-9_-]*):(?:[ \t]+(.*))?')
INCLUDE = re.compile(r'include:[ \t]+([A-Za-z0-9][A-Za-z0-9._/-]{0,199})[ \t]*')
CONTENTS = re.compile(r'contents:[ \t]*(?:[ \t]#.*)?')
SECTION = re.compile(r'  (repositories|keyring|packages):[ \t]*(?:[ \t]#.*)?')
TOKEN = r'[A-Za-z0-9][A-Za-z0-9._:/@+~=<>,-]{0,254}'
ITEM = re.compile(r'    - (?:(' + TOKEN + r')|"(' + TOKEN + r')"|\'(' + TOKEN + r')\')[ \t]*(?:[ \t]#.*)?')
PINNED = re.compile(r'[a-z0-9][a-z0-9./-]{0,199}@sha256:[0-9a-f]{64}')
PIN = re.compile(r'  (APKO_IMAGE|MELANGE_IMAGE):[ \t]+(' + PINNED.pattern + r')[ \t]*')
# One of the two names as a whole word, and the ways a line may USE it without defining it.
NAMED = re.compile(r'(?<![A-Za-z0-9_])(APKO_IMAGE|MELANGE_IMAGE)(?![A-Za-z0-9_])')
USED = re.compile(r'(?:\$\{?|env\.)(APKO_IMAGE|MELANGE_IMAGE)(?![A-Za-z0-9_])')
ENV = re.compile(r'env:[ \t]*(?:[ \t]#.*)?')
# What YAML reads in a quoted text and the eye does not: an escape that names a character, and a line break
# that is escaped, which joins two lines.
ESCAPED = re.compile(r'\\(?:x([0-9A-Fa-f]{2})|u([0-9A-Fa-f]{4})|U([0-9A-Fa-f]{8}))')
CONTINUED = re.compile(r'\\\n[ \t]*')
SPELLED = re.compile(ESCAPED.pattern + '|' + CONTINUED.pattern)
# A line of the top `env`: one plain key and its value, whole in its line. A deeper line would continue a value.
ENV_ENTRY = re.compile(r'  [A-Za-z_][A-Za-z0-9_]*:[ \t]+[^ \t].*')
# An `env` key, at any depth and however it is quoted, with a value in its own line: what it defines is not read.
ENV_IN_ITS_LINE = re.compile(r'[ \t]*(?:-[ \t]+)?["\']?env["\']?[ \t]*:[ \t]*[^# \t].*')
FILE = re.compile(r'[A-Za-z0-9._][A-Za-z0-9._-]{0,99}')
# A value at the left margin that ends on its own line; after it, an indented line would continue it.
CLOSED = re.compile(r'(?:"[^"\\]*"|\'[^\']*\'|\[[^\[\]{}#]*\]|\{[^\[\]{}#]*\}|[^"\'|>\[{&*!#%@`][^#]*?)[ \t]*(?:[ \t]#.*)?')
BLOCK = re.compile(r'[|>][0-9+-]{0,2}[ \t]*(?:[ \t]#.*)?')
NOT_TEXT = re.compile(r'(?i:null|true|false|yes|no|on|off|~)|[-+]?[0-9][0-9._]*|.*:')
MONTHS = (31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)


class Refused(ValueError):
    """The commit, the catalog, a material or an output folder is outside what this module reads."""

    def __init__(self, code, where):
        super().__init__(f'{code} at {where}')
        self.code, self.where = code, where


class Usage(ValueError):
    """An argument of the command line is outside its form: nothing is read and nothing is written."""


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, indent=2, allow_nan=False) + '\n'


def fingerprint(value):
    return hashlib.sha256(canonical(value).encode('utf-8')).hexdigest()


def _require(condition, code, where):
    if not condition:
        raise Refused(code, where)


def _is(pattern, value):
    return type(value) is str and pattern.fullmatch(value) is not None


def _exact(value, keys):
    return type(value) is dict and all(type(key) is str for key in value) and sorted(value) == sorted(keys)


def _plain(path):
    """A path of a material: text in the form of PATH with no empty, current or parent part."""
    return _is(PATH, path) and all(part not in ('', '.', '..') for part in path.split('/'))


def _material(read, path, role):
    data = read(path)
    _require(type(data) is bytes, 'MATERIAL_ABSENT', path)
    return {'path': path, 'role': role, 'sha256': hashlib.sha256(data).hexdigest(), 'bytes': len(data)}, data


def _text(data, path, code):
    """The text of a file this module reads line by line, refused when YAML would see other lines than it does."""
    try:
        text = data.decode('utf-8')
    except UnicodeDecodeError:
        raise Refused('MATERIAL_NOT_TEXT', path) from None
    _require(BREAKS.search(text) is None, code, path)
    return text


def recipe(data, path):
    """(the file a recipe includes or None, the repositories, keyring and packages it declares, in order).

    Only the forms the recipes of this repository have are read. Any other spelling of a line at the left
    margin, of the `include`, of the `contents` block or of one of its items is refused, and so is a value
    at the left margin that goes on in the next lines: a line this reader would skip may be one the build
    reads, and a line it would read may be text inside a value.
    """
    include, found, seen, inside, key, block = None, {name: [] for name in DECLARED}, set(), False, None, False
    for line in _text(data, path, 'RECIPE_FORM').split('\n'):
        if not line.strip(' \t') or line.lstrip(' ').startswith('#'):
            continue
        if not line.startswith(' '):
            top = TOP.fullmatch(line)
            _require(top is not None and top.group(1) not in seen, 'RECIPE_FORM', path)
            seen.add(top.group(1))
            value = (top.group(2) or '').strip(' \t')
            block = value == '' or value.startswith('#') or BLOCK.fullmatch(value) is not None
            _require(block or CLOSED.fullmatch(value) is not None, 'RECIPE_FORM', path)
            inside, key = top.group(1) == 'contents', None
            if top.group(1) == 'include':
                named = INCLUDE.fullmatch(line)
                _require(named is not None and all(part not in ('', '.', '..') for part in named.group(1).split('/')),
                         'INCLUDE_FORM', path)
                include = named.group(1)
            _require(not inside or CONTENTS.fullmatch(line) is not None, 'CONTENTS_FORM', path)
            continue
        _require(block, 'RECIPE_FORM', path)        # under a key that opens a block, never before the first key
        if not inside:
            continue
        section, item = SECTION.fullmatch(line), ITEM.fullmatch(line)
        if section is not None:
            key = section.group(1)
            _require(('contents', key) not in seen, 'CONTENTS_FORM', path)
            seen.add(('contents', key))
            continue
        _require(key is not None and item is not None, 'CONTENTS_FORM', path)
        token = next(group for group in item.groups() if group is not None)
        _require(item.group(1) is None or NOT_TEXT.fullmatch(token) is None, 'CONTENTS_FORM', path)
        found[key].append(token)
    return include, found


def chain_of(member, read):
    """The recipe of a member and every file its includes reach, from the member to the base, with what each declares."""
    path, files = f'{FRAMEWORKS}/{member}.yaml', []
    while True:
        _require(len(files) < MAX_INCLUDES and path not in [entry['path'] for entry, _ in files], 'INCLUDE_CHAIN', path)
        entry, data = _material(read, path, 'RECIPE' if not files else 'INCLUDED')
        include, found = recipe(data, path)
        files.append((entry, found))
        if include is None:
            return files
        path = f'{PIPELINE}/{include}'


def _as_yaml_spells(text):
    """The text with the escapes YAML reads in a quoted text taken for what they name, and where each
    character of that reading is in the text: its place, or None for a character an escape names."""
    spelled, places, at = [], [], 0
    for found in SPELLED.finditer(text):
        spelled.append(text[at:found.start()])
        places.extend(range(at, found.start()))
        digits = [group for group in found.groups() if group is not None]
        code = int(digits[0], 16) if digits else None        # None: a line break that is escaped, which is taken out
        if code is not None and code < 0x110000 and not 0xD800 <= code < 0xE000:
            spelled.append(chr(code))
            places.append(None)
        elif code is not None:                               # an escape that names no character stays as it is
            spelled.append(found.group(0))
            places.extend(range(found.start(), found.end()))
        at = found.end()
    spelled.append(text[at:])
    places.extend(range(at, len(text)))
    return ''.join(spelled), places


def _hidden_name(text):
    """Whether YAML reads the name of a tool in a place where the text does not show that name.

    Each name in the reading with the escapes resolved is checked on its own: it has to start where the text
    shows that name. A name the text shows has no escape and no joined line inside it, so nothing else needs
    to be asked, and one name is never weighed against another.
    """
    shown = {found.start(1) for found in NAMED.finditer(text)}
    spelled, places = _as_yaml_spells(text)
    return any(places[found.start(1)] not in shown for found in NAMED.finditer(spelled))


def tools_of(read):
    """The apko and melange images the build workflow pins by digest in its top `env`, each named exactly once.

    Outside its one pin, the name of a tool may only be used (`$NAME`, `${NAME}`, `env.NAME`). Any other line
    that has the name as text is refused, wherever it is: it may be a second definition that replaces the pin.
    A name YAML reads and the text does not show is refused too: the workflow is read a second time as YAML
    spells it (the escapes `\\x`, `\\u` and `\\U`, and a line break that is escaped), and every name of a tool
    in that reading has to be a name the text shows in the same place. Each one is checked on its own, so no
    other line makes up for it. Every line of the top `env` is one plain key with its value whole in its line:
    a deeper line, which would continue the value of the line before, is refused. An `env` that has its value
    in its own line (an expression, an
    alias, a mapping in one line) is refused wherever it is: what it defines is not read here.
    What this does not see: a name that is put together when the workflow runs (by a script, or by an
    expression). The steps of the workflow are outside these facts, as `not_covered` says.
    """
    text = _text(_material(read, BUILD_WORKFLOW, 'WORKFLOW')[1], BUILD_WORKFLOW, 'TOOL_PIN')
    _require(not _hidden_name(text), 'TOOL_PIN', BUILD_WORKFLOW)
    pins, top, blocks = {}, None, 0
    for line in text.split('\n'):
        if not line.strip(' \t') or line.lstrip(' ').startswith('#'):
            continue
        if not line.startswith((' ', '\t')):
            top = line.split(':', 1)[0].strip(' \t"\'')
            if top == 'env':
                blocks += 1
                _require(ENV.fullmatch(line) is not None and blocks == 1, 'TOOL_PIN', BUILD_WORKFLOW)
        uses = [found.start(1) for found in USED.finditer(line)]
        for named in NAMED.finditer(line):
            if named.start(1) in uses:
                continue
            pin = PIN.fullmatch(line)
            _require(pin is not None and top == 'env' and named.group(1) not in pins, 'TOOL_PIN', named.group(1))
            pins[pin.group(1)] = pin.group(2)
        _require(top != 'env' or not line.startswith((' ', '\t')) or ENV_ENTRY.fullmatch(line) is not None,
                 'TOOL_PIN', BUILD_WORKFLOW)
        _require(ENV_IN_ITS_LINE.fullmatch(line) is None, 'TOOL_PIN', BUILD_WORKFLOW)
    for name in TOOLS:
        _require(name in pins, 'TOOL_PIN', name)
    return pins


def _no_repeated_key(pairs):
    names = [name for name, _ in pairs]
    if len(set(names)) != len(names):
        raise ValueError('a key is repeated')
    return dict(pairs)


def _date(value):
    if not _is(DATE, value):
        return False
    year, month, day = (int(part) for part in value.split('-'))
    leap = month == 2 and year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
    return day <= MONTHS[month - 1] + leap


def _request(entry, units):
    return _exact(entry, REQUEST_FIELDS) and _is(REQUEST, entry['id']) and type(entry['unit']) is str \
        and entry['unit'] in units and _date(entry['requested_on']) \
        and all(_is(TEXT, entry[name]) for name in ('requested_by', 'reason', 'reference'))


def requests_of(read, units):
    """The requests of a new assessment by unit of the catalog, or why the policy could not be read."""
    data = read(POLICY)
    if type(data) is not bytes:
        return None, NOT_READ[0]
    try:
        policy = json.loads(data.decode('utf-8'), object_pairs_hook=_no_repeated_key)
    except (ValueError, RecursionError):
        return None, NOT_READ[1]
    if not _exact(policy, POLICY_FIELDS) or policy['policy'] != POLICY_NAME \
            or type(policy['schema_version']) is not int or policy['schema_version'] != SCHEMA_VERSION \
            or type(policy['entries']) is not list:
        return None, NOT_READ[1]
    seen, found = set(), {unit: [] for unit in units}
    for entry in policy['entries']:
        if not _request(entry, found) or entry['id'] in seen:
            return None, NOT_READ[1]
        seen.add(entry['id'])
        found[entry['unit']].append(dict(entry))
    return found, None


def _of_reevaluation(unit, asked):
    return fingerprint({'unit': unit, 'requests': [entry['id'] for entry in asked]})


def _of_source(materials, tools):
    return fingerprint({'materials': materials, 'tools': tools})


def _role(path, members):
    """The role a material of this path has in the source of a unit with these members."""
    if path in SHARED or path.rsplit('/', 1)[0] in SHARED_FOLDERS:
        return 'SHARED'
    return 'RECIPE' if path in [f'{FRAMEWORKS}/{member}.yaml' for member in members] else 'INCLUDED'


def material_facts(commit, catalog, read, listing, select=None):
    """The document of facts of the units in `select` (every unit of the catalog when it is None).

    `catalog` is [{unit, members}] in catalog order, the whole catalog: the policy is checked against
    every unit it has. read(path) gives the bytes of a file or None; listing(folder) its file names.
    """
    _require(_is(SHA, commit), 'COMMIT', 'commit')
    _require(type(catalog) is list and catalog, 'CATALOG', 'catalog')
    units = []
    for entry in catalog:
        _require(_exact(entry, ('unit', 'members')) and _is(NAME, entry['unit'])
                 and type(entry['members']) in (list, tuple) and entry['members']
                 and all(_is(NAME, member) for member in entry['members']), 'CATALOG', 'catalog')
        units.append((entry['unit'], tuple(entry['members'])))
    names = [unit for unit, _ in units]
    members = [member for _, listed in units for member in listed]
    _require(len(set(names)) == len(names) and len(set(members)) == len(members), 'CATALOG', 'catalog')
    _require(select is None or type(select) in (list, tuple), 'UNIT', 'select')
    chosen = names if select is None else list(select)
    _require(chosen and all(_is(NAME, unit) for unit in chosen) and len(set(chosen)) == len(chosen), 'UNIT', 'select')
    for unit in chosen:
        _require(unit in names, 'UNIT_NOT_IN_THE_CATALOG', unit)
    shared = [_material(read, path, 'SHARED')[0] for path in SHARED]
    for folder in SHARED_FOLDERS:
        listed = listing(folder)
        _require(type(listed) is list, 'MATERIAL_ABSENT', folder)
        _require(all(_is(FILE, name) for name in listed), 'MATERIAL_NAME', folder)
        shared += [_material(read, f'{folder}/{name}', 'SHARED')[0] for name in sorted(listed)]
    tools = tools_of(read)
    requests, why = requests_of(read, names)
    document = []
    for unit, listed in units:
        if unit not in chosen:
            continue
        materials, declared_by_member = {entry['path']: entry for entry in shared}, []
        for member in listed:
            chain = chain_of(member, read)
            parts = [found for _, found in reversed(chain)]
            merged = {name: list(dict.fromkeys(item for part in parts for item in part[name])) for name in DECLARED}
            declared_by_member.append({'member': member, **merged})
            for entry, _ in chain:
                _require(entry['path'] not in materials or materials[entry['path']]['role'] == entry['role'],
                         'INCLUDE_CHAIN', entry['path'])
                materials[entry['path']] = entry
        ordered = [materials[path] for path in sorted(materials)]
        if requests is None:
            reevaluation = {'state': 'NOT_READ', 'reason': why}
        else:
            asked = sorted(requests[unit], key=lambda entry: entry['id'])
            reevaluation = {'state': 'READ', 'requests': asked, 'sha256': _of_reevaluation(unit, asked)}
        document.append({'unit': unit, 'members': list(listed),
                         'source': {'sha256': _of_source(ordered, tools), 'materials': ordered, 'tools': tools},
                         'components': {'sha256': fingerprint(declared_by_member), 'declared': declared_by_member},
                         'reevaluation': reevaluation})
    return {'record': RECORD, 'schema_version': SCHEMA_VERSION, 'commit': commit, 'units': document,
            'not_covered': list(NOT_COVERED)}


def refused_facts(commit, unit, refusal):
    """What is written in the place of the facts when they were refused: the refusal, never a fact."""
    return {'record': RECORD, 'schema_version': SCHEMA_VERSION, 'commit': commit, 'unit': unit,
            'refusal': {'code': refusal.code, 'where': refusal.where}}


def origin_of(declared_origin, facts_sha256, unit):
    """What the caller declares of the run that produced the facts; nothing here is read from an environment."""
    forms = {'repository': REPOSITORY, 'run_id': NUMBER, 'run_attempt': NUMBER, 'sha': SHA, 'ref': REFERENCE,
             'workflow_ref': REFERENCE, 'workflow_sha': SHA}
    _require(type(declared_origin) is dict, 'ORIGIN', 'origin')
    for name in ORIGIN_FIELDS:
        _require(_is(forms[name], declared_origin.get(name)), 'ORIGIN', name)
    _require(_is(NAME, unit) and _is(HASH, facts_sha256), 'ORIGIN', 'unit')
    return {'record': ORIGIN_RECORD, 'schema_version': SCHEMA_VERSION, 'unit': unit, 'facts_sha256': facts_sha256,
            **{name: declared_origin[name] for name in ORIGIN_FIELDS}}


def gap_of(facts):
    """Why a document of facts is not complete, or None when it brings every fact of every unit."""
    if 'refusal' in facts:
        return 'REFUSED:' + facts['refusal']['code']
    for unit in facts['units']:
        if unit['reevaluation']['state'] != 'READ':
            return 'REEVALUATION_NOT_READ:' + unit['reevaluation']['reason']
    return None


def complete(facts):
    """Whether a document of facts brings every fact of every unit: a gap is written, and is not complete."""
    return gap_of(facts) is None


def _checked_unit(entry):
    """One unit of a document of facts: its form, and every hash against what it is the hash of."""
    where = 'units'
    _require(_exact(entry, ('unit', 'members', 'source', 'components', 'reevaluation')) and _is(NAME, entry['unit']),
             'OUTPUT_FORM', where)
    unit, members, source = entry['unit'], entry['members'], entry['source']
    components, reevaluation = entry['components'], entry['reevaluation']
    _require(type(members) is list and members and all(_is(NAME, member) for member in members)
             and len(set(members)) == len(members), 'OUTPUT_FORM', where)
    _require(_exact(source, ('sha256', 'materials', 'tools')) and type(source['materials']) is list
             and all(_exact(material, ('path', 'role', 'sha256', 'bytes')) and _plain(material['path'])
                     and material['role'] in ROLES and _is(HASH, material['sha256'])
                     and type(material['bytes']) is int and material['bytes'] >= 0 for material in source['materials'])
             and _exact(source['tools'], TOOLS) and all(_is(PINNED, pin) for pin in source['tools'].values()),
             'OUTPUT_FORM', 'source')
    paths = [material['path'] for material in source['materials']]
    _require(paths == sorted(set(paths)) and all(path in paths for path in SHARED)
             and all(f'{FRAMEWORKS}/{member}.yaml' in paths for member in members)
             and all(material['role'] == _role(material['path'], members) for material in source['materials']),
             'OUTPUT_FORM', 'source')
    _require(source['sha256'] == _of_source(source['materials'], source['tools']), 'OUTPUT_FACT_DIVERGES', 'source')
    _require(_exact(components, ('sha256', 'declared')) and type(components['declared']) is list
             and [item.get('member') if type(item) is dict else None for item in components['declared']] == members
             and all(_exact(item, ('member',) + DECLARED) and all(
                 type(item[name]) is list and all(_is(TEXT, value) for value in item[name]) for name in DECLARED)
                 for item in components['declared']), 'OUTPUT_FORM', 'components')
    _require(components['sha256'] == fingerprint(components['declared']), 'OUTPUT_FACT_DIVERGES', 'components')
    if _exact(reevaluation, ('state', 'reason')):
        _require(reevaluation['state'] == 'NOT_READ' and reevaluation['reason'] in NOT_READ, 'OUTPUT_FORM', 'reevaluation')
        return unit
    _require(_exact(reevaluation, ('state', 'requests', 'sha256')) and reevaluation['state'] == 'READ'
             and type(reevaluation['requests']) is list
             and all(_request(request, (unit,)) for request in reevaluation['requests']), 'OUTPUT_FORM', 'reevaluation')
    ids = [request['id'] for request in reevaluation['requests']]
    _require(ids == sorted(set(ids)), 'OUTPUT_FORM', 'reevaluation')
    _require(reevaluation['sha256'] == _of_reevaluation(unit, reevaluation['requests']),
             'OUTPUT_FACT_DIVERGES', 'reevaluation')
    return unit


def validate(files):
    """The files of an output folder, as bytes by name (None for what is not a plain file of the three).

    Returns the facts when the three files agree with each other and every hash with its content; raises
    Refused otherwise. Facts that are returned may still be a refusal or have a gap: see `gap_of`.
    """
    _require(type(files) is dict and all(type(name) is str for name in files), 'OUTPUT_FORM', 'folder')
    for name in OUTPUT:
        _require(type(files.get(name)) is bytes, 'OUTPUT_FILE_ABSENT', name)
    _require(sorted(files) == sorted(OUTPUT), 'OUTPUT_FILE_NOT_EXPECTED', 'folder')
    lines = [f'{hashlib.sha256(files[name]).hexdigest()}  {name}\n'.encode('utf-8') for name in OUTPUT[:2]]
    for name, line in zip(OUTPUT[:2], lines):
        _require(line in files[OUTPUT[2]].splitlines(True), 'OUTPUT_HASH_DIVERGES', name)
    _require(files[OUTPUT[2]] == b''.join(lines), 'OUTPUT_HASH_DIVERGES', OUTPUT[2])
    try:
        facts, origin = (json.loads(files[name].decode('utf-8'), object_pairs_hook=_no_repeated_key)
                         for name in OUTPUT[:2])
    except (ValueError, RecursionError):
        raise Refused('OUTPUT_FORM', 'folder') from None
    try:
        again = [canonical(facts).encode('utf-8'), canonical(origin).encode('utf-8')]
    except (ValueError, RecursionError):
        raise Refused('OUTPUT_FORM', 'folder') from None
    _require(again == [files[name] for name in OUTPUT[:2]], 'OUTPUT_NOT_CANONICAL', 'folder')
    _require(type(facts) is dict and facts.get('record') == RECORD and type(facts.get('schema_version')) is int
             and facts['schema_version'] == SCHEMA_VERSION and _is(SHA, facts.get('commit')), 'OUTPUT_FORM', OUTPUT[0])
    if 'refusal' in facts:
        _require(_exact(facts, ('record', 'schema_version', 'commit', 'unit', 'refusal')) and _is(NAME, facts['unit'])
                 and _exact(facts['refusal'], ('code', 'where')) and _is(CODE, facts['refusal']['code'])
                 and _is(TEXT, facts['refusal']['where']), 'OUTPUT_FORM', OUTPUT[0])
        unit = facts['unit']
    else:
        _require(_exact(facts, ('record', 'schema_version', 'commit', 'units', 'not_covered'))
                 and facts['not_covered'] == list(NOT_COVERED) and type(facts['units']) is list
                 and len(facts['units']) == 1, 'OUTPUT_FORM', OUTPUT[0])
        unit = _checked_unit(facts['units'][0])
    _require(_exact(origin, ('record', 'schema_version', 'unit', 'facts_sha256') + ORIGIN_FIELDS)
             and origin['record'] == ORIGIN_RECORD and type(origin['schema_version']) is int
             and origin['schema_version'] == SCHEMA_VERSION, 'OUTPUT_FORM', OUTPUT[1])
    try:
        expected = origin_of(origin, hashlib.sha256(files[OUTPUT[0]]).hexdigest(), unit)
    except Refused:
        raise Refused('OUTPUT_FORM', OUTPUT[1]) from None
    _require(origin == expected and origin['sha'] == facts['commit'], 'OUTPUT_ORIGIN_DIVERGES', OUTPUT[1])
    return facts


def output_of(facts, declared_origin, unit):
    """The bytes of the three files of an output folder, by name, for these facts and this origin."""
    body = canonical(facts).encode('utf-8')
    origin = canonical(origin_of(declared_origin, hashlib.sha256(body).hexdigest(), unit)).encode('utf-8')
    sums = ''.join(f'{hashlib.sha256(data).hexdigest()}  {name}\n' for name, data in zip(OUTPUT[:2], (body, origin)))
    return dict(zip(OUTPUT, (body, origin, sums.encode('utf-8'))))


def produce(unit, declared_origin, catalog, read, listing):
    """(the three files by name, the facts) of one unit: the facts, or the refusal written in their place."""
    origin_of(declared_origin, '0' * 64, unit)        # an origin outside the form is the caller's error: raised
    try:
        facts = material_facts(declared_origin['sha'], catalog, read, listing, select=(unit,))
    except Refused as refusal:
        facts = refused_facts(declared_origin['sha'], unit, refusal)
    files = output_of(facts, declared_origin, unit)
    validate(files)        # what is written is what `validate` accepts, or nothing is written
    return files, facts


# ---- the command line: the only place that opens a file or starts a process ----

_SIBLINGS = {}


def _sibling(name):
    """A module that lives beside this file, loaded by path once: the scripts of the pipeline are not a package."""
    if name not in _SIBLINGS:
        from importlib import util
        import os
        folder = os.path.dirname(os.path.abspath(__file__))
        spec = util.spec_from_file_location(name, os.path.join(folder, name + '.py'))
        module = util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _SIBLINGS[name] = module
    return _SIBLINGS[name]


def catalog_of(ask, unit):
    """The whole catalog the installed CLI answers, as [{unit, members}], or Refused.

    The unit asked for, when the catalog has it, passes the same check the build makes of the unit it
    is given (`members_of`). A unit the catalog does not have is left to `material_facts` to refuse.
    """
    catalog_unit = _sibling('catalog_unit')
    try:
        known = catalog_unit.catalog(ask)
        if unit in dict(known):
            _require(catalog_unit.members_of(ask, unit) == dict(known)[unit], 'CATALOG_NOT_READ', 'catalog')
    except Refused:
        raise
    except Exception:        # the other script, or the process it starts, answered what it does not expect
        raise Refused('CATALOG_NOT_READ', 'catalog') from None
    return [{'unit': name, 'members': list(members)} for name, members in known]


def _ask_cli(cli):
    return _sibling('catalog_unit').ask_cli(cli)


def _reader(root):
    def read(path):
        try:
            with open(f'{root}/{path}', 'rb') as stream:
                return stream.read()
        except (OSError, ValueError):
            return None
    return read


def _lister(root):
    import os

    def listing(folder):
        try:
            return sorted(os.listdir(f'{root}/{folder}'))
        except (OSError, ValueError):
            return None
    return listing


def _folder(directory):
    """The files of an output folder by name; None for an entry that is not one of the three plain files."""
    import os
    files = {}
    for name in sorted(os.listdir(directory)):
        path = os.path.join(directory, name)
        files[name] = None
        if name in OUTPUT and os.path.isfile(path) and not os.path.islink(path):
            with open(path, 'rb') as stream:
                data = stream.read(MAX_OUTPUT_BYTES + 1)
            files[name] = data if len(data) <= MAX_OUTPUT_BYTES else None
    return files


def _run_produce(args, ask, stdout, stderr):
    import mmap
    import os
    declared_origin = {name: getattr(args, name) for name in ORIGIN_FIELDS}
    try:
        origin_of(declared_origin, '0' * 64, args.unit)
    except Refused as refusal:
        raise Usage(f'--{refusal.where.replace("_", "-")} is outside its form') from None
    if not os.path.isdir(args.out_dir):
        raise Usage('--out-dir is not an existing folder')
    if os.listdir(args.out_dir):
        raise Usage('--out-dir is not empty')
    try:
        catalog = catalog_of(ask if ask is not None else _ask_cli(args.cli), args.unit)
    except Refused as refusal:
        catalog, kept = None, refusal
    if catalog is None:
        facts = refused_facts(args.sha, args.unit, kept)
        files = output_of(facts, declared_origin, args.unit)
        validate(files)
    else:
        files, facts = produce(args.unit, declared_origin, catalog, _reader(args.root), _lister(args.root))
    owned = []                         # (path, stat) backed by a live descriptor or mapping until rollback ends
    descriptors = []
    guards = []

    def take_out(path, identity):
        # The reference prevents inode reuse. lstat/unlink still has a namespace race, and a hard link
        # to the original inode has the same identity.
        try:
            if os.path.samestat(os.lstat(path), identity):
                os.unlink(path)
        except OSError:
            stderr.write(f'cycle_facts: {os.path.basename(path)} was left in the folder\n')

    def rollback():
        for path, identity in owned:
            take_out(path, identity)

    def release(resources, close):
        first = None
        for resource in resources:
            try:
                close(resource)
            except (OSError, BufferError) as error:
                if first is None:
                    first = error
        resources.clear()              # never retry a close: even EIO can follow release of the fd
        return first

    def write(stream, data):
        fd = stream.fileno()
        identity = None
        try:
            identity = os.fstat(fd)
            descriptors.append(os.dup(fd))
        except BaseException:
            # The creator is still live. A failed first stat/dup has not enrolled this path in rollback.
            try:
                take_out(stream.name, identity if identity is not None else os.stat(fd))
            except OSError:
                stderr.write(f'cycle_facts: {os.path.basename(stream.name)} was left in the folder\n')
            raise
        owned.append((stream.name, identity))
        stream.write(data)
        stream.flush()

        # 'xb' is write-only. Never follow a substitution or block on a replacement FIFO.
        reader = os.open(stream.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        descriptors.append(reader)
        readable = os.fstat(reader)
        if not os.path.samestat(readable, identity) or not readable.st_size:
            raise OSError('cannot map the nonempty output created by this call')
        try:
            guard = mmap.mmap(reader, 1, access=mmap.ACCESS_READ, **UNTRACKED)
        except ValueError as error:    # the file can become empty between fstat and mmap
            raise OSError('output cannot be mapped') from error
        guards.append(guard)
        os.close(descriptors.pop())     # from here the mapping survives every descriptor close

    failure = None
    try:
        for name in OUTPUT:
            with open(os.path.join(args.out_dir, name), 'xb') as stream:
                try:
                    write(stream, files[name])
                except BaseException as error:
                    failure = error    # keep the first cause even if the stream's close also raises
                    raise
    except BaseException as error:
        if failure is None:
            failure = error
        rollback()                     # any file without a mapping still has its pin

    close_error = release(descriptors, os.close)
    if failure is None and close_error is not None:
        failure = close_error
        rollback()                     # every file has a mapping, including those whose pins closed

    # All FD outcomes and rollback are settled. Private read-only maps export no buffers; CPython
    # does not report munmap's return value. A final guard error cannot authorize another unlink.
    # On 3.12 each close also closes the read-only duplicate its guard keeps, and does not report that close.
    guard_error = release(guards, lambda guard: guard.close())
    if guard_error is not None:
        stderr.write(f'cycle_facts: final mapping release: {type(guard_error).__name__}\n')
    if failure is not None:
        raise failure
    if guard_error is not None:
        raise guard_error
    gap = gap_of(facts)
    report = {'written': list(OUTPUT), 'complete': gap is None,
              'facts_sha256': hashlib.sha256(files[OUTPUT[0]]).hexdigest()}
    stdout.write(canonical(report if gap is None else {**report, 'reason': gap}))
    return 0 if gap is None else 3


def _run_validate(args, stdout):
    try:
        facts = validate(_folder(args.dir))
    except Refused as refusal:
        stdout.write(canonical({'valid': False, 'refusal': {'code': refusal.code, 'where': refusal.where}}))
        return 3
    gap = gap_of(facts)
    stdout.write(canonical({'valid': True, 'complete': True} if gap is None
                           else {'valid': True, 'complete': False, 'reason': gap}))
    return 0 if gap is None else 3


def main(argv=None, *, stdout=None, stderr=None, ask=None):
    """The command line. `ask` replaces the installed CLI in tests; nothing else is injectable."""
    stdout, stderr = stdout or sys.stdout, stderr or sys.stderr
    parser = argparse.ArgumentParser(
        prog='cycle_facts.py', description='Computes the material facts of one unit from a checkout. Builds nothing.')
    commands = parser.add_subparsers(dest='command', required=True)
    make = commands.add_parser('produce', allow_abbrev=False,
                               help='write the facts of a unit, their origin and a manifest into a folder')
    make.add_argument('--cli', required=True, help='the installed distroless-factory of the commit, for the catalog')
    make.add_argument('--root', required=True, help='the checkout to read')
    make.add_argument('--unit', required=True, help='the unit of the catalog')
    make.add_argument('--out-dir', required=True, help='existing empty folder for the three files')
    for name in ORIGIN_FIELDS:
        make.add_argument('--' + name.replace('_', '-'), required=True, help='of the run that calls this, as it declares')
    check = commands.add_parser('validate', allow_abbrev=False,
                                help='check the three files of a folder against each other')
    check.add_argument('--dir', required=True, help='the folder `produce` wrote')
    try:
        args = parser.parse_args(argv)
    except SystemExit as stop:
        return stop.code if type(stop.code) is int else 2
    try:
        for value in vars(args).values():
            if type(value) is str and (chr(0) in value or not value.isprintable()):
                raise Usage('an argument has a character that is not printable')
        if args.command == 'validate':
            return _run_validate(args, stdout)
        return _run_produce(args, ask, stdout, stderr)
    except Usage as usage:
        stderr.write(f'cycle_facts: {usage}\n')
        return 2
    except Refused as refusal:        # what would be written is not what `validate` accepts: nothing is written
        stderr.write(f'cycle_facts: output not written, {refusal.code}\n')
        return 1
    except OSError as error:
        stderr.write(f'cycle_facts: {type(error).__name__}\n')
        return 1


if __name__ == '__main__':
    sys.exit(main())
