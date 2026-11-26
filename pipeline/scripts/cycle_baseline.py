#!/usr/bin/env python3
"""The baseline of a unit that has no readable cycle record, read from evidence kept in the repository (#239, D59 section 7, D60 section 10).

The schedule evaluator decides a unit by comparing the basis of the head with the basis of its **baseline**: the last COMPLETE cycle
record, which is an artifact of a run and expires with the retention. A unit that never had that cycle (or whose record is gone) is
``NO_BASELINE`` and the evaluator decides nothing for it. This module reads another kind of baseline: ``pipeline/cycle-baselines.json``,
a file of the checkout, one entry per unit, each made of **three evidences, all mandatory** about one real release of the unit:

* the **release record** (the create-once record of the release): the SHA-256 of the bytes the independent read found;
* the **independent read of the destination**: the release id, the digests of exactly the members ``{unit, unit-dev}`` and the ``stable``
  of the unit in DEV, which must be the same digests (the candidate is the release the ``stable`` points to; a tag alone is nothing);
* the **attested SBOM of the build**: the SHA-256 of the SBOM artifact of the build run and the packages it resolved (so the baseline does
  not depend on an artifact that expires), with the hash of that list.

It reads and validates; it never writes, calls the network or the cloud. The evaluator reads the file from the checkout it evaluates, with
the ``contents: read`` it already has. A file that is not of the form is an ``Unread`` (every unit that needs it is a HOLD); an entry that is
not of the form is an error of **its unit only**. Nothing here says a unit is unchanged: the entry is only the baseline the evaluator
compares with, and a unit with no valid entry keeps being ``NO_BASELINE`` (or ``HOLD``), never ``NO_CHANGE`` or ``ELIGIBLE``.

What it does not prove: that the release record, the destination or the SBOM are what the entry says **now** (the entry was made from the
reports of an independent read and the SBOM artifact when it was produced; the evaluator has no AWS and checks form and consistency).
"""
import hashlib
import json
import re
from calendar import timegm
from importlib import util
from pathlib import Path
import sys
import time

PATH = 'pipeline/cycle-baselines.json'
KIND = 'cycle-baselines'
SCHEMA = 1
MAX_AGE_BOUNDS = (1, 180)            # the declared age, in days, after which an entry is an expired baseline
RECORD_KINDS = ('independent-read-dev', 'independent-promotion-observation-dev')
ENTRY_FIELDS = {'unit', 'release', 'build_run', 'build_sha', 'release_record', 'independent_read', 'sbom'}
READ_FIELDS = {'record', 'collector_run', 'completed_at', 'members', 'stable'}
SBOM_FIELDS = {'sha256', 'packages_sha256', 'packages'}
PACKAGE_FIELDS = {'package', 'arch', 'version'}
RELEASE = re.compile(r'r([1-9][0-9]{0,17})-a([1-9][0-9]{0,2})')
SHA = re.compile(r'[0-9a-f]{40}')
HEX64 = re.compile(r'[0-9a-f]{64}')
DIGEST = re.compile(r'sha256:[0-9a-f]{64}')
STAMP = re.compile(r'([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z')
DAY_SECONDS = 86400
AGE_FROM = 'independent_read.completed_at'     # the age of an entry is counted from the independent read, not from the build
FUTURE_TOLERANCE_SECONDS = DAY_SECONDS       # an instant this far ahead of the evaluation is a clock skew; further, it is refused
PROVES = (
    'the entry of the unit is of the form: the three evidences are there (the release record, the independent read and the SBOM), the members '
    'are exactly the unit and its -dev, the stable of the unit is the digest of the release, the release is of its build run and the list '
    'of packages hashes to the value it declares',)
DOES_NOT_PROVE = (
    'that the release record, the destination or the SBOM are what the entry says now: the entry was produced from the reports of an '
    'independent read and from the SBOM artifact of the build, and this evaluator has no AWS and does not read them again',
    'that a tag alone is enough: an entry without the release record, the independent read and the SBOM is refused, and a readable '
    'COMPLETE cycle record of the unit always wins over the entry')


class Unread(Exception):
    """The file is not readable or not of the form: no unit takes its baseline from it."""


class Invalid(Exception):
    """An entry is not a baseline: the reason is for the HOLD of its unit."""


def _sibling(name):
    path = Path(__file__).resolve().with_name(f'{name}.py')
    loaded = sys.modules.get(name)
    if loaded is not None and getattr(loaded, '__file__', None) == str(path):
        return loaded
    spec = util.spec_from_file_location(name, path)
    module = util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


necessity = _sibling('cycle_necessity')


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True)


def packages_hash(packages):
    """The SHA-256 of the list of packages of an entry, in its canonical form."""
    return hashlib.sha256(canonical(packages).encode('ascii')).hexdigest()


def strict_json(data):
    """JSON with no repeated key, no NaN or Infinity, from UTF-8 bytes; Unread otherwise."""
    def pairs(items):
        keys = [key for key, _ in items]
        if len(set(keys)) != len(keys):
            raise ValueError('a key is repeated')
        return dict(items)

    def constant(name):
        raise ValueError(f'{name} is not JSON')
    try:
        return json.loads(data.decode('utf-8'), object_pairs_hook=pairs, parse_constant=constant)
    except (UnicodeDecodeError, ValueError, RecursionError) as error:
        raise Unread(f'the file is not strict JSON ({type(error).__name__})') from error


def epoch_of(text):
    """The seconds of an instant written ``YYYY-MM-DDTHH:MM:SSZ``; None when it is not one."""
    found = STAMP.fullmatch(text) if isinstance(text, str) else None
    if found is None:
        return None
    year, month, day, hour, minute, second = (int(part) for part in found.groups())
    if not (1 <= month <= 12 and 1 <= day <= 31 and hour < 24 and minute < 60 and second < 60):
        return None
    try:
        value = timegm((year, month, day, hour, minute, second, 0, 0, 0))
        stamp = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(value))
    except (OverflowError, ValueError):
        return None
    return value if stamp == text else None


def instant(epoch):
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(epoch))


def _members(unit):
    return {unit, unit + '-dev'}


def validate_entry(unit, raw, exclude, now=None):
    """A baseline entry of ``unit``: the dict the evaluator uses; Invalid (with the reason) when it is not one of the three-evidence form."""
    if not isinstance(raw, dict):
        raise Invalid('the entry is not an object')
    missing = sorted(ENTRY_FIELDS - set(raw))
    if missing or set(raw) != ENTRY_FIELDS:
        raise Invalid('the entry lacks ' + ', '.join(missing) if missing else 'the entry has a field that is not of the form')
    if raw['unit'] != unit:
        raise Invalid('the entry names another unit')
    release = RELEASE.fullmatch(raw['release']) if isinstance(raw['release'], str) else None
    if release is None or type(raw['build_run']) is not int or raw['build_run'] != int(release[1]):
        raise Invalid('the release is not a release id of its build run')
    if not isinstance(raw['build_sha'], str) or SHA.fullmatch(raw['build_sha']) is None:
        raise Invalid('the build commit is not a full sha')
    record = raw['release_record']
    if not isinstance(record, dict) or set(record) != {'object_sha256'} or not isinstance(record['object_sha256'], str) \
            or HEX64.fullmatch(record['object_sha256']) is None:
        raise Invalid('the release record evidence is not the sha256 of the record the independent read found')
    read = raw['independent_read']
    if not isinstance(read, dict) or set(read) != READ_FIELDS or read['record'] not in RECORD_KINDS \
            or not isinstance(read['collector_run'], str) or RELEASE.fullmatch(read['collector_run']) is None:
        raise Invalid('the independent read evidence is not of the form')
    completed = epoch_of(read['completed_at'])
    if completed is None:
        raise Invalid('the independent read has no instant of the form YYYY-MM-DDTHH:MM:SSZ')
    if now is not None and completed > now + FUTURE_TOLERANCE_SECONDS:
        raise Invalid('the independent read is dated in the future (more than a day after this evaluation): it would never expire')
    for name in ('members', 'stable'):
        value = read[name]
        if not isinstance(value, dict) or set(value) != _members(unit) \
                or not all(isinstance(item, str) and DIGEST.fullmatch(item) for item in value.values()):
            raise Invalid(f'the independent read {name} are not exactly the digests of {unit} and {unit}-dev')
    if read['stable'] != read['members']:
        raise Invalid('the stable of the unit is not the digest of the release (a tag alone is not a baseline)')
    sbom = raw['sbom']
    if not isinstance(sbom, dict) or set(sbom) != SBOM_FIELDS or not isinstance(sbom['sha256'], str) \
            or HEX64.fullmatch(sbom['sha256']) is None or not isinstance(sbom['packages_sha256'], str) \
            or HEX64.fullmatch(sbom['packages_sha256']) is None or not isinstance(sbom['packages'], list) or not sbom['packages']:
        raise Invalid('the SBOM evidence is not of the form')
    packages, keys = {}, []
    for item in sbom['packages']:
        if not isinstance(item, dict) or set(item) != PACKAGE_FIELDS or not all(isinstance(item[name], str) for name in PACKAGE_FIELDS):
            raise Invalid('a package of the SBOM is not of the form')
        name, arch, version = item['package'], item['arch'], item['version']
        if necessity.PACKAGE_NAME.fullmatch(name) is None or arch not in necessity.ARCHES or necessity.parse_version(version) is None:
            raise Invalid('a package of the SBOM is not of the name, architecture or version grammar')
        if name in exclude:
            raise Invalid('a package of the SBOM is one of the Factory: only the Wolfi packages are the baseline')
        keys.append((name, arch))
        packages[(name, arch)] = version
    if keys != sorted(set(keys)):
        raise Invalid('the packages of the SBOM are not unique and in order')
    if {arch for _, arch in keys} != set(necessity.ARCHES):
        raise Invalid('the SBOM has no package of an architecture')
    if packages_hash(sbom['packages']) != sbom['packages_sha256']:
        raise Invalid('the packages of the SBOM do not hash to the value the entry declares')
    return {'unit': unit, 'release': raw['release'], 'build_run': raw['build_run'], 'build_sha': raw['build_sha'],
            'release_record': dict(record), 'completed': completed, 'completed_at': read['completed_at'],
            'collector_run': read['collector_run'], 'members': dict(read['members']),
            'sbom': {'sha256': sbom['sha256'], 'packages_sha256': sbom['packages_sha256'], 'count': len(packages)},
            'packages': packages}


def load(data, units, exclude, now=None):
    """The file as the evaluator uses it: ``{'sha256', 'max_age_days', 'entries': {unit: entry}, 'errors': {unit: reason}}``.

    ``units`` are the units of the catalog; ``now`` (the instant of the evaluation) refuses, for that unit, an independent read dated more than
    a day ahead of it. Unread when the file is absent (``data`` is None) or is not of the form; an entry that is not
    valid, or is of a unit that is not in the catalog, is an error of that unit only.
    """
    if data is None:
        raise Unread('the file of the baselines is absent from the checkout')
    document = strict_json(data)
    if not isinstance(document, dict) or set(document) != {'schema_version', 'kind', 'max_age_days', 'baselines'} \
            or document['kind'] != KIND or type(document['schema_version']) is not int or document['schema_version'] != SCHEMA \
            or type(document['max_age_days']) is not int or not MAX_AGE_BOUNDS[0] <= document['max_age_days'] <= MAX_AGE_BOUNDS[1] \
            or not isinstance(document['baselines'], list):
        raise Unread('the file is not of the declared shape (schema, kind, max_age_days, baselines)')
    names = [item.get('unit') if isinstance(item, dict) else None for item in document['baselines']]
    if not all(isinstance(name, str) for name in names) or names != sorted(set(names)):
        raise Unread('the entries are not unique and in the order of their unit')
    known = set(units)
    entries, errors = {}, {}
    for name, raw in zip(names, document['baselines']):
        if name not in known:
            errors[name] = 'the unit is not in the catalog'
            continue
        try:
            entries[name] = validate_entry(name, raw, exclude, now)
        except Invalid as invalid:
            errors[name] = str(invalid)
    return {'sha256': hashlib.sha256(data).hexdigest(), 'max_age_days': document['max_age_days'], 'entries': entries, 'errors': errors}


def age_days(entry, now):
    """Whole days between the independent read of the entry and ``now`` (0 for an instant at most a day ahead, which ``load`` allows)."""
    return max(0, int((now - entry['completed']) // DAY_SECONDS))
