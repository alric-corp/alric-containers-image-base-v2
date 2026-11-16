#!/usr/bin/env python3
"""Existing real captures as the inputs of the plan resolver (#179): what translates, and what is a gap.

Usage (reads a manifest and the captures it names, writes one JSON report, collects nothing)::

    python pipeline/scripts/execution_plan_inputs.py --manifest MANIFEST.json --captures DIR [--out REPORT.json]

The plan resolver takes facts of each unit, each with the commit, the run, the attempt and the
evidence it came from, and an explicit previous state. The reads that exist were made by other
tools, each in its own format. This module translates the ones that have a translation and
names, unit by unit and field by field, what stays a gap: the field the plan requires, the real
source that could give it, and what is still absent. It never fills a field to make a unit
eligible, never writes a run that did not happen, and never reads absence as nothing to do:
it does not classify units at all; that is the resolver's.

The manifest, version 1 (every field required, an unknown field refused):

* {schema_version: 1, environment: "DEV", source_sha, units, captures}. units is the catalog as
  the caller read it, [{unit, members}], in catalog order: this module reads no catalog.
* capture: {name, kind, sha256, bytes, provenance}. name is a file name; kind is one of KINDS;
  sha256 and bytes are of the body as it is handed in; provenance is null, or {sha, run,
  attempt} of the workflow run that produced the capture.

What each kind gives:

* INDEPENDENT_READ, the report of the independent DEV read: release CURRENT for a unit when the
  read is complete, ended with exit 0 and shows every member present, its state and stable
  linked to the release. A read that is not complete gives nothing: neither CURRENT nor ABSENT.
* SCAN_BATCH_SUMMARY, the summary of a build run: scan PASSED for a unit when the summary is
  complete, has no error and every member has both platforms CLEAN. Findings are not a
  failure here: no policy judged them, and this module is not a second classifier.
* PREVIOUS_STATE, an explicit previous state in the format of the resolver: passed as it is.
* CATALOG_SUPPORT_DOCUMENT, the native document of the catalog support: passed as it is; its
  validation is the resolver's.
* FACTORY_RELEASE_RECORD, a release record of the Factory: kept in the diagnosis only. It names
  a release and its source commit; it is not the material basis nor the history of the plan.
* WOLFI_COLLECTION, a collection of the Wolfi monitor: kept in the diagnosis only. Without the
  run that made it there is no origin to write; with one, its sources are not yet mapped to
  units here.

Refused, with a code (exit 3): a manifest outside this format; a capture the manifest names
and is not given, or given and not named; a body whose size, SHA-256 or version is not the
declared one; a body that is not of its kind; a capture of another environment or of a unit or
member the catalog does not have; a provenance the body contradicts; the same fact of one unit
given by two captures.

A capture with no provenance is not refused: the facts it would give are gaps, with no run
written. A gap is never an answer about the unit.

Pure: no network, no AWS, no subprocess, no clock. The same captures give the same bytes;
two live collections made at different times are different captures and are not compared.
The times a capture brings are copied to the diagnosis, never read from a clock.

Exit 0: translation produced, gaps included. Exit 3: refused. Exit 2: wrong usage, or the
--out file cannot be created (it is never overwritten).
"""
import sys
sys.dont_write_bytecode = True

import argparse
import hashlib
import json
import re

SCHEMA_VERSION = 1
ENVIRONMENT = 'DEV'
FACTS = ('source', 'components', 'reevaluation', 'release', 'scan', 'block')
FIELDS = FACTS + ('previous_state', 'wolfi')
KINDS = ('INDEPENDENT_READ', 'SCAN_BATCH_SUMMARY', 'PREVIOUS_STATE', 'CATALOG_SUPPORT_DOCUMENT',
         'FACTORY_RELEASE_RECORD', 'WOLFI_COLLECTION')
# The version each kind declares in its body, and the one this module reads.
VERSIONS = {'INDEPENDENT_READ': ('schema_version', 1), 'SCAN_BATCH_SUMMARY': ('schema_version', 1),
            'PREVIOUS_STATE': ('schema_version', 1), 'FACTORY_RELEASE_RECORD': ('schema_version', 1),
            'WOLFI_COLLECTION': ('schema', 1)}
PLATFORMS = ('linux/amd64', 'linux/arm64')
MANIFEST_FIELDS = ('schema_version', 'environment', 'source_sha', 'units', 'captures')
CAPTURE_FIELDS = ('name', 'kind', 'sha256', 'bytes', 'provenance')
PROVENANCE_FIELDS = ('sha', 'run', 'attempt')

SHA = re.compile(r'[0-9a-f]{40}')
HASH = re.compile(r'[0-9a-f]{64}')
NUMBER = re.compile(r'[1-9][0-9]{0,18}')
NAME = re.compile(r'[a-z0-9][a-z0-9-]{0,62}')
FILE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}')

# For each field of the plan: what the resolver requires and the real source that could give it.
REQUIRED = {
    'source': ('SHA-256 of the material build inputs of the unit at the requested commit, with the run that read it',
               'no capture kind gives it: the build keeps its inputs as an artifact only after a build of that commit'),
    'components': ('SHA-256 of the components of the unit (recipes, locks, versions), with the run that read it',
                   'no capture kind gives it: the Wolfi lock manifest names them and is not bound to a run'),
    'reevaluation': ('SHA-256 of the requested assessment, the same when none is requested',
                     'no capture kind gives it: no record of a requested assessment exists'),
    'release': ('CURRENT, ABSENT or UNKNOWN from an explicit read, with the run that read it',
                'INDEPENDENT_READ, for a unit that has a release to read'),
    'scan': ('PASSED, FAILED, ABSENT or UNKNOWN from a recorded scan, with the run that made it',
             'SCAN_BATCH_SUMMARY of a build run'),
    'block': ('CLEAR, BLOCKED or UNKNOWN from a recorded block, with the run that read it',
              'a read of the hold of the state of each member; no capture kind here brings it'),
    'previous_state': ('the explicit previous state of the unit: no successful cycle yet, or the basis of the last one',
                       'PREVIOUS_STATE; the records of the Factory do not have the basis nor the history of the plan'),
    'wolfi': ('ordered reads of the Wolfi components of the unit, with the run that read them (optional for the resolver)',
              'WOLFI_COLLECTION, when it has a run and its sources are mapped to units'),
}
# What is still absent, by the code of the gap.
REMAINS = {
    'NO_CAPTURE': 'no capture of the kind that gives this field was handed in',
    'NO_CAPTURE_KIND': 'a read of this field, made in a run, and a kind here to translate it',
    'NO_RUN_PROVENANCE': 'the run, the attempt and the commit of the run that produced the capture',
    'READ_NOT_COMPLETE': 'a complete read: this one was denied, incomplete or ended with an error',
    'RELEASE_NOT_SHOWN_CURRENT': 'a read that shows the state and stable of every member linked to the release',
    'SCAN_NOT_COMPLETE': 'a complete summary with both platforms of every member of the unit',
    'SCAN_FINDINGS_HAVE_NO_VERDICT': 'a verdict of the scan policy on the findings; none is taken here',
    'NO_PREVIOUS_STATE': 'an explicit previous state of the unit; none is derived',
    'FACTORY_RECORD_IS_NOT_A_PLAN_BASIS': 'the material basis or the cycle history of the plan; a release record has neither',
    'WOLFI_SOURCES_NOT_MAPPED_TO_UNITS': 'the mapping of the collected sources to the units, not written here yet',
}


class Refused(ValueError):
    """The manifest or a capture is outside what this module translates."""

    def __init__(self, code, where):
        super().__init__(f'{code} at {where}')
        self.code, self.where = code, where


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, indent=2, allow_nan=False) + '\n'


def _require(condition, code, where):
    if not condition:
        raise Refused(code, where)


def _is(pattern, value):
    return type(value) is str and pattern.fullmatch(value) is not None


def _label(value):
    return value if _is(FILE, value) else '?'


def _fields(value, required, where):
    _require(type(value) is dict and all(type(key) is str for key in value), 'NOT_AN_OBJECT', where)
    for name in required:
        _require(name in value, 'FIELD_MISSING', f'{where}.{name}')
    for name in sorted(value):
        _require(name in required, 'FIELD_UNKNOWN', f'{where}.{_label(name)}')


def _text(number):
    """A run or an attempt as the resolver takes it: decimal text. A capture may bring a number."""
    if type(number) is int and number > 0:
        number = str(number)
    return number if _is(NUMBER, number) else None


def read_manifest(manifest):
    _fields(manifest, MANIFEST_FIELDS, 'manifest')
    _require(type(manifest['schema_version']) is int and manifest['schema_version'] == SCHEMA_VERSION,
             'SCHEMA_VERSION', 'manifest.schema_version')
    _require(manifest['environment'] == ENVIRONMENT, 'ENVIRONMENT', 'manifest.environment')
    _require(_is(SHA, manifest['source_sha']), 'SOURCE_SHA', 'manifest.source_sha')
    _require(type(manifest['units']) is list and type(manifest['captures']) is list, 'NOT_A_LIST', 'manifest')
    catalog = []
    for unit in manifest['units']:
        _fields(unit, ('unit', 'members'), 'unit ?')
        _require(_is(NAME, unit['unit']) and type(unit['members']) is list and unit['members']
                 and all(_is(NAME, member) for member in unit['members']), 'UNIT', f"unit {_label(unit['unit'])}")
        catalog.append((unit['unit'], tuple(unit['members'])))
    names = [name for name, _ in catalog]
    members = [member for _, listed in catalog for member in listed]
    _require(len(set(names)) == len(names) and len(set(members)) == len(members), 'CATALOG_REPEATS', 'manifest.units')
    captures = []
    for capture in manifest['captures']:
        _fields(capture, CAPTURE_FIELDS, 'capture ?')
        where = f"capture {_label(capture['name'])}"
        _require(_is(FILE, capture['name']), 'CAPTURE_NAME', where)
        _require(type(capture['kind']) is str and capture['kind'] in KINDS, 'KIND_WITHOUT_TRANSLATION', where)
        _require(_is(HASH, capture['sha256']) and type(capture['bytes']) is int and capture['bytes'] >= 0,
                 'CAPTURE_HASH', where)
        provenance = capture['provenance']
        if provenance is not None:
            _fields(provenance, PROVENANCE_FIELDS, f'{where} provenance')
            provenance = {'sha': provenance['sha'], 'run': _text(provenance['run']),
                          'attempt': _text(provenance['attempt'])}
            _require(_is(SHA, provenance['sha']) and provenance['run'] and provenance['attempt'], 'PROVENANCE', where)
        captures.append({'name': capture['name'], 'kind': capture['kind'], 'sha256': capture['sha256'],
                         'bytes': capture['bytes'], 'provenance': provenance})
    listed = sorted(capture['name'] for capture in captures)
    _require(len(set(listed)) == len(listed), 'CAPTURE_REPEATED', 'manifest.captures')
    return {'source_sha': manifest['source_sha'], 'catalog': catalog,
            'captures': sorted(captures, key=lambda capture: capture['name'])}


def _pairs(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError('repeated key')
        value[key] = item
    return value


def _constant(text):
    raise ValueError('not a finite number')


def read_body(capture, data):
    """The body of a capture, only when it is the one the manifest declares and of the version read here."""
    where = f"capture {capture['name']}"
    _require(type(data) is bytes, 'CAPTURE_NOT_GIVEN', where)
    _require(len(data) == capture['bytes'] and hashlib.sha256(data).hexdigest() == capture['sha256'],
             'CAPTURE_HASH_DIVERGES', where)
    try:
        body = json.loads(data.decode('utf-8'), object_pairs_hook=_pairs, parse_constant=_constant)
    except (ValueError, RecursionError):
        raise Refused('CAPTURE_FORM', where) from None
    _require(type(body) is dict, 'CAPTURE_FORM', where)
    if capture['kind'] in VERSIONS:
        key, version = VERSIONS[capture['kind']]
        _require(type(body.get(key)) is int and body[key] == version, 'CAPTURE_VERSION', where)
    return body


def _origin(capture):
    return {'sha': capture['provenance']['sha'], 'run': capture['provenance']['run'],
            'attempt': capture['provenance']['attempt'], 'evidence_sha256': capture['sha256']}


def _independent_read(capture, body, catalog):
    where = f"capture {capture['name']}"
    known = dict(catalog)
    units, members, checks, collector = (body.get(key) for key in ('units', 'members', 'checks', 'collector'))
    _require(type(units) is list and units and all(type(unit) is str for unit in units) and type(members) is list
             and all(type(member) is dict and type(member.get('member')) is str for member in members)
             and type(checks) is list and all(type(check) is dict and type(check.get('check')) is str for check in checks)
             and type(collector) is dict, 'CAPTURE_FORM', where)
    _require(body.get('environment') == ENVIRONMENT, 'CAPTURE_OF_ANOTHER_ENVIRONMENT', where)
    _require(all(unit in known for unit in units) and len(set(units)) == len(units), 'CAPTURE_OF_ANOTHER_UNIT', where)
    _require(sorted(member['member'] for member in members) == sorted(m for unit in units for m in known[unit]),
             'CAPTURE_OF_ANOTHER_UNIT', where)
    provenance = capture['provenance']
    if provenance is not None:
        _require(collector == {'run': f"r{provenance['run']}-a{provenance['attempt']}", 'sha': provenance['sha']},
                 'PROVENANCE_DIVERGES', where)
    passed = {check['check'] for check in checks if check.get('matches') is True}
    note = {'release_id': body.get('release_id'), 'release_source_sha': body.get('source_sha'),
            'read_started_at': body.get('started_at'), 'read_completed_at': body.get('completed_at')}
    for unit in units:
        if provenance is None:
            yield unit, 'release', None, 'NO_RUN_PROVENANCE', note
        elif body.get('complete') is not True or body.get('exit_code') != 0:
            yield unit, 'release', None, 'READ_NOT_COMPLETE', note
        elif all(f'{check}:{member}' in passed for member in known[unit]
                 for check in ('member_present', 'state_links', 'stable_links')):
            yield unit, 'release', 'CURRENT', None, note
        else:
            yield unit, 'release', None, 'RELEASE_NOT_SHOWN_CURRENT', note


def _scan_summary(capture, body, catalog):
    where = f"capture {capture['name']}"
    members, inputs = body.get('members'), body.get('dispatch_inputs')
    _require(type(members) is dict and members and type(inputs) is dict
             and all(type(name) is str and type(entry) is dict and type(entry.get('platforms')) is dict
                     and all(type(platform) is dict for platform in entry['platforms'].values())
                     for name, entry in members.items()), 'CAPTURE_FORM', where)
    known = {member for _, listed in catalog for member in listed}
    _require(all(name in known for name in members), 'CAPTURE_OF_ANOTHER_UNIT', where)
    provenance = capture['provenance']
    if provenance is not None:
        _require(body.get('release_id') == f"r{provenance['run']}-a{provenance['attempt']}"
                 and inputs.get('sha') == provenance['sha'], 'PROVENANCE_DIVERGES', where)
    note = {'release_id': body.get('release_id'), 'scanned_source_sha': inputs.get('sha')}
    for unit, listed in catalog:
        if not any(member in members for member in listed):
            continue
        classes = [platform.get('classification') for member in listed if member in members
                   for platform in members[member]['platforms'].values()]
        whole = all(member in members and sorted(members[member]['platforms']) == sorted(PLATFORMS) for member in listed)
        if provenance is None:
            yield unit, 'scan', None, 'NO_RUN_PROVENANCE', note
        elif body.get('complete') is not True or body.get('errors') != [] or not whole \
                or any(found not in ('CLEAN', 'FINDINGS') for found in classes):
            yield unit, 'scan', None, 'SCAN_NOT_COMPLETE', note
        elif 'FINDINGS' in classes:
            yield unit, 'scan', None, 'SCAN_FINDINGS_HAVE_NO_VERDICT', note
        else:
            yield unit, 'scan', 'PASSED', None, note


def _release_record(capture, body, catalog):
    where = f"capture {capture['name']}"
    _require(body.get('record') == 'release' and type(body.get('unit')) is str and type(body.get('ref')) is dict,
             'CAPTURE_FORM', where)
    _require(body['unit'] in dict(catalog), 'CAPTURE_OF_ANOTHER_UNIT', where)
    yield (body['unit'], 'previous_state', None, 'FACTORY_RECORD_IS_NOT_A_PLAN_BASIS',
           {'release_id': body['ref'].get('release_id'), 'release_source_sha': body.get('source_sha')})


def _wolfi(capture, body, catalog):
    _require(type(body.get('records')) is list, 'CAPTURE_FORM', f"capture {capture['name']}")
    note = {'records': len(body['records']), 'read_started_at': body.get('started_at'),
            'read_completed_at': body.get('finished_at')}
    for unit, _ in catalog:
        yield (unit, 'wolfi', None,
               'NO_RUN_PROVENANCE' if capture['provenance'] is None else 'WOLFI_SOURCES_NOT_MAPPED_TO_UNITS', note)


def _previous(capture, body, catalog):
    where = f"capture {capture['name']}"
    units = body.get('units')
    _require(type(units) is list and all(type(unit) is dict and type(unit.get('unit')) is str for unit in units)
             and sorted(body) == ['schema_version', 'units'], 'CAPTURE_FORM', where)
    names = [unit['unit'] for unit in units]
    _require(all(name in dict(catalog) for name in names), 'CAPTURE_OF_ANOTHER_UNIT', where)
    _require(len(set(names)) == len(names), 'FACT_GIVEN_TWICE', where)
    for unit in units:
        yield unit['unit'], 'previous_state', unit, None, {}


READERS = {'INDEPENDENT_READ': _independent_read, 'SCAN_BATCH_SUMMARY': _scan_summary, 'PREVIOUS_STATE': _previous,
           'FACTORY_RELEASE_RECORD': _release_record, 'WOLFI_COLLECTION': _wolfi}
NO_CAPTURE = dict.fromkeys(FIELDS, 'NO_CAPTURE')
NO_CAPTURE.update(dict.fromkeys(('source', 'components', 'reevaluation', 'block'), 'NO_CAPTURE_KIND'),
                  previous_state='NO_PREVIOUS_STATE')


def _translate(manifest, captures):
    listed = read_manifest(manifest)
    _require(type(captures) is dict, 'CAPTURE_NOT_GIVEN', 'captures')
    names = [capture['name'] for capture in listed['captures']]
    for name in sorted(captures, key=str):
        _require(name in names, 'CAPTURE_NOT_IN_THE_MANIFEST', f'capture {_label(name)}')
    catalog = listed['catalog']
    given = {(unit, field): [] for unit, _ in catalog for field in FIELDS}
    support = None
    for capture in listed['captures']:
        body = read_body(capture, captures.get(capture['name']))
        if capture['kind'] == 'CATALOG_SUPPORT_DOCUMENT':
            _require(support is None, 'FACT_GIVEN_TWICE', f"capture {capture['name']}")
            support = body
            continue
        for unit, field, value, gap, note in READERS[capture['kind']](capture, body, catalog):
            given[unit, field].append({'capture': capture, 'value': value, 'gap': gap, 'note': note})
    observations, previous, diagnosis = [], [], []
    for unit, members in catalog:
        facts, fields = {}, {}
        for field in FIELDS:
            found = given[unit, field]
            translated = [item for item in found if item['gap'] is None]
            _require(len(translated) < 2, 'FACT_GIVEN_TWICE', f'unit {unit} field {field}')
            entry = {'requires': REQUIRED[field][0], 'real_source': REQUIRED[field][1]}
            if translated:
                item = translated[0]
                entry.update(state='TRANSLATED', capture=item['capture']['name'], **item['note'])
                if field == 'previous_state':
                    previous.append(item['value'])
                else:
                    facts[field] = {'value': item['value'], 'origin': _origin(item['capture'])}
                    entry.update(value=item['value'], origin=facts[field]['origin'])
            else:
                gap = found[0]['gap'] if found else NO_CAPTURE[field]
                entry.update(state='GAP', gap=gap, remains=REMAINS[gap],
                             captures=[{'capture': item['capture']['name'], 'gap': item['gap'], **item['note']}
                                       for item in found])
            fields[field] = entry
        if facts:
            observations.append({'unit': unit, 'facts': facts})
        diagnosis.append({'unit': unit, 'members': list(members), 'fields': fields,
                          'every_required_field': all(fields[field]['state'] == 'TRANSLATED'
                                                      for field in FACTS + ('previous_state',))})
    return listed, {'schema_version': 1, 'units': observations}, {'schema_version': 1, 'units': previous}, support, diagnosis


def translate(manifest, captures):
    """The translation as plain data: the inputs of the resolver and the diagnosis; a refusal is data too."""
    report = {'record': 'execution-plan-inputs', 'schema_version': SCHEMA_VERSION, 'accepted': False, 'refusal': None,
              'source_sha': None, 'captures': [], 'observations': None, 'previous_state': None, 'support': None,
              'diagnosis': [], 'summary': {'fields_translated': 0, 'gaps': 0, 'units_with_every_required_field': []}}
    try:
        listed, observations, previous, support, diagnosis = _translate(manifest, captures)
    except Refused as refusal:
        report['refusal'] = {'code': refusal.code, 'where': refusal.where}
        return report
    states = [entry['state'] for unit in diagnosis for entry in unit['fields'].values()]
    report.update(accepted=True, source_sha=listed['source_sha'], captures=listed['captures'], observations=observations,
                  previous_state=previous, support=support, diagnosis=diagnosis,
                  summary={'fields_translated': states.count('TRANSLATED'), 'gaps': states.count('GAP'),
                           'units_with_every_required_field': [unit['unit'] for unit in diagnosis
                                                               if unit['every_required_field']]})
    return report


def main(argv=None, *, stdout=None, stderr=None):
    stdout, stderr = stdout or sys.stdout, stderr or sys.stderr
    parser = argparse.ArgumentParser(
        prog='execution_plan_inputs.py',
        description='Translates existing captures into the inputs of the plan resolver. Collects nothing.')
    parser.add_argument('--manifest', required=True, help='the captures and where each came from, JSON')
    parser.add_argument('--captures', required=True, help='folder with the capture files the manifest names')
    parser.add_argument('--out', help='file to create with the report; default is the standard output')
    try:
        args = parser.parse_args(argv)
    except SystemExit as stop:
        return stop.code if type(stop.code) is int else 2
    manifest, captures = None, {}
    try:
        with open(args.manifest, 'rb') as stream:
            manifest = json.loads(stream.read().decode('utf-8'), object_pairs_hook=_pairs, parse_constant=_constant)
        for capture in manifest.get('captures', []) if type(manifest) is dict else []:
            name = capture.get('name') if type(capture) is dict else None
            if _is(FILE, name):
                try:
                    with open(f'{args.captures}/{name}', 'rb') as stream:
                        captures[name] = stream.read()
                except OSError:
                    pass
    except (OSError, ValueError, RecursionError):
        manifest = None
    report = translate(manifest, captures)
    if manifest is None:
        report['refusal'] = {'code': 'MANIFEST_UNREADABLE', 'where': 'manifest'}
    text = canonical(report)
    if args.out is None:
        stdout.write(text)
    else:
        try:
            with open(args.out, 'x', encoding='utf-8') as stream:
                stream.write(text)
        except (OSError, ValueError) as error:
            stderr.write(f'execution_plan_inputs: the report was not written: {type(error).__name__}\n')
            return 2
    return 0 if report['accepted'] else 3


if __name__ == '__main__':
    sys.exit(main())
