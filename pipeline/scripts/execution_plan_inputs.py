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

* CYCLE_FACTS and CYCLE_FACTS_ORIGIN, the two documents the facts producer writes for one unit
  at one commit (cycle_facts.py): source, components and reevaluation, each with the run the
  origin document names. The pair is validated by the producer itself, which computes every
  hash again; the two are paired by the hash of the facts the origin names. They give a fact
  only when the facts are of the commit of the manifest: facts of another commit are a gap. A
  refusal written in the place of the facts, or a reevaluation that was not read, is a gap and
  never "none requested". The SHA256SUMS of the artifact is not a capture: the manifest already
  binds each file by its hash.
* CYCLE_OBSERVATION, the report of the observer of one cycle (cycle_observer.py): release and
  block of each unit it observed, when the observation is complete and consistent. release is
  CURRENT when every member has its state and its stable linked to the observed release, and
  ABSENT when every member has neither a state nor a stable; anything else is a gap. block is
  the hold of the state of each member: BLOCKED when one has it, CLEAR when every state was
  read and none has it. It never gives the scan: the job of a run is not a verdict, whatever
  its conclusion; the gap names the job and the evidence artifacts of the run. For a release it
  shows CURRENT it also names the build: the run it read by its id for the scan of the unit,
  with its attempt and its commit. This kind reads the report of the observer integrated at
  OBSERVER_CONTRACT. A report is what one run read, in sequence: it is not a proof that the
  cycle concluded, and it authorizes nothing.
* INDEPENDENT_READ, the report of the independent DEV read: release CURRENT for a unit when the
  read is complete, ended with exit 0 and shows every member present, its state and stable
  linked to the release. A read that is not complete gives nothing: neither CURRENT nor ABSENT.
* SCAN_EVIDENCE, the evidence the build of one unit keeps of its scan, one file for each member
  and architecture (evidence-<arch>.json): scan PASSED for a unit when every member has both
  files, each scanned the architecture it names, ended with exit 0 and counted no finding, and
  each is of the image the release has now. Which image that is comes from a CYCLE_OBSERVATION
  that shows the release CURRENT: the digest of stable of each member, and the manifest of
  each platform it read in the index of that digest. Without it, or with evidence of another
  index or of another platform manifest, the scan is a gap. A finding, or an exit that is not
  0, is a gap too: no policy judged it. The body names no run: what ties the evidence to the
  release is the digest of the image, and what ties it to the build is the run the manifest
  declares for the files, which has to be the build the same observation names: the same
  commit, run and attempt. Evidence declared of another run, or an observation that does not
  name its build, is a gap: the run written is never the expected one put in the place of the
  declared one. The file of the archive the files came out of is not handed in here: that they
  came out of the artifact of that run is still what the caller of the manifest says. The
  commit of the build is not compared with the one of the observer, of an operation or of the
  reader workflow: each is its own role. The evidence hash written is of the list of the hashes
  of the files, by member and architecture. PASSED is what the scan of that build recorded when
  it ran: not an assessment of the image now, nor of what the scanner covers.
* SCAN_BATCH_SUMMARY, the summary of a build run: scan PASSED for a unit when the summary is
  complete, has no error and every member has both platforms CLEAN. Findings are not a
  failure here: no policy judged them, and this module is not a second classifier.
* PREVIOUS_STATE, an explicit previous state in the format of the resolver: passed as it is,
  with one exception. A unit declared with no successful cycle and no cycle at all is the
  explicit first cycle, and that is taken only for the units of FIRST_CYCLE_PILOT; for another
  unit it is a gap. No history is written here for any unit.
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

Pure: no network, no AWS, no subprocess, no clock; the only module it loads is the facts
producer, which is pure too. The same captures give the same bytes;
two live collections made at different times are different captures and are not compared.
The times a capture brings are copied to the diagnosis, never read from a clock.

Exit 0: translation produced, gaps included. Exit 3: refused. Exit 2: wrong usage, or the
--out file cannot be created (it is never overwritten).
"""
import sys
sys.dont_write_bytecode = True

import argparse
import hashlib
from importlib import util
import json
from pathlib import Path
import re


def _sibling(name):
    """A script of the folder of this file, loaded by its path without touching sys.path."""
    path = Path(__file__).resolve().with_name(f'{name}.py')
    loaded = sys.modules.get(name)
    if loaded is not None and getattr(loaded, '__file__', None) == str(path):
        return loaded
    spec = util.spec_from_file_location(name, path)
    module = util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


producer = _sibling('cycle_facts')

SCHEMA_VERSION = 1
ENVIRONMENT = 'DEV'
FACTS = ('source', 'components', 'reevaluation', 'release', 'scan', 'block')
FIELDS = FACTS + ('previous_state', 'wolfi')
KINDS = ('INDEPENDENT_READ', 'SCAN_BATCH_SUMMARY', 'PREVIOUS_STATE', 'CATALOG_SUPPORT_DOCUMENT',
         'FACTORY_RELEASE_RECORD', 'WOLFI_COLLECTION', 'CYCLE_FACTS', 'CYCLE_FACTS_ORIGIN', 'CYCLE_OBSERVATION',
         'SCAN_EVIDENCE')
# The version each kind declares in its body, and the one this module reads.
VERSIONS = {'INDEPENDENT_READ': ('schema_version', 1), 'SCAN_BATCH_SUMMARY': ('schema_version', 1),
            'PREVIOUS_STATE': ('schema_version', 1), 'FACTORY_RELEASE_RECORD': ('schema_version', 1),
            'WOLFI_COLLECTION': ('schema', 1), 'CYCLE_FACTS': ('schema_version', 1),
            'CYCLE_FACTS_ORIGIN': ('schema_version', 1), 'CYCLE_OBSERVATION': ('schema_version', 1)}
# The only units an explicit first cycle is taken for. Another unit is another decision, and a change here.
FIRST_CYCLE_PILOT = ('python3-13',)
# The commit of the observer (#186), as it was integrated, whose report the kind CYCLE_OBSERVATION reads.
# 08cf7e6b is the commit of #219 slice 1b-1 that last changed the observer (nine steps, the approval by
# policy), integrated by the merge af0d27f6; before it, 0e477ed0 (#186).
OBSERVER_CONTRACT = '08cf7e6b2dc35a2ff107d945595627f27f638e48'
BUILD_LINK = ['RUN_ID']                 # how the observer says it read the build run: by its id, not by a label
IMAGE_NOTES = ('image_digests', 'platform_digests')     # what an observation says of the image a release has now
READ_FOUND, READ_ABSENT = 'FOUND', 'ABSENT_CONFIRMED'       # the two classes of a reading that concluded
SEVERITIES = ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN')       # the counts the scan of one unit writes
LAYOUT = re.compile(r'([a-z0-9][a-z0-9-]{0,62})\.oci')              # the layout the scan of one unit names: its member
PLATFORMS = ('linux/amd64', 'linux/arm64')
MANIFEST_FIELDS = ('schema_version', 'environment', 'source_sha', 'units', 'captures')
CAPTURE_FIELDS = ('name', 'kind', 'sha256', 'bytes', 'provenance')
PROVENANCE_FIELDS = ('sha', 'run', 'attempt')

SHA = re.compile(r'[0-9a-f]{40}')
HASH = re.compile(r'[0-9a-f]{64}')
DIGEST = re.compile(r'sha256:[0-9a-f]{64}')
NUMBER = re.compile(r'[1-9][0-9]{0,18}')
NAME = re.compile(r'[a-z0-9][a-z0-9-]{0,62}')
FILE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}')

# For each field of the plan: what the resolver requires and the real source that could give it.
REQUIRED = {
    'source': ('SHA-256 of the material build inputs of the unit at the requested commit, with the run that read it',
               'CYCLE_FACTS with its CYCLE_FACTS_ORIGIN, of a run of the facts workflow at that commit'),
    'components': ('SHA-256 of the components of the unit (recipes, locks, versions), with the run that read it',
                   'CYCLE_FACTS with its CYCLE_FACTS_ORIGIN: the components the recipes declare; the versions the '
                   'package source serves are not in it'),
    'reevaluation': ('SHA-256 of the requested assessment, the same when none is requested',
                     'CYCLE_FACTS with its CYCLE_FACTS_ORIGIN: the requests recorded for the unit at that commit'),
    'release': ('CURRENT, ABSENT or UNKNOWN from an explicit read, with the run that read it',
                'INDEPENDENT_READ, for a unit that has a release to read, or CYCLE_OBSERVATION'),
    'scan': ('PASSED, FAILED, ABSENT or UNKNOWN from a recorded scan, with the run that made it',
             'SCAN_EVIDENCE of the build of one unit, with a CYCLE_OBSERVATION that shows which image the release '
             'has; or SCAN_BATCH_SUMMARY of the build of a batch'),
    'block': ('CLEAR, BLOCKED or UNKNOWN from a recorded block, with the run that read it',
              'CYCLE_OBSERVATION: the hold of the state of each member'),
    'previous_state': ('the explicit previous state of the unit: no successful cycle yet, or the basis of the last one',
                       'PREVIOUS_STATE; the records of the Factory do not have the basis nor the history of the plan'),
    'wolfi': ('ordered reads of the Wolfi components of the unit, with the run that read them (optional for the resolver)',
              'WOLFI_COLLECTION, when it has a run and its sources are mapped to units'),
}
# What is still absent, by the code of the gap.
REMAINS = {
    'NO_CAPTURE': 'no capture of the kind that gives this field was handed in',
    'NO_RUN_PROVENANCE': 'the run, the attempt and the commit of the run that produced the capture',
    'READ_NOT_COMPLETE': 'a complete read: this one was denied, incomplete or ended with an error',
    'RELEASE_NOT_SHOWN_CURRENT': 'a read that shows the state and stable of every member linked to the release',
    'FACTS_WITHOUT_THEIR_ORIGIN': 'the origin document of these facts, which names the run that produced them',
    'FACTS_OF_ANOTHER_COMMIT': 'facts produced at the commit of the manifest: these are of another commit',
    'FACTS_REFUSED': 'facts of the unit: the producer wrote a refusal in their place',
    'REEVALUATION_NOT_READ': 'a reevaluation document the producer could read at that commit; absent or not valid '
                             'is not none requested',
    'OBSERVATION_NOT_COMPLETE': 'an observation in which every reading concluded and the links agree',
    'STATE_READ_NOT_CONCLUDED': 'the state of every member, read or confirmed absent, with its hold said',
    'SCAN_JOB_IS_NOT_A_VERDICT': 'the recorded scan of the unit; the job of a run says that it ran, not what it found',
    'SCAN_NOT_LINKED_TO_THE_CURRENT_RELEASE': 'an observation that shows the release current, to say which image the '
                                              'scan has to be of',
    'SCAN_OF_ANOTHER_IMAGE': 'scan evidence of the image the release has now: this evidence is of another index, or of '
                             'a platform manifest the observation did not read in it',
    'SCAN_BUILD_NOT_IDENTIFIED': 'an observation that names the build of the release: the run it read by its id, '
                                 'with its attempt and its commit',
    'SCAN_OF_ANOTHER_BUILD': 'scan evidence declared of the build the observation names: the commit, the run or the '
                             'attempt declared for this evidence is another',
    'FIRST_CYCLE_OUTSIDE_THE_PILOT': 'a previous state with the basis of a successful cycle; an explicit first cycle '
                                     'is taken only for the units of the pilot',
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
        # No successful cycle and no cycle at all is the explicit first cycle: only the pilot has that decision.
        first = unit.get('last_successful', 0) is None and unit.get('cycles', 0) == []
        if first and unit['unit'] not in FIRST_CYCLE_PILOT:
            yield unit['unit'], 'previous_state', None, 'FIRST_CYCLE_OUTSIDE_THE_PILOT', {}
        else:
            yield unit['unit'], 'previous_state', unit, None, {'explicit_first_cycle': True} if first else {}


def _cycle_facts(capture, body, catalog, source_sha, files, origins):
    """The facts of one unit at one commit, with the origin document that names the run that produced them."""
    where, known = f"capture {capture['name']}", dict(catalog)
    paired = origins.get(capture['sha256'])
    if paired is None:
        # Without the origin the producer cannot validate the pair; only the unit is read, to say whose gap it is.
        units = body.get('units')
        unit = body.get('unit') if 'refusal' in body else (
            units[0].get('unit') if type(units) is list and len(units) == 1 and type(units[0]) is dict else None)
        _require(body.get('record') == producer.RECORD and type(unit) is str, 'CAPTURE_FORM', where)
        _require(unit in known, 'CAPTURE_OF_ANOTHER_UNIT', where)
        for field in FACTS[:3]:
            yield unit, field, None, 'FACTS_WITHOUT_THEIR_ORIGIN', {}
        return
    other, origin = paired
    data = (files[capture['name']], files[other['name']])
    sums = ''.join(f'{hashlib.sha256(one).hexdigest()}  {name}\n' for name, one in zip(producer.OUTPUT[:2], data))
    try:
        facts = producer.validate(dict(zip(producer.OUTPUT, data + (sums.encode('utf-8'),))))
    except producer.Refused as refusal:
        raise Refused('FACTS_NOT_COHERENT', f'{where}: {refusal.code}') from None
    refused = 'refusal' in facts
    unit = facts['unit'] if refused else facts['units'][0]['unit']
    _require(unit in known and (refused or tuple(facts['units'][0]['members']) == known[unit]),
             'CAPTURE_OF_ANOTHER_UNIT', where)
    declared = {'sha': origin['sha'], 'run': origin['run_id'], 'attempt': origin['run_attempt']}
    for one in (capture, other):
        _require(one['provenance'] is None or one['provenance'] == declared, 'PROVENANCE_DIVERGES',
                 f"capture {one['name']}")
    note = {'facts_commit': facts['commit'], 'origin_capture': other['name'],
            **{name: origin[name] for name in ('repository', 'ref', 'workflow_ref', 'workflow_sha')}}
    for field in FACTS[:3]:
        if capture['provenance'] is None or other['provenance'] is None:
            yield unit, field, None, 'NO_RUN_PROVENANCE', note
        elif facts['commit'] != source_sha:
            yield unit, field, None, 'FACTS_OF_ANOTHER_COMMIT', note
        elif refused:
            yield unit, field, None, 'FACTS_REFUSED', {**note, 'refusal': facts['refusal']['code']}
        elif field == 'reevaluation' and facts['units'][0][field]['state'] != 'READ':
            yield unit, field, None, 'REEVALUATION_NOT_READ', {**note, 'reason': facts['units'][0][field]['reason']}
        else:
            yield unit, field, facts['units'][0][field]['sha256'], None, note


def _release_seen(states, stable, members):
    if all(states[member].get('read') == READ_FOUND and states[member].get('current_is_release') is True
           and stable[member].get('read') == READ_FOUND and stable[member].get('is_release_digest') is True
           for member in members):
        return 'CURRENT', None
    if all(states[member].get('read') == READ_ABSENT and stable[member].get('read') == READ_ABSENT for member in members):
        return 'ABSENT', None
    return None, 'RELEASE_NOT_SHOWN_CURRENT'


def _block_seen(states, members):
    if any(states[member].get('read') == READ_FOUND and states[member].get('hold') is True for member in members):
        return 'BLOCKED', None
    if all(states[member].get('read') == READ_ABSENT
           or (states[member].get('read') == READ_FOUND and states[member].get('hold') is False) for member in members):
        return 'CLEAR', None
    return None, 'STATE_READ_NOT_CONCLUDED'


def _build_seen(cycle, scan):
    """The build the observation names for the scan of a unit: the commit, the run and the attempt it read; or None."""
    runs = scan.get('runs')
    if scan.get('runs_read') != READ_FOUND or type(runs) is not list or len(runs) != 1 or type(runs[0]) is not dict:
        return None
    build = {'sha': runs[0].get('head_sha'), 'run': _text(runs[0].get('run')), 'attempt': _text(runs[0].get('attempt'))}
    # The run read has to be the one the cycle of the report is of: a report that says two builds names none.
    named = _is(SHA, build['sha']) and build['run'] and build['attempt'] and runs[0].get('linked_by') == BUILD_LINK \
        and (build['run'], build['attempt']) == (_text(cycle.get('build_run')), _text(cycle.get('build_attempt')))
    return build if named else None


def _platforms_seen(publish, stable, members):
    """The manifest of each platform of the image the release has now, as the observation read its index; None where
    it read none: the index of another digest, a read that did not conclude, a platform it did not find."""
    images = publish.get('images') if type(publish) is dict else None
    seen = {}
    for member in members:
        image = images.get(member) if type(images) is dict else None
        read = type(image) is dict and image.get('read') == READ_FOUND and _is(DIGEST, image.get('digest')) \
            and image['digest'] == stable[member].get('digest') and type(image.get('platforms')) is dict \
            and type(image.get('manifests')) is dict
        seen[member] = {platform: image['platforms'].get(platform) if read and image['manifests'].get(platform) == READ_FOUND
                        and _is(DIGEST, image['platforms'].get(platform)) else None for platform in PLATFORMS}
    return seen


def _observation(capture, body, catalog):
    """What the observer of one cycle read of the release and of the hold of each unit; never the scan."""
    where, known = f"capture {capture['name']}", dict(catalog)
    cycle, observer, units = body.get('cycle'), body.get('observer'), body.get('units')
    _require(body.get('record') == 'cycle-observation' and type(cycle) is dict and type(observer) is dict
             and type(units) is list and units, 'CAPTURE_FORM', where)
    _require(body.get('environment') == ENVIRONMENT, 'CAPTURE_OF_ANOTHER_ENVIRONMENT', where)
    seen = []
    for unit in units:
        _require(type(unit) is dict and type(unit.get('unit')) is str and type(unit.get('members')) is list
                 and type(unit.get('steps')) is dict, 'CAPTURE_FORM', where)
        _require(unit['unit'] in known and tuple(unit['members']) == known[unit['unit']] and unit['unit'] not in seen,
                 'CAPTURE_OF_ANOTHER_UNIT', where)
        seen.append(unit['unit'])
    provenance = capture['provenance']
    if provenance is not None:
        _require(observer == {'run': f"r{provenance['run']}-a{provenance['attempt']}", 'sha': provenance['sha']},
                 'PROVENANCE_DIVERGES', where)
    whole = body.get('complete') is True and body.get('consistent') is True
    identity = body.get('identity')
    note = {'observed_release': cycle.get('release'), 'read_started_at': body.get('started_at'),
            'read_completed_at': body.get('completed_at'),
            'identity_binding': identity.get('binding') if type(identity) is dict else None}
    for unit in units:
        members, steps = known[unit['unit']], unit['steps']
        promote, scan = steps.get('promote'), steps.get('scan')
        states, stable = (promote.get(key) if type(promote) is dict else None for key in ('states', 'stable'))
        job = scan.get('job') if type(scan) is dict else None
        _require(all(type(place) is dict and sorted(place) == sorted(members)
                     and all(type(place[member]) is dict for member in members) for place in (states, stable))
                 and type(job) is dict, 'CAPTURE_FORM', f"{where} unit {unit['unit']}")
        artifacts = scan.get('evidence_artifacts')
        listed = artifacts.get('artifacts') if type(artifacts) is dict else None
        seen_of = {
            'release': lambda: _release_seen(states, stable, members) + ({},),
            'block': lambda: _block_seen(states, members) + ({},),
            'scan': lambda: (None, 'SCAN_JOB_IS_NOT_A_VERDICT', {
                'job_read': job.get('read'), 'job_conclusion': job.get('conclusion'),
                'evidence_artifacts': sorted(str(item.get('name')) for item in listed if type(item) is dict)
                if type(listed) is list else []})}
        for field in ('release', 'block', 'scan'):
            if provenance is None:
                yield unit['unit'], field, None, 'NO_RUN_PROVENANCE', note
            elif not whole:
                yield unit['unit'], field, None, 'OBSERVATION_NOT_COMPLETE', note
            else:
                value, gap, more = seen_of[field]()
                if value == 'CURRENT':      # the image the release has now and its build: what a scan of the unit has to be of
                    more = {'image_digests': {member: stable[member].get('digest') for member in members},
                            'platform_digests': _platforms_seen(steps.get('publish'), stable, members),
                            'observed_build': _build_seen(cycle, scan)}
                yield unit['unit'], field, value, gap, {**note, **more}


def _scan_evidence(scans, catalog, current):
    """The scan evidence of the build of one unit, by member and architecture, as the scan of each unit it is of."""
    owner = {member: unit for unit, members in catalog for member in members}
    found = {}
    for capture, body in scans:
        where = f"capture {capture['name']}"
        layout = LAYOUT.fullmatch(body['layout']) if type(body.get('layout')) is str else None
        _require(layout is not None and body.get('platform') in PLATFORMS, 'CAPTURE_FORM', where)
        _require(layout.group(1) in owner, 'CAPTURE_OF_ANOTHER_UNIT', where)
        place = found.setdefault(owner[layout.group(1)], {})
        _require((layout.group(1), body['platform']) not in place, 'FACT_GIVEN_TWICE', where)
        place[layout.group(1), body['platform']] = (capture, body)
    for unit, members in catalog:
        if unit not in found:
            continue
        given = [found[unit][key] for key in sorted(found[unit])]
        runs = [capture['provenance'] for capture, _ in given]
        _require(all(run is None or run == other for run in runs for other in runs if other is not None),
                 'PROVENANCE_DIVERGES', f'unit {unit} field scan')
        listed = [{'member': member, 'platform': platform, 'capture': capture['name'], 'sha256': capture['sha256'],
                   'index_digest': body.get('index_digest'), 'manifest_digest': body.get('manifest_digest'),
                   'exit_code': body.get('exit_code'),
                   'counts': body.get('counts')}
                  for (member, platform), (capture, body) in sorted(found[unit].items())]
        note = {'evidence': listed}
        # One name and one hash for the whole evidence of the unit: the hash is of the list of the hashes of its files.
        whole = {'name': given[0][0]['name'], 'provenance': runs[0], 'sha256': hashlib.sha256(canonical(
            [{name: item[name] for name in ('member', 'platform', 'sha256')} for item in listed]).encode('utf-8')).hexdigest()}
        complete = sorted(found[unit]) == sorted((member, platform) for member in members for platform in PLATFORMS) and all(
            'error' not in body and type(body.get('exit_code')) is int
            and body.get('scanned_architecture') == platform.rpartition('/')[2]
            and type(body.get('index_digest')) is str and type(body.get('manifest_digest')) is str
            and type(body.get('counts')) is dict
            and sorted(body['counts']) == sorted(SEVERITIES)
            and all(type(count) is int and count >= 0 for count in body['counts'].values())
            for (_, platform), (_, body) in found[unit].items())
        if None in runs:
            yield unit, whole, None, 'NO_RUN_PROVENANCE', note
        elif not complete:
            yield unit, whole, None, 'SCAN_NOT_COMPLETE', note
        elif unit not in current:
            yield unit, whole, None, 'SCAN_NOT_LINKED_TO_THE_CURRENT_RELEASE', note
        elif any(item['index_digest'] != current[unit]['image_digests'].get(item['member'])
                 or item['manifest_digest'] != current[unit]['platform_digests'][item['member']][item['platform']]
                 for item in listed):
            yield unit, whole, None, 'SCAN_OF_ANOTHER_IMAGE', {name: current[unit][name] for name in IMAGE_NOTES} | note
        elif current[unit]['observed_build'] is None:
            yield unit, whole, None, 'SCAN_BUILD_NOT_IDENTIFIED', note
        elif runs[0] != current[unit]['observed_build']:
            # The same image may come out of another run: the evidence of that run is not the one of this build.
            yield unit, whole, None, 'SCAN_OF_ANOTHER_BUILD', {**note, 'declared_build': runs[0], **current[unit]}
        elif any(item['exit_code'] != 0 or any(item['counts'].values()) for item in listed):
            yield unit, whole, None, 'SCAN_FINDINGS_HAVE_NO_VERDICT', note
        else:
            yield unit, whole, 'PASSED', None, {**note, **current[unit]}


READERS = {'INDEPENDENT_READ': _independent_read, 'SCAN_BATCH_SUMMARY': _scan_summary, 'PREVIOUS_STATE': _previous,
           'FACTORY_RELEASE_RECORD': _release_record, 'WOLFI_COLLECTION': _wolfi, 'CYCLE_OBSERVATION': _observation}
NO_CAPTURE = dict.fromkeys(FIELDS, 'NO_CAPTURE')
NO_CAPTURE.update(previous_state='NO_PREVIOUS_STATE')


def _translate(manifest, captures):
    listed = read_manifest(manifest)
    _require(type(captures) is dict, 'CAPTURE_NOT_GIVEN', 'captures')
    names = [capture['name'] for capture in listed['captures']]
    for name in sorted(captures, key=str):
        _require(name in names, 'CAPTURE_NOT_IN_THE_MANIFEST', f'capture {_label(name)}')
    catalog = listed['catalog']
    given = {(unit, field): [] for unit, _ in catalog for field in FIELDS}
    support, scans = None, []
    bodies = {capture['name']: read_body(capture, captures.get(capture['name'])) for capture in listed['captures']}
    # An origin document belongs to the facts whose hash it names: one origin for one document of facts.
    origins = {}
    facts_given = {capture['sha256'] for capture in listed['captures'] if capture['kind'] == 'CYCLE_FACTS'}
    for capture in listed['captures']:
        if capture['kind'] == 'CYCLE_FACTS_ORIGIN':
            where, named = f"capture {capture['name']}", bodies[capture['name']].get('facts_sha256')
            _require(_is(HASH, named), 'CAPTURE_FORM', where)
            _require(named in facts_given, 'ORIGIN_WITHOUT_ITS_FACTS', where)
            _require(named not in origins, 'FACT_GIVEN_TWICE', where)
            origins[named] = (capture, bodies[capture['name']])
    for capture in listed['captures']:
        body = bodies[capture['name']]
        if capture['kind'] == 'CATALOG_SUPPORT_DOCUMENT':
            _require(support is None, 'FACT_GIVEN_TWICE', f"capture {capture['name']}")
            support = body
            continue
        if capture['kind'] == 'CYCLE_FACTS_ORIGIN':
            continue
        if capture['kind'] == 'SCAN_EVIDENCE':
            scans.append((capture, body))
            continue
        if capture['kind'] == 'CYCLE_FACTS':
            read = _cycle_facts(capture, body, catalog, listed['source_sha'], captures, origins)
        else:
            read = READERS[capture['kind']](capture, body, catalog)
        for unit, field, value, gap, note in read:
            given[unit, field].append({'capture': capture, 'value': value, 'gap': gap, 'note': note})
    # The image each release has now and the build it came from, as an observation showed them: what the scan
    # evidence of a unit has to be of. Only a release an observation showed current has this note (see _observation).
    current = {unit: {name: item['note'][name] for name in IMAGE_NOTES + ('observed_build',)}
               for (unit, _), items in given.items() for item in items if 'image_digests' in item['note']}
    for unit, whole, value, gap, note in _scan_evidence(scans, catalog, current):
        given[unit, 'scan'].append({'capture': whole, 'value': value, 'gap': gap, 'note': note})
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
