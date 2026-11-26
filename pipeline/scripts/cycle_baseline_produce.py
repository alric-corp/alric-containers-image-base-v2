#!/usr/bin/env python3
"""The offline producer of the baseline evidence (#239, D59 section 7): reports and an SBOM in, one entry out. No network, no cloud.

``entry`` makes the entry of one unit of ``pipeline/cycle-baselines.json`` from the two files a real release already left:

* the **report of the independent read** of the release (the sanitized artifact of ``independent-read-dev.yml``: the JSON, or the zip with
  ``independent-read.json`` in it), which names the release, the source commit, the digests of the members, the ``stable`` links and the read
  of the create-once release record (the object and its SHA-256);
* the **SBOM artifact** of the build run of the release (``sbom-and-build-inputs-<attempt>``, the zip), whose SHA-256 is the attested one and
  whose packages are the baseline of the second source.

It refuses, with the reason and nothing written, a report that is not complete and coherent, a release that is not the one ``stable`` points
to, a missing evidence or an SBOM that is not exactly the one of the unit. ``merge`` puts an entry in the file, keeping it in order, with the
declared age; the result is validated by the same reader the evaluator uses. Producing the entries of real units from the destination is a
different job (it needs the independent read to run): this one only turns what the read left into an entry.

  cycle_baseline_produce.py entry --unit go1-26 --report independent-read-reports.zip --sbom sbom-and-build-inputs-1.zip [--sbom-digest sha256:..]
  cycle_baseline_produce.py merge --file pipeline/cycle-baselines.json --entry entry.json [--max-age-days N]
"""
import argparse
import hashlib
import io
import json
import re
import sys
import zipfile
from importlib import util
from pathlib import Path


def _sibling(name):
    path = Path(__file__).resolve().with_name(f'{name}.py')
    loaded = sys.modules.get(name)
    if loaded is not None and getattr(loaded, '__file__', None) == str(path):
        return loaded
    spec = util.spec_from_file_location(name, path)
    module = util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


baseline = _sibling('cycle_baseline')
route = _sibling('route_select')
necessity = baseline.necessity
RELEASE_OBJECT = re.compile(r'v2/DEV/releases/[A-Za-z0-9-]{1,64}/(r[1-9][0-9]{0,17}-a[1-9][0-9]{0,2})\.json')
REQUIRED_CHECKS = ('release_source_sha', 'release_exact_catalog_units', 'release_source_run_attempt')
REPORT_LIMIT = 4 * 1024 * 1024
SBOM_LIMIT = 64 * 1024 * 1024
DEFAULT_MAX_AGE_DAYS = 80


class Refused(Exception):
    """The inputs are not the evidence of a baseline."""


def _read(path, limit):
    data = Path(path).read_bytes()
    if len(data) > limit:
        raise Refused(f'{path} is larger than the producer reads')
    return data


def _report(data):
    """The report of the independent read, as a dict, from its JSON or from the zip of the artifact."""
    if data[:2] == b'PK':
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                names = [info.filename for info in archive.infolist() if info.filename == 'independent-read.json']
                if len(names) != 1:
                    raise Refused('the zip does not hold exactly one independent-read.json')
                data = archive.read(names[0])
        except zipfile.BadZipFile as error:
            raise Refused('the report is not a readable zip') from error
    try:
        return baseline.strict_json(data)
    except baseline.Unread as error:
        raise Refused(f'the report is not strict JSON: {error}') from error


def entry_of(unit, report, sbom, sbom_digest=None):
    """The entry of ``unit``: from the report of the independent read and the bytes of the SBOM artifact; Refused otherwise."""
    members = sorted(baseline._members(unit))
    if not isinstance(report, dict) or report.get('record') not in baseline.RECORD_KINDS or report.get('schema_version') != 1 \
            or report.get('environment') != 'DEV':
        raise Refused('the report is not an independent read of the DEV destination')
    if report.get('complete') is not True or report.get('exit_code') != 0 or report.get('account_matches_expected') is not True \
            or (isinstance(report.get('collection'), dict) and report['collection'].get('coherent') is False):
        raise Refused('the independent read is not complete and coherent')
    if report.get('units') != [unit]:
        raise Refused('the independent read is not of exactly this unit')
    checks = report.get('checks')
    if not isinstance(checks, list) or not checks or not all(isinstance(item, dict) and item.get('matches') is True for item in checks):
        raise Refused('a check of the independent read does not match (or there are none)')
    names = {item.get('check') for item in checks}
    required = set(REQUIRED_CHECKS) | {f'{prefix}:{member}' for prefix in ('member_present', 'stable_links') for member in members}
    if not required <= names:
        raise Refused('the independent read lacks the checks ' + ', '.join(sorted(required - names)))
    release = report.get('release_id')
    found = baseline.RELEASE.fullmatch(release) if isinstance(release, str) else None
    source = report.get('source_sha')
    if found is None or not isinstance(source, str) or baseline.SHA.fullmatch(source) is None:
        raise Refused('the independent read has no release id or source commit of the form')
    rows = [row for row in report.get('reads', []) if isinstance(row, dict) and row.get('service') == 's3' and row.get('operation') == 'GetObject'
            and isinstance(row.get('subject'), str) and (RELEASE_OBJECT.fullmatch(row['subject']) or [None, None])[1] == release]
    if len(rows) != 1 or rows[0].get('result') != 'FOUND' or not isinstance(rows[0].get('sha256'), str) \
            or baseline.HEX64.fullmatch(rows[0]['sha256']) is None:
        raise Refused('the independent read has not read the release record of the release exactly once (no release record, no baseline)')
    digests = {}
    for item in report.get('members', []):
        if isinstance(item, dict) and isinstance(item.get('member'), str):
            if item['member'] in digests:
                raise Refused('a member is repeated in the independent read')
            digests[item['member']] = item.get('digest')
    if set(digests) != set(members) or not all(isinstance(v, str) and baseline.DIGEST.fullmatch(v) for v in digests.values()):
        raise Refused(f'the independent read has not the digests of exactly {unit} and {unit}-dev')
    stable = dict(digests)             # the check stable_links:<member> says the stable of the member is the digest of the release
    promotion = report.get('promotion')
    if report['record'] == 'independent-promotion-observation-dev':
        units = promotion.get('units') if isinstance(promotion, dict) else None
        if not isinstance(promotion, dict) or promotion.get('attestation_result') != 'PROMOTED' or promotion.get('successful') is not True \
                or not isinstance(units, list) or len(units) != 1 or not isinstance(units[0], dict) or units[0].get('unit') != unit \
                or units[0].get('outcome') != 'PROMOTED':
            raise Refused('the observed promotion is not a PROMOTED of exactly this unit')
        stable = {}
        for item in units[0].get('members', []):
            if not isinstance(item, dict) or item.get('hold') is not None or item.get('candidate_digest') != digests.get(item.get('member')):
                raise Refused('a promoted member is not the digest of the release, or has a hold')
            stable[item['member']] = item.get('stable_digest')
    completed = report.get('completed_at')
    stamp = completed[:19] + 'Z' if isinstance(completed, str) and re.fullmatch(r'[0-9T:-]{19}(\.[0-9]{1,6})?\+00:00', completed) \
        and baseline.epoch_of(completed[:19] + 'Z') is not None else None
    collector = report.get('collector')
    if stamp is None or not isinstance(collector, dict) or not isinstance(collector.get('run'), str):
        raise Refused('the independent read has no instant or collector run')
    attested = hashlib.sha256(sbom).hexdigest()
    if sbom_digest is not None and sbom_digest != 'sha256:' + attested:
        raise Refused('the SBOM does not hash to the digest given for it')
    try:
        packages = necessity.baseline_packages(sbom, 'sha256:' + attested, members, route.factory_packages())
    except necessity.Unread as error:
        raise Refused(f'the SBOM is not the baseline of the unit: {error.data.get("reason", error.code)}') from error
    listed = [{'package': name, 'arch': arch, 'version': version} for (name, arch), version in sorted(packages.items())]
    entry = {'unit': unit, 'release': release, 'build_run': int(found[1]), 'build_sha': source,
             'release_record': {'object_sha256': rows[0]['sha256']},
             'independent_read': {'record': report['record'], 'collector_run': collector['run'], 'completed_at': stamp,
                                  'members': dict(sorted(digests.items())), 'stable': dict(sorted(stable.items()))},
             'sbom': {'sha256': attested, 'packages_sha256': baseline.packages_hash(listed), 'packages': listed}}
    try:
        baseline.validate_entry(unit, entry, route.factory_packages())
    except baseline.Invalid as error:
        raise Refused(f'the entry made is not a baseline: {error}') from error
    return entry


def merged(existing, entry, max_age_days=None):
    """The text of the file with ``entry`` in it (replacing the entry of its unit), in order; the file is read by the evaluator's reader."""
    if existing is None:
        document = {'schema_version': baseline.SCHEMA, 'kind': baseline.KIND, 'max_age_days': DEFAULT_MAX_AGE_DAYS, 'baselines': []}
    else:
        document = baseline.strict_json(existing)
        found = baseline.load(existing, [item['unit'] for item in document['baselines']] + [entry['unit']], route.factory_packages())
        if found['errors']:
            raise Refused('the file has entries that are not baselines: ' + ', '.join(sorted(found['errors'])))
    if max_age_days is not None:
        document['max_age_days'] = max_age_days
    document['baselines'] = sorted([item for item in document['baselines'] if item['unit'] != entry['unit']] + [entry],
                                   key=lambda item: item['unit'])
    text = json.dumps(document, indent=2, ensure_ascii=True) + '\n'
    found = baseline.load(text.encode(), [item['unit'] for item in document['baselines']], route.factory_packages())
    if found['errors']:
        raise Refused('the file made has entries that are not baselines: ' + ', '.join(sorted(found['errors'])))
    return text


def main(argv=None):
    parser = argparse.ArgumentParser(prog='cycle_baseline_produce.py', description=__doc__.split('\n')[0])
    commands = parser.add_subparsers(dest='command', required=True)
    make = commands.add_parser('entry')
    make.add_argument('--unit', required=True)
    make.add_argument('--report', required=True)
    make.add_argument('--sbom', required=True)
    make.add_argument('--sbom-digest', default=None)
    put = commands.add_parser('merge')
    put.add_argument('--file', required=True)
    put.add_argument('--entry', required=True)
    put.add_argument('--max-age-days', type=int, default=None)
    arguments = parser.parse_args(argv)
    try:
        if arguments.command == 'entry':
            entry = entry_of(arguments.unit, _report(_read(arguments.report, REPORT_LIMIT)), _read(arguments.sbom, SBOM_LIMIT),
                             arguments.sbom_digest)
            print(json.dumps(entry, indent=2, ensure_ascii=True))
        else:
            target = Path(arguments.file)
            existing = target.read_bytes() if target.exists() else None
            entry = baseline.strict_json(_read(arguments.entry, REPORT_LIMIT))
            text = merged(existing, entry, arguments.max_age_days)
            target.write_text(text, encoding='utf-8')
            print(f"{target}: {entry['unit']} written, {len(json.loads(text)['baselines'])} entries")
    except (Refused, baseline.Unread, baseline.Invalid, OSError) as error:
        print(f'refused: {error}', file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(main())
