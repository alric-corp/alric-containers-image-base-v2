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

  cycle_baseline_produce.py entry --unit go1-26 --report independent-read-reports.zip --sbom sbom-and-build-inputs-1.zip --sbom-digest sha256:..
  cycle_baseline_produce.py merge --file pipeline/cycle-baselines.json --entry entry.json [--max-age-days N]
  cycle_baseline_produce.py verify --file pipeline/cycle-baselines.json --evidence DIR     (DIR/<unit>/report.zip|report.json and DIR/<unit>/sbom.zip)

The SBOM artifact must be the one of the build of the release: the ``validated-index.json`` of each member carries the digest of the member and
of its platforms (the same the independent read saw) and the sha256 of each SBOM file, and the producer refuses an SBOM where any of them is not
the one of the report or of the bytes in the zip. ``--sbom-digest`` (the digest the listing of the artifact gave) is not optional. An
independent read dated more than a day ahead of now is refused. ``verify`` recomputes every entry of the file from the artifacts and fails when
one is not the entry in the file, so a change of the file can be proven.
"""
import argparse
import hashlib
import io
import json
import re
import sys
import time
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
PLATFORMS = (('linux/amd64', 'sbom/sbom-x86_64.spdx.json'), ('linux/arm64', 'sbom/sbom-aarch64.spdx.json'))
INDEX_SBOM = 'sbom/sbom-index.spdx.json'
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


def bind_sbom(unit, report, sbom):
    """The SBOM artifact is the one of the build of this release: Refused unless the ``validated-index.json`` of each member carries the digest of
    the member and of its platforms that the independent read saw, and the sha256 of each of its three SBOM files, which are the bytes in the zip."""
    try:
        archive = zipfile.ZipFile(io.BytesIO(sbom))
    except zipfile.BadZipFile as error:
        raise Refused('the SBOM is not a readable zip') from error
    seen = {item['member']: item for item in report['members']}
    for member in sorted(baseline._members(unit)):
        item = seen[member]
        platforms = item.get('platforms')
        if not isinstance(platforms, dict) or set(platforms) != {name for name, _ in PLATFORMS} \
                or not all(isinstance(v, str) and baseline.DIGEST.fullmatch(v) for v in platforms.values()):
            raise Refused(f'the independent read has not the digests of the two platforms of {member}')
        try:
            index = baseline.strict_json(archive.read(f'{member}.oci/validated-index.json'))
        except KeyError as error:
            raise Refused(f'the SBOM has no validated-index.json of {member}') from error
        except baseline.Unread as error:
            raise Refused(f'the validated-index.json of {member} is not strict JSON') from error
        if not isinstance(index, dict) or index.get('digest') != item['digest'] or index.get('platforms') != platforms:
            raise Refused(f'the SBOM is not of the build of this release: the validated-index.json of {member} has other digests than the independent read')
        wanted = {INDEX_SBOM: item['digest'], **{path: platforms[name] for name, path in PLATFORMS}}
        listed = index.get('sboms')
        found = {}
        for entry in listed if isinstance(listed, list) else []:
            if not isinstance(entry, dict) or not isinstance(entry.get('path'), str) or entry['path'] in found:
                raise Refused(f'the validated-index.json of {member} lists an SBOM that is not of the form, or twice')
            found[entry['path']] = entry
        if set(found) != set(wanted):
            raise Refused(f'the validated-index.json of {member} does not list exactly its three SBOM files')
        for path, subject in wanted.items():
            try:
                data = archive.read(f'{member}.oci/{path}')
            except KeyError as error:
                raise Refused(f'the SBOM has no {path} of {member}') from error
            if found[path].get('subject') != subject or found[path].get('sha256') != hashlib.sha256(data).hexdigest():
                raise Refused(f'the SBOM file {path} of {member} is not the one the build attested for the digest of the release')


def report_evidence(unit, report):
    """Return the independent read, release and build evidence of a proven DEV promotion, before binding a build SBOM."""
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
            if not isinstance(item, dict) or item.get('member') not in members or item['member'] in stable \
                    or item.get('hold') is not None or item.get('candidate_digest') != digests[item['member']]:
                raise Refused('a promoted member is not the digest of the release, or has a hold')
            stable[item['member']] = item.get('stable_digest')
    if stable != digests:
        raise Refused('the stable of the unit is not the digest of the release')
    operation = report.get('operation')
    if not isinstance(operation, str) or not re.fullmatch(r'op-promote-r[1-9][0-9]*-a[1-9][0-9]*', operation) \
            or not isinstance(report.get('operation_sha'), str) or not baseline.SHA.fullmatch(report['operation_sha']):
        raise Refused('the independent read lacks the identity of a promotion')
    observing = report['record'] == 'independent-promotion-observation-dev'
    required = {'caller_matches_configured_account_and_role', 'source_github_origin_sha_attempt_workflow',
                'operation_github_origin_sha_attempt_workflow', 'approval_binds_release', 'collection_interval', 'receipt_links:' + unit}
    if observing:
        required.update(('operation_develop_origin', 'positive_execution_evidence', 'closing_evidence', 'job_conclusion_matches_attestation'))
    required.add(('event_links:' if observing else 'derived_completed_event:') + unit)
    required.update(('promoted_state:' if observing else 'state_links:') + member for member in members)
    if not required <= names:
        raise Refused('the independent read lacks proof of origin, approval, receipt, completed event or state')
    for subject in (rows[0]['subject'].replace('/releases/', '/approvals/', 1), f'v2/DEV/receipts/{unit}/{operation}.json',
                    f'v2/DEV/evidence/{unit}/{operation}/COMPLETED.json', *(f'v2/DEV/state/{m}.json' for m in members)):
        _object_digest(report, subject)
    completed = report.get('completed_at')
    stamp = completed[:19] + 'Z' if isinstance(completed, str) and re.fullmatch(r'[0-9T:-]{19}(\.[0-9]{1,6})?\+00:00', completed) \
        and baseline.epoch_of(completed[:19] + 'Z') is not None else None
    collector = report.get('collector')
    if stamp is None or not isinstance(collector, dict) or not isinstance(collector.get('run'), str):
        raise Refused('the independent read has no instant or collector run')
    if not baseline.RELEASE.fullmatch(collector['run']) or not isinstance(collector.get('sha'), str) or not baseline.SHA.fullmatch(collector['sha']):
        raise Refused('the independent read has invalid collector identity')
    return {'unit': unit, 'release': release, 'build_run': int(found[1]), 'build_sha': source,
            'release_record': {'object_sha256': rows[0]['sha256']},
            'independent_read': {'record': report['record'], 'collector_run': collector['run'], 'completed_at': stamp,
                                 'members': dict(sorted(digests.items())), 'stable': dict(sorted(stable.items()))}}


def entry_of(unit, report, sbom, sbom_digest, now=None):
    """Bind the independent DEV read to the exact build SBOM and materialize the catalog entry."""
    entry = report_evidence(unit, report)
    attested = hashlib.sha256(sbom).hexdigest()
    if sbom_digest is None or sbom_digest != 'sha256:' + attested:
        raise Refused('the SBOM does not hash to the digest given for it (the digest of its listing is mandatory)')
    bind_sbom(unit, report, sbom)
    try:
        packages = necessity.baseline_packages(sbom, 'sha256:' + attested, sorted(baseline._members(unit)), route.factory_packages())
    except necessity.Unread as error:
        raise Refused(f'the SBOM is not the baseline of the unit: {error.data.get("reason", error.code)}') from error
    listed = [{'package': name, 'arch': arch, 'version': version} for (name, arch), version in sorted(packages.items())]
    entry['sbom'] = {'sha256': attested, 'packages_sha256': baseline.packages_hash(listed), 'packages': listed}
    try:
        baseline.validate_entry(unit, entry, route.factory_packages(), time.time() if now is None else now)
    except baseline.Invalid as error:
        raise Refused(f'the entry made is not a baseline: {error}') from error
    return entry


def _object_digest(observation, name):
    rows = [row for row in observation['reads'] if isinstance(row, dict) and row.get('service') == 's3'
            and row.get('operation') == 'GetObject' and row.get('subject') == name]
    if len(rows) != 1 or rows[0].get('result') != 'FOUND' or not isinstance(rows[0].get('sha256'), str) \
            or not baseline.HEX64.fullmatch(rows[0]['sha256']):
        raise Refused(f'the collector does not prove the durable object {name}')
    return rows[0]['sha256']


def renewed(unit, catalog, prior_report, sbom, archive, run, artifact, now=None):
    """Reproduce the protected baseline and renew it with a later collector of the very same promoted release.

    Run and artifact are the unmodified responses for the collector attempt and its artifact from the GitHub API.
    The former SBOM and report are the preserved evidence reviewed alongside the catalog. Return a candidate entry.
    """
    now = time.time() if now is None else now
    old = baseline.strict_json(catalog)
    if not isinstance(old, dict) or not isinstance(old.get('baselines'), list) \
            or not all(isinstance(item, dict) and isinstance(item.get('unit'), str) for item in old['baselines']):
        raise Refused('the protected catalog is unreadable')
    previous = [item for item in old['baselines'] if item['unit'] == unit]
    if len(previous) != 1:
        raise Refused('renewal requires an existing protected entry of the unit')
    loaded = baseline.load(catalog, [item['unit'] for item in old['baselines']], route.factory_packages(), now)
    if loaded['errors']:
        raise Refused('the protected catalog has invalid entries')
    previous = previous[0]
    digest = 'sha256:' + previous['sbom']['sha256']
    if entry_of(unit, prior_report, sbom, digest, now) != previous:
        raise Refused('the preserved evidence does not reproduce the protected entry')
    report = _report(archive)
    if not all(isinstance(value, dict) for value in (report, run, artifact)):
        raise Refused('the report or GitHub metadata is not an object')
    repository, head, source = run.get('repository'), run.get('head_repository'), artifact.get('workflow_run')
    if not all(isinstance(value, dict) for value in (repository, head, source)) or not isinstance(repository.get('owner'), dict):
        raise Refused('the collector has no repository or owner identity')
    repo_id, owner_id = repository.get('id'), repository['owner'].get('id')
    run_id, attempt, sha = run.get('id'), run.get('run_attempt'), run.get('head_sha')
    collector = f'r{run_id}-a{attempt}'
    if not (type(repo_id) is int and repo_id > 0 and type(owner_id) is int and owner_id > 0
            and repository.get('full_name') == _sibling('cycle_actions_adapter').REPOSITORY
            and head.get('full_name') == repository['full_name'] and head.get('id') == repo_id
            and type(run_id) is int and type(attempt) is int and baseline.RELEASE.fullmatch(collector)
            and run.get('event') == 'workflow_dispatch' and run.get('head_branch') == 'develop'
            and run.get('path') == '.github/workflows/independent-read-dev.yml' and run.get('status') == 'completed'
            and run.get('conclusion') == 'success' and isinstance(sha, str) and baseline.SHA.fullmatch(sha)
            and report.get('collector') == {'run': collector, 'sha': sha}
            and type(artifact.get('id')) is int and artifact['id'] > 0 and artifact.get('name') == f'factory-v2-dev-independent-read-reports-{collector}'
            and source.get('id') == run_id and source.get('head_sha') == sha and source.get('head_branch') == 'develop'
            and source.get('repository_id') == source.get('head_repository_id') == repo_id
            and artifact.get('size_in_bytes') == len(archive) and artifact.get('digest') == 'sha256:' + hashlib.sha256(archive).hexdigest()):
        raise Refused('the report archive is not bound to the successful develop collector attempt and its listed digest')
    candidate = entry_of(unit, report, sbom, digest, now)
    if any(candidate[k] != previous[k] for k in ('release', 'build_run', 'build_sha', 'release_record', 'sbom')):
        raise Refused('renewal must preserve the release record, build and SBOM')
    started, ended = baseline.epoch_of(run.get('run_started_at')), baseline.epoch_of(run.get('updated_at'))
    completed = baseline.epoch_of(candidate['independent_read']['completed_at'])
    if collector == previous['independent_read']['collector_run'] or completed <= loaded['entries'][unit]['completed'] \
            or started is None or ended is None or not started <= completed <= min(ended, now) \
            or (now - completed) // 86400 > min(loaded['max_age_days'], DEFAULT_MAX_AGE_DAYS):
        raise Refused('the report is not a fresh independent observation within the new collector attempt')
    operation = report.get('operation')
    if not isinstance(operation, str) or not re.fullmatch(r'op-promote-r[1-9][0-9]*-a[1-9][0-9]*', operation) \
            or not isinstance(report.get('operation_sha'), str) or not baseline.SHA.fullmatch(report['operation_sha']) \
            or (operation, report['operation_sha']) != (prior_report.get('operation'), prior_report.get('operation_sha')):
        raise Refused('the operation differs from the prior observed promotion')
    release = candidate['release']
    objects = [f'v2/DEV/releases/{repo_id}-{owner_id}/{release}.json', f'v2/DEV/approvals/{repo_id}-{owner_id}/{release}.json',
               f'v2/DEV/receipts/{unit}/{operation}.json', f'v2/DEV/evidence/{unit}/{operation}/COMPLETED.json']
    for name in objects + [f'v2/DEV/state/{member}.json' for member in sorted(baseline._members(unit))]:
        current = _object_digest(report, name)
        if name in objects and _object_digest(prior_report, name) != current:
            raise Refused(f'immutable promotion evidence changed: {name}')
    return candidate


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


def verified(data, evidence, now=None):
    """Recompute every entry of the file from the artifacts in ``evidence`` (``<unit>/report.zip`` or ``report.json``, ``<unit>/sbom.zip``)
    and Refuse unless each is the entry the file has, and the file has no unit without its artifacts. The digest of the SBOM is the one of the
    entry itself (what the listing gave when it was made). Returns a line that says how many entries were proven."""
    document = baseline.strict_json(data)
    units = [item.get('unit') for item in document.get('baselines', [])] if isinstance(document, dict) else []
    found = baseline.load(data, units, route.factory_packages())
    if found['errors']:
        raise Refused('the file has entries that are not baselines: ' + ', '.join(sorted(found['errors'])))
    for item in document['baselines']:
        unit = item['unit']
        folder = Path(evidence) / unit
        reports = [folder / name for name in ('report.zip', 'report.json') if (folder / name).is_file()]
        if len(reports) != 1 or not (folder / 'sbom.zip').is_file():
            raise Refused(f'the evidence of {unit} is not in {folder} (one report.zip or report.json, and sbom.zip)')
        sbom = _read(folder / 'sbom.zip', SBOM_LIMIT)
        made = entry_of(unit, _report(_read(reports[0], REPORT_LIMIT)), sbom, 'sha256:' + item['sbom']['sha256'], now)
        if made != item:
            raise Refused(f'the entry of {unit} is not the one its artifacts give')
    return f"{len(document['baselines'])} entries proven from their artifacts"


def main(argv=None):
    parser = argparse.ArgumentParser(prog='cycle_baseline_produce.py', description=__doc__.split('\n')[0])
    commands = parser.add_subparsers(dest='command', required=True)
    make = commands.add_parser('entry')
    make.add_argument('--unit', required=True)
    make.add_argument('--report', required=True)
    make.add_argument('--sbom', required=True)
    make.add_argument('--sbom-digest', required=True)
    renew = commands.add_parser('renew', help='emit a candidate for the same release from a fresh independent read and preserved SBOM')
    for name in ('file', 'unit', 'prior-report', 'sbom', 'report', 'run-json', 'artifact-json'):
        renew.add_argument('--' + name, required=True)
    put = commands.add_parser('merge')
    put.add_argument('--file', required=True)
    put.add_argument('--entry', required=True)
    put.add_argument('--max-age-days', type=int, default=None)
    check = commands.add_parser('verify')
    check.add_argument('--file', required=True)
    check.add_argument('--evidence', required=True)
    arguments = parser.parse_args(argv)
    try:
        if arguments.command == 'verify':
            print(verified(Path(arguments.file).read_bytes(), Path(arguments.evidence)))
        elif arguments.command == 'renew':
            entry = renewed(arguments.unit, Path(arguments.file).read_bytes(), _report(_read(arguments.prior_report, REPORT_LIMIT)),
                            _read(arguments.sbom, SBOM_LIMIT), _read(arguments.report, REPORT_LIMIT),
                            baseline.strict_json(_read(arguments.run_json, REPORT_LIMIT)),
                            baseline.strict_json(_read(arguments.artifact_json, REPORT_LIMIT)))
            print(json.dumps(entry, indent=2, ensure_ascii=True))
        elif arguments.command == 'entry':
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
