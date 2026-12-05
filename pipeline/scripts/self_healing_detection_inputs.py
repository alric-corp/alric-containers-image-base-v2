#!/usr/bin/env python3
"""Assemble the hosted #215 detector inputs from official DEV artifacts.

The stable reads are named (``unidade=r<run>-a<tentativa>``) or chosen automatically (``auto``, the scheduled
link of #215): every successful ``independent-read-dev.yml`` run of ``develop`` created inside the window is
authenticated, its report names its one unit, and the newest of each unit is chosen. A candidate that cannot be read
makes the whole automatic selection unavailable, so a superseded stable is never scanned in place of a newer one.

The original build ZIP also supplies the apko lock and its binding to the Wolfi monitor's input manifest.
Builds without that evidence retain their SPDX inputs and an explicit missing lock. The public Wolfi
monitor consumes that manifest and the detector binds the resulting report by SHA-256.
"""

import argparse
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
import hashlib
from http.client import HTTPException
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import Request, build_opener
import zipfile


ROOT = Path(__file__).resolve().parents[2]
original_path = sys.path.copy()
try:
    # The hosted entry point has an exact checkout and uses Python -I. The test suite uses its installed package.
    sys.path[:0] = [str(ROOT), str(ROOT / 'pipeline' / 'scripts')]
    if __name__ == '__main__':
        sys.path.insert(0, str(ROOT / 'src'))
    import apko_lock_binding as apko
    import cycle_actions_adapter as actions
    import cycle_baseline_produce as baseline
    import independent_read_dev as reader
    from distroless_factory.catalog.units import canonical_units
    from distroless_factory.drivers.verifier_tools import TRIVY_PIN
    from distroless_factory.lifecycle.identity import BuildTag, OperationId, ProducerIdentity, ReleaseId
    from tools.wolfi_monitor import captura, detecta_diaria, locks, report as wolfi_report
finally:
    sys.path[:] = original_path


REPOSITORY = reader.REPOSITORY
REPO_API = f'/repos/{REPOSITORY}/actions'
READ_WORKFLOW = 'independent-read-dev.yml'
READ_ARTIFACT = 'factory-v2-dev-independent-read-reports'
PROMOTION_ARTIFACT = 'factory-v2-dev-promote-reports'
MAX_AGE = timedelta(hours=24)
AUTO = 'auto'
AUTO_LOOKBACK = MAX_AGE + timedelta(hours=1)    # a read created a little before the window may have completed inside it
AUTO_MAX_CANDIDATES = 60
MAX_SPAN = re.compile(r'r[1-9][0-9]{0,17}-a[1-9][0-9]{0,2}')
PLATFORMS = ('x86_64', 'aarch64')
STAGED = 'stable.json'
LOCK_MANIFEST = 'apko-locks.json'
LOCK_BINDING_LIMIT = 64 * 1024
MONITOR_DIRECTORY = 'self-healing-monitor'
MONITOR_REPORT = 'relatorio.json'
MONITOR_PROVENANCE = 'procedencia.json'
MONITOR_COLLECT_TIMEOUT = 180
MONITOR_VERIFY_TIMEOUT = 120  # The verifier also reads both complete signed APKINDEX files.
REPORT = 'deteccao.json'
TOOL = 'tools/wolfi_monitor/detecta_diaria'


class Unavailable(Exception):
    """A bounded, sanitized reason to omit the input from evaluation."""


def require(condition, reason):
    if not condition:
        raise Unavailable(reason)


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def now_utc():
    return datetime.now(timezone.utc)


def stamp(timestamp):
    return timestamp.strftime('%Y-%m-%dT%H:%M:%SZ')


def instant(value):
    try:
        timestamp = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        raise Unavailable('INSTANTE_INVALIDO') from None
    require(timestamp.utcoffset() == timedelta(0), 'INSTANTE_INVALIDO')
    return timestamp


def inside_window(value, now):
    return timedelta(0) <= now - instant(value) <= MAX_AGE


def strict_document(raw):
    try:
        result = baseline.baseline.strict_json(raw)
    except baseline.baseline.Unread:
        raise Unavailable('JSON_INVALIDO') from None
    require(isinstance(result, dict), 'JSON_INVALIDO')
    return result


def write_json(path, document):
    with path.open('x', encoding='utf-8') as file:
        json.dump(document, file, ensure_ascii=False, allow_nan=False)
        file.write('\n')


def read_file(path, limit=baseline.SBOM_LIMIT):
    with path.open('rb') as stream:
        raw = stream.read(limit + 1)
    require(len(raw) <= limit, 'ARQUIVO_FORA_DO_LIMITE')
    return raw


def zip_members(raw, wanted, limit, *, optional=False):
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            names = archive.namelist()
            present = set(names)
            require(len(present) == len(names) and (optional or set(wanted) <= present), 'ZIP_MEMBROS_INVALIDOS')
            result = {}
            remaining = limit
            for name in wanted:
                if name not in present:
                    continue
                info = archive.getinfo(name)
                require(0 < info.file_size <= remaining, 'ZIP_FORA_DO_LIMITE')
                with archive.open(info) as member:
                    body = member.read(remaining + 1)
                require(len(body) == info.file_size, 'ZIP_MEMBRO_INCOMPLETO')
                result[name] = body
                remaining -= len(body)
            return result
    except (OSError, RuntimeError, zipfile.BadZipFile, NotImplementedError):
        raise Unavailable('ZIP_INVALIDO') from None


class GitHubEvidence:
    """GETs only. The token never reaches the separately fetched artifact URL."""

    def __init__(self, producer, token):
        self.producer = producer
        self.token = token
        self.get_attempt = reader.github_reader(token)
        self.listing = actions.HttpReader(credential=lambda: token, timeout=25)
        self.opener = build_opener(reader._NoRedirect()).open

    def attempt(self, run, workflow, expected_sha=None):
        item = self.get_attempt(f'{REPO_API}/runs/{run.run}/attempts/{run.attempt}')
        head_sha = item.get('head_sha')
        require(isinstance(head_sha, str) and reader.SHA.fullmatch(head_sha)
                and (expected_sha is None or head_sha == expected_sha)
                and item.get('head_branch') == 'develop'
                and reader._run_matches(item, self.producer, run, head_sha, f'.github/workflows/{workflow}'),
                'TENTATIVA_NAO_AUTENTICADA')
        return item

    def artifact(self, attempt, name, limit):
        status, listing = self.listing.get(f'{REPO_API}/runs/{attempt["id"]}/artifacts', {'per_page': 100})
        rows = listing.get('artifacts') if isinstance(listing, dict) else None
        require(status == 200 and isinstance(rows, list)
                and type(listing.get('total_count')) is int and listing['total_count'] == len(rows) <= 100,
                'INVENTARIO_DE_ARTIFACTS_INCOMPLETO')
        candidates = [item for item in rows if isinstance(item, dict) and item.get('name') == name]
        require(len(candidates) == 1, 'ARTIFACT_AUSENTE_OU_AMBIGUO')
        item = candidates[0]
        reference = item.get('workflow_run')
        repository_id = self.producer.repository_id
        require(isinstance(reference, dict)
                and reference.get('id') == attempt['id']
                and reference.get('head_sha') == attempt['head_sha']
                and reference.get('head_branch') == 'develop'
                and reference.get('repository_id') == reference.get('head_repository_id') == repository_id
                and type(item.get('id')) is int and item['id'] > 0 and item.get('expired') is False
                and type(item.get('size_in_bytes')) is int and 0 < item['size_in_bytes'] <= limit
                and isinstance(item.get('digest'), str) and baseline.baseline.DIGEST.fullmatch(item['digest'])
                and instant(attempt['run_started_at']) <= instant(item.get('created_at')) <= instant(attempt['updated_at']),
                'ARTIFACT_NAO_AUTENTICADO')
        raw = self.download(item['id'], item['size_in_bytes'])
        require(len(raw) == item['size_in_bytes'] and f'sha256:{sha256(raw)}' == item['digest'],
                'ZIP_DIVERGE_DO_ARTIFACT')
        return raw, {'id': item['id'], 'nome': name, 'digest': item['digest']}

    def download(self, artifact_id, size):
        request = Request(f'{actions.API}{REPO_API}/artifacts/{artifact_id}/zip', headers={
            'Authorization': f'Bearer {self.token}', 'Accept': actions.ACCEPT,
            'X-GitHub-Api-Version': actions.API_VERSION,
        })
        try:
            with self.opener(request, timeout=25):
                raise Unavailable('RESPOSTA_DO_ARTIFACT_INESPERADA')
        except HTTPError as error:
            with error:
                require(error.code == 302 and bool(error.headers.get('Location')), 'ZIP_INDISPONIVEL')
                location = urlsplit(error.headers['Location'])
        require(location.scheme == 'https' and location.hostname is not None
                and location.hostname.endswith('.blob.core.windows.net') and location.port is None
                and location.username is None and location.password is None and not location.fragment,
                'DESTINO_DO_ZIP_RECUSADO')
        with self.opener(Request(location.geturl()), timeout=60) as response:
            require(response.status == 200, 'ZIP_INDISPONIVEL')
            return response.read(size + 1)


def selection(raw, units):
    result = {}
    words = raw.split()
    require(len(words) <= len(units), 'SELECAO_INVALIDA')
    for word in words:
        unit, _, release = word.partition('=')
        require(unit in units and unit not in result and MAX_SPAN.fullmatch(release), 'SELECAO_INVALIDA')
        result[unit] = ReleaseId.parse(release).build
    return result


def promotion_tags(document, producer, evidence, operation, operation_sha):
    release = document['plan']['release']
    digests = evidence['independent_read']['stable']
    require(document.get('record') == 'operation-report'
            and type(document.get('schema_version')) is int and document['schema_version'] in (1, 2, 3)
            and document.get('command') == 'promote' and document.get('environment') == 'DEV'
            and document.get('op_id') == operation and document.get('outcome') == 'DONE'
            and document.get('exit_code') == 0 and document.get('error') is None
            and document['provenance']['executor']['revision'] == operation_sha
            and release['ref'] == {'release_id': evidence['release'], 'producer': asdict(producer)}
            and release['source_sha'] == evidence['build_sha'] and release['units'] == [evidence['unit']],
            'PROMOCAO_DIVERGENTE')
    images = release['images']
    require(isinstance(images, list) and len(images) == len(digests), 'PROMOCAO_DIVERGENTE')
    tags = {}
    for image in images:
        member = image['artifact']
        tag = BuildTag.parse(image['build_tag'])
        require(member in digests and member not in tags and image['digest'] == digests[member]
                and str(tag.release_id) == evidence['release'], 'PROMOCAO_DIVERGENTE')
        tags[member] = str(tag)
    return tags


def stage_apko_lock(unit, build, sbom_zip, spdx, out):
    """Stage the lock only after the authenticated ZIP, the stable read and the platform SPDX agree."""
    member = build['member']
    lock_name, binding_name = (f'{member}.oci/{name}' for name in (apko.LOCK, apko.BINDING))
    entry = {'image': unit, 'variant': 'prod' if member == unit else 'dev', 'build': build}
    try:
        pair = zip_members(sbom_zip, (lock_name, binding_name), apko.MAX_LOCK + LOCK_BINDING_LIMIT, optional=True)
        require(pair, 'LOCK_APKO_AUSENTE_NO_BUILD')
        require(len(pair) == 2, 'VINCULO_LOCK_APKO_INCOMPLETO')
        raw, binding_raw = pair[lock_name], pair[binding_name]
        require(len(raw) <= apko.MAX_LOCK and len(binding_raw) <= LOCK_BINDING_LIMIT, 'LOCK_APKO_FORA_DO_LIMITE')
        lock, binding = strict_document(raw), strict_document(binding_raw)
        pinned = {arch: set(packages) for arch, packages in apko.locked_packages(lock).items()}
        locks.packages(lock)  # The monitor also needs the package URLs to classify their channels.
        locks.keyring(lock)
        digest = sha256(raw)
        expected = {
            'record': 'apko-lock-binding', 'schema_version': 1, 'member': member,
            'run': str(build['run_id']), 'attempt': str(build['run_attempt']), 'sha': build['commit'],
            'index_digest': build['index_digest'], 'platforms': build['platforms'],
            'lock': {'path': apko.LOCK, 'sha256': digest, 'bytes': len(raw), 'version': lock['version'],
                     'packages': {arch: len(items) for arch, items in pinned.items()}},
        }
        # Compare JSON values by type too, so a boolean cannot stand in for a schema or package count.
        require(json.dumps(binding, sort_keys=True) == json.dumps(expected, sort_keys=True),
                'VINCULO_LOCK_APKO_DIVERGENTE')
        for arch, path in apko.SBOM_OF.items():
            require(pinned[arch] <= apko.sbom_packages(spdx[f'{member}.oci/{path}'], arch),
                    'LOCK_APKO_DIVERGE_DO_SPDX')
    except Unavailable as error:
        return {**entry, 'missing': True, 'reason': str(error)}
    except (ValueError, TypeError, RecursionError):
        return {**entry, 'missing': True, 'reason': 'LOCK_APKO_OU_SPDX_INVALIDO'}
    path = out / f'{member}.{apko.LOCK}'
    path.write_bytes(raw)
    return {**entry, 'path': str(path.resolve()), 'expected_sha256': digest,
            'build': {**build, 'lock_member': lock_name, 'binding_member': binding_name,
                      'binding_sha256': sha256(binding_raw)}}


def lock_proof(entry):
    """Report the usable lock evidence without a local path or package URLs."""
    if entry is None or entry.get('missing'):
        return {'estado': 'INDISPONIVEL', 'codigo': entry['reason'] if entry else 'LOCK_APKO_SEM_EVIDENCIA'}
    try:
        require(sha256(read_file(Path(entry['path']), apko.MAX_LOCK)) == entry['expected_sha256'],
                'LOCK_APKO_ALTERADO_APOS_COLETA')
    except (OSError, Unavailable):
        return {'estado': 'INDISPONIVEL', 'codigo': 'LOCK_APKO_ALTERADO_APOS_COLETA'}
    build = entry['build']
    return {'estado': 'DISPONIVEL', 'sha256': entry['expected_sha256'], 'membro_zip': build['lock_member'],
            'vinculo_zip': build['binding_member'], 'vinculo_sha256': build['binding_sha256']}


def collect_unit(github, unit, run, out, now):
    attempt = github.attempt(run, READ_WORKFLOW)
    raw, read_artifact = github.artifact(attempt, f'{READ_ARTIFACT}-{run}', baseline.REPORT_LIMIT)
    read_raw = zip_members(raw, ('independent-read.json',), baseline.REPORT_LIMIT)['independent-read.json']
    report = strict_document(read_raw)
    require(report.get('record') == 'independent-promotion-observation-dev'
            and report.get('collector') == {'run': str(run), 'sha': attempt['head_sha']}
            and report.get('collection') == {'complete': True, 'coherent': True}
            and report['promotion']['run_conclusion'] == 'success', 'LEITURA_STABLE_INSUFICIENTE')
    evidence = baseline.report_evidence(unit, report)
    started = instant(report.get('started_at'))
    completed = instant(report.get('completed_at'))
    require(instant(attempt['run_started_at']) <= started <= completed <= instant(attempt['updated_at'])
            and inside_window(report['completed_at'], now), 'LEITURA_STABLE_FORA_DA_JANELA')

    op = OperationId.parse(report['operation'])
    promote = github.attempt(op.run, 'promote-dev.yml', report['operation_sha'])
    promote_zip, promote_artifact = github.artifact(promote, f'{PROMOTION_ARTIFACT}-{op.run}', baseline.REPORT_LIMIT)
    promote_raw = zip_members(promote_zip, ('3-promote.json',), baseline.REPORT_LIMIT)['3-promote.json']
    require(sha256(promote_raw) == report['promotion']['report_sha256'], 'RELATORIO_DA_PROMOCAO_DIVERGENTE')
    tags = promotion_tags(strict_document(promote_raw), github.producer, evidence, str(op), report['operation_sha'])

    build = ReleaseId.parse(evidence['release']).build
    build_attempt = github.attempt(build, actions.BUILD_WORKFLOW, evidence['build_sha'])
    sbom_zip, sbom_artifact = github.artifact(build_attempt, f'sbom-and-build-inputs-{build.attempt}', baseline.SBOM_LIMIT)
    members = sorted(evidence['independent_read']['stable'])
    paths = [f'{member}.oci/{path}' for member in members for path in
             ('validated-index.json', baseline.INDEX_SBOM, *(path for _, path in baseline.PLATFORMS))]
    files = zip_members(sbom_zip, paths, baseline.SBOM_LIMIT)
    baseline.bind_sbom(unit, report, sbom_zip)
    platforms = {item['member']: item['platforms'] for item in report['members']}
    build_source = {
        'run_id': build.run, 'run_attempt': build.attempt, 'commit': build_attempt['head_sha'],
        'branch': build_attempt['head_branch'], 'release': evidence['release'],
        'artifact_id': sbom_artifact['id'], 'artifact_name': sbom_artifact['nome'], 'artifact_digest': sbom_artifact['digest'],
    }
    unit_dir = out / unit
    unit_dir.mkdir()
    result = []
    for member in members:
        manifest = {'membro': member, 'digest': evidence['independent_read']['stable'][member],
                    'tag': tags[member], 'plataformas': {}}
        for arch, (platform, path) in zip(PLATFORMS, baseline.PLATFORMS, strict=True):
            content = files[f'{member}.oci/{path}']
            location = unit_dir / f'{member}-{arch}.spdx.json'
            location.write_bytes(content)
            manifest['plataformas'][arch] = {'sbom': {'arquivo': str(location), 'sha256': sha256(content)},
                                            'digest_plataforma': platforms[member][platform]}
        lock_source = {**build_source, 'member': member, 'index_digest': manifest['digest'],
                       'platforms': platforms[member]}
        manifest['lock_apko'] = stage_apko_lock(unit, lock_source, sbom_zip, files, unit_dir)
        result.append(manifest)
    return {'unidade': unit, 'release': evidence['release'], 'membros': result,
            'procedencia': {
                'leitura': {'run': str(run), 'sha': attempt['head_sha'], 'zip': read_artifact,
                            'membro': 'independent-read.json', 'sha256': sha256(read_raw),
                            'observada_em': evidence['independent_read']['completed_at']},
                'promocao': {'operacao': str(op), 'sha': report['operation_sha'], 'zip': promote_artifact,
                            'membro': '3-promote.json', 'sha256': sha256(promote_raw)},
                'registro_da_release_sha256': evidence['release_record']['object_sha256'],
                'sbom': {'run': str(build), 'sha': evidence['build_sha'], 'zip': sbom_artifact},
            }}


def auto_selection(github, units, now):
    """``{unit: RunAttempt}``: the newest authenticated independent read of each unit inside the window, and the
    candidates read (run, unit, chosen). Any candidate that cannot be read makes the selection unavailable."""
    query = {'branch': 'develop', 'event': 'workflow_dispatch', 'status': 'success',
             'created': '>=' + stamp(now - AUTO_LOOKBACK)}
    state, rows = actions._listing(github.listing, f'{REPO_API}/workflows/{READ_WORKFLOW}/runs', query, 'workflow_runs')
    require(state == 'OK', 'SELECAO_AUTOMATICA_ILEGIVEL')
    require(len(rows) <= AUTO_MAX_CANDIDATES, 'SELECAO_AUTOMATICA_EXCEDIDA')
    chosen, seen = {}, []
    try:
        ordered = sorted(rows, key=lambda row: (instant(row['created_at']), row['id']), reverse=True)
        for row in ordered:
            run = ReleaseId.parse(f"r{row['id']}-a{row['run_attempt']}").build
            attempt = github.attempt(run, READ_WORKFLOW)
            raw, _ = github.artifact(attempt, f'{READ_ARTIFACT}-{run}', baseline.REPORT_LIMIT)
            report = strict_document(zip_members(raw, ('independent-read.json',), baseline.REPORT_LIMIT)['independent-read.json'])
            named = report.get('units')
            require(isinstance(named, list) and len(named) == 1 and isinstance(named[0], str), 'SELECAO_AUTOMATICA_ILEGIVEL')
            unit = named[0]
            use = unit in units and unit not in chosen and inside_window(report.get('completed_at'), now)
            if use:
                chosen[unit] = run
            seen.append({'run': str(run), 'unidade': unit, 'escolhida': use})
    except Unavailable:
        raise Unavailable('SELECAO_AUTOMATICA_INCOMPLETA') from None
    except (actions.ClientError, reader.GitHubReadError, reader.IncompleteRead, OSError, HTTPException,
            ValueError, KeyError, TypeError, AttributeError):
        raise Unavailable('SELECAO_AUTOMATICA_INCOMPLETA') from None
    return chosen, seen


def collect(github, raw_selection, out, units, now):
    out.mkdir()
    result = {'unidades': [], 'indisponiveis': {}, 'selecao': 'AUTOMATICA' if raw_selection == AUTO else 'NOMEADA'}
    try:
        if raw_selection == AUTO:
            selected, result['candidatas'] = auto_selection(github, units, now)
        else:
            selected = selection(raw_selection, units)
    except Unavailable as error:
        result['codigo'] = str(error)
        return result
    for unit in sorted(units):
        if unit not in selected:
            result['indisponiveis'][unit] = 'SEM_LEITURA_STABLE_ADMITIDA'
            continue
        try:
            result['unidades'].append(collect_unit(github, unit, selected[unit], out, now))
        except Unavailable as error:
            result['indisponiveis'][unit] = str(error)
        except (actions.ClientError, reader.GitHubReadError, reader.IncompleteRead, baseline.Refused,
                OSError, HTTPException, ValueError, KeyError, TypeError, AttributeError):
            result['indisponiveis'][unit] = 'EVIDENCIA_DA_RELEASE_RECUSADA'
    return result


def command(args, folder):
    # Only the binary and its public data are in scope for a scan.
    return subprocess.run(args, cwd=folder, env={'PATH': os.defpath, 'HOME': str(folder), 'TZ': 'UTC'},
                          capture_output=True, timeout=90, check=True).stdout


def scanner_database(trivy, cache, folder, now):
    version = strict_document(command([trivy, '--cache-dir', cache, '--version', '--format', 'json'], folder))
    metadata = read_file(cache / 'db' / 'metadata.json', baseline.REPORT_LIMIT)
    database = strict_document(metadata)
    require(version.get('Version') == TRIVY_PIN and version.get('VulnerabilityDB') == database
            and inside_window(database.get('UpdatedAt'), now), 'TRIVY_OU_BANCO_FORA_DO_CONTRATO')
    return {'versao': TRIVY_PIN, 'atualizado_em': database['UpdatedAt'], 'metadata_sha256': sha256(metadata)}


def scan_unit(unit, trivy, cache, folder):
    result = {'unidade': unit['unidade'], 'release': unit['release'], 'membros': []}
    members = []
    for entry in unit['membros']:
        member = {key: entry[key] for key in ('membro', 'digest', 'tag')}
        member['plataformas'] = {}
        for arch, detail in entry['plataformas'].items():
            sbom = detail['sbom']
            path = Path(sbom['arquivo'])
            require(sha256(read_file(path)) == sbom['sha256'], 'SBOM_ALTERADO_ANTES_DO_SCAN')
            target = folder / f'{entry["membro"]}-{arch}.trivy.json'
            started = now_utc()
            command([trivy, 'sbom', '--scanners', 'vuln', '--format', 'json', '--cache-dir', cache,
                     '--skip-db-update', '--skip-java-db-update', '--offline-scan', '--disable-telemetry',
                     '--skip-version-check', '--output', target, path], folder)
            raw = read_file(target)
            report = strict_document(raw)
            require(report.get('ArtifactName') == str(path)
                    and started <= instant(report.get('CreatedAt')) <= now_utc()
                    and sha256(read_file(path)) == sbom['sha256'], 'SCAN_SPDX_DIVERGENTE')
            try:
                detecta_diaria.achados(report, TRIVY_PIN)
            except detecta_diaria.EntradaInvalida:
                raise Unavailable('SCAN_SPDX_DIVERGENTE') from None
            scan = {'arquivo': str(target), 'sha256': sha256(raw)}
            member['plataformas'][arch] = {'sbom': sbom, 'trivy': scan}
        result['membros'].append(member)
        members.append({
            'membro': member['membro'], 'digest': member['digest'], 'tag': member['tag'],
            'lock_apko': lock_proof(entry.get('lock_apko')),
            'plataformas': {arch: {'digest': entry['plataformas'][arch]['digest_plataforma'],
                                   'sbom_sha256': detail['sbom']['sha256'], 'trivy_sha256': detail['trivy']['sha256']}
                            for arch, detail in member['plataformas'].items()},
        })
    return result, {'unidade': result['unidade'], 'release': result['release'],
                    **unit['procedencia'], 'membros': members}


def availability(state, **details):
    return {'estado': state, 'run': os.environ.get('GITHUB_RUN_ID'), 'tentativa': os.environ.get('GITHUB_RUN_ATTEMPT'),
            'source_sha': os.environ.get('GITHUB_SHA'), **details}


def lock_manifest(staged):
    return {'schema': locks.MANIFEST_SCHEMA, 'locks': [
        member['lock_apko'] for unit in staged['unidades'] for member in unit['membros']
    ]}


def monitor_command(work, timeout, *args):
    return subprocess.run([sys.executable, '-Es', '-B', '-m', 'tools.wolfi_monitor', *args],
                          cwd=ROOT, env={'PATH': os.defpath, 'HOME': str(work), 'TZ': 'UTC'},
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout,
                          check=False).returncode


def monitor_report(report_file, manifest_sha, entries, verify_status, started):
    raw = read_file(report_file)
    document = strict_document(raw)
    summary = document['lock_manifest']
    read = sum(not entry.get('missing') for entry in entries)
    require(document['schema'] == wolfi_report.REPORT_SCHEMA and document['tool'] == 'tools/wolfi_monitor'
            and summary == {'sha256': manifest_sha, 'locks': len(entries), 'read': read},
            'MONITOR_VINCULO_LOCK_DIVERGENTE')
    observed = document['withdrawal']['per_lock']
    require(isinstance(observed, list) and len(observed) == len(entries), 'MONITOR_VINCULO_LOCK_DIVERGENTE')
    for entry, row in zip(entries, observed, strict=True):
        expected = {key: entry[key] for key in ('image', 'variant', 'build')}
        if entry.get('missing'):
            expected.update(status='missing', reason=entry['reason'])
        else:
            expected.update(status='read', sha256=entry['expected_sha256'])
        require(isinstance(row, dict) and all(row.get(key) == value for key, value in expected.items()),
                'MONITOR_VINCULO_LOCK_DIVERGENTE')
    window = document['source_window']
    first, last, generated = map(instant, (window['observed_start'], window['observed_end'], document['generated_at']))
    now = now_utc()
    require(not window['declared'] and started <= first <= last <= generated <= now and now - first <= MAX_AGE,
            'MONITOR_RELATORIO_OBSOLETO')
    verdict = document['verdict']
    require(wolfi_report.EXIT.get(verdict['overall']) == verify_status and isinstance(document['mapping']['rows'], list),
            'MONITOR_RELATORIO_RECUSADO')
    return raw, document


def produce_monitor(inputs, staged, work, out):
    try:
        manifest_path = inputs / LOCK_MANIFEST
        manifest = read_file(manifest_path, baseline.REPORT_LIMIT)
        expected = lock_manifest(staged)
        require(json.dumps(strict_document(manifest), sort_keys=True) == json.dumps(expected, sort_keys=True),
                'MONITOR_MANIFESTO_LOCK_DIVERGENTE')
        entries = expected['locks']
        present = [entry for entry in entries if not entry.get('missing')]
        require(present, 'MONITOR_SEM_LOCK_APKO_ADMITIDO')
        for entry in present:
            path = inputs / entry['image'] / f'{entry["build"]["member"]}.{apko.LOCK}'
            require(Path(entry['path']) == path and path.resolve() == path
                    and lock_proof(entry)['estado'] == 'DISPONIVEL', 'MONITOR_LOCK_DIVERGENTE')
        started = now_utc()
        require(all(inside_window(unit['procedencia']['leitura']['observada_em'], started)
                    for unit in staged['unidades']), 'MONITOR_LEITURA_STABLE_OBSOLETA')
        collection, inspected = work / 'coleta-wolfi', work / 'resultado-wolfi'
        collect_status = monitor_command(work, MONITOR_COLLECT_TIMEOUT, 'coletar', '--saida', str(collection),
                                         '--descobrir', '--indice', '--arvore')
        require(collect_status in (0, 11), 'MONITOR_FONTES_INDISPONIVEIS')
        key = ROOT / captura.CHAVE_FIXADA
        verify_status = monitor_command(work, MONITOR_VERIFY_TIMEOUT, 'verificar', '--coleta', str(collection),
                                        '--locks', str(manifest_path), '--saida', str(inspected),
                                        '--chave', str(key), '--chave-sha256', sha256(read_file(key)))
        require(verify_status in wolfi_report.EXIT.values(), 'MONITOR_RELATORIO_RECUSADO')
        raw, report = monitor_report(inspected / MONITOR_REPORT, sha256(manifest), entries, verify_status, started)
        if collect_status != 0:
            state, code = 'INDISPONIVEL', 'MONITOR_FONTES_INDISPONIVEIS'
        elif len(present) != len(entries) or wolfi_report.INCONCLUSIVE in report['verdict'].values():
            state, code = 'PARCIAL', 'MONITOR_RESULTADO_INCONCLUSIVO'
        else:
            state, code = 'DISPONIVEL', None
        proof = availability(
            state, record='self-healing-wolfi-monitor', schema_version=1,
            relatorio={'nome': MONITOR_REPORT, 'sha256': sha256(raw), 'gerado_em': report['generated_at']},
            apko_locks=report['lock_manifest'], janela_fontes=report['source_window'], veredito=report['verdict'],
            coleta_status=collect_status, verificacao_status=verify_status,
            **({'codigo': code} if code else {}),
        )
        publication = work / MONITOR_DIRECTORY
        publication.mkdir()
        (publication / MONITOR_REPORT).write_bytes(raw)
        write_json(publication / MONITOR_PROVENANCE, proof)
        publication.rename(out)
        return (out / MONITOR_REPORT if collect_status == 0 else None), proof
    except Unavailable as error:
        code = str(error)
    except subprocess.TimeoutExpired:
        code = 'MONITOR_PRAZO_EXCEDIDO'
    except (KeyError, TypeError, OSError):
        code = 'MONITOR_EVIDENCIA_INDISPONIVEL'
    return None, {'estado': 'INDISPONIVEL', 'codigo': code}


def unavailable(out, code, failed=None, selection_mode=None):
    # No unit array: even a consumer that ignores availability must refuse the document.
    out.mkdir(exist_ok=True)
    if not (out / REPORT).exists():
        write_json(out / REPORT, {'esquema': 1, 'ferramenta': TOOL,
                                  'agora': stamp(now_utc()),
                                  'disponibilidade': availability('INDISPONIVEL', codigo=code, unidades=failed or {},
                                                                  monitor='INDISPONIVEL', codigo_monitor='MONITOR_SEM_AVALIACAO',
                                                                  **({'selecao': selection_mode} if selection_mode else {}))})


def apply_availability(report, evidence, missing, database, selection_mode=None, *, monitor=None):
    monitor = monitor or {'estado': 'INDISPONIVEL', 'codigo': 'MONITOR_SEM_AVALIACAO'}
    # The daily summary distinguishes an admitted report from absent evidence. The report's
    # partial verdict stays in the evidence and keeps the overall detection partial.
    monitor_input = 'INDISPONIVEL' if monitor['estado'] == 'INDISPONIVEL' else 'DISPONIVEL'
    for row in report['unidades']:
        code = missing.get(row['unidade'])
        if code is not None:
            row.update(acao='INDETERMINADO', acoes={'INDETERMINADO': 1}, motivo=code, achados=[], gatilhos_seletor=[])
        elif monitor['estado'] != 'DISPONIVEL' and row['acao'] == 'NENHUMA':
            row.update(acao='INDETERMINADO', acoes={'INDETERMINADO': 1}, motivo=monitor['codigo'])
    report['resumo'] = {row['unidade']: row['acao'] for row in report['unidades']}
    report['disponibilidade'] = availability(
        'PARCIAL' if missing or monitor['estado'] != 'DISPONIVEL' else 'DISPONIVEL',
        unidades=missing, evidencias=evidence, banco_trivy=database,
        monitor=monitor_input,
        **({'codigo_monitor': monitor['codigo']} if 'codigo' in monitor else {}),
        **({'evidencia_monitor': monitor} if 'relatorio' in monitor else {}),
        **({'selecao': selection_mode} if selection_mode else {}),
    )


def detect(inputs, trivy, cache, out):
    staged = strict_document(read_file(inputs / STAGED, baseline.REPORT_LIMIT))
    missing = staged['indisponiveis']
    mode = staged.get('selecao')
    if not staged['unidades']:
        unavailable(out, staged.get('codigo', 'SEM_EVIDENCIA_STABLE_AUTENTICADA'), missing, mode)
        return
    work = out.parent / 'self-healing-capture'
    work.mkdir()
    database = scanner_database(trivy, cache, work, now_utc())
    units, evidence = [], []
    for item in staged['unidades']:
        try:
            require(inside_window(item['procedencia']['leitura']['observada_em'], now_utc()),
                    'LEITURA_STABLE_FORA_DA_JANELA')
            unit, proof = scan_unit(item, trivy, cache, work)
        except Unavailable as error:
            missing[item['unidade']] = str(error)
            continue
        except (OSError, subprocess.SubprocessError):
            missing[item['unidade']] = 'SCAN_SPDX_INDISPONIVEL'
            continue
        units.append(unit)
        evidence.append(proof)
    if not units:
        unavailable(out, 'SEM_SCAN_SPDX_AUTENTICADO', missing, mode)
        return
    require(scanner_database(trivy, cache, work, now_utc()) == database, 'BANCO_TRIVY_MUDOU_NO_SCAN')
    monitor_path, monitor = produce_monitor(inputs, staged, work, out.parent / MONITOR_DIRECTORY)
    capture = work / 'fontes'
    prepared = {'esquema': 1, 'trivy_versao': TRIVY_PIN, 'unidades': units}
    try:
        status = captura.capturar(prepared, str(capture), str(ROOT), monitor=str(monitor_path) if monitor_path else None)
    except (captura.CapturaInvalida, OSError, ValueError):
        raise Unavailable('CAPTURA_OFICIAL_INDISPONIVEL') from None
    require(status in (0, 11), 'CAPTURA_OFICIAL_INDISPONIVEL')
    assessed = now_utc()
    require(all(inside_window(item['leitura']['observada_em'], assessed) for item in evidence),
            'LEITURA_STABLE_FORA_DA_JANELA')
    result = work / 'resultado'
    status = detecta_diaria.main(['--entrada', str(capture / 'manifesto.json'), '--agora', stamp(assessed),
                                '--saida', str(result), '--chave-fixada', str(ROOT / captura.CHAVE_FIXADA)])
    require(status in (0, 11), 'DETECCAO_RECUSADA')
    document = strict_document(read_file(result / REPORT))
    if monitor_path:
        require(document.get('fontes', {}).get('monitor', {}).get('sha256') == monitor['relatorio']['sha256'],
                'MONITOR_RELATORIO_DIVERGENTE')
    apply_availability(document, evidence, missing, database, mode, monitor=monitor)
    out.mkdir()
    write_json(out / REPORT, document)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    steps = parser.add_subparsers(dest='step', required=True)
    fetch = steps.add_parser('collect')
    fetch.add_argument('--read-runs', required=True)
    evaluate = steps.add_parser('detect')
    for name in ('inputs', 'trivy', 'cache'):
        evaluate.add_argument(f'--{name}', type=Path, required=True)
    steps.add_parser('unavailable')
    for step in steps.choices.values():
        step.add_argument('--out', type=Path, required=True)
    args = parser.parse_args(argv)
    if args.step == 'collect':
        producer = ProducerIdentity(REPOSITORY, int(os.environ['GITHUB_REPOSITORY_ID']),
                                    int(os.environ['GITHUB_REPOSITORY_OWNER_ID']))
        github = GitHubEvidence(producer, os.environ['GITHUB_TOKEN'])
        units = {item.unit_id for item in canonical_units()}
        result = collect(github, args.read_runs, args.out.resolve(), units, now_utc())
        write_json(args.out / LOCK_MANIFEST, lock_manifest(result))
        write_json(args.out / STAGED, result)
        with open(os.environ['GITHUB_OUTPUT'], 'a', encoding='utf-8') as output:
            print(f'available={str(bool(result["unidades"])).lower()}', file=output)
    elif args.step == 'detect':
        try:
            detect(args.inputs.resolve(), args.trivy.resolve(), args.cache.resolve(), args.out.resolve())
        except Unavailable as error:
            unavailable(args.out, str(error))
        except (OSError, subprocess.SubprocessError):
            unavailable(args.out, 'CAPTURA_OU_SCAN_INDISPONIVEL')
    else:
        unavailable(args.out, 'EXECUCAO_INTERROMPIDA')
    return 0


if __name__ == '__main__':
    sys.exit(main())
