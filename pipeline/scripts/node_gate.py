#!/usr/bin/env python3
"""Gate complementar Node: origem, identidade OCI/processo, Syft/Grype e atualidade.

Julga cada unidade Node que a declaração canônica (``route_select``, D42) põe na rota oficial: a ``nodejs22`` e,
quando trocar, a ``nodejs24``. Uma unidade na Wolfi fica fora. Não substitui Trivy nem concede exceção de hardening.
Nenhum resultado é reescrito.
"""
import argparse
import base64
from datetime import datetime, timezone
import gzip
import hashlib
import importlib.util
import io
import json
import os
import posixpath
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import struct
import sys
import tarfile
import tempfile
import urllib.request

HERE = Path(__file__).resolve().parent
# The release folder of nodejs22, the first unit on the route; the folder of every Node unit is its sibling (release_of).
RELEASE = HERE.parent / 'release/nodejs22'
SYFT = 'ghcr.io/anchore/syft@sha256:e97e20b6e6d1699c60296b66ab337941724f9bd06ac279d893eda89601fc4b2a'
GRYPE = 'ghcr.io/anchore/grype@sha256:013e16ae96bd64108973e3e9fecec63f7ff276358d34c46c25d33e2aac96539f'
ARCHES = {'amd64': 'x86_64', 'arm64': 'aarch64'}
ELF_MACHINES = {'amd64': 62, 'arm64': 183}
COVERAGE_LIMIT = 2 * 1024 * 1024
MAX_SUBJECTS = 8  # the current version and a few candidates, per both architectures
MAX_CLOSURES = MAX_SUBJECTS  # at most one closure per subject an assessment may keep
SOURCE_LIMIT = 512 * 1024
INVENTORY_METADATA = {'node', 'modules', 'napi', 'cldr', 'unicode', 'tz'}
# What a Node process says of itself, the same for the built image (load_process) and the raw binary (medir).
PROCESS_PROBE = "const f=require('fs'),c=require('crypto'); console.log(JSON.stringify({version:process.versions.node,arch:process.arch,path:process.execPath,sha256:c.createHash('sha256').update(f.readFileSync('/proc/self/exe')).digest('hex'),versions:process.versions}))"
PRIMARY_REPOS = {'nodejs/node', 'madler/zlib', 'openssl/openssl', 'CVEProject/cvelistV5'}
# Fingerprints of complete functions whose control flow was established in the
# sealed residual proof. These detect an uncorrected operation; they NEVER grant
# clearance to a different function, version or executable.
ZLIB_UNCORRECTED = {
    'amd64': {
        'crc32_combine64': '68cd61b3c6463558feed65e77387a8dc24de5bf2004c531e7106cfb7ce68f42d',
        'crc32_combine_gen64': 'a5840f4271865f8a233567ffba1b1f8938f4113afcc4c7a32af695127ac5fbc1',
        'Cr_z_crc32_combine64': '6c33badf46067ca26fa56cf9c8c02ed2c226f2cbbb6eb7481d8817b5697a3dea',
        'Cr_z_crc32_combine_gen64': 'f8aa687209b17ff7fe81cd81ed9a913a09126a0b638389e4893088b73ad67ef9',
    },
    'arm64': {
        'crc32_combine64': '2d32860e1e89041313f9cb1e230d45c3370b322abd8e6189cd3ae7700d930097',
        'crc32_combine_gen64': '6a86cd58c02fc80e834aea4cdf6f74d3ea3ca37a5278e2202f772b710b8d3d16',
        'Cr_z_crc32_combine64': '3781cc778b15bbed1da8b354b4bcdaf95b28ff3ebf1e3c71862a14ab58fd968e',
        'Cr_z_crc32_combine_gen64': 'e85887a25769e0fefb1b92de843479b0877e17e6f77ca80839e4c0f780e35c76',
    },
}


# D41 (c2): a component proved by the D41 closure proposal (d41_closure.py decidir --json; after the link, composed with
# the source proof of the slice c3), kept next to the assessment and read from the same authorized revision.
CLOSURE_DIR = 'd41-closure'  # next to the assessment: one <sha256>.json per closure a d41_closure_v1 proof names
CLOSURE_DECISIONS = {'AFFECTED', 'UNAFFECTED', 'UNDECIDED', 'EXCLUDED'}
CLOSURE_ADVISORY = re.compile(r'(CVE-[0-9]{4}-[0-9]{4,}|GHSA(-[23456789cfghjmpqrvwx]{4}){3})')
CLOSURE_LIMIT = 8 * 1024 * 1024
CLOSURE_SCHEMA = 'node-d41-closure-proposal-v1'
ASSESSMENT_PROPOSAL_SCHEMA = 'node-d41-assessment-proposal-v1'


def closed(value, required, optional=()):
    if not isinstance(value, dict) or not set(required) <= value.keys() or value.keys() - set(required) - set(optional):
        raise ValueError('schema de cobertura inválido ou campos não reconhecidos')


def coverage_json(data):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError('chave JSON duplicada na cobertura: ' + key)
            result[key] = value
        return result
    def constant(value):
        raise ValueError('constante JSON não finita: ' + value)
    return json.loads(data.decode('utf-8'), object_pairs_hook=unique, parse_constant=constant)


def fetch_coverage_source(url):
    """Only immutable primary GitHub blobs, with no redirect or fallback cache."""
    match = re.fullmatch(r'https://raw\.githubusercontent\.com/([^/]+/[^/]+)/([0-9a-f]{40})/([A-Za-z0-9_./-]+)', url)
    if not match or match[1] not in PRIMARY_REPOS or '..' in match[3].split('/'):
        raise ValueError('origem de evidência não é um blob primário imutável permitido')
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            raise ValueError('redirecionamento de fonte de cobertura recusado')
    with urllib.request.build_opener(NoRedirect).open(url, timeout=15) as response:
        if response.status != 200 or response.geturl() != url:
            raise ValueError('status/origem da fonte de cobertura inválido')
        data = response.read(SOURCE_LIMIT + 1)
    if len(data) > SOURCE_LIMIT:
        raise ValueError('fonte de cobertura excede o limite')
    return data


def verify_coverage_revision(path, revision, content=None):
    root = HERE.parent.parent
    if not isinstance(revision, str) or not re.fullmatch('[0-9a-f]{40}', revision):
        raise ValueError('revisão autorizada da cobertura ausente/inválida')
    env = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}
    def git(*args):
        try:
            done = subprocess.run(['git', '-C', str(root), *args], env=env, capture_output=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ValueError('leitura do blob da revisão autorizada indisponível') from exc
        if done.returncode:
            raise ValueError('não foi possível conferir o blob da cobertura na revisão autorizada')
        return done.stdout
    if git('rev-parse', 'HEAD').decode().strip() != revision:
        raise ValueError('HEAD difere da revisão autorizada da cobertura')
    relative = path.resolve().relative_to(root.resolve()).as_posix()
    record = git('ls-tree', '-z', revision, '--', relative).rstrip(b'\0')
    if not re.fullmatch(rb'100(?:644|755) blob [0-9a-f]{40}\t' + re.escape(relative.encode()), record):
        raise ValueError('assessment não é um arquivo regular versionado na revisão autorizada')
    if git('show', revision + ':' + relative) != (path.read_bytes() if content is None else content):
        raise ValueError('assessment difere do blob da revisão autorizada')


def closure_document(raw):
    """The D41 closure proposal, by its schema: a proposal (approval none) of d41_closure, with one row per unit."""
    doc = coverage_json(raw)
    if (not isinstance(doc, dict) or doc.get('schema') != CLOSURE_SCHEMA or doc.get('approval') != 'none'
            or not isinstance(doc.get('algorithm'), dict) or doc['algorithm'].get('name') != 'd41_closure'
            or not isinstance(doc.get('units'), dict)):
        raise ValueError('evidência D41 que não é uma proposta do fechamento (esquema, algoritmo ou aprovação)')
    return doc


def load_closure(folder, digest, source_revision=None):
    """The D41 closure evidence a d41_closure_v1 proof names by its SHA-256: <folder>/<digest>.json, folder being the
    d41-closure directory next to the assessment, read from the same authorized revision, and whose bytes have that
    digest. One file per closure, so the subjects an assessment keeps of an older release keep their own evidence. The
    gate does not recompute the closure (its sources are not in the checkout): the coverage_evidence job does; the gate
    binds the evidence and maps its states, never the assessment's copy of them."""
    path = folder / f'{digest}.json'
    if folder.is_symlink() or path.is_symlink() or not path.is_file() or path.stat().st_size > CLOSURE_LIMIT:
        raise ValueError(f'{CLOSURE_DIR}/{digest}.json ausente, não regular ou excessivo, e o assessment o usa como prova')
    with path.open('rb') as stream:
        raw = stream.read(CLOSURE_LIMIT + 1)
    if len(raw) > CLOSURE_LIMIT:
        raise ValueError(f'{CLOSURE_DIR}/{digest}.json excede o limite durante a leitura')
    if sha(raw) != digest:
        raise ValueError(f'{CLOSURE_DIR}/{digest}.json não tem os bytes do SHA-256 que o nomeia')
    if source_revision is not None:
        verify_coverage_revision(path, source_revision, raw)
    return {'sha256': digest, 'document': closure_document(raw)}


def load_coverage(path, source_revision=None, unit=None):
    if unit is not None and unit not in UNIT_LINES:
        raise ValueError(f'unidade do gate desconhecida: {unit}')
    if path.is_symlink() or not path.is_file() or path.stat().st_size > COVERAGE_LIMIT:
        raise ValueError('assessment ausente, não regular ou excessivo')
    with path.open('rb') as stream:
        raw = stream.read(COVERAGE_LIMIT + 1)
    if len(raw) > COVERAGE_LIMIT:
        raise ValueError('assessment excede o limite durante a leitura')
    if source_revision is not None:
        verify_coverage_revision(path, source_revision, raw)
    document = coverage_json(raw)
    closed(document, {'schema_version', 'scope', 'review_basis', 'sources', 'subjects'})
    if type(document['schema_version']) is not int or document['schema_version'] != 1:
        raise ValueError('versão de schema de cobertura não suportada')
    if document['scope'] != 'official-node-embedded' or not isinstance(document['review_basis'], list):
        raise ValueError('escopo/base histórica de cobertura ausente')
    for reference in document['review_basis']:
        closed(reference, {'id', 'url', 'sha256', 'bytes', 'scope_note'})
        if (not isinstance(reference['id'], str) or not isinstance(reference['url'], str)
                or not reference['url'].startswith('https://')
                or not re.fullmatch('[0-9a-f]{64}', reference['sha256'])
                or type(reference['bytes']) is not int or reference['bytes'] < 0
                or not isinstance(reference['scope_note'], str)):
            raise ValueError('referência histórica de cobertura inválida')
    if not isinstance(document['sources'], list) or not 1 <= len(document['sources']) <= 128:
        raise ValueError('fontes de cobertura ausentes/excessivas')
    sources = {}
    for source in document['sources']:
        closed(source, {'id', 'url', 'bytes', 'sha256', 'git_blob_sha', 'content_b64'})
        key = source['id']
        if not isinstance(key, str) or not re.fullmatch('[a-zA-Z0-9_.-]{1,100}', key) or key in sources:
            raise ValueError('identificador de fonte ausente/duplicado/inválido')
        if not isinstance(source['url'], str) or not source['url'].startswith('https://'):
            raise ValueError('fonte de cobertura sem origem HTTPS')
        if type(source['bytes']) is not int or source['bytes'] < 0 or not re.fullmatch('[0-9a-f]{64}', source['sha256']):
            raise ValueError('tamanho/hash de fonte inválido')
        body = None
        if source['content_b64'] is not None:
            if not isinstance(source['content_b64'], str) or source['bytes'] > SOURCE_LIMIT:
                raise ValueError('conteúdo de fonte inválido/excessivo')
            body = base64.b64decode(source['content_b64'], validate=True)
            if (len(body) != source['bytes'] or sha(body) != source['sha256']
                    or not re.fullmatch('[0-9a-f]{40}', source['git_blob_sha'] or '')
                    or hashlib.sha1(b'blob %d\0' % len(body) + body).hexdigest() != source['git_blob_sha']):
                raise ValueError('integridade de fonte de cobertura inválida')
            if fetch_coverage_source(source['url']) != body:
                raise ValueError('fonte primária diverge dos bytes preservados')
        sources[key] = {**source, 'body': body, 'authenticated': body is not None}
    # A subject is the assessment of one exact executable. The assessment may carry the subjects of several
    # versions (the evidence of a candidate version enters before its PINS does), at least one per architecture;
    # the build and the approval use the one whose hash is the executable they measure, and none other.
    if (not isinstance(document['subjects'], list) or len(document['subjects']) > MAX_SUBJECTS):
        raise ValueError('assessment com sujeitos demais (no máximo ' + str(MAX_SUBJECTS) + ')')
    subjects = {}
    for subject in document['subjects']:
        closed(subject, {'architecture', 'elf_machine', 'node_sha256', 'inventory', 'components'}
               | ({'version'} if isinstance(subject, dict) and 'version' in subject else set())
               | ({'empty_keys'} if isinstance(subject, dict) and 'empty_keys' in subject else set()))
        arch = subject['architecture']
        if not isinstance(arch, str) or arch not in ARCHES or subject['elf_machine'] != ELF_MACHINES[arch]:
            raise ValueError('arquitetura ELF da cobertura ausente/divergente')
        if not isinstance(subject['node_sha256'], str) or not re.fullmatch('[0-9a-f]{64}', subject['node_sha256']):
            raise ValueError('hash do sujeito de cobertura inválido')
        if 'version' in subject and (not isinstance(subject['version'], str) or not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', subject['version'])):
            raise ValueError('versão do sujeito de cobertura inválida')
        if (arch, subject['node_sha256']) in subjects:
            raise ValueError('sujeito de cobertura duplicado para a mesma arquitetura e o mesmo executável')
        inventory = subject['inventory']
        if (not isinstance(inventory, dict) or not 1 <= len(inventory) <= 64
                or any(not isinstance(k, str) or not re.fullmatch('[a-z][a-z0-9_]{0,63}', k)
                       or not isinstance(v, str) or not 1 <= len(v) <= 128 or k in INVENTORY_METADATA
                       for k, v in inventory.items())):
            raise ValueError('inventário do sujeito inválido')
        if 'empty_keys' in subject:
            # The process.versions keys of this executable that are empty, as medir records them: present only when
            # there is one, sorted, unique, outside the inventory and the metadata.
            empty = subject['empty_keys']
            if (not isinstance(empty, list) or not 1 <= len(empty) <= 64 or empty != sorted(set(empty))
                    or any(not isinstance(k, str) or not re.fullmatch(INVENTORY_NAME, k) or k in INVENTORY_METADATA
                           or k in inventory for k in empty)):
                raise ValueError('chaves vazias do sujeito inválidas')
        if not isinstance(subject['components'], list) or len(subject['components']) != len(inventory):
            raise ValueError('avaliação parcial/ausente do inventário')
        names = set()
        for component in subject['components']:
            closed(component, {'name', 'version', 'proof', 'advisories', 'unresolved_source_ids'})
            name = component['name']
            if name in names or inventory.get(name) != component['version']:
                raise ValueError('componente duplicado ou versão divergente do inventário')
            names.add(name)
            if not isinstance(component['proof'], dict) or not isinstance(component['advisories'], list):
                raise ValueError('prova de componente/advisories ausentes')
            ids = []
            for advisory in component['advisories']:
                closed(advisory, {'id', 'proof'})
                if not re.fullmatch(r'CVE-[0-9]{4}-[0-9]{4,}', advisory['id']) or advisory['id'] in ids:
                    raise ValueError('advisory de componente inválido/duplicado')
                ids.append(advisory['id'])
            unresolved = component['unresolved_source_ids']
            if not isinstance(unresolved, list) or len(set(unresolved)) != len(unresolved) or any(s not in sources for s in unresolved):
                raise ValueError('referência de lacuna de cobertura inválida')
        if names != inventory.keys():
            raise ValueError('conjunto avaliado difere do inventário')
        subjects[(arch, subject['node_sha256'])] = subject
    if {arch for arch, _ in subjects} != set(ARCHES):
        raise ValueError('assessment sem sujeito para alguma arquitetura')
    named = {c['proof'].get('evidence_sha256') for subject in subjects.values() for c in subject['components']
             if isinstance(c['proof'], dict) and c['proof'].get('kind') == 'd41_closure_v1'}
    if any(not isinstance(d, str) or not re.fullmatch('[0-9a-f]{64}', d) for d in named) or len(named) > MAX_CLOSURES:
        raise ValueError('prova D41 sem o SHA-256 do fechamento, ou fechamentos demais para os sujeitos')
    closures = {digest: load_closure(path.parent / CLOSURE_DIR, digest, source_revision) for digest in sorted(named)}
    return {'document': document, 'sources': sources, 'subjects': subjects, 'raw': raw,
            'sha256': sha(raw), 'source_revision': source_revision, 'closures': closures, 'unit': unit}


def elf_functions(binary, machine, names):
    """Read defined dynamic ELF64 little-endian function bytes, without execution."""
    if len(binary) < 64 or binary[:6] != b'\x7fELF\x02\x01':
        raise ValueError('executável não é ELF64 little-endian')
    header = struct.unpack_from('<16sHHIQQQIHHHHHH', binary)
    if header[1] not in (2, 3) or header[2] != machine or header[11] != 64 or not 0 < header[12] <= 65535:
        raise ValueError('cabeçalho/arquitetura ELF inconclusivo')
    def span(offset, size):
        if offset < 0 or size < 0 or offset + size > len(binary):
            raise ValueError('seção/símbolo ELF fora do executável')
        return binary[offset:offset + size]
    sections = [struct.unpack('<IIQQQQIIQQ', span(header[6] + i * 64, 64)) for i in range(header[12])]
    result = {}
    for section in sections:
        if section[1] != 11:
            continue
        if section[9] != 24 or section[5] % 24 or section[6] >= len(sections):
            raise ValueError('tabela dinâmica ELF inconclusiva')
        strings = sections[section[6]]
        table = span(strings[4], strings[5])
        for at in range(section[4], section[4] + section[5], 24):
            sym = struct.unpack('<IBBHQQ', span(at, 24))
            if sym[0] >= len(table):
                raise ValueError('nome ELF fora da tabela de strings')
            end = table.find(b'\0', sym[0])
            if end < 0:
                raise ValueError('nome ELF sem terminador')
            name = table[sym[0]:end].decode('utf-8', errors='replace')
            if name not in names:
                continue
            if (name in result or sym[1] & 15 != 2 or sym[1] >> 4 != 1 or sym[2] & 3
                    or not 0 < sym[3] < len(sections) or not 0 < sym[5] <= 16384):
                raise ValueError('símbolo dinâmico ELF ambíguo/inválido')
            owner = sections[sym[3]]
            offset = owner[4] + sym[4] - owner[3]
            if not owner[2] & 4 or sym[4] < owner[3] or sym[4] + sym[5] > owner[3] + owner[5]:
                raise ValueError('função fora da seção executável')
            body = span(offset, sym[5])
            result[name] = {'offset': offset, 'size': sym[5], 'sha256': sha(body), 'body': body}
    return result


def primary_version_proof(proof, component, sources):
    closed(proof, {'kind', 'source_id', 'advisory_id'})
    source = sources.get(proof['source_id'])
    if not source or not source['authenticated']:
        return 'INCONCLUSIVE', None
    if not re.fullmatch(r'https://raw\.githubusercontent\.com/CVEProject/cvelistV5/[0-9a-f]{40}/cves/.*/'
                        + re.escape(proof['advisory_id']) + r'\.json', source['url']):
        raise ValueError('prova CNA sem origem primária/ID correspondente')
    record = coverage_json(source['body'])
    advisory_id = proof['advisory_id']
    if (record.get('dataType') != 'CVE_RECORD' or record.get('dataVersion') not in ('5.0', '5.1')
            or record.get('cveMetadata', {}).get('state') != 'PUBLISHED'
            or record.get('cveMetadata', {}).get('cveId') != advisory_id):
        raise ValueError('fonte primária não contém o advisory publicado esperado')
    def version(text):
        if not isinstance(text, str) or not re.fullmatch(r'(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})', text):
            raise ValueError('gramática de versão não suportada pela prova')
        return tuple(int(x) for x in text.split('.'))
    observed = version(component['version'])
    aliases = {'ares': 'c-ares', 'uv': 'libuv', 'sqlite': 'SQLite', 'openssl': 'OpenSSL'}
    identities = {component['name'], aliases.get(component['name'], component['name'])}
    entries = record.get('containers', {}).get('cna', {}).get('affected')
    if not isinstance(entries, list) or not 1 <= len(entries) <= 256:
        raise ValueError('advisory sem faixas CNA')
    states = []
    for entry in entries:
        if not identities & {entry.get('product'), entry.get('packageName')}:
            continue
        if entry.keys() - {'vendor', 'product', 'packageName', 'collectionURL', 'defaultStatus', 'versions'}:
            return 'INCONCLUSIVE', None  # Unassessed platform/feature/routine conditions.
        rules = entry.get('versions')
        if not isinstance(rules, list) or not 1 <= len(rules) <= 256:
            return 'INCONCLUSIVE', None
        matched = []
        for rule in rules:
            closed(rule, {'version', 'status', 'versionType'}, {'lessThan', 'lessThanOrEqual'})
            if rule['versionType'] != 'semver' or rule['status'] not in ('affected', 'unaffected', 'unknown'):
                return 'INCONCLUSIVE', None
            start = version(rule['version'])
            if 'lessThan' in rule and 'lessThanOrEqual' in rule:
                return 'INCONCLUSIVE', None
            end = version(rule.get('lessThan', rule.get('lessThanOrEqual', rule['version'])))
            if end < start or ('lessThan' in rule and end == start):
                raise ValueError('faixa de versão invertida na fonte')
            applies = (start <= observed < end if 'lessThan' in rule else
                       start <= observed <= end if 'lessThanOrEqual' in rule else observed == start)
            if applies:
                matched.append(rule['status'])
        states.extend(matched or [entry.get('defaultStatus', 'unknown')])
    if not states or 'unknown' in states or len(set(states)) != 1:
        return 'INCONCLUSIVE', None
    if states[0] == 'unaffected':
        return 'NOT_AFFECTED_IN_SOURCE_RANGE', None
    if states[0] != 'affected':
        raise ValueError('estado CNA inválido')
    return 'AFFECTED', {'id': advisory_id, 'component': component['name'],
                        'version': component['version'], 'scope': 'authenticated CNA version range',
                        'severity': 'UNKNOWN', 'source_ids': [proof['source_id']]}


def closure_component(closure, unit, label, name, version):
    """(state, findings) of one component by the D41 closure evidence: COMPLETE, AFFECTED_COMPONENT with one finding per
    affected advisory, or INCONCLUSIVE. The evidence must be of this unit, of the release the subject is labelled with,
    and of this component at this version: otherwise it is another release's, refused. Before any state is mapped,
    the entry must be coherent: every advisory well formed and once, and the state the one the closure's own rule gives
    its advisories (AFFECTED with any affected; else INCONCLUSIVE with any undecided; else COMPLETE, or INCONCLUSIVE when
    a source was missing). A contradictory or malformed entry is refused, never read in part."""
    row = closure['document']['units'].get(unit) if unit in UNIT_LINES else None
    if not isinstance(row, dict):
        raise ValueError(f'a evidência D41 não tem a unidade {unit}')
    if (not isinstance(label, str) or row.get('node_version') != label
            or label.split('.')[0] != UNIT_LINES[unit]):
        raise ValueError(f'a evidência D41 ({row.get("node_version")}) não é da release do sujeito ({label})')
    rows = [c for c in row.get('components') or [] if isinstance(c, dict) and c.get('name') == name]
    if len(rows) != 1 or rows[0].get('version') != version:
        raise ValueError(f'a evidência D41 não avalia {name} {version}')
    entry = rows[0]
    advisories = entry.get('advisories')
    if (not isinstance(advisories, list)
            or any(not isinstance(a, dict) or not isinstance(a.get('id'), str) or not CLOSURE_ADVISORY.fullmatch(a['id'])
                   or a.get('decision') not in CLOSURE_DECISIONS for a in advisories)
            or len({a['id'] for a in advisories}) != len(advisories)):
        raise ValueError(f'{name}: advisory malformado ou repetido na evidência D41')
    decisions = {a['decision'] for a in advisories}
    derived = 'AFFECTED' if 'AFFECTED' in decisions else 'INCONCLUSIVE' if 'UNDECIDED' in decisions else 'COMPLETE'
    state = entry.get('state')
    if state != derived and (state, derived) != ('INCONCLUSIVE', 'COMPLETE'):
        raise ValueError(f'{name}: o estado {state!r} da evidência D41 contradiz os advisories dela ({derived})')
    if state == 'COMPLETE':
        return 'COMPLETE', []
    if state == 'AFFECTED':
        affected = [a for a in advisories if a['decision'] == 'AFFECTED']
        return 'AFFECTED_COMPONENT', [
            {'id': a['id'], 'component': name, 'version': version, 'scope': 'D41 closure, ' + str(a.get('basis') or '')[:200],
             'severity': 'UNKNOWN', 'source_ids': [], 'closure_sha256': closure['sha256']} for a in affected]
    return 'INCONCLUSIVE', []


def coverage_subject(context, binary, arch, inventory, binding, version=None, empty_keys=()):
    subject = context['subjects'].get((arch, sha(binary)))
    if subject is None:
        raise ValueError('nenhum sujeito da cobertura tem o hash do executável medido')
    # The label of the subject names the version its evidence was written for; when the caller gives the version
    # it measured, a label that names another one is evidence of another release, whatever the hash says.
    if version is not None and 'version' in subject and subject['version'] != version:
        raise ValueError(f'o rótulo de versão do sujeito ({subject["version"]}) não é a versão medida ({version})')
    if inventory != subject['inventory']:
        raise ValueError('sujeito/hash/inventário de cobertura diverge do executável medido')
    if binding.get('platform') != 'linux/' + arch or any(
            not re.fullmatch('sha256:[0-9a-f]{64}', binding.get(k, ''))
            for k in ('index_digest', 'manifest_digest', 'config_digest')):
        raise ValueError('cobertura sem vínculo OCI completo/arquitetura real')
    functions = elf_functions(binary, ELF_MACHINES[arch], set(ZLIB_UNCORRECTED[arch]))
    sources = context['sources']
    results, findings = [], []
    by_function = []  # the findings of the zlib function proof itself: no other finding stands for it
    def evaluate(proof, component):
        if not isinstance(proof, dict) or not isinstance(proof.get('kind'), str):
            raise ValueError('prova de cobertura malformada')
        kind = proof['kind']
        if kind == 'unresolved_v1':
            closed(proof, {'kind', 'reason', 'source_ids'})
            if not isinstance(proof['reason'], str) or not proof['reason'] or any(s not in sources for s in proof['source_ids']):
                raise ValueError('lacuna sem motivo/fonte válida')
            return 'INCONCLUSIVE', None
        if kind == 'primary_json_version_ranges_v1':
            if component['name'] == 'zlib':
                return 'INCONCLUSIVE', None  # One version label cannot cover the separate V8 copy.
            return primary_version_proof(proof, component, sources)
        if kind != 'zlib_negative_length_signed_shift_v1':
            return 'INCONCLUSIVE', None
        closed(proof, {'kind', 'source_ids', 'functions'})
        if component['name'] != 'zlib' or len(proof['source_ids']) != 3:
            raise ValueError('prova zlib sem as duas fontes e a correção upstream')
        known_sources = {
            '95d5b6dcb855ef71d84688c16c3238ae7d2a37f01c1c5a842907d707da9a846f',
            '962c691f905bda5cf91a2d04e400fa211dac6835fdd169d190f01a987efd6cd3',
            'c22779085fe88efe499c67a95bd6d5e752ffb62149b4d24e715178285a9247ab',
        }
        selected = [sources.get(s) for s in proof['source_ids']]
        if any(not s or not s['authenticated'] for s in selected) or {s['sha256'] for s in selected} != known_sources:
            raise ValueError('fontes materiais zlib não autenticadas/divergentes')
        if len(proof['functions']) != 4 or {f['symbol'] for f in proof['functions']} != set(ZLIB_UNCORRECTED[arch]):
            raise ValueError('prova não cobre as quatro funções das duas cópias zlib')
        for fact in proof['functions']:
            closed(fact, {'symbol', 'size', 'body_sha256', 'body_b64', 'loop_spans'})
            actual = functions.get(fact['symbol'])
            body = base64.b64decode(fact['body_b64'], validate=True)
            if (not actual or actual['body'] != body or actual['size'] != fact['size']
                    or actual['sha256'] != fact['body_sha256']
                    or actual['sha256'] != ZLIB_UNCORRECTED[arch][fact['symbol']]):
                return 'INCONCLUSIVE', None
            for loop in fact['loop_spans']:
                closed(loop, {'offset', 'bytes_b64'})
                expected = base64.b64decode(loop['bytes_b64'], validate=True)
                at = loop['offset']
                if type(at) is not int or at < 0 or not expected or body[at:at + len(expected)] != expected:
                    raise ValueError('span de fluxo zlib não corresponde aos bytes da função')
        finding = {
            'id': 'CVE-2026-27171', 'component': 'zlib', 'version': component['version'],
            'scope': 'both embedded copies, native len2<0 operation', 'severity': 'LOW',
            'node_api_exposure': 'NOT_DEMONSTRATED', 'fixed_component_version': '1.3.2',
            'fixed_node_release': None, 'source_ids': proof['source_ids'],
        }
        by_function.append(finding)
        return 'AFFECTED_COMPONENT', finding
    for component in subject['components']:
        proof = component['proof']
        if isinstance(proof, dict) and proof.get('kind') == 'd41_closure_v1':
            closed(proof, {'kind', 'evidence_sha256', 'unit'})
            if context.get('unit') is not None and proof['unit'] != context['unit']:
                raise ValueError(f"a prova D41 é da unidade {proof['unit']}, e o gate avalia {context['unit']}")
            closure = (context.get('closures') or {}).get(proof['evidence_sha256'])
            if closure is None:
                raise ValueError('prova D41 sem a evidência do fechamento que ela nomeia')
            state, found = closure_component(closure, proof['unit'], subject.get('version'), component['name'],
                                             component['version'])
            findings.extend(found)
        else:
            state, finding = evaluate(proof, component)
            if finding:
                findings.append(finding)
        states = [state]
        for advisory in component['advisories']:
            state, finding = evaluate(advisory['proof'], component)
            states.append(state)
            if finding:
                if finding['id'] != advisory['id']:
                    raise ValueError('ID manual diverge da prova/fonte')
                findings.append(finding)
        if component['unresolved_source_ids']:
            states.append('INCONCLUSIVE')
        results.append({'component': component['name'], 'version': component['version'],
                        'states': states, 'unresolved_source_ids': component['unresolved_source_ids']})
    # A changed JSON cannot erase the mechanically recognized uncorrected functions.
    if 'zlib' in inventory and functions and all(
            functions.get(name, {}).get('sha256') == h for name, h in ZLIB_UNCORRECTED[arch].items()):
        if not by_function:
            raise ValueError('assessment omitiu a prova por função da operação zlib afetada reconhecida no executável')
    # The empty keys of the process bind only to the subject of this executable that lists exactly them; checked before
    # any result leaves, after the evidence of each component has been judged.
    if list(empty_keys) != subject.get('empty_keys', []):
        raise ValueError('as chaves vazias do processo não são as que o sujeito deste executável lista')
    findings = list({(f['id'], f['component']): f for f in findings}.values())
    incomplete = any('INCONCLUSIVE' in r['states'] for r in results)
    return {'result': 'INCONCLUSIVE' if incomplete else 'COMPLETE', 'components': results,
            'manual_findings': findings,
            'policy': {'rule': 'NODE_BUILD_ANY_VULNERABILITY',
                       'result': 'REJECT' if findings else 'INDETERMINATE' if incomplete else 'PASS'},
            'binding': {k: binding[k] for k in ('index_digest', 'manifest_digest', 'config_digest', 'platform')},
            'architecture': arch, 'node_sha256': sha(binary), 'assessment_sha256': context['sha256']}


def coverage_decision(images):
    rows = [row for group in images.values() for row in group]
    evaluations = [row.get('coverage', {}) for row in rows]
    complete = bool(rows) and all(c.get('result') == 'COMPLETE' for c in evaluations)
    permitted = bool(rows) and all(c.get('policy', {}).get('result') == 'PASS' for c in evaluations)
    rejected = any(c.get('policy', {}).get('result') == 'REJECT' for c in evaluations)
    return {'result': 'COMPLETE' if complete else 'INCONCLUSIVE',
            'policy': {'rule': 'NODE_BUILD_ANY_VULNERABILITY',
                       'result': 'REJECT' if rejected else 'PASS' if complete and permitted else 'INDETERMINATE'},
            'subjects': evaluations}


def module(name):
    spec = importlib.util.spec_from_file_location(name, HERE / (name + '.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def sha(data):
    return hashlib.sha256(data).hexdigest()


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def run(args, out, name, env=None, timeout=600):
    """Preserva stdout, stderr e exit, inclusive erros de execução."""
    out.mkdir(parents=True, exist_ok=True)
    try:
        p = subprocess.run([str(x) for x in args], capture_output=True, timeout=timeout, env=env)
        code, stdout, stderr = p.returncode, p.stdout, p.stderr
    except (OSError, subprocess.TimeoutExpired) as exc:
        code, stdout, stderr = 125, b'', str(exc).encode()
    (out / (name + '.stdout')).write_bytes(stdout)
    (out / (name + '.stderr')).write_bytes(stderr)
    write(out / (name + '.command.json'), {'argv': [str(x) for x in args], 'exit': code})
    if code:
        raise ValueError(f'{name}: exit {code}; veja stdout/stderr')
    return stdout


def release_of(unit):
    """The release folder of a Node unit the gate knows: the sibling of ``RELEASE`` named by the unit."""
    if unit not in UNIT_LINES:
        raise ValueError(f'unidade do gate desconhecida: {unit}')
    return RELEASE.parent / unit


def line_of(member):
    """The Node line of a member of a unit the gate knows (``nodejs24-dev``: ``'24'``); any other member is refused."""
    unit = member[:-len('-dev')] if isinstance(member, str) and member.endswith('-dev') else member
    if unit not in UNIT_LINES:
        raise ValueError(f'membro de uma unidade que o gate não conhece: {member}')
    return UNIT_LINES[unit]


def pins(root, major='22'):
    if major not in UNIT_LINES.values():
        raise ValueError(f'linha Node desconhecida: {major}')
    rows = [line.split() for line in (root / 'PINS').read_text().splitlines()
            if line.strip() and not line.lstrip().startswith('#')]
    versions = [r[1] for r in rows if len(r) == 2 and r[0] == 'version']
    if len(versions) != 1 or not re.fullmatch(re.escape(major) + r'\.\d+\.\d+', versions[0]):
        raise ValueError(f'versão Node{major} pinada ausente/duplicada/inválida')
    binaries = [r for r in rows if r[0] == 'binary']
    if (len(binaries) != 2 or {r[1] for r in binaries} != set(ARCHES.values())
            or any(len(r) != 3 or not re.fullmatch('[0-9a-f]{64}', r[2]) for r in binaries)):
        raise ValueError('pins de executável ausentes/duplicados/inválidos')
    return versions[0], {r[1]: r[2] for r in binaries}


RECIPE_VERSION = re.compile(r'^  version:\s*"?([0-9]+\.[0-9]+\.[0-9]+)"?\s*(#.*)?$')


def selected_release(recipe, release_root, major='22'):
    """The release folder the recipe names: ``v<version>`` of the ``version`` of the package of the recipe.

    No version is written in this gate. A recipe with no (or no plain) version, a folder that does not exist (a new
    version needs its folder first), a folder that is a link, or a PINS whose version is not the recipe's, is a failure
    with the reason: the signature and the pins checked are always those of the version the recipe builds."""
    versions = []
    in_package = False
    for line in Path(recipe).read_text(encoding='utf-8').splitlines():
        if line.startswith('package:'):
            in_package = True
        elif line and not line[0].isspace() and not line.startswith('#'):
            in_package = False
        found = RECIPE_VERSION.match(line) if in_package else None
        if found:
            versions.append(found.group(1))
    if len(versions) != 1:
        raise ValueError('a receita não tem uma versão única no pacote')
    version = versions[0]
    selected = Path(release_root) / ('v' + version)
    if selected.is_symlink():
        raise ValueError(f'a pasta de release v{version} que a receita nomeia é um link')
    if not selected.is_dir():
        raise ValueError(f'a pasta de release v{version} que a receita nomeia não existe')
    pinned, _ = pins(selected, major)
    if pinned != version:
        raise ValueError(f'a versão da receita ({version}) não é a dos PINS ({pinned})')
    return selected, version


def origin(root, out, release=None):
    release = RELEASE if release is None else release
    run(['bash', release / 'verify-release.sh', root, release / 'keys'], out, 'upstream-origin')


def root_files(layout, manifest, config, oci):
    """Lê sem extrair no host. Layouts apko; overlays ambíguos falham fechados."""
    root = {}
    layers = manifest['layers']
    if len(layers) != len(config['rootfs']['diff_ids']):
        raise ValueError('camadas/config inconsistentes')
    for idx, layer in enumerate(layers):
        path = oci.blob(layout, layer)
        with gzip.open(path, 'rb') as stream:
            digest = hashlib.file_digest(stream, 'sha256').hexdigest()
        if config['rootfs']['diff_ids'][idx] != 'sha256:' + digest:
            raise ValueError('diff_id da camada difere do config')
        with tarfile.open(path, 'r:gz') as archive:
            for entry in archive:
                name = entry.name.removeprefix('./').rstrip('/')
                if not name or name == '.':
                    continue
                pathparts = PurePosixPath(name).parts
                if name.startswith('/') or '..' in pathparts or any(p.startswith('.wh.') for p in pathparts):
                    raise ValueError('caminho OCI inseguro ou whiteout: identidade inconclusiva')
                for parent in PurePosixPath(name).parents:
                    if str(parent) in root and root[str(parent)]['kind'] != 'dir':
                        raise ValueError('entrada sob link/arquivo: identidade inconclusiva')
                if name in root:
                    previous = root[name]
                    if name.rsplit('/', 1)[-1] in ('node', 'nodejs') and not (entry.isdir() and previous['kind'] == 'dir'):
                        raise ValueError('executável Node sobrescrito: identidade inconclusiva')
                    # apko atualiza a base APK por camada. Último arquivo regular vence;
                    # mudanças de tipo/links continuam inconclusivas, sem extrair no host.
                    if not ((entry.isdir() and previous['kind'] == 'dir') or
                            (entry.isfile() and previous['kind'] == 'file') or
                            (entry.issym() and previous['kind'] == 'link' and previous['target'] == entry.linkname)):
                        raise ValueError('tipo/link OCI sobrescrito: identidade inconclusiva: ' + name)
                data = archive.extractfile(entry).read() if entry.isfile() else None
                root[name] = {'kind': 'file' if entry.isfile() else 'dir' if entry.isdir() else 'link',
                              'data': data, 'mode': entry.mode, 'target': entry.linkname, 'hardlink': entry.islnk()}
    return root


def identity(root, version, expected, member):
    # Não aceitar aliases explícitos do executável, mesmo com outro basename.
    for name, row in root.items():
        if row['kind'] != 'link':
            continue
        current, visited = name, set()
        for _ in range(64):
            if current == 'usr/bin/node':
                raise ValueError('outro caminho aponta ao executável Node')
            if current in visited:
                raise ValueError('ciclo de links OCI: identidade inconclusiva')
            visited.add(current)
            parts = current.split('/')
            prefix = next(('/'.join(parts[:n]) for n in range(1, len(parts) + 1)
                           if root.get('/'.join(parts[:n]), {}).get('kind') == 'link'), None)
            if prefix is None:
                break
            link = root[prefix]
            target = link['target']
            base = '' if target.startswith('/') or link.get('hardlink') else posixpath.dirname(prefix)
            current = posixpath.normpath(posixpath.join(base, target.lstrip('/'),
                                                       current[len(prefix):].lstrip('/'))).lstrip('/')
        else:
            raise ValueError('cadeia de links OCI excessiva')
    nodes = [p for p, row in root.items() if p.rsplit('/', 1)[-1] in ('node', 'nodejs') and row['kind'] != 'dir']
    if nodes != ['usr/bin/node'] or root[nodes[0]]['kind'] != 'file':
        raise ValueError('a imagem não contém exatamente um Node regular em /usr/bin/node')
    binary = root['usr/bin/node']['data']
    if sha(binary) != expected:
        raise ValueError('hash Node difere do pin upstream')
    db = root.get('usr/lib/apk/db/installed', root.get('lib/apk/db/installed', {})).get('data')
    if not db:
        raise ValueError('APK database ausente')
    packages, owners = [], []
    for record in db.decode().split('\n\n'):
        fields, folder, owned = {}, '', []
        for line in record.splitlines():
            if len(line) < 2 or line[1] != ':':
                continue
            key, val = line[0], line[2:]
            fields[key] = val
            if key == 'F':
                folder = val
            if key == 'R':
                owned.append(folder + '/' + val)
        if not fields:
            continue
        packages.append(fields)
        if 'usr/bin/node' in owned:
            owners.append(fields)
    package = f'image-base-nodejs-{line_of(member)}'
    if (len(owners) != 1 or owners[0].get('P') != package
            or owners[0].get('V') != version + '-r0' or owners[0].get('o') != package):
        raise ValueError('origem/versão/ownership APK do Node diverge')
    if any(p.get('P') != package and
           (p.get('P', '').startswith('nodejs') or 'nodejs=' in p.get('p', '')) for p in packages):
        raise ValueError('outro pacote Node/provider instalado')
    if any(p.startswith('usr/include/node/') for p in root):
        raise ValueError('headers Node presentes')
    if not member.endswith('-dev'):
        forbidden = {'bin/sh', 'usr/bin/sh', 'bin/busybox', 'usr/bin/busybox', 'usr/bin/npm',
                     'usr/bin/npx', 'usr/bin/corepack', 'sbin/apk', 'usr/sbin/apk', 'usr/bin/apk'}
        if forbidden & set(root):
            raise ValueError('tooling presente no runtime')
    elif 'usr/bin/npm' not in root:
        raise ValueError('npm ausente no dev')
    return binary


def analysis(syft, grype, expected, version, now=None):
    artifacts = syft.get('artifacts')
    if not isinstance(artifacts, list):
        raise ValueError('SBOM Syft inválido')
    nodes = [a for a in artifacts if a.get('name') == 'node' and a.get('type') == 'binary']
    if len(nodes) != 1 or nodes[0].get('version') != version:
        raise ValueError('Syft não identificou univocamente o Node esperado')
    if not any(f.get('location', {}).get('path') == '/usr/bin/node'
               and any(d.get('algorithm') == 'sha256' and d.get('value') == expected for d in f.get('digests', []))
               for f in syft.get('files', [])):
        raise ValueError('hash no SBOM difere do executável')
    if (syft.get('source', {}).get('type') != 'directory'
            or grype.get('source', {}).get('type') != 'directory'
            or not syft.get('source', {}).get('metadata', {}).get('path')
            or grype['source'].get('target') != syft['source']['metadata']['path']):
        raise ValueError('origem Grype diverge do SBOM isolado')
    descriptor = grype.get('descriptor', {})
    status = descriptor.get('db', {}).get('status', {})
    if status.get('valid') is not True or not status.get('built') or not status.get('from', '').startswith('https://'):
        raise ValueError('banco Grype sem origem/validade/data')
    built = datetime.fromisoformat(status['built'].replace('Z', '+00:00'))
    age = ((now or datetime.now(timezone.utc)) - built).total_seconds()
    if not 0 <= age <= 72 * 3600:
        raise ValueError('banco Grype fora da janela de 72h')
    if syft.get('descriptor', {}).get('version') != '1.57.2' or descriptor.get('version') != '0.122.0':
        raise ValueError('versão scanner diverge do pin')
    if grype.get('ignoredMatches'):
        raise ValueError('Grype omitiu achados: resultado inconclusivo')
    matches = grype.get('matches')
    if not isinstance(matches, list):
        raise ValueError('resultado Grype incompleto')
    # Toda CVE encontrada bloqueia, sem ignore/allowlist e sem apagar severidades baixas.
    return {'database': descriptor['db'], 'cves': [m['vulnerability'] for m in matches],
            'result': 'REJECT' if matches else 'NO_MATCHES',
            'note': 'NO_MATCHES não prova ausência de vulnerabilidades; atualidade e cobertura são obrigatórias'}


def catalog_node_identity(root, dest, expected_version):
    """Classifica bytes ELF sob nome node, vinculando aliases aos caminhos originais.

    O catalogador do Syft usa basename como pré-filtro. A cópia recebe esse nome
    só para identificação; bytes e resultados brutos não mudam, e o mapa por hash
    conserva todos os caminhos originais, inclusive cópias idênticas renomeadas.
    """
    folder, mapping = dest / 'identity-elf', {}
    for name, row in root.items():
        if row['kind'] == 'file' and row['data'].startswith(b'\x7fELF'):
            digest = sha(row['data'])
            mapping.setdefault(digest, []).append(name)
            file = folder / digest / 'node'
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(row['data'])
    write(dest / 'identity-paths.json', mapping)
    run(['docker', 'run', '--rm', '--network', 'none', '-e', 'SYFT_CHECK_FOR_APP_UPDATE=false',
         '-v', str(dest.resolve()) + ':' + str(dest.resolve()), SYFT, 'scan', 'dir:' + str(folder.resolve()),
         '-o', 'syft-json=' + str((dest / 'identity-syft.json').resolve())], dest, 'identity-syft')
    document = json.loads((dest / 'identity-syft.json').read_bytes())
    nodes = [a for a in document['artifacts'] if a.get('name') == 'node' and a.get('type') == 'binary']
    paths = []
    for node in nodes:
        if node.get('version') != expected_version:
            raise ValueError('outro Node ELF presente na imagem')
        for loc in node.get('locations', []):
            match = re.fullmatch(r'/([0-9a-f]{64})/node', loc.get('path', ''))
            if not match or match[1] not in mapping:
                raise ValueError('localização Syft sem vínculo ao ELF original')
            paths.extend(mapping[match[1]])
    if paths != ['usr/bin/node']:
        raise ValueError('inventário ELF não demonstra exatamente um Node, inclusive arquivos renomeados')
    shutil.rmtree(folder)


def load_process(layout, entry, manifest, config, out, arch):
    """Importa o manifest verificado; executa digest imutável retornado pelo Docker (sem tag)."""
    oci = module('oci_artifact')
    view = out / 'load'
    view.mkdir()
    write(view / 'index.json', {'schemaVersion': 2, 'mediaType': oci.INDEX, 'manifests': [entry]})
    write(view / 'oci-layout', {'imageLayoutVersion': '1.0.0'})
    descriptors = [entry, manifest['config'], *manifest['layers']]
    archive_path = out / 'image.tar'
    with tarfile.open(archive_path, 'w') as archive:
        archive.add(view / 'index.json', arcname='index.json')
        archive.add(view / 'oci-layout', arcname='oci-layout')
        for desc in descriptors:
            archive.add(oci.blob(layout, desc), arcname='blobs/sha256/' + desc['digest'][7:])
    loaded = run(['docker', 'load', '--input', archive_path], out, 'docker-load').decode()
    image_ids = re.findall(r'^Loaded image ID: (sha256:[0-9a-f]{64})$', loaded, re.MULTILINE)
    if len(image_ids) != 1 or image_ids[0] not in (entry['digest'], manifest['config']['digest']):
        raise ValueError('Docker load não retornou o digest imutável esperado')
    image_id = image_ids[0]
    archive_path.unlink()  # Os layouts OCI são preservados pelo artifact existente.
    inspected = json.loads(run(['docker', 'image', 'inspect', image_id], out, 'docker-inspect'))[0]
    if (inspected['Id'] != image_id or inspected['RootFS']['Layers'] != config['rootfs']['diff_ids']
            or inspected['Architecture'] != arch or inspected['Os'] != 'linux'
            or any(inspected['Config'].get(k) != v for k, v in config['config'].items()
                   if k in ('Env', 'User', 'WorkingDir', 'Entrypoint', 'Cmd'))
            or (inspected.get('Descriptor') and inspected['Descriptor']['digest'] != entry['digest'])):
        raise ValueError('imagem importada diverge do config/camadas verificados')
    return json.loads(run(['docker', 'run', '--rm', '--pull=never', '--platform', 'linux/' + arch,
                          '--network', 'none', '--read-only', '--cap-drop', 'ALL', '--security-opt',
                          'no-new-privileges', '--entrypoint', '/usr/bin/node', image_id, '-e', PROCESS_PROBE],
                         out, 'process'))


def scan_image(layout, member, release_root, out, database=None, require_ca=True, coverage=None):
    oci = module('oci_artifact')
    version, hashes = pins(release_root, line_of(member))
    binding = oci.verify(layout)
    _, index = oci.load_index(layout)
    results = []
    for entry in index['manifests']:
        arch = entry['platform']['architecture']
        dest = out / arch
        dest.mkdir(parents=True)
        row = {'index_digest': binding['digest'], 'manifest_digest': entry['digest'], 'platform': 'linux/' + arch}
        try:
            manifest = json.loads(oci.blob(layout, entry).read_bytes())
            config = json.loads(oci.blob(layout, manifest['config']).read_bytes())
            if require_ca and 'NODE_OPTIONS=--use-openssl-ca' not in config['config'].get('Env', []):
                raise ValueError('NODE_OPTIONS não prepara o store OpenSSL')
            root = root_files(layout, manifest, config, oci)
            binary = identity(root, version, hashes[ARCHES[arch]], member)
            catalog_node_identity(root, dest, version)
            isolated = dest / 'binary/usr/bin/node'
            isolated.parent.mkdir(parents=True)
            isolated.write_bytes(binary)
            row.update({'sha256': sha(binary), 'version': version, 'config_digest': manifest['config']['digest']})
            process = load_process(layout, entry, manifest, config, dest, arch)
            row['process'] = process
            expected_process = {'version': version, 'arch': {'amd64': 'x64', 'arm64': 'arm64'}[arch],
                                'path': '/usr/bin/node', 'sha256': sha(binary)}
            if (set(process) - set(expected_process) - {'versions'}
                    or any(process.get(k) != v for k, v in expected_process.items())):
                raise ValueError('processo diverge do arquivo OCI/pin')
            if coverage is not None:
                measured = process.get('versions')
                if (not isinstance(measured, dict) or measured.get('node') != version
                        or any(not isinstance(k, str) or not isinstance(v, str) for k, v in measured.items())):
                    raise ValueError('inventário do processo vinculado ausente/inválido')
                # An empty value is a component the binary does not have (24.x: nghttp3 and ngtcp2, no QUIC). It is kept
                # apart, as ``medir`` keeps it, and binds only when the subject of this very executable lists it in its
                # empty_keys (coverage_subject); an empty metadata key is never accepted.
                empty = sorted(k for k, v in measured.items() if not v)
                if any(k in INVENTORY_METADATA for k in empty):
                    raise ValueError('inventário do processo vinculado ausente/inválido')
                inventory = {k: v for k, v in measured.items() if k not in INVENTORY_METADATA and v}
                row['inventory'] = inventory
                if empty:
                    row['empty_keys'] = empty
                row['coverage'] = coverage_subject(coverage, binary, arch, inventory, row, version=version,
                                                   **({'empty_keys': empty} if empty else {}))
            mount = ['-v', str(out.resolve()) + ':' + str(out.resolve())]
            run(['docker', 'run', '--rm', '--network', 'none', '-e', 'SYFT_CHECK_FOR_APP_UPDATE=false',
                 *mount, SYFT, 'scan', 'dir:' + str((dest / 'binary').resolve()),
                 '-o', 'syft-json=' + str((dest / 'syft.json').resolve())], dest, 'syft')
            db = (database or out / 'database').resolve()
            db.mkdir(parents=True, exist_ok=True)
            grype_env = ['-e', 'GRYPE_DB_CACHE_DIR=' + str(db), '-e', 'GRYPE_CHECK_FOR_APP_UPDATE=false']
            if database is None:
                run(['docker', 'run', '--rm', '-v', str(db) + ':' + str(db), *grype_env, GRYPE,
                     'db', 'update'], out, 'grype-db-update-' + arch)
            run(['docker', 'run', '--rm', '--network', 'none', *mount, '-v', str(db) + ':' + str(db),
                 *grype_env, '-e', 'GRYPE_DB_AUTO_UPDATE=false', GRYPE, 'sbom:' + str((dest / 'syft.json').resolve()),
                 '-o', 'json', '--file', str((dest / 'grype.json').resolve())], dest, 'grype')
            db_records = []
            for db_file in sorted(db.rglob('*')):
                if db_file.is_file() and db_file.suffix in ('.db', '.json'):
                    with db_file.open('rb') as stream:
                        db_records.append({'file': str(db_file.relative_to(db)), 'bytes': db_file.stat().st_size,
                                           'sha256': hashlib.file_digest(stream, 'sha256').hexdigest()})
            if not any(r['file'].endswith('vulnerability.db') for r in db_records):
                raise ValueError('banco Grype não preservado')
            write(dest / 'database-files.json', db_records)
            row['database_files'] = db_records
            row['analysis'] = analysis(json.loads((dest / 'syft.json').read_bytes()),
                                       json.loads((dest / 'grype.json').read_bytes()), sha(binary), version)
            row['result'] = 'REJECT' if row['analysis']['cves'] else 'PASS_ANALYSIS'
            isolated.unlink()  # A identidade e o hash permanecem no SBOM e no OCI original.
        except Exception as exc:
            row.update(result='INDETERMINATE', reason=str(exc))
        write(dest / 'identity-analysis.json', row)
        results.append(row)
    return results


def verdict(images, freshness, coverage=None):
    """Uma decisão única, inclusive para controles; nenhuma versão recebe exceção."""
    rows = [row for group in images.values() for row in group]
    if not rows or freshness.get('result') != 'CURRENT' or any(row.get('result') != 'PASS_ANALYSIS' for row in rows):
        return 'REJECT'
    if coverage and coverage.get('policy', {}).get('result') == 'REJECT':
        return 'REJECT'
    if not coverage or coverage.get('result') != 'COMPLETE' or coverage.get('policy', {}).get('result') != 'PASS':
        return 'INDETERMINATE'
    return 'PASS'

# ------------------------------------------------------------- D41 inventory of a new candidate (#217, slice (b))
#
# medir: the official bin/node, raw, measured as the image gate measures it (PROCESS_PROBE), in a container without
# network, read-only, without capabilities. inventario: the measurement compared, component by component, with the
# APPROVED assessment of the checkout this script runs from (never with the candidate's), and the digest of each
# deps/<component> of the two signed source tarballs. The output is a proposal of evidence for review, never an
# approval: the D41 gate of the generator keeps requiring the approved assessment of the trust commit, byte for byte
# (D41_ASSESSMENT_NOT_APPROVED until a reviewed PR brings the proposed subjects into it).

# The glibc host of the raw binary (python:3.15-trixie, the image of the offline test cell), by index digest. The
# process measured is the official bin/node mounted read-only, proven by the SHA-256 of /proc/self/exe.
RAW_RUNTIME = 'docker.io/library/python@sha256:cc8e02af50fcaf0944fd02158cd77abce78eb4b41ac0217a8434bbc475225e09'
# The manifest of each platform inside that index, by its own digest. The classic image store of a Docker host (the
# hosted runner: Docker 28, overlay2) refuses a second platform under the same index reference ("cannot overwrite
# digest") and then refuses to run the other platform, so each platform is pulled and run by its own manifest
# digest, proven to be the index's entry for that platform before use (#218/7402381068).
RAW_RUNTIME_PLATFORMS = {
    'amd64': 'docker.io/library/python@sha256:407a8b2eb662a33acd1b0fc0363920e8446d8e647393177f137e0d5b6980565f',
    'arm64': 'docker.io/library/python@sha256:24415ce15cd18c745db52243a58af81f7d03637dbe35804d74699f7e65b77fdc',
}
RAW_RUNTIME_REFERENCE = re.compile(r'docker\.io/library/python@(sha256:[0-9a-f]{64})')  # a digest, never a tag
RAW_MOUNT = '/opt/node'
PLATFORMS = {'amd64': 'x64', 'arm64': 'arm64'}
PROCESS_ARCH = {'amd64': 'x64', 'arm64': 'arm64'}
UNIT_LINES = {'nodejs22': '22', 'nodejs24': '24'}
CANONICAL = r'(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)'
MEASUREMENT_SCHEMA = 'node-raw-measurement-v1'
INVENTORY_NAME = '[a-z][a-z0-9_]{0,63}'  # the inventory keys load_coverage admits
INVENTORY_VALUE = '[0-9A-Za-z][0-9A-Za-z.+_-]{0,127}'  # a version label: no space, no slash, no free text
PROPOSAL_SCHEMA = 'node-d41-inventory-proposal-v1'
# process.versions key -> the deps/<directory> trees that hold it, first present wins; the same choice on both sides,
# else the tree changed. simdutf lives in deps/v8/third_party/simdutf on the 24 line; nghttp3 in deps/ngtcp2.
COMPONENT_DIRS = {
    'acorn': ('acorn',), 'ada': ('ada',), 'amaro': ('amaro',), 'ares': ('cares',), 'brotli': ('brotli',),
    'cjs_module_lexer': ('cjs-module-lexer',), 'icu': ('icu-small',), 'lief': ('LIEF',), 'llhttp': ('llhttp',),
    'merve': ('merve',), 'nbytes': ('nbytes',), 'ncrypto': ('ncrypto',), 'nghttp2': ('nghttp2',),
    'nghttp3': ('ngtcp2',), 'ngtcp2': ('ngtcp2',), 'openssl': ('openssl',), 'simdjson': ('simdjson',),
    'simdutf': ('simdutf', 'v8'), 'sqlite': ('sqlite',), 'undici': ('undici',), 'uv': ('uv',),
    'uvwasi': ('uvwasi',), 'v8': ('v8',), 'zlib': ('zlib',), 'zstd': ('zstd',),
}
# Proofs bound to one executable: inherited only as a claim the gate must prove again on the new bin/node.
BINARY_BOUND_PROOFS = {'zlib_negative_length_signed_shift_v1'}


def release_pins(text):
    """version, tarball name -> SHA-256 and binary (x86_64/aarch64) -> SHA-256 of a PINS of any Node line."""
    rows = [line.split() for line in text.splitlines() if line.strip() and not line.lstrip().startswith('#')]
    versions = [r[1] for r in rows if len(r) == 2 and r[0] == 'version']
    if len(versions) != 1 or not re.fullmatch(CANONICAL, versions[0]):
        raise ValueError('PINS sem exatamente uma versão canônica')
    tarballs = [r for r in rows if r[0] == 'tarball']  # the two Linux ones, and others (headers) in some PINS
    binaries = [r for r in rows if r[0] == 'binary']
    if (len(binaries) != 2 or {r[1] for r in binaries} != set(ARCHES.values())
            or len({r[1] for r in tarballs if len(r) == 3}) != len(tarballs)
            or any(len(r) != 3 or not re.fullmatch('[0-9a-f]{64}', r[2]) for r in tarballs + binaries)):
        raise ValueError('PINS sem os dois executáveis ou com tarball malformado/repetido')
    return versions[0], {r[1]: r[2] for r in tarballs}, {r[1]: r[2] for r in binaries}


def plain_file(path):
    """Bytes of a regular file, never through a final symbolic link."""
    fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError(f'{path} não é um arquivo regular')
        with os.fdopen(os.dup(fd), 'rb') as stream:
            return stream.read()
    finally:
        os.close(fd)



def raw_binary(tarball, member):
    """bin/node of an official tarball: exactly one regular member at that path, never a link."""
    with tarfile.open(fileobj=io.BytesIO(tarball), mode='r:xz') as archive:
        found = [m for m in archive.getmembers() if m.name == member]
        if len(found) != 1 or not found[0].isreg():
            raise ValueError(f'{member}: não é exatamente um arquivo regular no tarball')
        return archive.extractfile(found[0]).read()


def elf_of(binary):
    if len(binary) < 64 or binary[:4] != b'\x7fELF' or binary[4] != 2 or binary[5] != 1:
        raise ValueError('bin/node não é ELF 64-bit little-endian')
    return struct.unpack_from('<H', binary, 18)[0]


def registry_read(args, dest, name):
    """A read of the registry by digest (the index, the manifest and layers of one platform), tried at most twice: the
    bytes are content-addressed, so a second try after a transient failure reads the same thing. The first failure is
    kept as ``<name>.*``, the second try as ``<name>-retry.*``. Never used for a container that runs."""
    try:
        return run(args, dest, name)
    except ValueError:
        return run(args, dest, name + '-retry')


def raw_runtime(arch, dest):
    """The runtime image of one platform, present and proven right before its own measurement; returns its reference
    (#218/7402381068: a fresh runner has no copy, and ``--pull=never`` alone ended the hosted capture with exit 125).
    The pinned manifest of the platform (RAW_RUNTIME_PLATFORMS) must be the one entry of RAW_RUNTIME, the index, for
    linux/<arch>, as the registry answers it now; it is pulled by that digest (never a tag) and the image that then
    answers is proven to be of that platform by ``uname -m`` inside it, under the flags of the measurement. Anything
    else is refused before the binary is mounted."""
    index, reference = RAW_RUNTIME_REFERENCE.fullmatch(RAW_RUNTIME), RAW_RUNTIME_REFERENCE.fullmatch(
        RAW_RUNTIME_PLATFORMS.get(arch, ''))
    if index is None or reference is None:
        raise ValueError('a imagem de execução não está fixada por digest')
    listed = registry_read(['docker', 'manifest', 'inspect', RAW_RUNTIME], dest, 'runtime-index')
    try:
        entries = [m['digest'] for m in json.loads(listed)['manifests']
                   if m['platform']['os'] == 'linux' and m['platform']['architecture'] == arch]
    except (ValueError, KeyError, TypeError, AttributeError):
        raise ValueError('o índice da imagem de execução não é legível') from None
    if entries != [reference.group(1)]:
        raise ValueError(f'{arch}: o digest da plataforma não é a entrada linux/{arch} do índice fixado')
    registry_read(['docker', 'pull', '--platform', 'linux/' + arch, reference.group(0)], dest, 'runtime-pull')
    machine = run(['docker', 'run', '--rm', '--pull=never', '--platform', 'linux/' + arch, '--network', 'none',
                   '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
                   '--entrypoint', '/usr/bin/uname', reference.group(0), '-m'], dest, 'runtime-platform')
    if machine.decode('ascii', 'replace').strip() != ARCHES[arch]:
        raise ValueError(f'{arch}: a imagem de execução não é da plataforma linux/{arch}')
    return reference.group(0)


def medir(unit, pins_path, tarballs, out):
    """process.versions of the official bin/node of each architecture, raw. Every tarball and every binary is checked
    against the PINS before any container runs; one container at a time, without network, read-only, without
    capabilities, the binary mounted read-only, in the runtime image of that platform (raw_runtime). Empty values of
    process.versions are kept as empty_keys, never dropped in silence; the inventory is what the image gate measures
    (metadata out), minus the empty keys."""
    line = UNIT_LINES.get(unit)
    if line is None:
        raise ValueError(f'unidade sem linha Node conhecida: {unit}')
    pins_bytes = plain_file(pins_path)
    version, pinned_tarballs, pinned_binaries = release_pins(pins_bytes.decode())
    if version.split('.')[0] != line:
        raise ValueError(f'a versão {version} não é da linha {line} da unidade {unit}')
    plan = []
    for arch in sorted(ARCHES):
        name = f'node-v{version}-linux-{PLATFORMS[arch]}.tar.xz'
        data = plain_file(tarballs[arch])
        if pinned_tarballs.get(name) != sha(data):
            raise ValueError(f'{name}: o tarball não é o do PINS')
        binary = raw_binary(data, f'node-v{version}-linux-{PLATFORMS[arch]}/bin/node')
        if sha(binary) != pinned_binaries[ARCHES[arch]]:
            raise ValueError(f'{arch}: bin/node não é o do PINS')
        if elf_of(binary) != ELF_MACHINES[arch]:
            raise ValueError(f'{arch}: máquina ELF divergente')
        plan.append((arch, name, sha(data), binary))
    subjects = []
    for arch, name, tarball_sha, binary in plan:
        dest = (out / arch).resolve()
        dest.mkdir(parents=True)
        runtime = raw_runtime(arch, dest)
        (dest / 'bin').mkdir()
        (dest / 'bin' / 'node').write_bytes(binary)
        (dest / 'bin' / 'node').chmod(0o555)
        process = json.loads(run(['docker', 'run', '--rm', '--pull=never', '--platform', 'linux/' + arch,
                                  '--network', 'none', '--read-only', '--cap-drop', 'ALL', '--security-opt',
                                  'no-new-privileges', '-v', f'{dest / "bin"}:{RAW_MOUNT}:ro',
                                  '--entrypoint', RAW_MOUNT + '/node', runtime, '-e', PROCESS_PROBE],
                                 dest, 'process'))
        (dest / 'bin' / 'node').unlink()  # the bytes stay in the official tarball, by its SHA-256
        expected = {'version': version, 'arch': PROCESS_ARCH[arch], 'path': RAW_MOUNT + '/node', 'sha256': sha(binary)}
        if set(process) - set(expected) - {'versions'} or any(process.get(k) != v for k, v in expected.items()):
            raise ValueError(f'{arch}: o processo diverge do executável fixado')
        versions = process.get('versions')
        if (not isinstance(versions, dict) or versions.get('node') != version
                or any(not isinstance(k, str) or not isinstance(v, str) for k, v in versions.items())):
            raise ValueError(f'{arch}: process.versions ausente/inválido')
        empty = sorted(k for k, v in versions.items() if not v and k not in INVENTORY_METADATA)
        subjects.append({'architecture': arch, 'elf_machine': ELF_MACHINES[arch], 'node_sha256': sha(binary),
                         'tarball': name, 'tarball_sha256': tarball_sha, 'versions': versions,
                         'inventory': {k: v for k, v in sorted(versions.items()) if k not in INVENTORY_METADATA and v},
                         'empty_keys': empty})
    doc = {'schema': MEASUREMENT_SCHEMA, 'unit': unit, 'version': version, 'pins_sha256': sha(pins_bytes),
           'runtime_image': RAW_RUNTIME, 'subjects': subjects}
    write(out / 'medicao.json', doc)
    return doc


def producer():
    """release_evidence.py of the checkout this script runs from: the same deps/<component> digest as the producer."""
    spec = importlib.util.spec_from_file_location('node_gate_release_evidence',
                                                  HERE.parent / 'recipe_generator' / 'release_evidence.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def manifest_sha(manifest, name):
    found = [l.split()[0] for l in manifest.decode('ascii').splitlines() if l.split()[1:] == [name]]
    if len(found) != 1 or not re.fullmatch('[0-9a-f]{64}', found[0]):
        raise ValueError(f'{name}: não está exatamente uma vez no manifesto assinado')
    return found[0]


def approved_releases(unit):
    """The approved assessment of this checkout and the releases of its PINS whose two bin/node are subjects of it:
    version -> {architecture: subject}. Read here, never from the candidate."""
    release = HERE.parent / 'release' / unit
    raw = plain_file(release / 'coverage' / 'assessment.json')
    doc = coverage_json(raw)
    subjects = doc.get('subjects') if isinstance(doc, dict) else None
    if not isinstance(subjects, list):
        raise ValueError('assessment aprovado sem sujeitos')
    found = {}
    for entry in sorted(release.iterdir()):
        if entry.is_symlink() or not entry.is_dir() or not re.fullmatch('v' + CANONICAL, entry.name):
            continue
        version, _, binaries = release_pins(plain_file(entry / 'PINS').decode())
        match = {arch: [s for s in subjects if s.get('architecture') == arch and s.get('node_sha256') == binaries[ARCHES[arch]]]
                 for arch in ARCHES}
        if version == entry.name[1:] and all(len(m) == 1 for m in match.values()):
            found[version] = {arch: m[0] for arch, m in match.items()}
    return raw, doc, found


def component_tree(name, deps):
    for directory in COMPONENT_DIRS.get(name, ()):
        if directory in deps:
            return directory, deps[directory]
    return None, None


def measurement_of(unit, medicao_path):
    """(measured, version, by_arch, inventory, empty_keys): one subject per architecture, one inventory for both, with
    only the names and values the assessment schema admits (load_coverage): nothing a consumer could turn into a path."""
    measured = coverage_json(plain_file(medicao_path))
    if measured.get('schema') != MEASUREMENT_SCHEMA or measured.get('unit') != unit:
        raise ValueError('medição de outro esquema ou de outra unidade')
    version = measured['version']
    by_arch = {s['architecture']: s for s in measured['subjects']}
    if set(by_arch) != set(ARCHES) or len(measured['subjects']) != len(ARCHES):
        raise ValueError('medição sem exatamente um sujeito por arquitetura')
    if by_arch['amd64']['inventory'] != by_arch['arm64']['inventory'] or by_arch['amd64']['empty_keys'] != by_arch['arm64']['empty_keys']:
        raise ValueError('o inventário medido difere entre as arquiteturas: não há uma proposta única')
    inventory, empty_keys = by_arch['amd64']['inventory'], by_arch['amd64']['empty_keys']
    if (not isinstance(inventory, dict) or not 1 <= len(inventory) <= 64
            or any(not isinstance(k, str) or not re.fullmatch(INVENTORY_NAME, k) or k in INVENTORY_METADATA
                   or not isinstance(v, str) or not re.fullmatch(INVENTORY_VALUE, v) for k, v in inventory.items())
            or not isinstance(empty_keys, list)
            or any(not isinstance(k, str) or not re.fullmatch(INVENTORY_NAME, k) for k in empty_keys)):
        raise ValueError('inventário medido fora do esquema do assessment')
    return measured, version, by_arch, inventory, empty_keys


def measurement_pins(measured, version, by_arch, produced):
    """The candidate bound to the producer's output: the PINS it verified names this version and these executables."""
    pins_bytes = plain_file(produced / f'v{version}' / 'PINS')
    pinned_version, pinned_tarballs, pinned_binaries = release_pins(pins_bytes.decode())
    if pinned_version != version or measured.get('pins_sha256') != sha(pins_bytes):
        raise ValueError('a medição não é a do PINS produzido')
    for arch, subject in by_arch.items():
        if (subject['node_sha256'] != pinned_binaries[ARCHES[arch]]
                or subject['tarball_sha256'] != pinned_tarballs.get(subject['tarball'])):
            raise ValueError(f'{arch}: a medição não é a dos executáveis do PINS produzido')
    return pins_bytes, pinned_tarballs, pinned_binaries


def inventario(unit, medicao_path, produced, fonte, fonte_aprovada, out):
    """The proposal: the candidate (measurement, producer output, signed source tarball) against the approved
    assessment and the approved release of this checkout, component by component. Never written to the repository."""
    checkout = HERE.parent.parent.resolve()
    if out.resolve().is_relative_to(checkout):
        raise ValueError('a proposta nunca é escrita no checkout: escolha um diretório fora dele')
    if out.exists() or out.is_symlink():
        raise ValueError(f'{out} já existe: a proposta sai inteira num diretório novo, nunca sobre outra')
    measured, version, by_arch, inventory, empty_keys = measurement_of(unit, medicao_path)
    pins_bytes, _, _ = measurement_pins(measured, version, by_arch, produced)
    source_name = f'node-v{version}.tar.xz'
    source_bytes = plain_file(fonte)
    if sha(source_bytes) != manifest_sha(plain_file(produced / f'v{version}' / 'SHASUMS256.txt'), source_name):
        raise ValueError(f'{source_name}: não é o do manifesto assinado produzido')
    rel = producer()
    deps, _ = rel.deps_digests(source_bytes, f'node-v{version}')

    # The approved side: this checkout only.
    assessment_raw, assessment, approved = approved_releases(unit)
    if not approved:
        raise ValueError('nenhuma release do checkout tem os dois bin/node no assessment aprovado')
    if version in approved:
        approved_version = version
    elif len(approved) == 1:
        approved_version = next(iter(approved))
    else:
        raise ValueError(f'mais de uma release aprovada ({sorted(approved)}) e a candidata não é nenhuma delas')
    approved_subjects = approved[approved_version]
    if approved_subjects['amd64']['inventory'] != approved_subjects['arm64']['inventory']:
        raise ValueError('o inventário aprovado difere entre as arquiteturas')
    approved_inventory = approved_subjects['amd64']['inventory']
    approved_name = f'node-v{approved_version}.tar.xz'
    approved_bytes = plain_file(fonte_aprovada)
    trusted_manifest = plain_file(HERE.parent / 'release' / unit / f'v{approved_version}' / 'SHASUMS256.txt')
    if sha(approved_bytes) != manifest_sha(trusted_manifest, approved_name):
        raise ValueError(f'{approved_name}: não é o do manifesto assinado do checkout')
    approved_deps, _ = rel.deps_digests(approved_bytes, f'node-v{approved_version}')

    components = []
    for name in sorted(set(approved_inventory) | set(inventory)):
        row = {'name': name, 'approved_version': approved_inventory.get(name), 'candidate_version': inventory.get(name)}
        approved_dir, approved_tree = component_tree(name, approved_deps)
        candidate_dir, candidate_tree = component_tree(name, deps)
        row.update(approved_tree={'dir': approved_dir, 'sha256': approved_tree},
                   candidate_tree={'dir': candidate_dir, 'sha256': candidate_tree})
        if name not in approved_inventory:
            row['state'] = 'NEW'
        elif name not in inventory:
            row['state'] = 'REMOVED'
        elif row['approved_version'] != row['candidate_version']:
            row['state'] = 'VERSION_CHANGED'
        elif approved_tree is None or candidate_tree is None:
            row['state'] = 'NO_TREE'
        elif (approved_dir, approved_tree) != (candidate_dir, candidate_tree):
            row['state'] = 'TREE_CHANGED'
        else:
            row['state'] = 'INHERITED'
        components.append(row)
    same = all(by_arch[a]['node_sha256'] == approved_subjects[a]['node_sha256'] for a in ARCHES)
    inheritable = all(r['state'] == 'INHERITED' for r in components)
    if same and not inheritable:
        raise ValueError('mesmos executáveis aprovados, mas componentes diferentes: medição inconsistente')
    result = 'SAME_RELEASE' if same else 'INHERITABLE' if inheritable else 'DIFFERS'

    proposal = {'schema': PROPOSAL_SCHEMA, 'unit': unit, 'result': result,
                'approval': 'none',  # a constant: a proposal for review; the D41 gate keeps requiring the trust commit's
                'candidate': {'version': version, 'pins_sha256': sha(pins_bytes), 'inventory': inventory,
                              'empty_keys': empty_keys,
                              'subjects': [{k: by_arch[a][k] for k in ('architecture', 'node_sha256', 'tarball_sha256')}
                                           for a in sorted(ARCHES)],
                              'source': {'name': source_name, 'sha256': sha(source_bytes), 'deps': deps}},
                'approved': {'version': approved_version, 'assessment_sha256': sha(assessment_raw),
                             'subjects': [{'architecture': a, 'node_sha256': approved_subjects[a]['node_sha256']}
                                          for a in sorted(ARCHES)],
                             'source': {'name': approved_name, 'sha256': sha(approved_bytes), 'deps': approved_deps}},
                'components': components, 'proposed_assessment_sha256': None, 'reproven_by_the_gate': []}
    proposed_bytes = None
    if result == 'INHERITABLE':
        # The approved subjects rebound to the new bin/node: same inventory, same components and proofs (the state is
        # kept: unresolved stays INCONCLUSIVE). A proof bound to one executable is listed for the gate to prove again.
        rebound = []
        for arch in sorted(ARCHES):
            subject = copy_json(approved_subjects[arch])
            subject.update(node_sha256=by_arch[arch]['node_sha256'], version=version)
            subject.pop('empty_keys', None)  # the empty keys are the candidate's own, as measured
            if empty_keys:
                subject['empty_keys'] = list(empty_keys)
            rebound.append(subject)
        proposed = copy_json(assessment)
        proposed['subjects'] = list(proposed['subjects']) + rebound
        if len(proposed['subjects']) > MAX_SUBJECTS:
            raise ValueError(f'o assessment proposto passaria de {MAX_SUBJECTS} sujeitos: retire um sujeito antigo por revisão')
        proposed_bytes = (json.dumps(proposed, indent=2, sort_keys=True, ensure_ascii=False) + '\n').encode()
        proposal['proposed_assessment_sha256'] = sha(proposed_bytes)
        proposal['reproven_by_the_gate'] = sorted(
            {c['name'] for s in rebound for c in s['components']
             for proof in [c['proof']] + [a['proof'] for a in c['advisories']]
             if isinstance(proof, dict) and proof.get('kind') in BINARY_BOUND_PROOFS})
    # The whole set, in a destination that did not exist: a proposal never shares a directory with an earlier one.
    out.mkdir(parents=True, exist_ok=False)
    if proposed_bytes is not None:
        (out / 'assessment.proposto.json').write_bytes(proposed_bytes)
    write(out / 'proposta.json', proposal)
    return proposal


def copy_json(value):
    return json.loads(json.dumps(value))


def zlib_function_advisories(assessment, arch, binary):
    """The zlib advisory the gate requires of a binary whose functions are the known uncorrected ones (CVE-2026-27171,
    binary-bound), with the facts of the approved assessment for those very bodies; [] when the binary does not have
    them. The gate checks every byte of these facts against the binary again."""
    known = ZLIB_UNCORRECTED.get(arch, {})
    functions = elf_functions(binary, ELF_MACHINES[arch], set(known))
    if not functions or any(functions.get(name, {}).get('sha256') != digest for name, digest in known.items()):
        return []
    for subject in assessment.get('subjects') or []:
        if subject.get('architecture') != arch:
            continue
        for component in subject.get('components') or []:
            for advisory in component.get('advisories') or [] if component.get('name') == 'zlib' else []:
                proof = advisory.get('proof') or {}
                if (advisory.get('id') == 'CVE-2026-27171' and proof.get('kind') == 'zlib_negative_length_signed_shift_v1'
                        and {f.get('symbol'): f.get('body_sha256') for f in proof.get('functions') or []} == known):
                    return [copy_json(advisory)]
    raise ValueError(f'{arch}: o executável tem as funções zlib não corrigidas, e o assessment aprovado não tem os fatos delas')


def avaliar(unit, medicao_path, fechamento_path, produced, tarballs, out):
    """The assessment the producer proposes for a measured release: one subject per architecture, bound to the unit, the
    version, the bin/node and the inventory measured; each component proved by the D41 closure (d41_closure_v1), plus the
    zlib functions of the binary where the gate knows them. A proposal for review (approval none), never written to the
    checkout: it enters, with the closure evidence next to it, only through the class coverage_evidence (act 8)."""
    checkout = HERE.parent.parent.resolve()
    if out.resolve().is_relative_to(checkout):
        raise ValueError('a avaliação proposta nunca é escrita no checkout: escolha um diretório fora dele')
    if out.exists() or out.is_symlink():
        raise ValueError(f'{out} já existe: a avaliação sai inteira num diretório novo, nunca sobre outra')
    measured, version, by_arch, inventory, empty_keys = measurement_of(unit, medicao_path)
    if version.split('.')[0] != UNIT_LINES.get(unit):
        raise ValueError(f'a versão {version} não é da linha da unidade {unit}')
    pins_bytes, pinned_tarballs, pinned_binaries = measurement_pins(measured, version, by_arch, produced)
    binaries = {}
    for arch in sorted(ARCHES):
        name = f'node-v{version}-linux-{PLATFORMS[arch]}.tar.xz'
        data = plain_file(tarballs[arch])
        if pinned_tarballs.get(name) != sha(data):
            raise ValueError(f'{name}: o tarball não é o do PINS')
        binaries[arch] = raw_binary(data, f'node-v{version}-linux-{PLATFORMS[arch]}/bin/node')
        if sha(binaries[arch]) != pinned_binaries[ARCHES[arch]] or elf_of(binaries[arch]) != ELF_MACHINES[arch]:
            raise ValueError(f'{arch}: bin/node não é o do PINS')

    closure_raw = plain_file(fechamento_path)
    if len(closure_raw) > CLOSURE_LIMIT:
        raise ValueError('a proposta do fechamento excede o limite')
    closure = {'sha256': sha(closure_raw), 'document': closure_document(closure_raw)}
    row = closure['document']['units'].get(unit)
    if not isinstance(row, dict) or row.get('node_version') != version:
        raise ValueError(f'a evidência D41 não é da release medida ({version})')
    evaluated = {c.get('name'): c.get('version') for c in row.get('components') or [] if isinstance(c, dict)}
    if evaluated != inventory:
        raise ValueError('a evidência D41 não avalia exatamente o inventário medido')

    assessment_raw, assessment, _ = approved_releases(unit)
    subjects, preview = [], {}
    for arch in sorted(ARCHES):
        components, findings, states = [], [], {}
        for name, component_version in sorted(inventory.items()):
            advisories = zlib_function_advisories(assessment, arch, binaries[arch]) if name == 'zlib' else []
            components.append({'name': name, 'version': component_version,
                               'proof': {'kind': 'd41_closure_v1', 'evidence_sha256': closure['sha256'], 'unit': unit},
                               'advisories': advisories, 'unresolved_source_ids': []})
            state, found = closure_component(closure, unit, version, name, component_version)
            states[name] = state
            findings += [f['id'] for f in found] + [a['id'] for a in advisories]
        subjects.append({'architecture': arch, 'elf_machine': ELF_MACHINES[arch], 'node_sha256': sha(binaries[arch]),
                         'version': version, 'inventory': dict(inventory), 'components': components,
                         **({'empty_keys': list(empty_keys)} if empty_keys else {})})
        preview[arch] = {'policy': 'REJECT' if findings else 'INDETERMINATE' if 'INCONCLUSIVE' in states.values() else 'PASS',
                         'findings': sorted(set(findings)), 'components': states}
    new = {(s['architecture'], s['node_sha256']) for s in subjects}
    kept = [s for s in assessment.get('subjects') or [] if (s.get('architecture'), s.get('node_sha256')) not in new]
    # the subjects kept keep their own evidence: each closure they name, read from the checkout by its digest
    carried_names = sorted({c['proof'].get('evidence_sha256') for s in kept for c in s.get('components') or []
                            if isinstance(c, dict) and isinstance(c.get('proof'), dict) and c['proof'].get('kind') == 'd41_closure_v1'}
                           - {closure['sha256']})
    if any(not isinstance(d, str) or not re.fullmatch('[0-9a-f]{64}', d) for d in carried_names):
        raise ValueError('um sujeito aprovado tem prova D41 sem o SHA-256 do fechamento')
    approved_closures = HERE.parent / 'release' / unit / 'coverage' / CLOSURE_DIR
    for digest in carried_names:  # present, regular, bounded, of its digest and a closure proposal: else refused
        load_closure(approved_closures, digest)
    carried = {d: plain_file(approved_closures / f'{d}.json') for d in carried_names}
    if any(sha(raw) != d for d, raw in carried.items()):
        raise ValueError('um fechamento aprovado mudou durante a leitura')
    proposed = copy_json(assessment)
    proposed['subjects'] = kept + subjects
    if len(proposed['subjects']) > MAX_SUBJECTS:
        raise ValueError(f'a avaliação proposta passaria de {MAX_SUBJECTS} sujeitos: retire um sujeito antigo por revisão')
    proposed_bytes = (json.dumps(proposed, indent=2, sort_keys=True, ensure_ascii=False) + '\n').encode()
    cvelist = closure['document'].get('cvelist') if isinstance(closure['document'].get('cvelist'), dict) else {}
    proposal = {'schema': ASSESSMENT_PROPOSAL_SCHEMA, 'unit': unit, 'version': version,
                'approval': 'none',  # a constant: the D41 gate keeps requiring the assessment of the trust commit
                'pins_sha256': sha(pins_bytes),
                'subjects': [{'architecture': a, 'node_sha256': by_arch[a]['node_sha256'],
                              'tarball_sha256': by_arch[a]['tarball_sha256']} for a in sorted(ARCHES)],
                'closure': {'sha256': closure['sha256'], 'sources_manifest_sha256': closure['document'].get('sources_manifest_sha256'),
                            'cvelist': {k: cvelist.get(k) for k in ('tag', 'ref_object', 'sha256', 'usable')}},
                'carried_closures': carried_names,
                'approved_assessment_sha256': sha(assessment_raw),
                'replaced_subjects': sorted(f'{a}:{h}' for a, h in new
                                            if any((s.get('architecture'), s.get('node_sha256')) == (a, h)
                                                   for s in assessment.get('subjects') or [])),
                'proposed_assessment_sha256': sha(proposed_bytes), 'gate_preview': preview,
                'adoption': 'assessment.proposto.json and the d41-closure directory enter together through coverage_evidence (act 8); never by hand'}
    out.mkdir(parents=True, exist_ok=False)
    (out / 'assessment.proposto.json').write_bytes(proposed_bytes)
    (out / CLOSURE_DIR).mkdir()
    for digest, raw in {**carried, closure['sha256']: closure_raw}.items():
        (out / CLOSURE_DIR / f'{digest}.json').write_bytes(raw)
    write(out / 'proposta-avaliacao.json', proposal)
    return proposal


def raw_main(argv):
    p = argparse.ArgumentParser(prog='node_gate.py', description='D41: medição do bin/node oficial cru e proposta de herança')
    sub = p.add_subparsers(dest='operation', required=True)
    m = sub.add_parser('medir')
    m.add_argument('--unit', required=True, choices=sorted(UNIT_LINES))
    m.add_argument('--pins', type=Path, required=True)
    m.add_argument('--tarball', action='append', required=True, help='ARCH=PATH, uma por arquitetura')
    m.add_argument('--out', type=Path, required=True)
    i = sub.add_parser('inventario')
    i.add_argument('--unit', required=True, choices=sorted(UNIT_LINES))
    i.add_argument('--medicao', type=Path, required=True)
    i.add_argument('--produzido', type=Path, required=True)
    i.add_argument('--fonte', type=Path, required=True)
    i.add_argument('--fonte-aprovada', type=Path, required=True)
    i.add_argument('--out', type=Path, required=True)
    a = sub.add_parser('avaliar')
    a.add_argument('--unit', required=True, choices=sorted(UNIT_LINES))
    a.add_argument('--medicao', type=Path, required=True)
    a.add_argument('--fechamento', type=Path, required=True, help='a proposta do d41_closure.py decidir --json')
    a.add_argument('--produzido', type=Path, required=True)
    a.add_argument('--tarball', action='append', required=True, help='ARCH=PATH, uma por arquitetura')
    a.add_argument('--out', type=Path, required=True)
    args = p.parse_args(argv)
    try:
        if args.operation == 'medir':
            tarballs = dict(item.split('=', 1) for item in args.tarball)
            if set(tarballs) != set(ARCHES):
                raise ValueError('--tarball exige exatamente amd64=... e arm64=...')
            if args.out.exists():
                raise ValueError(f'{args.out} já existe')
            doc = medir(args.unit, args.pins, {a: Path(v) for a, v in tarballs.items()}, args.out)
            print('RESULT PASS measured ' + ' '.join(f"{s['architecture']}={s['node_sha256'][:12]}" for s in doc['subjects'])
                  + f" inventory={len(doc['subjects'][0]['inventory'])} empty={','.join(doc['subjects'][0]['empty_keys']) or '-'}")
            return 0
        if args.operation == 'avaliar':
            tarballs = dict(item.split('=', 1) for item in args.tarball)
            if set(tarballs) != set(ARCHES):
                raise ValueError('--tarball exige exatamente amd64=... e arm64=...')
            proposal = avaliar(args.unit, args.medicao, args.fechamento, args.produzido,
                               {a: Path(v) for a, v in tarballs.items()}, args.out)
            print(f"RESULT PROPOSED {proposal['unit']}={proposal['version']} "
                  + ' '.join(f"{a}={v['policy']}" for a, v in sorted(proposal['gate_preview'].items()))
                  + f" assessment={proposal['proposed_assessment_sha256'][:12]} approval=none")
            return 0
        proposal = inventario(args.unit, args.medicao, args.produzido, args.fonte, args.fonte_aprovada, args.out)
        counts = {}
        for row in proposal['components']:
            counts[row['state']] = counts.get(row['state'], 0) + 1
        print(f"RESULT {proposal['result']} candidate={proposal['candidate']['version']} "
              f"approved={proposal['approved']['version']} "
              + ' '.join(f'{k}={v}' for k, v in sorted(counts.items())) + ' approval=none')
        return 0 if proposal['result'] in ('SAME_RELEASE', 'INHERITABLE') else 2
    except Exception as exc:  # noqa: BLE001 - one RESULT line, whatever happens
        print(f'RESULT FAIL {type(exc).__name__}: {exc}')
        return 1


HARDENING = 'non-PIE; no fortify; corporate approval absent; R107 active'
PASSING = {'build': 'PASS_BUILD', 'scan': 'PASS'}
# The canonical reader of the route declaration (D42), by the path of this script at import: the selection reads the
# declaration and the apko recipes of the checkout this gate runs from.
SELECTOR = HERE / 'route_select.py'


def route_select():
    spec = importlib.util.spec_from_file_location('route_select_of_node_gate', SELECTOR)
    selector = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(selector)
    return selector


def route_units(members):
    """The Node units of ``members`` this gate judges: those the canonical declaration (``route_select``, D42) puts on
    the route with the official package of their line, ``image-base-nodejs-<line>``. Each Node unit present is
    classified whole (both members), so a declaration that diverges from the apko recipes, or a route package without
    a gate, is refused (``route_select.Refused``, a ValueError); a unit on Wolfi is left out, as before the switch."""
    present = [unit for unit in UNIT_LINES if unit in members or unit + '-dev' in members]
    if not present:
        return []
    selector = route_select()
    plan = selector.classify([member for unit in present for member in (unit, unit + '-dev')],
                             selector.load_declaration(selector.PIPELINE / 'route-origins.json'))
    units = []
    for row in plan:
        if row['origin'] != selector.ROTA:
            continue
        if row['packages'] != [f'image-base-nodejs-{UNIT_LINES[row["unit"]]}'] or row['gates'] != ['node']:
            raise ValueError(f'{row["unit"]}: a rota declarada não é o pacote oficial da sua linha com o gate Node')
        units.append(row['unit'])
    return units


def judge(unit, operation, members, out, coverage_path=None, source_revision=None):
    """The decision of one Node unit on the route: its release folder, recipe, APK owner, members, assessment and
    freshness line. Every failure is the decision's reason; nothing is rewritten."""
    line = UNIT_LINES[unit]
    release = release_of(unit)
    decision = {'result': 'INDETERMINATE', 'hardening': HARDENING}
    try:
        recipe = HERE.parent / f'melange/image-base-nodejs-{line}.yaml'
        selected, _ = selected_release(recipe, release, line)
        origin(selected, out, release)
        if operation == 'build':
            run(['bash', release / 'check-recipe-pins.sh', recipe, selected], out, 'recipe-pins')
            for arch in ARCHES.values():
                run(['docker', 'run', '--privileged', '--rm', '-v', str(recipe.parent) + ':/work', '-w', '/work',
                     os.environ['MELANGE_IMAGE'], 'build', recipe.name, '--arch', arch, '--signing-key', 'melange.rsa'],
                    out, 'melange-' + arch, timeout=900)
            decision['result'] = 'PASS_BUILD'
        else:
            if source_revision is None:
                raise ValueError('scan Node exige a revisão autorizada do assessment')
            coverage = load_coverage(coverage_path if coverage_path is not None else release / 'coverage/assessment.json',
                                     source_revision, unit=unit)
            (out / 'coverage-assessment.json').write_bytes(coverage['raw'])
            decision['coverage_input'] = {
                'sha256': coverage['sha256'], 'source_revision': coverage['source_revision'],
                'sources': [{'id': s['id'], 'url': s['url'], 'sha256': s['sha256'],
                             'authenticated': s['authenticated']} for s in coverage['sources'].values()],
            }
            freshness = module('node_freshness')
            capture = freshness.capture(out / 'upstream', release, int(line))
            results = {}
            # Um único snapshot de banco para os dois membros e arquiteturas.
            database = Path(tempfile.mkdtemp(prefix='factory-node-grype-'))
            run(['docker', 'run', '--rm', '-v', str(database) + ':' + str(database),
                 '-e', 'GRYPE_DB_CACHE_DIR=' + str(database), '-e', 'GRYPE_CHECK_FOR_APP_UPDATE=false',
                 GRYPE, 'db', 'update'], out, 'grype-db-update')
            for member in members:
                if member in (unit, unit + '-dev'):
                    rows = scan_image(HERE.parent / (member + '.oci'), member, selected, out / member,
                                      database, coverage=coverage)
                    results[member] = rows
            version, _ = pins(selected, line)
            current = freshness.evaluate_capture(capture, version, major=int(line))
            assessed = coverage_decision(results)
            decision.update(images=results, freshness=current, coverage=assessed)
            decision['result'] = verdict(results, current, assessed)
    except Exception as exc:
        decision['reason'] = str(exc)
    return decision


def main():
    if len(sys.argv) > 1 and sys.argv[1] in ('medir', 'inventario', 'avaliar'):
        return raw_main(sys.argv[1:])
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('operation', choices=['build', 'scan'])
    p.add_argument('--members', type=Path, required=True)
    p.add_argument('--reports', type=Path, required=True)
    p.add_argument('--coverage-assessment', type=Path, default=None,
                   help='o assessment da unidade; por omissão, o da pasta de release dela (só com uma unidade na rota)')
    p.add_argument('--source-revision')
    args = p.parse_args()
    members = args.members.read_text().splitlines()
    if not any(member in members for unit in UNIT_LINES for member in (unit, unit + '-dev')):
        return 0
    try:
        units = route_units(members)
        if args.coverage_assessment is not None and len(units) > 1:
            raise ValueError('--coverage-assessment nomeia o assessment de uma unidade só, e há mais de uma na rota')
    except Exception as exc:
        out = args.reports.resolve()
        out.mkdir(parents=True, exist_ok=True)
        decision = {'result': 'INDETERMINATE', 'hardening': HARDENING, 'reason': f'seleção da rota: {exc}'}
        write(out / 'decision.json', decision)
        print(json.dumps(decision))
        return 1
    if not units:
        return 0
    out = args.reports.resolve()
    out.mkdir(parents=True, exist_ok=True)
    if len(units) == 1:
        # One unit: the decision of always, in the folder of always.
        decision = judge(units[0], args.operation, members, out, args.coverage_assessment, args.source_revision)
    else:
        # A batch with more than one Node unit on the route: each in its own folder, and the conjunction here. The
        # approval reads ``result`` and the members judged in ``images``.
        decisions = {}
        for unit in units:
            (out / unit).mkdir(parents=True, exist_ok=True)
            decisions[unit] = judge(unit, args.operation, members, out / unit, None, args.source_revision)
            write(out / unit / 'decision.json', decisions[unit])
        results = [d['result'] for d in decisions.values()]
        passing = PASSING[args.operation]
        decision = {'result': passing if all(r == passing for r in results) else 'REJECT' if 'REJECT' in results
                    else 'INDETERMINATE', 'hardening': HARDENING, 'units': decisions}
        if args.operation == 'scan':
            decision['images'] = {member: rows for d in decisions.values() for member, rows in d.get('images', {}).items()}
    write(out / 'decision.json', decision)
    print(json.dumps(decision))
    return 0 if decision['result'] in ('PASS_BUILD', 'PASS') else 1

if __name__ == '__main__':
    sys.exit(main())
