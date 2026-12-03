"""The single capture of the coverage_evidence class, authenticated and unpacked for the offline verification (#218, act 7, option a).

A protected job on the develop (``.github/workflows/coverage-capture.yml``) captures D46, c1 and c3 ONCE and publishes the raw captures as one artifact,
``coverage-capture-r<run>-a<attempt>``. The verifier of the class never captures: it receives the run, the attempt and the digest of that artifact
from the dispatch, authenticates them and derives everything else offline from those very bytes, with the code and the keys of the protected checkout.

- ``authenticate``: the run is of this repository, concluded with success, a ``workflow_dispatch`` of the develop at the trusted commit, of the workflow of
  the producer; the run has exactly one artifact with the name the run and the attempt give and the digest the caller named; it did not expire.
- ``fetch``: the zip is streamed to a file under a size ceiling; its SHA-256 must be the digest the API gave and the caller named.
- ``unpack``: a safe extraction (no link, no absolute or ``..`` name, no repeated name, only regular files, size ceilings) of exactly the layout
  ``release/``, ``d46/``, ``c1/``, ``c3/``, ``bulk/``, ``proposta/`` and ``MANIFEST.json``.
- ``check_manifest``: the manifest is the closed ``coverage-capture-v1`` document, of this unit, version and trusted commit, and its ``files`` are
  exactly the files extracted, each with its SHA-256; the cvelistV5 bulk is ONE file (``bulk/cvelist-bulk``) whose SHA-256 is the ``cvelist`` one, and
  ``shared`` names exactly the three places (c1, c3, d46) where the tools read it.
- ``check_records``: each of c1, c3 and d46 names, in its ``coleta.json``, the manifest's package (the D46 complete and on the same tag).
- ``link_shared``: puts the bulk at those three places (hard link, else copy) before any tool runs.

Every refusal is a ``Hold`` with a code. Nothing here selects an approval: an authentic capture is only the input the recomputation reads.
"""
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import zipfile
from pathlib import Path

from mechanical_update_eligibility import Hold

WORKFLOW_PATH = '.github/workflows/coverage-capture.yml'
SCHEMA = 'coverage-capture-v1'
TOP = ('release', 'd46', 'c1', 'c3', 'bulk', 'proposta')
BULK = 'bulk/cvelist-bulk'
SHARED = {f'{tool}/files/cvelist-bulk': BULK for tool in ('c1', 'c3', 'd46')}
MANIFEST = 'MANIFEST.json'
ARTIFACT = re.compile(r'coverage-capture-r([1-9][0-9]*)-a([1-9][0-9]*)')
DIGEST = re.compile(r'sha256:([0-9a-f]{64})')
HEX64, HEX40 = re.compile('[0-9a-f]{64}'), re.compile('[0-9a-f]{40}')
NAME = re.compile(r'[A-Za-z0-9._@+=-]+')
MAX_ZIP_BYTES = 3 * 1024 ** 3  # the producer's artifact holds ONE copy of the cvelistV5 bulk (about 650 MiB)
MAX_FILES = 200_000
MAX_UNPACKED_BYTES = 6 * 1024 ** 3
MAX_MANIFEST_BYTES = 8 * 1024 * 1024
CHUNK = 1024 * 1024
TIMEOUT = 3600


def _int(value):
    return type(value) is int and value > 0


def authenticate(run, artifacts, *, repository, run_id, attempt, digest, trusted_sha):
    """The artifact id of the capture, or a Hold. ``run`` is the answer of the attempt of the run; ``artifacts`` is the listing of the run."""
    if not _int(run_id) or not _int(attempt) or not isinstance(digest, str) or not DIGEST.fullmatch(digest) \
            or not isinstance(trusted_sha, str) or not HEX40.fullmatch(trusted_sha):
        raise Hold('CAPTURE_INPUT_INVALID', 'run, tentativa, digest ou commit de confiança fora do contrato')
    if not isinstance(run, dict) or run.get('id') != run_id or run.get('run_attempt') != attempt:
        raise Hold('CAPTURE_RUN_MIXED', 'a resposta é de outro run ou de outra tentativa')
    repo = run.get('repository') if isinstance(run.get('repository'), dict) else {}
    head_repo = run.get('head_repository') if isinstance(run.get('head_repository'), dict) else {}
    if repo.get('full_name') != repository or head_repo.get('full_name') != repository:
        raise Hold('CAPTURE_RUN_OTHER_REPOSITORY', 'o run não é deste repositório')
    wanted = {'event': 'workflow_dispatch', 'head_branch': 'develop', 'head_sha': trusted_sha, 'status': 'completed', 'conclusion': 'success'}
    for key, value in wanted.items():
        if run.get(key) != value:
            raise Hold('CAPTURE_RUN_NOT_THE_EXPECTED', f'{key} não é o esperado')
    path = run.get('path')
    if not isinstance(path, str) or path.split('@', 1)[0] != WORKFLOW_PATH:
        raise Hold('CAPTURE_RUN_NOT_THE_EXPECTED', 'o run não é do workflow do produtor')
    if not isinstance(artifacts, list):
        raise Hold('CAPTURE_ARTIFACT_NOT_FOUND', 'a lista de artifacts não foi lida')
    name = f'coverage-capture-r{run_id}-a{attempt}'
    found = [a for a in artifacts if isinstance(a, dict) and a.get('name') == name]
    if len(found) != 1 or len(artifacts) != 1:
        raise Hold('CAPTURE_ARTIFACT_NOT_UNIQUE', f'{len(found)} com o nome esperado em {len(artifacts)} artifacts do run')
    artifact = found[0]
    origin = artifact.get('workflow_run') if isinstance(artifact.get('workflow_run'), dict) else {}
    if origin.get('id') != run_id or origin.get('head_sha') != trusted_sha or artifact.get('expired') is not False:
        raise Hold('CAPTURE_ARTIFACT_NOT_THE_EXPECTED', 'o artifact é de outra origem ou expirou')
    if artifact.get('digest') != digest:
        raise Hold('CAPTURE_DIGEST_MISMATCH', 'o digest do artifact não é o nomeado')
    size = artifact.get('size_in_bytes')
    if not _int(size) or size > MAX_ZIP_BYTES or not _int(artifact.get('id')):
        raise Hold('CAPTURE_ARTIFACT_TOO_LARGE', 'tamanho fora do limite')
    return artifact['id']


def fetch(artifact_id, zip_path, digest, *, repository, token, runner=subprocess.run):
    """Stream the zip of the artifact to ``zip_path`` and require its SHA-256 to be ``digest``. The token is the read token of the job."""
    if not _int(artifact_id) or not DIGEST.fullmatch(str(digest)):
        raise Hold('CAPTURE_INPUT_INVALID', 'artifact ou digest fora do contrato')
    zip_path = Path(zip_path)
    if zip_path.exists():
        raise Hold('CAPTURE_WORKDIR_NOT_EMPTY', zip_path.name)
    argv = ['gh', 'api', '--hostname', 'github.com', f'repos/{repository}/actions/artifacts/{artifact_id}/zip']
    env = {**os.environ, 'GH_TOKEN': token}
    env.pop('GITHUB_TOKEN', None)
    try:
        with zip_path.open('wb') as out:
            proc = runner(argv, stdout=out, stderr=subprocess.PIPE, timeout=TIMEOUT, check=False, env=env)
    except subprocess.TimeoutExpired as exc:
        raise Hold('CAPTURE_DOWNLOAD_TIMEOUT', 'o download passou do tempo') from exc
    except OSError as exc:
        raise Hold('CAPTURE_DOWNLOAD_FAILED', type(exc).__name__) from exc
    if proc.returncode != 0:
        raise Hold('CAPTURE_DOWNLOAD_FAILED', (proc.stderr or b'').decode('utf-8', 'replace')[:200])
    if zip_path.is_symlink() or not zip_path.is_file() or zip_path.stat().st_size > MAX_ZIP_BYTES:
        raise Hold('CAPTURE_ARTIFACT_TOO_LARGE', 'o zip baixado passa do limite')
    got = hashlib.sha256()
    with zip_path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(CHUNK), b''):
            got.update(chunk)
    if 'sha256:' + got.hexdigest() != digest:
        raise Hold('CAPTURE_DIGEST_MISMATCH', 'o zip baixado não tem o digest nomeado')


def _member_name(name):
    """The safe relative path of a zip member, or a Hold."""
    if not isinstance(name, str) or not name or name != name.strip() or '\\' in name or name.startswith('/') or '\x00' in name:
        raise Hold('CAPTURE_UNSAFE_NAME', repr(name)[:80])
    parts = (name[:-1] if name.endswith('/') else name).split('/')  # the name as written, never normalized: 'a//b' and 'a/.' are refused
    if any(part in ('', '.', '..') or not NAME.fullmatch(part) for part in parts):
        raise Hold('CAPTURE_UNSAFE_NAME', repr(name)[:80])
    return '/'.join(parts)


def unpack(zip_path, dest):
    """Extract the capture into the new folder ``dest`` and return ``{relative path: size}``; nothing but regular files in the closed layout."""
    dest = Path(dest)
    if dest.exists():
        raise Hold('CAPTURE_WORKDIR_NOT_EMPTY', dest.name)
    seen, total = {}, 0
    try:
        archive = zipfile.ZipFile(zip_path)
    except (zipfile.BadZipFile, OSError) as exc:
        raise Hold('CAPTURE_NOT_A_ZIP', type(exc).__name__) from exc
    with archive:
        infos = archive.infolist()
        if not infos or len(infos) > MAX_FILES:
            raise Hold('CAPTURE_LAYOUT', f'{len(infos)} membros')
        for info in infos:
            rel = _member_name(info.filename)
            mode = info.external_attr >> 16
            if info.is_dir():
                if rel.split('/')[0] not in TOP:
                    raise Hold('CAPTURE_LAYOUT', rel)
                continue
            if stat.S_IFMT(mode) not in (0, stat.S_IFREG):  # a link, a device, a socket (a bare mode has no type bits: a regular file)
                raise Hold('CAPTURE_NOT_A_REGULAR_FILE', rel)
            top = rel.split('/')[0]
            if rel != MANIFEST and (top not in TOP or '/' not in rel):
                raise Hold('CAPTURE_LAYOUT', rel)
            if rel in seen:
                raise Hold('CAPTURE_REPEATED_NAME', rel)
            if rel == MANIFEST and info.file_size > MAX_MANIFEST_BYTES:
                raise Hold('CAPTURE_MANIFEST_TOO_LARGE', MANIFEST)
            total += info.file_size
            if total > MAX_UNPACKED_BYTES:
                raise Hold('CAPTURE_UNPACKED_TOO_LARGE', 'o conteúdo passa do limite')
            seen[rel] = info
        if MANIFEST not in seen or not any(name.split('/')[0] == 'release' for name in seen):
            raise Hold('CAPTURE_LAYOUT', 'sem MANIFEST.json ou sem release/')
        dest.mkdir(parents=True)
        sizes = {}
        for rel, info in sorted(seen.items()):
            target = dest / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            written = 0
            with archive.open(info) as source, target.open('xb') as out:
                for chunk in iter(lambda: source.read(CHUNK), b''):
                    written += len(chunk)
                    if written > info.file_size:  # a lying header
                        raise Hold('CAPTURE_SIZE_LIES', rel)
                    out.write(chunk)
            if written != info.file_size:
                raise Hold('CAPTURE_SIZE_LIES', rel)
            sizes[rel] = written
    return sizes


def _file_sha256(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda: stream.read(CHUNK), b''):
            digest.update(chunk)
    return digest.hexdigest()


def check_manifest(root, sizes, *, unit, version, trusted_sha):
    """The manifest the producer wrote against what was extracted and against the expected unit, version and commit; the manifest dict, or a Hold."""
    root = Path(root)
    path = root / MANIFEST
    if path.is_symlink() or not path.is_file():
        raise Hold('CAPTURE_MANIFEST_INVALID', 'não é um arquivo regular')
    try:
        manifest = json.loads(path.read_bytes(), object_pairs_hook=_unique)
    except (ValueError, UnicodeDecodeError) as exc:
        raise Hold('CAPTURE_MANIFEST_INVALID', 'não é um JSON de chaves únicas') from exc
    if not isinstance(manifest, dict) or set(manifest) != {'schema', 'unit', 'version', 'trusted_sha', 'cvelist', 'files', 'shared'}:
        raise Hold('CAPTURE_MANIFEST_INVALID', 'chaves fora do contrato')
    if manifest['schema'] != SCHEMA:
        raise Hold('CAPTURE_MANIFEST_INVALID', 'esquema')
    if (manifest['unit'], manifest['version'], manifest['trusted_sha']) != (unit, version, trusted_sha):
        raise Hold('CAPTURE_MANIFEST_NOT_THE_EXPECTED', 'unidade, versão ou commit de confiança')
    cvelist = manifest['cvelist']
    if not isinstance(cvelist, dict) or set(cvelist) != {'tag', 'sha256', 'commit'} or not isinstance(cvelist['tag'], str) \
            or not HEX64.fullmatch(str(cvelist['sha256'])) or not HEX40.fullmatch(str(cvelist['commit'])):
        raise Hold('CAPTURE_MANIFEST_INVALID', 'cvelist')
    files = manifest['files']
    if not isinstance(files, dict) or not all(isinstance(k, str) and isinstance(v, str) and HEX64.fullmatch(v) for k, v in files.items()):
        raise Hold('CAPTURE_MANIFEST_INVALID', 'files')
    if manifest['shared'] != SHARED:
        raise Hold('CAPTURE_MANIFEST_SHARED', 'shared não é exatamente c1, c3 e d46 apontando para o bulk')
    extracted = set(sizes) - {MANIFEST}
    if set(files) != extracted or BULK not in files:
        raise Hold('CAPTURE_MANIFEST_FILES', 'os arquivos do manifesto não são os extraídos')
    if files[BULK] != cvelist['sha256']:
        raise Hold('CAPTURE_BULK_DIGEST', 'o bulk não tem o SHA-256 declarado em cvelist')
    for rel in sorted(files):
        if _file_sha256(root / rel) != files[rel]:
            raise Hold('CAPTURE_FILE_DIGEST', rel)
    return manifest


def link_shared(root, manifest):
    """Place the single bulk at every path of ``shared`` (hard link, else copy); the tools then read it where they always did and check its bytes."""
    root = Path(root)
    source = root / BULK
    for target in sorted(manifest['shared']):
        path = root / target
        if path.exists() or path.is_symlink():
            raise Hold('CAPTURE_SHARED_PRESENT', target)
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.link(source, path)
        except OSError:
            shutil.copyfile(source, path)
        if _file_sha256(path) != manifest['cvelist']['sha256']:
            raise Hold('CAPTURE_BULK_DIGEST', target)


def _unique(pairs):
    keys = [k for k, _ in pairs]
    if len(set(keys)) != len(keys):
        raise ValueError('repeated key')
    return dict(pairs)


def check_records(root, manifest):
    """Each capture (c1, c3, d46) names the package it read: its ``cvelist-bulk`` record has the SHA-256 of the manifest's package, and the D46 declares itself
    complete and on the same tag. A capture that read another package, or the old source of the D46, is refused here, before any tool runs."""
    root = Path(root)
    cvelist = manifest['cvelist']
    for tool in ('c1', 'c3', 'd46'):
        path = root / tool / 'coleta.json'
        if path.is_symlink() or not path.is_file():
            raise Hold('CAPTURE_RECORD_MISSING', f'{tool}/coleta.json')
        try:
            doc = json.loads(path.read_bytes(), object_pairs_hook=_unique)
        except (ValueError, UnicodeDecodeError) as exc:
            raise Hold('CAPTURE_RECORD_INVALID', f'{tool}/coleta.json') from exc
        records = doc.get('records') if isinstance(doc, dict) else None
        bulk = [r for r in records if isinstance(r, dict) and r.get('label') == 'cvelist-bulk'] if isinstance(records, list) else []
        if len(bulk) != 1 or bulk[0].get('sha256') != cvelist['sha256'] or bulk[0].get('file') != 'files/cvelist-bulk':
            raise Hold('CAPTURE_BULK_NOT_THE_MANIFESTS', f'{tool}: o registro cvelist-bulk não é o pacote do manifesto')
        if tool == 'd46' and (doc.get('complete') is not True or doc.get('cvelist_tag') != cvelist['tag']):
            raise Hold('CAPTURE_D46_NOT_COMPLETE', 'a D46 não declara captura completa sobre o pacote do manifesto')
        if tool != 'c1' and (bulk[0].get('meta') or {}).get('tag') != cvelist['tag']:
            raise Hold('CAPTURE_BULK_NOT_THE_MANIFESTS', f'{tool}: a tag do pacote não é a do manifesto')


def load(api, *, repository, token, run_id, attempt, digest, unit, version, trusted_sha, work_dir, runner=subprocess.run):
    """Authenticate, download, unpack and check the single capture; return ``(root, manifest)`` ready for the offline tools, or a Hold.

    ``api`` reads the run of the attempt and the artifacts of the run (``workflow_run``, ``run_artifacts``); nothing here selects an approval."""
    work_dir = Path(work_dir)
    artifact_id = authenticate(api.workflow_run(run_id, attempt), api.run_artifacts(run_id), repository=repository, run_id=run_id, attempt=attempt,
                               digest=digest, trusted_sha=trusted_sha)
    work_dir.mkdir(parents=True, exist_ok=True)
    zip_path, root = work_dir / 'capture.zip', work_dir / 'artifact'
    fetch(artifact_id, zip_path, digest, repository=repository, token=token, runner=runner)
    sizes = unpack(zip_path, root)
    zip_path.unlink()
    manifest = check_manifest(root, sizes, unit=unit, version=version, trusted_sha=trusted_sha)
    link_shared(root, manifest)
    check_records(root, manifest)
    return root, manifest
