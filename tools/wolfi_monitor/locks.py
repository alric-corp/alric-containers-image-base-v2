"""Image locks (``apko.lock.json``) read from local files only.

The lock manifest names each lock with its image, variant and build, and the
SHA-256 of the lock bytes. A lock is a plain file or a member of a local zip
(the KI-13 cache of retained artifacts); nothing is downloaded here.
"""
import hashlib
import json
import os
import urllib.parse
import zipfile

MANIFEST_SCHEMA = 1
WOLFI_HOST = 'packages.wolfi.dev'
WOLFI_PATH = '/os/'
LOCK_MEMBER = 'apko.lock.json'


class LockError(ValueError):
    """A lock or the lock manifest cannot be used."""


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def channel(url):
    """``wolfi`` (public channel), ``local`` (relative path, e.g. melange-repo) or ``other``."""
    parts = urllib.parse.urlsplit(url)
    if not parts.scheme and not parts.netloc:
        return 'local'
    if parts.scheme == 'https' and parts.hostname == WOLFI_HOST and parts.path.startswith(WOLFI_PATH):
        return 'wolfi'
    return 'other'


def packages(document):
    """The locked packages, validated."""
    try:
        items = document['contents']['packages']
    except (KeyError, TypeError):
        raise LockError('lock sem contents.packages') from None
    if not isinstance(items, list):
        raise LockError('contents.packages não é lista')
    out = []
    for item in items:
        if not isinstance(item, dict) or not all(isinstance(item.get(k), str) and item.get(k)
                                                 for k in ('name', 'version', 'architecture', 'url')):
            raise LockError('pacote do lock sem name/version/architecture/url')
        out.append({'name': item['name'], 'version': item['version'], 'architecture': item['architecture'],
                    'url': item['url'], 'channel': channel(item['url'])})
    return out


def keyring(document):
    """Keys embedded in the lock: ``[{'name', 'content'}]`` (content may be absent)."""
    ring = (document.get('contents') or {}).get('keyring') or []
    return [{'name': k.get('name'), 'content': k.get('content')} for k in ring if isinstance(k, dict)]


def read_bytes(entry, base_dir):
    path = entry['path'] if os.path.isabs(entry['path']) else os.path.join(base_dir, entry['path'])
    member = entry.get('member')
    try:
        if member:
            with zipfile.ZipFile(path) as archive:
                return archive.read(member)
        with open(path, 'rb') as handle:
            return handle.read()
    except (OSError, KeyError, zipfile.BadZipFile) as exc:
        raise LockError(f'lock ilegível: {exc}') from None


def load(manifest_path):
    """Read every lock of the manifest; return entries with bytes, document and checks."""
    try:
        with open(manifest_path, encoding='utf-8') as handle:
            manifest = json.load(handle)
    except (OSError, ValueError) as exc:
        raise LockError(f'manifesto de locks ilegível: {exc}') from None
    if manifest.get('schema') != MANIFEST_SCHEMA or not isinstance(manifest.get('locks'), list):
        raise LockError('manifesto de locks fora do esquema 1')
    base = os.path.dirname(os.path.abspath(manifest_path))
    loaded = []
    for entry in manifest['locks']:
        item = {k: entry.get(k) for k in ('image', 'variant', 'build', 'expected_sha256')}
        if entry.get('missing'):
            loaded.append({**item, 'status': 'missing', 'reason': entry.get('reason', 'lock ausente')})
            continue
        data = read_bytes(entry, base)
        digest = sha256(data)
        if entry.get('expected_sha256') and digest != entry['expected_sha256']:
            raise LockError(f'SHA-256 do lock não confere ({entry.get("image")}/{entry.get("variant")}): '
                            f'{digest} != {entry["expected_sha256"]}')
        try:
            document = json.loads(data)
        except ValueError as exc:
            raise LockError(f'lock não é JSON: {exc}') from None
        loaded.append({**item, 'status': 'read', 'sha256': digest, 'packages': packages(document),
                       'keyring': keyring(document)})
    return manifest, loaded


def build_manifest(selection_path, artifacts_dir, layout, manifest_dir):
    """Lock manifest from a list of retained-artifact records (KI-13 ``*-selection.json``).

    ``layout='dirs'``: ``<artifacts_dir>/<artifact name>/apko.lock.json``;
    ``layout='zips'``: ``<artifacts_dir>/<artifact id>.zip`` with ``apko.lock.json`` inside.
    Records with ``kind`` other than ``sbom`` are skipped. Paths are written relative to
    ``manifest_dir``.
    """
    with open(selection_path, encoding='utf-8') as handle:
        selection = json.load(handle)
    locks = []
    for record in selection:
        if record.get('kind', 'sbom') != 'sbom':
            continue
        build = {'artifact_id': record.get('id'), 'artifact_name': record.get('name'),
                 'run_id': record.get('run_id'), 'commit': record.get('head_sha'),
                 'branch': record.get('head_branch'), 'created_at': record.get('created_at')}
        entry = {'image': record.get('family'), 'variant': record.get('variant'), 'build': build}
        if layout == 'dirs':
            path, member = os.path.join(artifacts_dir, record['name'], LOCK_MEMBER), None
        else:
            path, member = os.path.join(artifacts_dir, f'{record["id"]}.zip'), LOCK_MEMBER
        entry['path'] = os.path.relpath(path, manifest_dir)
        if member:
            entry['member'] = member
        try:
            entry['expected_sha256'] = sha256(read_bytes(entry, manifest_dir))
        except LockError as exc:
            entry.update({'missing': True, 'reason': str(exc)})
        locks.append(entry)
    with open(selection_path, 'rb') as handle:
        selection_sha = sha256(handle.read())
    return {'schema': MANIFEST_SCHEMA, 'source_selection_sha256': selection_sha, 'locks': locks}
