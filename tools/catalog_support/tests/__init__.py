"""Tests of tools/catalog_support, offline by construction, on fixed dates.

Importing this package installs an audit hook (PEP 578) for the whole test process. It
raises on every socket connection, send or name resolution, on urllib opening a request
and on process creation, so no test can reach the network or spawn a process, even by
mistake. ``test_rede`` checks the hook itself. Once installed it cannot be removed.

Every test passes the reference date explicitly (``REFERENCE``); no test depends on
the day it runs. The fixtures are synthetic: every URL is under ``exemplo.invalid``.
"""
import copy
import datetime
import hashlib
import json
import os
import sys

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'fixtures')
REFERENCE = datetime.date(2026, 11, 10)
BLOCKED_EVENTS = frozenset({
    'socket.connect', 'socket.sendto', 'socket.sendmsg', 'socket.getaddrinfo', 'socket.gethostbyname',
    'socket.gethostbyaddr', 'socket.getnameinfo', 'urllib.Request', 'subprocess.Popen', 'os.system',
    'os.exec', 'os.posix_spawn', 'os.spawn', 'os.fork',
})


class NetworkBlocked(RuntimeError):
    """Raised by the audit hook."""


def _guard(event, args):
    if event in BLOCKED_EVENTS:
        raise NetworkBlocked(f'bloqueado nos testes: {event}')


if not getattr(sys, '_catalog_support_guard', False):
    sys.addaudithook(_guard)
    sys._catalog_support_guard = True


def fixture_path(name):
    return os.path.join(FIXTURES, name)


def load(name='minimo.json'):
    """A fresh copy of a fixture document."""
    with open(fixture_path(name), encoding='utf-8') as handle:
        return json.load(handle)


def sha(label):
    return hashlib.sha256(label.encode('utf-8')).hexdigest()


def ev(kind, result, at='2026-10-28T17:00:00Z', status=200, failure=None, source=None, **extra):
    """One evidence; the SHA-256 follows the response rule unless given."""
    source = source or f'https://exemplo.invalid/os/{kind}'
    item = {'kind': kind, 'source': source, 'read_at': at, 'http_status': status, 'failure': failure,
            'sha256': None if failure in ('dns', 'tls', 'timeout') else sha(f'{source}@{at}'), 'result': result}
    item.update(extra)
    return item


def pkg(kind, result, arch='x86_64', package='pacote-a', version='1.2.4-r0', repository='publico',
        **kwargs):
    """A package-repository evidence (index, download, install, advisory)."""
    base = {'publico': 'https://exemplo.invalid/os', 'outro': 'https://exemplo.invalid/outra-distribuicao/main'}
    sources = {'index': f'{base.get(repository, base["publico"])}/{arch}/APKINDEX.tar.gz',
               'download': f'{base.get(repository, base["publico"])}/{arch}/{package}-{version}.apk',
               'install': f'apk add {package}={version} (ambiente limpo, {arch})',
               'advisory': f'{base.get(repository, base["publico"])}/security.json'}
    kwargs.setdefault('source', sources[kind])
    if kind == 'install':
        kwargs.setdefault('status', None)
    return ev(kind, result, repository=repository, package=package, version=version, **kwargs)


def steps(arch, package='pacote-a', version='1.2.4-r0', repository='publico', at='2026-10-28T17:20'):
    """The three positive steps (index, download, install) of one package on one architecture."""
    return [pkg('index', 'listed', arch, package, version, repository, at=f'{at}:00Z'),
            pkg('download', 'downloaded', arch, package, version, repository, at=f'{at}:10Z'),
            pkg('install', 'installed', arch, package, version, repository, at=f'{at}:20Z')]


def unit(document, index=0):
    return document['units'][index]


def channel(document, name, index=0):
    return document['units'][index]['channels'][name]


def arch(document, name, index=0):
    return document['units'][index]['channels']['fix_installable']['architectures'][name]


def no_fix(document, index=0):
    """Clear both fix channels to SEM_EVIDENCIA (for tests about the other states)."""
    fix = channel(document, 'fix_available', index)
    fix.update(state='SEM_EVIDENCIA', version=None, evidence=[])
    installable = channel(document, 'fix_installable', index)
    installable['state'] = 'SEM_EVIDENCIA'
    for entry in installable['architectures'].values():
        entry.update(state='SEM_EVIDENCIA', evidence=[])


def add_other_repository(document):
    """Declare the repository ``outro`` (not authorized unless a test authorizes it)."""
    document['repositories']['outro'] = {'url': 'https://exemplo.invalid/outra-distribuicao/main'}


def copy_of(value):
    return copy.deepcopy(value)
