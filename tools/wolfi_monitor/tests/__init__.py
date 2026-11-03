"""Tests of tools/wolfi_monitor, offline by construction.

Importing this package installs an audit hook (PEP 578) for the whole test
process. It raises on every socket connection, send or name resolution, on
urllib opening a request and on process creation. So no test can reach the
network or spawn a process, even by mistake; ``test_rede`` checks the hook
itself. The hook cannot be removed once installed, which is the point.
"""
import os
import sys

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'fixtures')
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


if not getattr(sys, '_wolfi_monitor_guard', False):
    sys.addaudithook(_guard)
    sys._wolfi_monitor_guard = True


def fixture(name):
    return os.path.join(FIXTURES, name)


def read_fixture(name, mode='rb'):
    with open(fixture(name), mode) as handle:
        return handle.read()
