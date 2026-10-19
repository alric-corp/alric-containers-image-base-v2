"""Importing the domain has no external effect: no process, network, file write or env change.

The import runs in a fresh interpreter (``-I -B``) under an audit hook (PEP 578), so
modules the test process already imported cannot hide an effect.
"""
import json
from pathlib import Path
import subprocess
import sys
import unittest

import distroless_factory

DOMAIN = (
    'distroless_factory.catalog.model', 'distroless_factory.catalog.units',
    'distroless_factory.lifecycle.identity', 'distroless_factory.lifecycle.model',
    'distroless_factory.lifecycle.ports', 'distroless_factory.lifecycle.rules',
    'distroless_factory.lifecycle.usecases',
)
PROBE = r'''
import json, os, sys
sys.path.insert(0, sys.argv[1])
EFFECTS = ('socket.', 'subprocess.', 'os.system', 'os.exec', 'os.posix_spawn', 'os.spawn',
           'os.fork', 'os.kill', 'os.putenv', 'os.unsetenv', 'os.remove', 'os.rename',
           'os.rmdir', 'os.mkdir', 'os.chmod', 'os.truncate', 'shutil.', 'urllib.',
           'http.', 'ctypes.', 'webbrowser.')
WRITE = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_TRUNC
seen = []

def hook(event, args):
    if event.startswith(EFFECTS):
        seen.append(event)
    elif event == 'open':
        mode, flags = args[1], args[2]
        if (isinstance(mode, str) and any(c in mode for c in 'wax+')) \
                or (mode is None and isinstance(flags, int) and flags & WRITE):
            seen.append(f'open for writing: {args[0]!r}')

sys.addaudithook(hook)
for name in sys.argv[2:]:
    if name == '!effect':
        os.putenv('DISTROLESS_FACTORY_PROBE', '1')
    else:
        __import__(name)
print(json.dumps({'effects': seen, 'origin': sys.modules['distroless_factory'].__file__}))
'''


def probe(*names):
    package_parent = str(Path(distroless_factory.__file__).resolve().parents[1])
    result = subprocess.run(
        [sys.executable, '-I', '-B', '-c', PROBE, package_parent, 'distroless_factory', *names],
        capture_output=True, text=True, timeout=120, check=True)
    return json.loads(result.stdout), package_parent


class DomainImportTests(unittest.TestCase):
    def test_importing_the_domain_has_no_external_effect(self):
        report, package_parent = probe(*DOMAIN)
        self.assertTrue(report['origin'].startswith(package_parent), report['origin'])
        self.assertEqual(report['effects'], [])

    def test_the_probe_detects_an_effect(self):
        report, _ = probe('!effect')
        self.assertIn('os.putenv', report['effects'])


if __name__ == '__main__':
    unittest.main()
