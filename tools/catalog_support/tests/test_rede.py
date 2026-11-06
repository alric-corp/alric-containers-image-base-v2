"""No network, no process, no clock, standard library only, no distroless_factory."""
import ast
import os
import socket
import subprocess
import sys
import unittest
import urllib.request

from tools.catalog_support.tests import NetworkBlocked

PACKAGE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SOURCES = sorted(os.path.join(PACKAGE, name) for name in os.listdir(PACKAGE) if name.endswith('.py'))
CLOCK_CALLS = frozenset({'now', 'today', 'utcnow', 'time', 'time_ns', 'monotonic', 'monotonic_ns', 'perf_counter',
                         'perf_counter_ns', 'localtime', 'gmtime', 'ctime', 'process_time'})


def trees():
    for path in SOURCES:
        with open(path, encoding='utf-8') as handle:
            yield os.path.basename(path), ast.parse(handle.read())


class NetworkGuardTest(unittest.TestCase):
    def test_socket_connect_is_blocked(self):
        with self.assertRaises(NetworkBlocked):
            socket.create_connection(('127.0.0.1', 9), timeout=1)

    def test_name_resolution_is_blocked(self):
        with self.assertRaises(NetworkBlocked):
            socket.getaddrinfo('exemplo.invalid', 443)

    def test_urlopen_is_blocked(self):
        with self.assertRaises(NetworkBlocked):
            urllib.request.urlopen('https://exemplo.invalid/os/x86_64/APKINDEX.tar.gz', timeout=1)

    def test_processes_are_blocked(self):
        with self.assertRaises(NetworkBlocked):
            subprocess.run(['true'], check=False)
        with self.assertRaises(NetworkBlocked):
            os.system('true')

    def test_the_guard_is_installed_once(self):
        self.assertTrue(getattr(sys, '_catalog_support_guard', False))


class SourceRulesTest(unittest.TestCase):
    """Static rules over the tool's own modules (tests excluded)."""

    def test_the_sources_are_the_expected_modules(self):
        self.assertEqual([os.path.basename(p) for p in SOURCES],
                         ['__init__.py', '__main__.py', 'collect_upstream.py', 'schema.py', 'validate.py'])

    def test_the_tool_never_reads_the_clock(self):
        for name, tree in trees():
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                    with self.subTest(module=name, line=node.lineno):
                        self.assertNotIn(node.func.attr, CLOCK_CALLS)
                if isinstance(node, (ast.Import, ast.ImportFrom)):
                    modules = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module or '']
                    for module in modules:
                        with self.subTest(module=name, line=node.lineno, imported=module):
                            self.assertNotIn(module.split('.')[0], ('time', 'calendar'))

    def test_standard_library_only_and_no_distroless_factory(self):
        for name, tree in trees():
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    roots = [a.name.split('.')[0] for a in node.names]
                elif isinstance(node, ast.ImportFrom) and node.level == 0:
                    roots = [node.module.split('.')[0]]
                else:
                    continue
                for root in roots:
                    with self.subTest(module=name, imported=root):
                        self.assertNotEqual(root, 'distroless_factory')
                        self.assertIn(root, sys.stdlib_module_names)

    def test_no_network_module_is_imported(self):
        for name, tree in trees():
            for node in ast.walk(tree):
                if isinstance(node, (ast.Import, ast.ImportFrom)):
                    modules = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module or '']
                    for module in modules:
                        with self.subTest(module=name, imported=module):
                            self.assertNotIn(module.split('.')[0], ('socket', 'http', 'ssl', 'subprocess'))
                            self.assertFalse(module.startswith('urllib.request'))


if __name__ == '__main__':
    unittest.main()
