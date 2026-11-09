"""The audit hook of the test package blocks network and processes."""
import os
import socket
import subprocess
import tempfile
import unittest
import urllib.request

from tools.wolfi_monitor import fetch
from tools.wolfi_monitor.tests import NetworkBlocked


class NetworkGuardTest(unittest.TestCase):
    def test_socket_connect_is_blocked(self):
        with self.assertRaises(NetworkBlocked):
            socket.create_connection(('127.0.0.1', 9), timeout=1)

    def test_name_resolution_is_blocked(self):
        with self.assertRaises(NetworkBlocked):
            socket.getaddrinfo('packages.wolfi.dev', 443)

    def test_urlopen_is_blocked(self):
        with self.assertRaises(NetworkBlocked):
            urllib.request.urlopen('https://packages.wolfi.dev/os/x86_64/APKINDEX.tar.gz', timeout=1)

    def test_subprocess_is_blocked(self):
        with self.assertRaises(NetworkBlocked):
            subprocess.run(['true'], check=False)

    def test_real_collector_cannot_reach_the_network(self):
        with tempfile.TemporaryDirectory() as tmp:
            collector = fetch.Collector(tmp)
            record, body = collector.get('k', 'signing_key', 'https://packages.wolfi.dev/os/wolfi-signing.rsa.pub')
        self.assertIsNone(body)
        self.assertNotEqual(record['outcome'], 'ok')
        self.assertIn('NetworkBlocked', record['error'])
        self.assertFalse(os.path.exists(os.path.join(tmp, 'files', 'k')))


if __name__ == '__main__':
    unittest.main()
