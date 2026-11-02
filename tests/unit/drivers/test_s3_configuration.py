"""T-01..T-09 and T-33: config, construction, boundaries, hermetic env (CL-11 §8.3)."""
import ast
import importlib.metadata
import inspect
import os
import pathlib
import sys
import tomllib
import unittest
from unittest import mock

import boto3
import botocore.client
import botocore.config

from distroless_factory.adapters.s3_receipts import ReceiptTransport
from distroless_factory.adapters.s3_states import StateTransport
from distroless_factory.drivers import s3

from tests.unit.drivers import aws_offline
from tests.unit.drivers.aws_offline import BUCKET, OWNER, OfflineTestCase

_ROOT = pathlib.Path(__file__).resolve().parents[3]
_DRIVER = _ROOT / 'src' / 'distroless_factory' / 'drivers' / 's3.py'


class ConfigTests(OfflineTestCase):
    def test_t01_client_config_and_endpoint(self):
        config = s3.client_config('us-east-1')
        self.assertIsInstance(config, botocore.config.Config)
        client = self.client('us-east-1')
        self.assertEqual(client.meta.endpoint_url, 'https://s3.us-east-1.amazonaws.com')
        self.assertEqual(client.meta.config.retries, s3.RETRIES)
        self.assertEqual(client.meta.config.connect_timeout, 10)
        self.assertEqual(client.meta.config.read_timeout, 30)
        other = self.client('sa-east-1')
        self.assertEqual(other.meta.endpoint_url, 'https://s3.sa-east-1.amazonaws.com')

    def test_t01_new_s3_client_needs_an_explicit_session(self):
        with self.assertRaises(TypeError):
            s3.new_s3_client(boto3, 'us-east-1')            # module, not a Session
        with self.assertRaises(TypeError):
            s3.new_s3_client(self.session(), 'nope')        # malformed region

    def _good_client(self, region='us-east-1'):
        return self.client(region)

    def test_t02_rejects_each_misconfigured_client(self):
        sess = self.session()
        # default client (global endpoint, legacy retries)
        default = sess.client('s3', region_name='us-east-1')
        with self.assertRaises(ValueError):
            s3.S3CallGuard(default, bucket=BUCKET, expected_owner=OWNER, region='us-east-1',
                           allowed_operations=s3._TRANSPORT_OPERATIONS)
        # region mismatch between client and declared region
        east = self._good_client('us-east-1')
        with self.assertRaises(ValueError):
            s3.S3CallGuard(east, bucket=BUCKET, expected_owner=OWNER, region='us-west-2',
                           allowed_operations=s3._TRANSPORT_OPERATIONS)
        # two attempts
        two = sess.client('s3', region_name='us-east-1', config=botocore.config.Config(
            retries={'mode': 'standard', 'total_max_attempts': 2}, connect_timeout=10,
            read_timeout=30, s3=dict(s3.S3_SETTINGS),
            request_checksum_calculation='when_supported',
            response_checksum_validation='when_supported'))
        with self.assertRaises(ValueError):
            s3.S3CallGuard(two, bucket=BUCKET, expected_owner=OWNER, region='us-east-1',
                           allowed_operations=s3._TRANSPORT_OPERATIONS)
        # a missing S3 setting
        thin = sess.client('s3', region_name='us-east-1', config=botocore.config.Config(
            retries=dict(s3.RETRIES), connect_timeout=10, read_timeout=30,
            s3={'addressing_style': 'virtual'},
            request_checksum_calculation='when_supported',
            response_checksum_validation='when_supported'))
        with self.assertRaises(ValueError):
            s3.S3CallGuard(thin, bucket=BUCKET, expected_owner=OWNER, region='us-east-1',
                           allowed_operations=s3._TRANSPORT_OPERATIONS)
        # when_required checksum
        req = sess.client('s3', region_name='us-east-1', config=botocore.config.Config(
            retries=dict(s3.RETRIES), connect_timeout=10, read_timeout=30, s3=dict(s3.S3_SETTINGS),
            request_checksum_calculation='when_required',
            response_checksum_validation='when_supported'))
        with self.assertRaises(ValueError):
            s3.S3CallGuard(req, bucket=BUCKET, expected_owner=OWNER, region='us-east-1',
                           allowed_operations=s3._TRANSPORT_OPERATIONS)
        # a non-S3 service
        sts = sess.client('sts', region_name='us-east-1', config=s3.client_config('us-east-1'))
        with self.assertRaises(ValueError):
            s3.S3CallGuard(sts, bucket=BUCKET, expected_owner=OWNER, region='us-east-1',
                           allowed_operations=s3._TRANSPORT_OPERATIONS)
        # not a client at all
        with self.assertRaises(TypeError):
            s3.S3CallGuard(object(), bucket=BUCKET, expected_owner=OWNER, region='us-east-1',
                           allowed_operations=s3._TRANSPORT_OPERATIONS)

    def test_t02_registers_no_hook_when_rejected(self):
        # F3 regression. A rejected S3Transport construction must leave NO new hook on the
        # injected client and leave the client usable for a correct construction. On 0554765
        # the guard (and its four hooks) was built before the base_prefix/max_keys check
        # raised, so the orphaned guard made a later correct call fail with
        # "send outside a driver call". Here we assert both the hook count and that a correct
        # transport on the SAME client completes a call against a canned 200.
        for kwargs in ({'max_keys': 0}, {'base_prefix': 'v2/'}, {'max_keys': 1001},
                       {'base_prefix': '/bad/'}):
            client = self.client()
            with mock.patch.object(
                    client.meta.events, 'register_first',
                    wraps=client.meta.events.register_first) as registrations:
                with self.assertRaises(ValueError):
                    self.transport(client=client, **kwargs)
            self.assertEqual(registrations.call_count, 0,
                             f'rejected {kwargs} must register no hook')
            # The client is still usable: a correct transport over it sends exactly once.
            transport = self.transport(client=client, base_prefix='runs/w1/')
            responder = aws_offline.CannedResponder().register(client)
            responder.respond(200, b'ok', {'Content-Length': '2'})
            self.assertEqual(transport.get('v2/DEV/state/go1-26.json'), b'ok')
            self.assertEqual(responder.sent, 1)

    def test_t03_constructor_arguments(self):
        good = self._good_client()
        for bad_bucket in ('buck.et', 'Bucket', 'bb', 'b' * 64):
            with self.assertRaises(ValueError):
                self.transport(client=self._good_client(), bucket=bad_bucket)
        for bad_owner in ('12345678901', '1234567890123'):
            with self.assertRaises(ValueError):
                self.transport(client=self._good_client(), expected_owner=bad_owner)
        for bad_prefix in ('/runs/', 'runs', 'v2/', 'runs//', 'rün/', 'a/b/c/d/e/', ('x' * 64) + '/'):
            with self.assertRaises(ValueError):
                self.transport(client=self._good_client(), base_prefix=bad_prefix)
        for bad_keys in (0, 1001, True, '1'):
            with self.assertRaises(ValueError):
                self.transport(client=self._good_client(), max_keys=bad_keys)
        # accepted
        self.transport(client=self._good_client(), base_prefix='')
        self.transport(client=self._good_client(), base_prefix='runs/w1/')

    def test_t03_rejection_lists_all_violated_rules_across_both_layers(self):
        # PV-2 regression. CL-11 §4.2 requires the constructor to list ALL violated rules
        # before registering any hook and without a request. On the base, S3Transport's
        # transport-level checks (base_prefix / max_keys) raised before the client checks
        # (bucket / owner / region / config) ran, so a construction that violated BOTH layers
        # named only the transport rule. The fix aggregates the pure checks of both layers,
        # so a single ValueError names every violated rule. Each rejection stays ValueError,
        # with zero sends and zero new guard hooks; the client remains usable afterwards.
        BUCKET_FRAG = 'bucket must match'
        MAX_KEYS_FRAG = 'max_keys must be None or an int'

        def hooks(client):
            return len(list(
                client.meta.events._emitter._handlers.prefix_search('before-send.s3')))

        def construct(client, **extra):
            counter = aws_offline.CountingSends()
            client.meta.events.register('before-send.s3', counter)
            before = hooks(client)
            kwargs = dict(bucket=BUCKET, expected_owner=OWNER, region='us-east-1')
            kwargs.update(extra)
            error = None
            message = ''
            try:
                s3.S3Transport(client, **kwargs)
            except (ValueError, TypeError) as exc:
                error = type(exc).__name__
                message = str(exc)
            return error, message, counter.count, hooks(client) - before

        # Isolated client-layer violation: only the bucket rule is named.
        error, message, sends, added = construct(self._good_client(), bucket='bad.bucket')
        self.assertEqual(error, 'ValueError')
        self.assertIn(BUCKET_FRAG, message)
        self.assertNotIn(MAX_KEYS_FRAG, message)
        self.assertEqual((sends, added), (0, 0))

        # Isolated transport-layer violation: only the max_keys rule is named.
        error, message, sends, added = construct(self._good_client(), max_keys=0)
        self.assertEqual(error, 'ValueError')
        self.assertIn(MAX_KEYS_FRAG, message)
        self.assertNotIn(BUCKET_FRAG, message)
        self.assertEqual((sends, added), (0, 0))

        # Combined violation of both layers: BOTH rules are named in one rejection.
        error, message, sends, added = construct(
            self._good_client(), bucket='bad.bucket', max_keys=0)
        self.assertEqual(error, 'ValueError')
        self.assertIn(BUCKET_FRAG, message)
        self.assertIn(MAX_KEYS_FRAG, message)
        self.assertEqual((sends, added), (0, 0))

        # Positive control: a valid construction builds the guard (hooks installed) and
        # sends nothing; the client it rejected earlier is still usable here.
        reused = self._good_client()
        error, message, sends, added = construct(reused, bucket='bad.bucket', max_keys=0)
        self.assertEqual(error, 'ValueError')
        self.assertEqual((sends, added), (0, 0))
        transport = self.transport(client=reused, base_prefix='runs/w1/')
        responder = aws_offline.CannedResponder().register(reused)
        responder.respond(200, b'ok', {'Content-Length': '2'})
        self.assertEqual(transport.get('v2/DEV/state/go1-26.json'), b'ok')
        self.assertEqual(responder.sent, 1)

    def test_t04_method_signatures_match_the_protocols(self):
        for protocol, methods in ((ReceiptTransport, ('put_if_absent', 'list_versions', 'get_version')),
                                  (StateTransport, ('put', 'get'))):
            for name in methods:
                want = inspect.signature(getattr(protocol, name), eval_str=True)
                got = inspect.signature(getattr(s3.S3Transport, name), eval_str=True)
                self.assertEqual(got, want, f'{name} signature differs from {protocol.__name__}')

    def test_t05_every_extra_pin_is_installed(self):
        data = tomllib.loads((_ROOT / 'pyproject.toml').read_text())
        extras = data['project']['optional-dependencies']['aws']
        names = set()
        for requirement in extras:
            name, _, version = requirement.partition('==')
            self.assertTrue(version, f'{requirement} must be an exact pin')
            installed = importlib.metadata.version(name)
            self.assertEqual(installed, version, f'{name} installed {installed}, pinned {version}')
            names.add(name)
        self.assertLessEqual({'boto3', 'botocore'}, names)

    def test_t06_core_imports_without_the_extra(self):
        probe = (
            'import sys\n'
            f'sys.path.insert(0, {str(_ROOT / "src")!r})\n'
            'for name in ("boto3","botocore","urllib3","s3transfer"):\n'
            '    sys.modules[name] = None\n'
            'import distroless_factory, distroless_factory.cli\n'
            'import distroless_factory.catalog.units, distroless_factory.lifecycle.usecases\n'
            'import distroless_factory.adapters.s3_receipts, distroless_factory.adapters.s3_states\n'
            'import distroless_factory.drivers\n'
            'try:\n'
            '    import distroless_factory.drivers.s3\n'
            '    print("NO_IMPORTERROR")\n'
            'except ImportError:\n'
            '    print("IMPORTERROR_OK")\n'
        )
        import subprocess  # local: a test may spawn a fresh interpreter (not a driver import)
        result = subprocess.run([sys.executable, '-I', '-B', '-c', probe],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('IMPORTERROR_OK', result.stdout)

    def test_t07_driver_ast_stays_inside_the_boundary(self):
        sys.path.insert(0, str(_ROOT / 'tests'))
        try:
            import architecture.test_boundaries as boundaries
        finally:
            sys.path.pop(0)
        parts = ('drivers', 's3')
        names = set(boundaries.imported_names(_DRIVER, parts))
        stdlib, third_party = boundaries.DRIVER_MODULES['distroless_factory.drivers.s3']
        for name in names:
            segments = name.split('.')
            if segments[0] == 'distroless_factory':
                self.assertIn(segments[1], {'drivers'} | boundaries.DRIVER_CAPABILITIES['drivers'])
            elif segments[0] in third_party:
                continue
            else:
                self.assertTrue(segments[0] in boundaries.PURE_STDLIB or name in stdlib, name)
        self.assertFalse(boundaries.called_builtins(_DRIVER) & boundaries.FORBIDDEN_BUILTINS)
        self.assertEqual(boundaries.clock_reads(_DRIVER), [])
        # No implicit session/client construction and only the three SDK methods.
        tree = ast.parse(_DRIVER.read_text())
        forbidden_boto3 = set()
        client_methods = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) \
                    and node.value.id == 'boto3' and node.attr in (
                        'client', 'resource', 'Session', 'setup_default_session'):
                forbidden_boto3.add(node.attr)
            if isinstance(node, ast.Attribute) and node.attr in (
                    'put_object', 'get_object', 'list_object_versions',
                    'copy_object', 'head_object', 'delete_object', 'upload_file'):
                client_methods.add(node.attr)
        self.assertEqual(forbidden_boto3, set())
        self.assertLessEqual(client_methods, {'put_object', 'get_object', 'list_object_versions'})

    def test_t08_hermetic_environment(self):
        self.assert_explicit()
        # The replaced resolver must never be reached while building an explicit client.
        self.client()

    def test_t09_hostile_shared_config_file_is_overridden(self):
        config_dir = pathlib.Path(self.enterContext(_tempdir()))
        config_file = config_dir / 'config'
        config_file.write_text(
            '[default]\n'
            's3 =\n'
            '    payload_signing_enabled = false\n'
            '    use_accelerate_endpoint = true\n'
            '    use_dualstack_endpoint = true\n'
            '    addressing_style = path\n'
            '    max_concurrent_requests = 20\n')
        os.environ['AWS_CONFIG_FILE'] = str(config_file)
        client = self.client()
        self.assertEqual(client.meta.endpoint_url, 'https://s3.us-east-1.amazonaws.com')
        transport = self.transport(client=client, base_prefix='runs/w1/')
        responder = aws_offline.CannedResponder().register(client)
        responder.respond(200, b'', {'x-amz-version-id': 'V1'})
        # The guard refuses an UNSIGNED-PAYLOAD write; a put that reaches the canned 200
        # therefore proves the hostile payload_signing_enabled=false was overridden.
        self.assertEqual(transport.put('v2/DEV/state/go1-26.json', b'{}'), 'V1')
        self.assertEqual(responder.sent, 1)


class ReuseTests(OfflineTestCase):
    def test_t33_configuration_guard_over_an_exclusive_client(self):
        client = self.client()
        guard = s3.S3CallGuard(
            client, bucket=BUCKET, expected_owner=OWNER, region='us-east-1',
            allowed_operations=frozenset({'GetBucketVersioning', 'GetBucketPolicy'}))
        responder = aws_offline.CannedResponder().register(client)
        responder.respond(200, aws_offline.error_xml('x'), {})  # body shape irrelevant here
        # An allowed operation sends once.
        with guard.call('read_versioning', 'GetBucketVersioning') as scope:
            try:
                client.get_bucket_versioning(Bucket=BUCKET, ExpectedBucketOwner=OWNER)
            except Exception:
                pass
        self.assertTrue(scope.sent)
        # An operation outside the allowed set is refused with no send.
        with self.assertRaises(s3.TransportDefect):
            guard.call('bad', 'PutObject')
        # S3Transport keeps its three operations: a configuration guard does not add methods.
        transport = self.transport(client=self.client())
        self.assertFalse(hasattr(transport, 'get_bucket_versioning'))


import contextlib
import tempfile


@contextlib.contextmanager
def _tempdir():
    path = tempfile.mkdtemp()
    try:
        yield path
    finally:
        import shutil
        shutil.rmtree(path, ignore_errors=True)


if __name__ == '__main__':
    unittest.main()
