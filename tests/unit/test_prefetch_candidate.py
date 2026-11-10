"""pipeline/scripts/prefetch_candidate.py: the ECR client and the layer URLs (ARG-CP-P2-03).

A fake ECR world serves one two-platform index, its manifests, blobs and referrers by digest; a
fake opener serves the layer bytes, so nothing reaches the network. The regressions are the
counterproofs of the J2 debt triage and of the slice-2 request: a layer URL that is not https is
refused before any download, a redirect away from https is refused, the region must be a region
name, and the client must be bound to that region, to the regional ECR endpoint and to one
attempt. Each has its control, and the digest proofs (sha256(bytes) == digest, a referrer that
points back at its subject) are pinned unchanged. The client tests build real boto3 clients
offline (no request is sent at construction) under environment overrides.
"""
import contextlib
import email.message
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import ssl
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / 'pipeline' / 'scripts' / 'prefetch_candidate.py'

_spec = importlib.util.spec_from_file_location('prefetch_candidate', SCRIPT)
prefetch = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(prefetch)

INDEX_MT = 'application/vnd.oci.image.index.v1+json'
MANIFEST_MT = 'application/vnd.oci.image.manifest.v1+json'
ACCOUNT = '000000000000'
REPOSITORY = 'image-base-go1-26'
LAYERS = 'https://layers.example.test/'
# A synthetic marker in the place of a pre-signed URL's token: never a credential.
SIGNED = '?X-Amz-Security-Token=p2-03-marker-token'


def _digest(data):
    return 'sha256:' + hashlib.sha256(data).hexdigest()


class World:
    """One candidate: an index of two platforms, each manifest with a config and a layer, an SBOM
    referrer per manifest and a signature referrer on the index, all addressed by digest."""

    def __init__(self):
        self.blobs, self.manifests, self.referrers = {}, {}, {}
        entries = []
        for arch in ('amd64', 'arm64'):
            config = self.blob(f'config {arch}')
            layer = self.blob(f'layer {arch}')
            manifest = self.manifest({'schemaVersion': 2, 'mediaType': MANIFEST_MT,
                                      'config': {'digest': config}, 'layers': [{'digest': layer}]})
            entries.append({'mediaType': MANIFEST_MT, 'digest': manifest,
                            'platform': {'os': 'linux', 'architecture': arch}})
            self.referrer(manifest, f'sbom {arch}')
        self.index = self.manifest({'schemaVersion': 2, 'mediaType': INDEX_MT, 'manifests': entries})
        self.referrer(self.index, 'signature')

    def blob(self, label):
        data = label.encode()
        self.blobs[_digest(data)] = data
        return _digest(data)

    def manifest(self, document):
        text = json.dumps(document, sort_keys=True)
        self.manifests[_digest(text.encode())] = text
        return _digest(text.encode())

    def referrer(self, subject, label):
        bundle = self.blob(f'bundle {label}')
        config = self.blob(f'bundle config {label}')
        digest = self.manifest({'schemaVersion': 2, 'mediaType': MANIFEST_MT, 'subject': {'digest': subject},
                                'config': {'digest': config}, 'layers': [{'digest': bundle}]})
        self.referrers.setdefault(subject, []).append(digest)
        return digest


class FakeClient:
    """The ECR API calls the pre-fetch makes, answered from a World; the declared client state in ``meta``."""

    def __init__(self, world, *, region='us-east-1', endpoint=None, retries=None, url=None):
        self.world = world
        self.meta = SimpleNamespace(
            region_name=region, endpoint_url=endpoint or f'https://api.ecr.{region}.amazonaws.com',
            config=SimpleNamespace(retries={'total_max_attempts': 1, 'mode': 'standard'} if retries is None
                                   else retries))
        self.url = url or (lambda digest: LAYERS + digest.split(':', 1)[1] + SIGNED)
        self.calls = []

    def batch_get_image(self, imageIds, acceptedMediaTypes, registryId, repositoryName):
        self.calls.append('BatchGetImage')
        digest = imageIds[0]['imageDigest']
        return {'images': [{'imageManifest': self.world.manifests[digest]}], 'failures': []}

    def get_download_url_for_layer(self, layerDigest, registryId, repositoryName):
        self.calls.append('GetDownloadUrlForLayer')
        return {'downloadUrl': self.url(layerDigest), 'layerDigest': layerDigest}

    def list_image_referrers(self, subjectId, registryId, repositoryName, nextToken=None):
        self.calls.append('ListImageReferrers')
        return {'referrers': [{'digest': d} for d in self.world.referrers.get(subjectId['imageDigest'], [])]}


class FakeOpener:
    """Serves the layer bytes by the hex of the URL path; records every (url, timeout)."""

    def __init__(self, world, tamper=None):
        self.world, self.tamper, self.opened = world, tamper, []

    def open(self, url, timeout=None):
        self.opened.append((url, timeout))
        hexd = url[len(LAYERS):].split('?', 1)[0]
        data = self.world.blobs['sha256:' + hexd]
        if self.tamper is not None:
            data = self.tamper(data)
        return contextlib.closing(io.BytesIO(data))


class PrefetchTests(unittest.TestCase):
    def setUp(self):
        self.world = World()
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.out = Path(directory.name) / 'layouts' / 'go1-26' / self.world.index
        self.opener = FakeOpener(self.world)
        patcher = mock.patch.object(prefetch, '_opener', lambda: self.opener)
        patcher.start()
        self.addCleanup(patcher.stop)

    def run_main(self, client, region='us-east-1'):
        factory_calls = []

        def factory(asked):
            factory_calls.append(asked)
            return client
        stderr, stdout = io.StringIO(), io.StringIO()
        with contextlib.redirect_stderr(stderr), contextlib.redirect_stdout(stdout):
            code = prefetch.main([ACCOUNT, region, REPOSITORY, self.world.index, str(self.out)],
                                 client_factory=factory)
        return code, stderr.getvalue(), factory_calls

    def assertRefused(self, client, region='us-east-1', *, calls=None):
        code, stderr, factory_calls = self.run_main(client, region)
        self.assertEqual(code, 1)
        self.assertTrue(stderr.startswith('prefetch failed: '))
        self.assertNotIn('p2-03-marker-token', stderr)       # a signed URL never reaches a message
        if calls is not None:
            self.assertEqual(client.calls, calls)
        return stderr, factory_calls

    # --- controls -----------------------------------------------------------------------------
    def test_a_proven_candidate_is_written_and_every_download_is_https(self):
        client = FakeClient(self.world)
        code, stderr, factory_calls = self.run_main(client)
        self.assertEqual((code, stderr, factory_calls), (0, '', ['us-east-1']))
        blobs = self.out / 'blobs' / 'sha256'
        expected = set(self.world.manifests) | set(self.world.blobs)
        self.assertEqual({'sha256:' + path.name for path in blobs.iterdir()}, expected)
        for path in blobs.iterdir():
            self.assertEqual(_digest(path.read_bytes()), 'sha256:' + path.name)
        index = json.loads((self.out / 'index.json').read_text())
        self.assertEqual(index['manifests'][0]['digest'], self.world.index)
        self.assertEqual(index['manifests'][0]['annotations'], {'kind': 'dev.cosignproject.cosign/image'})
        self.assertTrue(self.opener.opened)
        for url, timeout in self.opener.opened:
            self.assertTrue(url.startswith('https://'))
            self.assertEqual(timeout, 120)

    def test_another_region_name_is_served_by_its_own_endpoint(self):
        # Control for HOM's region: the rule is the pattern and the binding, not one region.
        client = FakeClient(self.world, region='sa-east-1')
        self.assertEqual(self.run_main(client, 'sa-east-1')[0], 0)

    # --- the digest proofs are unchanged ------------------------------------------------------
    def test_a_layer_that_does_not_hash_to_its_digest_fails_closed(self):
        self.opener.tamper = lambda data: data + b'!'
        stderr, _ = self.assertRefused(FakeClient(self.world))
        self.assertIn('do not prove the digest', stderr)

    def test_a_referrer_that_points_elsewhere_fails_closed(self):
        self.world.referrer('sha256:' + 'e' * 64, 'stray')
        stray = self.world.referrers.pop('sha256:' + 'e' * 64)
        self.world.referrers[self.world.index].extend(stray)
        stderr, _ = self.assertRefused(FakeClient(self.world))
        self.assertIn('does not point back at its subject', stderr)

    # --- layer URLs: https only (counterproof P2-03 of the triage: file:// was read) ------------
    def test_a_layer_url_that_is_not_https_is_refused_before_any_download(self):
        for url in ('http://layers.example.test/x' + SIGNED, 'file:///etc/hosts', 'ftp://layers.example.test/x',
                    'data:,layer', 'HTTPS://layers.example.test/x', ' https://layers.example.test/x',
                    'https:///x', 'https://', 'https//layers.example.test/x', 'https://layers.example.test/a b',
                    'https://layers.example.test/x\n', 'https://layers.example.test/\x00', 'https://[::1/x',
                    'https://layers.example.test/é'):
            with self.subTest(url=url):
                self.opener.opened.clear()
                stderr, _ = self.assertRefused(FakeClient(self.world, url=lambda digest, url=url: url))
                self.assertIn('not an https URL with a host', stderr)
                self.assertEqual(self.opener.opened, [])

    # --- region and client binding ------------------------------------------------------------
    def test_a_region_that_is_not_a_region_name_is_refused_before_the_client(self):
        for region in ('', 'US-EAST-1', 'us-east-1 ', 'us-east-1\n', 'useast1', 'us-east-10', 'us_east_1'):
            with self.subTest(region=region):
                client = FakeClient(self.world)
                stderr, factory_calls = self.assertRefused(client, region, calls=[])
                self.assertEqual(factory_calls, [])
                self.assertFalse(self.out.exists())

    def test_a_client_of_another_region_endpoint_or_retry_policy_is_refused_before_any_call(self):
        for name, options in (
                ('another region', {'region': 'us-west-2'}),
                # The signing region alone: the regional endpoint is right, the client signs for another region.
                ('another signing region on the right endpoint',
                 {'region': 'us-west-2', 'endpoint': 'https://api.ecr.us-east-1.amazonaws.com'}),
                ('no region', {'region': None, 'endpoint': 'https://api.ecr.us-east-1.amazonaws.com'}),
                ('a configured endpoint', {'endpoint': 'https://outro-endpoint.example.test'}),
                ('the FIPS endpoint', {'endpoint': 'https://ecr-fips.us-east-1.amazonaws.com'}),
                ('the dual-stack endpoint', {'endpoint': 'https://ecr.us-east-1.api.aws'}),
                ('legacy retries', {'retries': {'mode': 'legacy'}}),
                ('nine attempts', {'retries': {'total_max_attempts': 9, 'mode': 'standard'}}),
                ('one attempt in legacy mode', {'retries': {'total_max_attempts': 1, 'mode': 'legacy'}}),
                ('a bool attempt count', {'retries': {'total_max_attempts': True, 'mode': 'standard'}}),
                ('no retries', {'retries': 'none'})):
            with self.subTest(case=name):
                client = FakeClient(self.world, **options)
                if options.get('retries') == 'none':
                    client.meta.config = SimpleNamespace()
                self.assertRefused(client, calls=[])
                self.assertFalse(self.out.exists())
        client = FakeClient(self.world)
        del client.meta
        self.assertRefused(client, calls=[])


class OpenerTests(unittest.TestCase):
    """The real opener of the layer downloads: https only, verified TLS, redirects only to https."""

    def test_the_opener_has_no_handler_for_another_scheme(self):
        opener = prefetch._opener()
        kinds = {type(handler) for handler in opener.handlers}
        for absent in (urllib.request.HTTPHandler, urllib.request.FileHandler, urllib.request.FTPHandler,
                       urllib.request.DataHandler, urllib.request.ProxyHandler):
            self.assertNotIn(absent, kinds)
        self.assertIn(urllib.request.HTTPSHandler, kinds)
        # Refused by the opener itself, before any connection: no handler opens these schemes.
        for url in ('http://127.0.0.1:9/x', 'file:///etc/hosts', 'ftp://127.0.0.1:9/x', 'data:,layer'):
            with self.subTest(url=url):
                with self.assertRaises(urllib.error.URLError) as raised:
                    opener.open(url, timeout=1)
                self.assertIn('unknown url type', str(raised.exception))

    def test_the_tls_context_verifies_the_certificate_and_the_host(self):
        handler = next(h for h in prefetch._opener().handlers if isinstance(h, urllib.request.HTTPSHandler))
        self.assertEqual(handler._context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(handler._context.check_hostname)

    def test_a_redirect_is_followed_only_to_https(self):
        handler = prefetch._HttpsOnlyRedirects()
        request = urllib.request.Request('https://layers.example.test/a' + SIGNED)
        followed = handler.redirect_request(request, io.BytesIO(b''), 307, 'Temporary Redirect',
                                            email.message.Message(), 'https://other.example.test/b')
        self.assertEqual(followed.full_url, 'https://other.example.test/b')      # control
        for target in ('http://other.example.test/b', 'ftp://other.example.test/b', 'file:///etc/hosts',
                       'data:,x', 'https://'):
            with self.subTest(target=target):
                answer = io.BytesIO(b'')
                with self.assertRaises(prefetch.PrefetchError):
                    handler.redirect_request(request, answer, 302, 'Found', email.message.Message(), target)
                self.assertTrue(answer.closed)


class RealClientTests(unittest.TestCase):
    """``_client`` builds the boto3 client with drivers/ecr.py's Config; built offline, no request sent."""

    OVERRIDES = {'AWS_ENDPOINT_URL_ECR': 'https://outro-endpoint.example.test',
                 'AWS_ENDPOINT_URL': 'https://outro-endpoint.example.test',
                 'AWS_MAX_ATTEMPTS': '9', 'AWS_RETRY_MODE': 'legacy', 'AWS_DEFAULT_REGION': 'us-west-2',
                 'AWS_REGION': 'us-west-2', 'AWS_USE_FIPS_ENDPOINT': 'true', 'AWS_USE_DUALSTACK_ENDPOINT': 'true'}

    def setUp(self):
        import boto3
        self.boto3 = boto3
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.home = directory.name
        self.addCleanup(setattr, boto3, 'DEFAULT_SESSION', boto3.DEFAULT_SESSION)

    def environment(self, **extra):
        base = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'HOME': self.home,
                'AWS_CONFIG_FILE': str(Path(self.home) / 'absent-config'),
                'AWS_SHARED_CREDENTIALS_FILE': str(Path(self.home) / 'absent-credentials')}
        return mock.patch.dict(os.environ, {**base, **extra}, clear=True)

    def build(self, factory, region, **extra):
        with self.environment(**extra):
            self.boto3.DEFAULT_SESSION = None     # a session of this environment only
            return factory(region)

    def test_the_client_is_bound_to_the_region_endpoint_and_one_attempt(self):
        for region in ('us-east-1', 'sa-east-1'):
            with self.subTest(region=region):
                client = self.build(prefetch._client, region)
                self.assertIsNone(prefetch._client_problem(client, region))
                self.assertEqual(client.meta.endpoint_url, f'https://api.ecr.{region}.amazonaws.com')

    def test_no_environment_override_moves_the_client(self):
        for name, value in self.OVERRIDES.items():
            with self.subTest(variable=name):
                client = self.build(prefetch._client, 'us-east-1', **{name: value})
                self.assertIsNone(prefetch._client_problem(client, 'us-east-1'))

    def test_a_configured_endpoint_in_the_config_file_does_not_move_the_client(self):
        config = Path(self.home) / 'config'
        config.write_text('[profile probe]\nregion = us-west-2\nendpoint_url = https://outro-endpoint.example.test\n'
                          'max_attempts = 9\nretry_mode = legacy\n')
        client = self.build(prefetch._client, 'us-east-1', AWS_CONFIG_FILE=str(config), AWS_PROFILE='probe')
        self.assertIsNone(prefetch._client_problem(client, 'us-east-1'))

    def test_the_base_client_is_refused_under_the_same_overrides(self):
        # Counterproof: the client of 011df7c0 (no Config) follows the overrides, and the check refuses it.
        def base_client(region):
            return self.boto3.client('ecr', region_name=region)
        self.assertIsNotNone(prefetch._client_problem(self.build(base_client, 'us-east-1'), 'us-east-1'))
        for name in ('AWS_ENDPOINT_URL_ECR', 'AWS_ENDPOINT_URL', 'AWS_MAX_ATTEMPTS', 'AWS_USE_FIPS_ENDPOINT',
                     'AWS_USE_DUALSTACK_ENDPOINT'):
            with self.subTest(variable=name):
                client = self.build(base_client, 'us-east-1', **{name: self.OVERRIDES[name]})
                self.assertIsNotNone(prefetch._client_problem(client, 'us-east-1'))

    def test_the_rules_are_those_of_the_ecr_driver(self):
        from distroless_factory.drivers import ecr
        self.assertEqual(prefetch.REGION.pattern, ecr._REGION.pattern)
        for region in ('us-east-1', 'sa-east-1'):
            self.assertEqual(prefetch._ecr_endpoint(region), ecr._endpoint(region))
        self.assertEqual(ecr.RETRIES, {'total_max_attempts': 1, 'mode': 'standard'})


if __name__ == '__main__':
    unittest.main()
