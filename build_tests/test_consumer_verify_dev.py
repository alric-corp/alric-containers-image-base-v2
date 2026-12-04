"""#55 (KI-40 criterion 2): the consumer verification of mode verify, over stand-ins of docker and cosign.

No network, no AWS, no real tool: the runner is a function that answers like ``docker buildx imagetools inspect --raw``
and like cosign v3.1.3 (a DSSE envelope per line for ``verify-attestation``). Covered: the index bytes and platforms,
the five calls with the exact identity and issuer, the provenance against the record, the quarantine of the checkout,
the two refusals that change only the expectation, the three states and the receipt without host or account.
"""
import base64
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('consumer_verify_dev', ROOT / 'pipeline/scripts/consumer_verify_dev.py')
cv = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(cv)

HOST_REPO = '123456789012.dkr.ecr.us-east-1.amazonaws.com/image-base-synthetic1-0'
AMD64, ARM64 = 'sha256:' + 'a' * 64, 'sha256:' + 'b' * 64
SOURCE_SHA = 'c' * 40
RELEASE = 'r47062944127-a1'


def index_bytes(platforms=(('linux', 'amd64', AMD64), ('linux', 'arm64', ARM64))):
    return json.dumps({'schemaVersion': 2, 'mediaType': 'application/vnd.oci.image.index.v1+json',
                       'manifests': [{'digest': d, 'platform': {'os': o, 'architecture': a}} for o, a, d in platforms]}
                      ).encode()


INDEX = 'sha256:' + hashlib.sha256(index_bytes()).hexdigest()


def envelope(subject, predicate_type, predicate):
    statement = {'_type': 'https://in-toto.io/Statement/v0.1', 'predicateType': predicate_type,
                 'subject': [{'name': 'x', 'digest': {'sha256': subject.split(':', 1)[1]}}], 'predicate': predicate}
    return json.dumps({'payloadType': 'application/vnd.in-toto+json',
                       'payload': base64.b64encode(json.dumps(statement).encode()).decode(), 'signatures': [{}]})


def provenance(build_run='47062944127', sha=SOURCE_SHA, builder=None):
    return {'buildType': cv.BUILD_TYPE,
            'builder': {'id': builder or f'https://github.com/{cv.REPOSITORY}/{cv.BUILD_WORKFLOW}@{build_run}'},
            'invocation': {'configSource': {'uri': cv.CONFIG_SOURCE, 'digest': {'sha1': sha}, 'entryPoint': cv.BUILD_WORKFLOW},
                           'environment': {'buildRun': build_run, 'signRun': '47063289584', 'repository': cv.REPOSITORY}}}


class Registry:
    """The stand-in of docker and cosign. ``answers`` overrides one call by a key of ``key(argv)``."""

    def __init__(self, **answers):
        self.answers, self.calls = answers, []

    @staticmethod
    def key(argv):
        if argv[1:4] == ['buildx', 'imagetools', 'inspect']:
            return 'index'
        identity = argv[argv.index('--certificate-identity') + 1] if '--certificate-identity' in argv else None
        subject = argv[-1].rsplit('@', 1)[1]
        if argv[1] == 'verify':
            return 'refusal' if identity == cv.REFUSAL_IDENTITY else 'signature'
        kind = argv[argv.index('--type') + 1]
        if kind == 'slsaprovenance':
            return 'provenance'
        return {INDEX: 'spdx-index', AMD64: 'spdx-amd64', ARM64: 'spdx-arm64'}[subject]

    def __call__(self, argv):
        self.calls.append(list(argv))
        key = self.key(argv)
        if key in self.answers:
            return self.answers[key]
        if key == 'index':
            return 0, index_bytes(), b''
        if key == 'signature':
            return 0, b'[{"critical": {}}]\n', b''
        if key == 'refusal':
            return 1, b'', b'Error: no matching signatures: none of the expected identities matched'
        if key == 'spdx-index':
            return 0, (envelope(INDEX, 'https://spdx.dev/Document', {'packages': [
                {'SPDXID': 'SPDXRef-Package-sha256-' + INDEX.split(':', 1)[1]}]}) + '\n').encode(), b''
        if key == 'provenance':
            return 0, (envelope(INDEX, cv.PROVENANCE_TYPE, provenance()) + '\n').encode(), b''
        digest = AMD64 if key == 'spdx-amd64' else ARM64
        return 0, (envelope(digest, 'https://spdx.dev/Document', {'name': key}) + '\n').encode(), b''


MEMBER = {'artifact': 'synthetic1-0', 'repository': 'image-base-synthetic1-0', 'index_digest': INDEX,
          'platforms': {'linux/amd64': AMD64, 'linux/arm64': ARM64}}
RESOLUTION = {'resolved': True, 'release': RELEASE, 'unit': 'synthetic1-0', 'source_sha': SOURCE_SHA,
              'session': {'seconds': 900, 'actions': ['ecr:BatchGetImage']}, 'members': [MEMBER]}
IDENTITY = dict(run='r1-a1', sha='d' * 40, window='synthetic-window', config_sha256='e' * 64)


class Base(unittest.TestCase):
    def setUp(self):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.dir = Path(holder.name)
        self.quarantine = self.dir / 'quarantine.json'
        self.quarantine.write_text(json.dumps({'policy': 'quarantine', 'schema_version': 1, 'entries': []}))

    def receipt(self, registry=None, resolution=RESOLUTION):
        registry = registry or Registry()
        verifier = cv.Verifier(registry, '/x/cosign', '/usr/bin/docker')
        return cv.build_receipt(IDENTITY, resolution, {'synthetic1-0': HOST_REPO}, verifier, self.quarantine), registry

    @staticmethod
    def states(receipt):
        member = receipt['members'][0]
        return ({s['step']: s['state'] for s in member['steps']}, {r['step']: r['state'] for r in member['refusals']})


class PositiveTest(Base):
    def test_the_release_verifies_and_both_refusals_are_refused(self):
        receipt, registry = self.receipt()
        steps, refusals = self.states(receipt)
        self.assertEqual(steps, dict.fromkeys(('indice', 'assinatura', 'spdx-indice', 'provenance', 'spdx-linux/amd64',
                                               'spdx-linux/arm64'), cv.VERIFICADO))
        self.assertEqual(refusals, {'recusa-identidade': cv.RECUSADO, 'recusa-sujeito': cv.RECUSADO})
        self.assertEqual((receipt['result'], receipt['reasons'], receipt['quarantine']['state']),
                         (cv.VERIFICADO, [], cv.VERIFICADO))

    def test_only_the_calls_of_the_journey_with_the_exact_identity_and_issuer(self):
        _, registry = self.receipt()
        for argv in registry.calls:
            with self.subTest(argv=argv):
                if argv[0] == '/usr/bin/docker':
                    self.assertEqual(argv[1:5], ['buildx', 'imagetools', 'inspect', '--raw'])
                    continue
                self.assertEqual(argv[0], '/x/cosign')
                self.assertIn(argv[1], ('verify', 'verify-attestation'))
                self.assertEqual(argv[argv.index('--certificate-oidc-issuer') + 1], cv.ISSUER)
                self.assertNotIn('--certificate-identity-regexp', argv)
                self.assertRegex(argv[-1], r'@sha256:[0-9a-f]{64}$')
                for forbidden in ('sign', 'attest', 'clean', 'copy', 'upload', 'push', 'tag'):
                    self.assertNotIn(forbidden, argv[1:2])
        identities = [a[a.index('--certificate-identity') + 1] for a in registry.calls if '--certificate-identity' in a]
        self.assertEqual(identities.count(cv.REFUSAL_IDENTITY), 1)
        self.assertEqual(set(identities) - {cv.REFUSAL_IDENTITY}, {cv.IDENTITY})
        self.assertEqual(cv.IDENTITY, 'https://github.com/alric-corp/alric-containers-image-base-v2'
                                      '/.github/workflows/sign-dev.yml@refs/heads/develop')

    def test_the_receipt_names_no_host_or_account_and_keeps_no_tool_output(self):
        receipt, _ = self.receipt()
        text = json.dumps(receipt)
        for value in ('123456789012', 'dkr.ecr', 'amazonaws', 'no matching signatures', 'critical', 'SPDXRef'):
            self.assertNotIn(value, text)
        step = receipt['members'][0]['steps'][1]
        self.assertEqual(step['stdout_sha256'], hashlib.sha256(b'[{"critical": {}}]\n').hexdigest())


class RefusalTest(Base):
    def test_each_refusal_of_the_release_is_recusado(self):
        wrong_index = index_bytes((('linux', 'amd64', AMD64),))
        cases = {
            'index bytes of another digest': ('indice', {'index': (0, index_bytes() + b' ', b'')}),
            'index without arm64': ('indice', {'index': (0, wrong_index, b'')}),
            'signature refused': ('assinatura', {'signature': (1, b'', b'Error: no matching signatures')}),
            'provenance of another build run': ('provenance', {'provenance': (0, (envelope(
                INDEX, cv.PROVENANCE_TYPE, provenance(build_run='1')) + '\n').encode(), b'')}),
            'provenance whose builder is the signing workflow': ('provenance', {'provenance': (0, (envelope(
                INDEX, cv.PROVENANCE_TYPE, provenance(builder=f'https://github.com/{cv.REPOSITORY}/.github/workflows/'
                                                             'sign-dev.yml@47062944127')) + '\n').encode(), b'')}),
            'provenance of another commit': ('provenance', {'provenance': (0, (envelope(
                INDEX, cv.PROVENANCE_TYPE, provenance(sha='f' * 40)) + '\n').encode(), b'')}),
            'provenance of another digest': ('provenance', {'provenance': (0, (envelope(
                AMD64, cv.PROVENANCE_TYPE, provenance()) + '\n').encode(), b'')}),
            'index SBOM that does not name the index': ('spdx-indice', {'spdx-index': (0, (envelope(
                INDEX, 'https://spdx.dev/Document', {}) + '\n').encode(), b'')}),
            'platform SBOM of another digest': ('spdx-linux/arm64', {'spdx-arm64': (0, (envelope(
                AMD64, 'https://spdx.dev/Document', {}) + '\n').encode(), b'')}),
        }
        for label, (name, answers) in cases.items():
            with self.subTest(case=label):
                receipt, _ = self.receipt(Registry(**answers))
                steps, _ = self.states(receipt)
                self.assertEqual(steps[name], cv.RECUSADO)
                self.assertEqual(receipt['result'], cv.RECUSADO)

    def test_an_index_whose_platforms_are_not_the_ones_the_registry_read_gave_is_refused(self):
        swapped = dict(MEMBER, platforms={'linux/amd64': ARM64, 'linux/arm64': AMD64})
        receipt, _ = self.receipt(resolution=dict(RESOLUTION, members=[swapped]))
        steps, _ = self.states(receipt)
        self.assertEqual(steps['indice'], cv.RECUSADO)
        self.assertEqual(receipt['result'], cv.RECUSADO)

    def test_a_refusal_that_cosign_accepts_fails_the_certification(self):
        receipt, _ = self.receipt(Registry(refusal=(0, b'[{}]\n', b'')))
        _, refusals = self.states(receipt)
        self.assertEqual(refusals['recusa-identidade'], cv.VERIFICADO)
        self.assertEqual(receipt['result'], cv.RECUSADO)
        self.assertIn('uma recusa esperada foi aceita: a verificação não certifica', receipt['reasons'])

    def test_a_quarantined_digest_refuses_the_release(self):
        self.quarantine.write_text(json.dumps({'policy': 'quarantine', 'schema_version': 1,
                                               'entries': [{'digest': ARM64, 'reason': 'x'}]}))
        receipt, _ = self.receipt()
        self.assertEqual((receipt['quarantine'], receipt['result']), ({'state': cv.RECUSADO, 'listed': [ARM64]}, cv.RECUSADO))


class IndeterminateTest(Base):
    def test_a_transport_error_or_no_exit_concludes_nothing(self):
        for label, answer in (('401', (1, b'', b'GET https://x/v2/: UNAUTHORIZED: authentication required (401)')),
                              ('403', (1, b'', b'denied: User is not authorized')), ('timeout', (None, b'', b'')),
                              ('dns', (1, b'', b'dial tcp: lookup x: no such host')),
                              ('5xx', (1, b'', b'unexpected status code 503 Service Unavailable'))):
            with self.subTest(case=label):
                receipt, registry = self.receipt(Registry(signature=answer))
                steps, refusals = self.states(receipt)
                self.assertEqual(steps['assinatura'], cv.INDETERMINADO)
                # the refusal of the identity is not asked when the path was not proven
                self.assertEqual(refusals['recusa-identidade'], cv.INDETERMINADO)
                self.assertEqual(sum(1 for a in registry.calls if cv.REFUSAL_IDENTITY in a), 0)
                self.assertEqual(receipt['result'], cv.INDETERMINADO)

    def test_a_refusal_that_does_not_conclude_never_certifies(self):
        receipt, _ = self.receipt(Registry(refusal=(1, b'', b'UNAUTHORIZED: authentication required (401)')))
        steps, refusals = self.states(receipt)
        self.assertEqual(set(steps.values()), {cv.VERIFICADO})
        self.assertEqual(refusals['recusa-identidade'], cv.INDETERMINADO)
        self.assertEqual(receipt['result'], cv.INDETERMINADO)

    def test_an_unreadable_output_or_resolution_or_quarantine_concludes_nothing(self):
        receipt, _ = self.receipt(Registry(provenance=(0, b'not json\n', b'')))
        self.assertEqual((self.states(receipt)[0]['provenance'], receipt['result']), (cv.INDETERMINADO, cv.INDETERMINADO))
        receipt, registry = self.receipt(resolution={**RESOLUTION, 'resolved': False})
        self.assertEqual((receipt['result'], registry.calls), (cv.INDETERMINADO, []))
        self.quarantine.write_text('{"policy": "other"}')
        receipt, _ = self.receipt()
        self.assertEqual((receipt['quarantine']['state'], receipt['result']), (cv.INDETERMINADO, cv.INDETERMINADO))

    def test_a_reference_that_is_not_by_digest_is_refused_before_any_call(self):
        verifier = cv.Verifier(Registry(), '/x/cosign', '/usr/bin/docker')
        steps, refusals = cv.verify_member(verifier, MEMBER, 'Host With Spaces/x', '47062944127', SOURCE_SHA)
        self.assertEqual([(s['step'], s['state']) for s in steps], [('referencia', cv.RECUSADO)])
        self.assertEqual((refusals, verifier.run.calls), ([], []))


class CommandTest(Base):
    def files(self):
        resolution = self.dir / 'verify-resolution.json'
        resolution.write_text(json.dumps(RESOLUTION))
        refs = self.dir / 'refs.tsv'
        refs.write_text(f'synthetic1-0\t{HOST_REPO}\n')
        return ['verify', '--resolution', str(resolution), '--refs', str(refs), '--cosign', '/x/cosign',
                '--docker', '/usr/bin/docker', '--quarantine', str(self.quarantine), '--out', str(self.dir / 'out.json'),
                '--run', 'r1-a1', '--sha', 'd' * 40, '--window', 'synthetic-window', '--config-sha256', 'e' * 64]

    def test_the_exit_status_is_the_result(self):
        argv = self.files()
        for registry, code in ((Registry(), 0), (Registry(signature=(1, b'', b'no matching signatures')), 1),
                               (Registry(signature=(None, b'', b'')), 1)):
            with self.subTest(code=code):
                out = io.StringIO()
                self.assertEqual(cv.verify_main(argv[1:], out, io.StringIO(), run=registry), code)
                self.assertTrue((self.dir / 'out.json').exists())
                self.assertNotIn('123456789012', (self.dir / 'out.json').read_text())

    def test_a_bad_invocation_is_refused_with_2(self):
        argv = self.files()
        for index, value in ((argv.index('--run') + 1, 'run-1'), (argv.index('--sha') + 1, 'x'),
                             (argv.index('--resolution') + 1, str(self.dir / 'absent.json'))):
            with self.subTest(value=value):
                bad = list(argv)
                bad[index] = value
                self.assertEqual(cv.verify_main(bad[1:], io.StringIO(), io.StringIO(), run=Registry()), 2)
        self.assertEqual(cv.main([], io.StringIO(), io.StringIO()), 2)

    def test_the_transport_markers_are_a_closed_list(self):
        for text, state in ((b'Error: no matching signatures', cv.RECUSADO),
                            (b'none of the expected identities matched what was in the certificate', cv.RECUSADO),
                            (b'error: 429 Too Many Requests', cv.INDETERMINADO),
                            (b'remote error: tls: handshake failure x509: certificate', cv.INDETERMINADO),
                            (b'context deadline exceeded', cv.INDETERMINADO),
                            (b"docker: 'buildx' is not a docker command.", cv.INDETERMINADO),
                            (b'Error: unknown flag: --certificate-identityx', cv.INDETERMINADO),
                            (b'exec: "cosign": executable file not found in $PATH', cv.INDETERMINADO)):
            with self.subTest(text=text):
                self.assertEqual(cv.classify(1, text)[0], state)
        self.assertEqual(cv.classify(None, b'')[0], cv.INDETERMINADO)


if __name__ == '__main__':
    unittest.main()
