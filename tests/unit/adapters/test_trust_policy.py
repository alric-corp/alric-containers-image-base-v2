"""CosignTrustCheck of DEC-35: keyless signature and SPDX/provenance attestations by digest.

A fake runner records each ToolCall and returns a configured ToolCompletion, so the test checks
the exact cosign arguments (identity, issuer, no wildcard, reference by digest) and the
fail-closed behaviour without running cosign. The confinement (E5/E1) is the transport's job and
is exercised by the verifier/driver tests.
"""
import unittest

from distroless_factory.adapters.trust_policy import (
    AcceptedSigner, CosignTrustCheck, GITHUB_OIDC_ISSUER, PROVENANCE_PREDICATE, SPDX_PREDICATE,
)
from distroless_factory.adapters.verifier import Tool, ToolCompletion
from distroless_factory.lifecycle.identity import BuildTag, ProducerIdentity
from distroless_factory.lifecycle.model import Environment, ImageCandidate
from distroless_factory.lifecycle.ports import AccessDenied, Indeterminate, RecordConflict, RecordIntegrityError

IDENTITY = ('https://github.com/alric-corp/alric-containers-image-base-v2'
            '/.github/workflows/sign-dev.yml@refs/heads/develop')
DIGEST = 'sha256:' + 'a' * 64
REFERENCE = f'712107929769.dkr.ecr.us-east-1.amazonaws.com/image-base-go1-26@{DIGEST}'


def _completion(exit_code):
    return ToolCompletion(exit_code, b'', b'', isolated_untouched=True,
                          secret_never_written=True, registry_contact_confined=True)


class FakeRunner:
    """Returns a ToolCompletion per cosign subcommand; records every ToolCall."""

    def __init__(self, verify=0, spdx=0, provenance=0):
        self.results = {'verify': verify, 'spdxjson': spdx, 'slsaprovenance': provenance}
        self.calls = []

    def run(self, call):
        self.calls.append(call)
        args = call.arguments
        if args[0] == 'verify':
            return _completion(self.results['verify'])
        predicate = args[args.index('--type') + 1]
        return _completion(self.results[predicate])


def _image():
    return ImageCandidate('go1-26', DIGEST, BuildTag.parse('071126-0100-r1-a1'))


AMD64_DIGEST = 'sha256:' + 'c' * 64
ARM64_DIGEST = 'sha256:' + 'd' * 64
REPO = '712107929769.dkr.ecr.us-east-1.amazonaws.com/image-base-go1-26'


def _resolver(environment, artifact, digest):
    return {'linux/amd64': AMD64_DIGEST, 'linux/arm64': ARM64_DIGEST}


class CosignTrustCheckTests(unittest.TestCase):
    def setUp(self):
        self.producer = ProducerIdentity('alric-corp/alric-containers-image-base-v2', 1424800881, 178685987)
        self.accepted = AcceptedSigner(IDENTITY)
        self.image = _image()

    def check(self, runner, manifest_digests=_resolver):
        return CosignTrustCheck(runner, self.accepted, manifest_digests=manifest_digests).check(
            Environment.DEV, self.producer, self.image, REFERENCE)

    def test_all_verified_is_satisfied_and_uses_exact_identity_issuer_and_digest(self):
        runner = FakeRunner()
        conclusion = self.check(runner)
        self.assertTrue(conclusion.satisfied)
        # verify (sig) + va spdx (index) + va slsaprovenance (index) + va spdx (amd64) + va spdx (arm64).
        self.assertEqual([c.arguments[0] for c in runner.calls],
                         ['verify', 'verify-attestation', 'verify-attestation',
                          'verify-attestation', 'verify-attestation'])
        for call in runner.calls:
            self.assertIs(call.tool, Tool.COSIGN)
            self.assertIn('--certificate-identity', call.arguments)
            self.assertEqual(call.arguments[call.arguments.index('--certificate-identity') + 1], IDENTITY)
            self.assertEqual(call.arguments[call.arguments.index('--certificate-oidc-issuer') + 1],
                             GITHUB_OIDC_ISSUER)
            self.assertNotIn('--certificate-identity-regexp', call.arguments)     # no wildcard
        # The last two verify-attestations are each arch SBOM on its manifest digest.
        refs = [c.arguments[-1] for c in runner.calls]
        self.assertEqual(refs[0], REFERENCE)
        self.assertEqual(refs[-2], f'{REPO}@{AMD64_DIGEST}')
        self.assertEqual(refs[-1], f'{REPO}@{ARM64_DIGEST}')

    def test_without_a_manifest_resolver_the_per_arch_sboms_are_not_verified(self):
        # X-5 (#64; CL-14 §8.4): an absent input concludes nothing -- Indeterminate, no longer "not satisfied".
        runner = FakeRunner()
        with self.assertRaises(Indeterminate) as caught:
            self.check(runner, manifest_digests=None)
        self.assertIn('manifest-digest resolver', str(caught.exception))
        # It verified the index signature, index SBOM and provenance, then stopped (3 calls).
        self.assertEqual(len(runner.calls), 3)

    def test_x5_every_absent_or_invalid_answer_of_the_manifest_resolver_is_indeterminate(self):
        def raising(error):
            def resolve(environment, artifact, digest):
                raise error
            return resolve
        rows = {'no platform': lambda e, a, d: {}, 'not a dict': lambda e, a, d: [('linux/amd64', AMD64_DIGEST)],
                'an invalid digest': lambda e, a, d: {'linux/amd64': 'sha256:short'},
                'a platform that is not text': lambda e, a, d: {1: AMD64_DIGEST},
                'None': lambda e, a, d: None, 'a failure': raising(RuntimeError('the index broke'))}
        for name, resolver in rows.items():
            with self.subTest(case=name), self.assertRaises(Indeterminate) as caught:
                self.check(FakeRunner(), manifest_digests=resolver)
            self.assertNotIn('the index broke', str(caught.exception))
            self.assertIsNone(caught.exception.__cause__)
        for error in (AccessDenied('denied'), RecordConflict('c'), RecordIntegrityError('i'), Indeterminate('x')):
            with self.subTest(keeps=type(error).__name__), self.assertRaises(type(error)) as caught:
                self.check(FakeRunner(), manifest_digests=raising(error))
            self.assertIsNot(caught.exception, error)          # a new exception, with this module's text
            self.assertEqual(str(caught.exception), 'TrustCheck: the manifest-digest resolver failed')
        def interrupted(environment, artifact, digest):
            raise KeyboardInterrupt('ctrl-c')
        with self.assertRaises(KeyboardInterrupt) as caught:
            self.check(FakeRunner(), manifest_digests=interrupted)
        self.assertEqual(caught.exception.args, ())

    def test_a_failed_per_arch_sbom_is_not_satisfied(self):
        # The amd64 SBOM (4th call) fails: the FakeRunner fails every spdx verify, but the index
        # SBOM passes here because we only fail by call index.
        class ArchFail:
            def __init__(self): self.calls = []
            def run(self, call):
                self.calls.append(call)
                # Fail the first verify-attestation that targets a manifest-digest ref (not REFERENCE).
                exit_code = 1 if (call.arguments[0] == 'verify-attestation'
                                  and call.arguments[-1] != REFERENCE) else 0
                return _completion(exit_code)
        runner = ArchFail()
        conclusion = self.check(runner)
        self.assertFalse(conclusion.satisfied)
        self.assertIn('SBOM attestation did not verify', conclusion.detail)

    def test_a_failed_signature_is_not_satisfied_and_skips_attestations(self):
        runner = FakeRunner(verify=1)
        conclusion = self.check(runner)
        self.assertFalse(conclusion.satisfied)
        self.assertEqual([c.arguments[0] for c in runner.calls], ['verify'])      # stops at the signature

    def test_a_failed_spdx_attestation_is_not_satisfied(self):
        runner = FakeRunner(spdx=1)
        conclusion = self.check(runner)
        self.assertFalse(conclusion.satisfied)
        self.assertIn(SPDX_PREDICATE, conclusion.detail)

    def test_a_failed_provenance_attestation_is_not_satisfied(self):
        runner = FakeRunner(provenance=1)
        conclusion = self.check(runner)
        self.assertFalse(conclusion.satisfied)
        self.assertIn(PROVENANCE_PREDICATE, conclusion.detail)

    def test_a_reference_not_by_digest_is_refused_before_running(self):
        runner = FakeRunner()
        conclusion = CosignTrustCheck(runner, self.accepted).check(
            Environment.DEV, self.producer, self.image,
            '712107929769.dkr.ecr.us-east-1.amazonaws.com/image-base-go1-26:stable')
        self.assertFalse(conclusion.satisfied)
        self.assertEqual(runner.calls, [])

    def test_a_reference_of_another_digest_is_refused(self):
        runner = FakeRunner()
        other = REFERENCE.replace('a' * 64, 'b' * 64)
        conclusion = CosignTrustCheck(runner, self.accepted).check(
            Environment.DEV, self.producer, self.image, other)
        self.assertFalse(conclusion.satisfied)
        self.assertEqual(runner.calls, [])

    def test_a_transport_error_is_not_satisfied(self):
        class Boom:
            def run(self, call):
                raise RuntimeError('boom')
        conclusion = self.check(Boom())
        self.assertFalse(conclusion.satisfied)

    def test_a_wildcard_identity_is_rejected_at_construction(self):
        with self.assertRaises(ValueError):
            AcceptedSigner('https://github.com/*/*/.github/workflows/*.yml@*')


TRUSTED_ROOT = '/opt/factory-v2/trusted_root.json'


class OptionBOfflineTrustTests(unittest.TestCase):
    """Option B: cosign reads each subject's pre-fetched view offline, never the remote registry.

    This is the defect the round fixes: without a local layout the TrustCheck ran
    ``cosign verify <remote-reference>`` with no ``--local-image`` and no ``--trusted-root``, so
    under the no-network, no-credential confinement it could never pass.
    """

    def setUp(self):
        self.producer = ProducerIdentity('alric-corp/alric-containers-image-base-v2', 1424800881, 178685987)
        self.accepted = AcceptedSigner(IDENTITY)
        self.image = _image()

    def _views(self):
        """A trust resolver returning a per-subject colon-free view path, and the map it uses."""
        views = {DIGEST: '/opt/factory-v2/layouts/.views/image-base-go1-26/trust/' + 'a' * 64,
                 AMD64_DIGEST: '/opt/factory-v2/layouts/.views/image-base-go1-26/trust/' + 'c' * 64,
                 ARM64_DIGEST: '/opt/factory-v2/layouts/.views/image-base-go1-26/trust/' + 'd' * 64}
        def resolve(environment, artifact, subject_digest):
            return views.get(subject_digest)
        return resolve, views

    def _check(self, runner, local_layout):
        return CosignTrustCheck(runner, self.accepted, manifest_digests=_resolver,
                                local_layout=local_layout, trusted_root=TRUSTED_ROOT).check(
            Environment.DEV, self.producer, self.image, REFERENCE)

    def test_every_cosign_run_reads_its_subject_view_offline_with_the_trusted_root(self):
        runner = FakeRunner()
        resolve, views = self._views()
        conclusion = self._check(runner, resolve)
        self.assertTrue(conclusion.satisfied, conclusion.detail)
        self.assertEqual(len(runner.calls), 5)   # sig + index SPDX + provenance + amd64 SBOM + arm64 SBOM
        for call in runner.calls:
            # No remote reference and no ':' host reaches cosign; the layout is read with --local-image.
            self.assertIn('--local-image', call.arguments)
            self.assertIn('--trusted-root', call.arguments)
            self.assertEqual(call.arguments[call.arguments.index('--trusted-root') + 1], TRUSTED_ROOT)
            local = call.arguments[call.arguments.index('--local-image') + 1]
            self.assertNotIn(':', local)
            self.assertFalse(call.arguments[-1].startswith('712107929769'))   # never the remote ref
        # The subjects: index (sig, index SPDX, provenance) then each manifest (its SBOM).
        locals_used = [c.arguments[c.arguments.index('--local-image') + 1] for c in runner.calls]
        self.assertEqual(locals_used[:3], [views[DIGEST]] * 3)
        self.assertEqual(set(locals_used[3:]), {views[AMD64_DIGEST], views[ARM64_DIGEST]})

    def test_a_subject_without_a_view_fails_closed(self):
        # The amd64 subject has no pre-fetched view: an absent input concludes nothing (X-5, #64).
        resolve, views = self._views()
        del views[AMD64_DIGEST]
        runner = FakeRunner()
        with self.assertRaises(Indeterminate) as caught:
            self._check(runner, resolve)
        self.assertIn('absolute path', str(caught.exception))
        self.assertEqual(len(runner.calls), 3)   # the three index subjects ran; amd64, the first per-arch, never did

    def test_a_resolver_returning_a_colon_path_fails_closed(self):
        def resolve(environment, artifact, subject_digest):
            return '/opt/factory-v2/layouts/image-base-go1-26/' + subject_digest   # carries 'sha256:'
        runner = FakeRunner()
        with self.assertRaises(Indeterminate) as caught:
            self._check(runner, resolve)
        self.assertIn('without ":"', str(caught.exception))
        self.assertEqual(runner.calls, [])

    def test_x5_a_view_resolver_that_fails_keeps_the_port_class_or_is_indeterminate(self):
        for error, kind in ((RuntimeError('broke'), Indeterminate), (AccessDenied('no'), AccessDenied)):
            def resolve(environment, artifact, subject_digest, error=error):
                raise error
            with self.subTest(error=type(error).__name__), self.assertRaises(kind) as caught:
                self._check(FakeRunner(), resolve)
            self.assertEqual(str(caught.exception), 'TrustCheck: the local-layout resolver failed')

    def test_x5_the_trusted_root_resolver_answers_the_path_or_concludes_nothing(self):
        resolve, _ = self._views()
        present = lambda: TRUSTED_ROOT   # noqa: E731
        runner = FakeRunner()
        conclusion = CosignTrustCheck(runner, self.accepted, manifest_digests=_resolver, local_layout=resolve,
                                      trusted_root=present).check(Environment.DEV, self.producer, self.image,
                                                                  REFERENCE)
        self.assertTrue(conclusion.satisfied, conclusion.detail)
        self.assertTrue(all(c.arguments[c.arguments.index('--trusted-root') + 1] == TRUSTED_ROOT
                            for c in runner.calls))

        def failing():
            raise OSError('the file vanished')
        for name, root in (('absent', lambda: None), ('relative', lambda: 'trusted_root.json'),
                           ('a NUL', lambda: '/opt/x\x00'), ('not text', lambda: 7), ('a failure', failing)):
            runner = FakeRunner()
            with self.subTest(case=name), self.assertRaises(Indeterminate) as caught:
                CosignTrustCheck(runner, self.accepted, manifest_digests=_resolver, local_layout=resolve,
                                 trusted_root=root).check(Environment.DEV, self.producer, self.image, REFERENCE)
            self.assertEqual(runner.calls, [])
            self.assertNotIn('vanished', str(caught.exception))

    def test_x5_a_cosign_that_ended_non_zero_over_present_inputs_stays_not_satisfied(self):
        resolve, _ = self._views()
        runner = FakeRunner(verify=1)   # the signature run ends non-zero, with every input present
        conclusion = self._check(runner, resolve)
        self.assertFalse(conclusion.satisfied)

    def test_local_layout_and_trusted_root_are_option_b_together(self):
        resolve, _ = self._views()
        with self.assertRaises(ValueError):
            CosignTrustCheck(FakeRunner(), self.accepted, local_layout=resolve)   # no trusted_root
        with self.assertRaises(ValueError):
            CosignTrustCheck(FakeRunner(), self.accepted, trusted_root=TRUSTED_ROOT)   # no resolver
        with self.assertRaises(ValueError):
            CosignTrustCheck(FakeRunner(), self.accepted, local_layout=resolve, trusted_root='relative')
        with self.assertRaises(ValueError):
            CosignTrustCheck(FakeRunner(), self.accepted, trusted_root=lambda: TRUSTED_ROOT)   # no resolver


if __name__ == '__main__':
    unittest.main()
