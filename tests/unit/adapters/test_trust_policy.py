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


class CosignTrustCheckTests(unittest.TestCase):
    def setUp(self):
        self.producer = ProducerIdentity('alric-corp/alric-containers-image-base-v2', 1424800881, 178685987)
        self.accepted = AcceptedSigner(IDENTITY)
        self.image = _image()

    def check(self, runner):
        return CosignTrustCheck(runner, self.accepted).check(Environment.DEV, self.producer, self.image, REFERENCE)

    def test_all_verified_is_satisfied_and_uses_exact_identity_issuer_and_digest(self):
        runner = FakeRunner()
        conclusion = self.check(runner)
        self.assertTrue(conclusion.satisfied)
        # verify, then verify-attestation spdx, then provenance: three cosign calls.
        self.assertEqual([c.arguments[0] for c in runner.calls],
                         ['verify', 'verify-attestation', 'verify-attestation'])
        for call in runner.calls:
            self.assertIs(call.tool, Tool.COSIGN)
            self.assertEqual(call.arguments[-1], REFERENCE)                       # by digest, last arg
            self.assertIn('--certificate-identity', call.arguments)
            self.assertEqual(call.arguments[call.arguments.index('--certificate-identity') + 1], IDENTITY)
            self.assertEqual(call.arguments[call.arguments.index('--certificate-oidc-issuer') + 1],
                             GITHUB_OIDC_ISSUER)
            self.assertNotIn('--certificate-identity-regexp', call.arguments)     # no wildcard
        predicates = [c.arguments[c.arguments.index('--type') + 1]
                      for c in runner.calls if c.arguments[0] == 'verify-attestation']
        self.assertEqual(predicates, [SPDX_PREDICATE, PROVENANCE_PREDICATE])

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


if __name__ == '__main__':
    unittest.main()
