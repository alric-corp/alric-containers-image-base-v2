"""CosignTrustCheck of DEC-35: keyless signature and SPDX/provenance attestations by digest.

A fake runner records each ToolCall and returns a configured ToolCompletion, so the test checks
the exact cosign arguments (identity, issuer, no wildcard, reference by digest) and the
fail-closed behaviour without running cosign. The runner declares E5 before every run and
reports the proofs it is told to; the classification of what the TrustCheck could not conclude
(CL-14 §8.4; X-1, X-2, X-5; ARG-CP-P2-01) is in ``ClassificationTests`` and, through the
verifier, in ``ThroughTheVerifierTests``.
"""
import unittest

from distroless_factory.adapters.trust_policy import (
    AcceptedSigner, CosignTrustCheck, GITHUB_OIDC_ISSUER, PROVENANCE_PREDICATE, SPDX_PREDICATE,
)
from distroless_factory.adapters.verifier import (
    Conclusion, Ending, Proof, Tool, ToolCompletion, ToolIsolationUnproven, ToolProofUndeclared, ToolTimedOut,
    ToolUnavailable,
)
from distroless_factory.lifecycle.identity import BuildTag, ProducerIdentity
from distroless_factory.lifecycle.model import Environment, Gate, GateStatus, ImageCandidate
from distroless_factory.lifecycle.ports import AccessDenied, Indeterminate, RecordConflict, RecordIntegrityError
from tests.unit.adapters import verifier_doubles as doubles

IDENTITY = ('https://github.com/alric-corp/alric-containers-image-base-v2'
            '/.github/workflows/sign-dev.yml@refs/heads/develop')
DIGEST = 'sha256:' + 'a' * 64
REFERENCE = f'712107929769.dkr.ecr.us-east-1.amazonaws.com/image-base-go1-26@{DIGEST}'
E5 = frozenset({Proof.REGISTRY_CONTACT_CONFINED})
# Proofs the transport reports for a run: all three by default (the positive control).
PROVEN = {'isolated_untouched': True, 'secret_never_written': True, 'registry_contact_confined': True}


def _completion(exit_code, **proofs):
    return ToolCompletion(exit_code, b'', b'', **{**PROVEN, **proofs})


class FakeRunner:
    """Returns a ToolCompletion per cosign subcommand; records every ToolCall; declares E5."""

    declared_proofs = E5

    def __init__(self, verify=0, spdx=0, provenance=0, **proofs):
        self.results = {'verify': verify, 'spdxjson': spdx, 'slsaprovenance': provenance}
        self.proofs = proofs
        self.calls = []

    def run(self, call):
        self.calls.append(call)
        args = call.arguments
        if args[0] == 'verify':
            return _completion(self.results['verify'], **self.proofs)
        predicate = args[args.index('--type') + 1]
        return _completion(self.results[predicate], **self.proofs)


class Raising:
    """A transport that declares E5 and raises ``error`` on every run."""

    declared_proofs = E5

    def __init__(self, error):
        self.error = error
        self.calls = []

    def run(self, call):
        self.calls.append(call)
        raise self.error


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
        # X-5: an absent input is not "not verified": the check does not conclude.
        runner = FakeRunner()
        with self.assertRaises(Indeterminate) as raised:
            self.check(runner, manifest_digests=None)
        self.assertIn('manifest-digest resolver', str(raised.exception))
        # It verified the index signature, index SBOM and provenance, then stopped (3 calls).
        self.assertEqual(len(runner.calls), 3)

    def test_a_failed_per_arch_sbom_is_not_satisfied(self):
        # The amd64 SBOM (4th call) fails: the FakeRunner fails every spdx verify, but the index
        # SBOM passes here because we only fail by call index.
        class ArchFail:
            declared_proofs = E5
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
        # A malformed input verifies nothing: not concluded, never FAILED (CL-14 §2.3).
        runner = FakeRunner()
        with self.assertRaises(Indeterminate):
            CosignTrustCheck(runner, self.accepted).check(
                Environment.DEV, self.producer, self.image,
                '712107929769.dkr.ecr.us-east-1.amazonaws.com/image-base-go1-26:stable')
        self.assertEqual(runner.calls, [])

    def test_a_reference_of_another_digest_is_refused(self):
        runner = FakeRunner()
        other = REFERENCE.replace('a' * 64, 'b' * 64)
        with self.assertRaises(Indeterminate):
            CosignTrustCheck(runner, self.accepted).check(Environment.DEV, self.producer, self.image, other)
        self.assertEqual(runner.calls, [])

    def test_a_transport_error_is_not_concluded(self):
        # ARG-CP-P2-01 / X-1: this test pinned Conclusion(False), that is FAILED, before the fix.
        with self.assertRaises(Indeterminate) as raised:
            self.check(Raising(RuntimeError('boom')))
        self.assertNotIn('boom', str(raised.exception))     # the transport's text is not reproduced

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
        # The amd64 subject has no pre-fetched view: an absent input, so not concluded (X-5).
        resolve, views = self._views()
        del views[AMD64_DIGEST]
        runner = FakeRunner()
        with self.assertRaises(Indeterminate) as raised:
            self._check(runner, resolve)
        self.assertIn('absolute path', str(raised.exception))
        self.assertEqual(len(runner.calls), 3)      # the index runs; the amd64 SBOM is never run

    def test_a_resolver_returning_a_colon_path_fails_closed(self):
        def resolve(environment, artifact, subject_digest):
            return '/opt/factory-v2/layouts/image-base-go1-26/' + subject_digest   # carries 'sha256:'
        runner = FakeRunner()
        with self.assertRaises(Indeterminate) as raised:
            self._check(runner, resolve)
        self.assertIn('without ":"', str(raised.exception))
        self.assertEqual(runner.calls, [])

    def test_local_layout_and_trusted_root_are_option_b_together(self):
        resolve, _ = self._views()
        with self.assertRaises(ValueError):
            CosignTrustCheck(FakeRunner(), self.accepted, local_layout=resolve)   # no trusted_root
        with self.assertRaises(ValueError):
            CosignTrustCheck(FakeRunner(), self.accepted, trusted_root=TRUSTED_ROOT)   # no resolver
        with self.assertRaises(ValueError):
            CosignTrustCheck(FakeRunner(), self.accepted, local_layout=resolve, trusted_root='relative')


class ClassificationTests(unittest.TestCase):
    """What the TrustCheck could not conclude is Indeterminate; only a proven non-zero exit is FAILED.

    CL-14 §2.3 and §8.4; divergences X-1 (transport failure), X-2 (proofs before and after each
    run) and X-5 (absent or invalid input); ARG-CP-P2-01. Each regression has its control.
    """

    def setUp(self):
        self.producer = ProducerIdentity('alric-corp/alric-containers-image-base-v2', 1424800881, 178685987)
        self.accepted = AcceptedSigner(IDENTITY)
        self.image = _image()

    def check(self, runner, **options):
        options.setdefault('manifest_digests', _resolver)
        return CosignTrustCheck(runner, self.accepted, **options).check(
            Environment.DEV, self.producer, self.image, REFERENCE)

    def assertNotConcluded(self, runner, error=Indeterminate, runs=None, **options):
        with self.assertRaises(error) as raised:
            self.check(runner, **options)
        self.assertIs(type(raised.exception), error)
        self.assertTrue(str(raised.exception).startswith('TrustCheck: '))
        self.assertIsNone(raised.exception.__context__)
        if runs is not None:
            self.assertEqual(len(runner.calls), runs)
        return raised.exception

    # --- X-2, after the run: the proofs come before the exit code ------------------------------
    def test_exit_zero_with_every_proof_false_is_not_concluded(self):
        # Counterproof P2-01a of the triage: before the fix this was satisfied=True.
        self.assertNotConcluded(FakeRunner(isolated_untouched=False, secret_never_written=False,
                                           registry_contact_confined=False), runs=1)

    def test_each_needed_proof_alone_is_required(self):
        for proof in ('isolated_untouched', 'registry_contact_confined'):
            with self.subTest(proof=proof):
                self.assertNotConcluded(FakeRunner(**{proof: False}), runs=1)

    def test_secret_never_written_is_not_needed_for_a_run_without_secret(self):
        # Control, as the verifier's _run: the cosign runs carry no secret, so E1 is not needed.
        runner = FakeRunner(secret_never_written=False)
        self.assertTrue(self.check(runner).satisfied)
        self.assertTrue(all(not call.secrets for call in runner.calls))

    def test_a_proven_run_on_every_subject_is_satisfied(self):
        # Control: all five runs end at 0 with their proofs.
        runner = FakeRunner()
        conclusion = self.check(runner)
        self.assertIs(type(conclusion), Conclusion)
        self.assertIs(conclusion.satisfied, True)
        self.assertEqual(len(runner.calls), 5)

    def test_a_non_zero_exit_without_proofs_is_not_concluded(self):
        # An unproven run concludes nothing, not even "not verified".
        self.assertNotConcluded(FakeRunner(verify=1, isolated_untouched=False), runs=1)

    def test_a_proven_non_zero_exit_stays_not_verified(self):
        # Control (CL-14 §8.4, first row): concluded, not satisfied, so the gate is FAILED.
        for runner, runs in ((FakeRunner(verify=1), 1), (FakeRunner(spdx=1), 2), (FakeRunner(provenance=1), 3)):
            with self.subTest(results=runner.results):
                conclusion = self.check(runner)
                self.assertIs(conclusion.satisfied, False)
                self.assertTrue(conclusion.detail)
                self.assertEqual(len(runner.calls), runs)

    def test_a_proof_failure_on_a_later_subject_is_not_concluded(self):
        # Every run is checked, not only the first (four or more runs per check).
        class LateUnproven(FakeRunner):
            def run(self, call):
                completion = super().run(call)
                if len(self.calls) == 5:
                    return _completion(0, isolated_untouched=False)
                return completion
        self.assertNotConcluded(LateUnproven(), runs=5)

    def test_an_answer_of_another_type_is_not_concluded(self):
        class Other(FakeRunner):
            def run(self, call):
                self.calls.append(call)
                return object()
        self.assertNotConcluded(Other(), runs=1)

    # --- X-2, before the run: E5 declared, or the run is not asked for -------------------------
    def test_a_transport_without_e5_declared_runs_nothing(self):
        class Undeclared:   # no declared_proofs attribute: it declares none
            def __init__(self):
                self.calls = []

            def run(self, call):
                self.calls.append(call)
                return _completion(0)
        self.assertNotConcluded(Undeclared(), runs=0)
        for declared in (frozenset(), frozenset({Proof.SECRET_NEVER_WRITTEN}), None,
                         {Proof.REGISTRY_CONTACT_CONFINED}, frozenset({'registry_contact_confined'})):
            with self.subTest(declared=declared):
                runner = FakeRunner()
                runner.declared_proofs = declared
                self.assertNotConcluded(runner, runs=0)

    def test_a_transport_declaring_both_proofs_runs(self):
        # Control: the double of the verifier tests declares E1 and E5.
        runner = FakeRunner()
        runner.declared_proofs = frozenset(Proof)
        self.assertTrue(self.check(runner).satisfied)

    # --- X-1, transport failures ----------------------------------------------------------------
    def test_every_transport_failure_is_not_concluded(self):
        # Counterproofs P2-01b to d of the triage, plus the unavailable tool and any other error.
        for error in (ToolTimedOut('t'), ToolIsolationUnproven('i'), ToolProofUndeclared('p'),
                      ToolUnavailable('u'), RuntimeError('secret-looking text'), AccessDenied('a'),
                      SystemExit(3)):
            with self.subTest(error=type(error).__name__):
                raised = self.assertNotConcluded(Raising(error), runs=1)
                self.assertIn(type(error).__name__, str(raised))
                self.assertNotIn('secret-looking text', str(raised))

    def test_a_keyboard_interrupt_stays_one(self):
        with self.assertRaises(KeyboardInterrupt) as raised:
            self.check(Raising(KeyboardInterrupt('typed')))
        self.assertEqual(raised.exception.args, ())

    # --- X-5, inputs: the manifest-digest resolver ----------------------------------------------
    def test_a_keyboard_interrupt_in_a_resolver_stays_one(self):
        def resolve(environment, artifact, digest):
            raise KeyboardInterrupt('typed')
        for options in ({'manifest_digests': resolve}, {'local_layout': resolve, 'trusted_root': TRUSTED_ROOT}):
            with self.subTest(resolver=next(iter(options))):
                with self.assertRaises(KeyboardInterrupt) as raised:
                    self.check(FakeRunner(), **options)
                self.assertEqual(raised.exception.args, ())

    def test_a_resolver_error_keeps_its_port_class_or_is_not_concluded(self):
        for error, expected in ((AccessDenied('d'), AccessDenied), (RecordIntegrityError('r'), RecordIntegrityError),
                                (RecordConflict('c'), RecordConflict), (Indeterminate('i'), Indeterminate),
                                (RuntimeError('x'), Indeterminate), (ValueError('v'), Indeterminate)):
            with self.subTest(error=type(error).__name__):
                def resolve(environment, artifact, digest, error=error):
                    raise error
                self.assertNotConcluded(FakeRunner(), error=expected, runs=3, manifest_digests=resolve)

    def test_a_resolver_answer_without_a_valid_platform_is_not_concluded(self):
        # {} is what EcrIndexReader answers on a confirmed absence: here the verifier's own read
        # found the index, so the two reads disagree (an interposed change, lesson 6).
        for answer in ({}, None, [('linux/amd64', 'sha256:' + 'c' * 64)], {'linux/amd64': 'sha256:short'},
                       {1: 'sha256:' + 'c' * 64}):
            with self.subTest(answer=answer):
                self.assertNotConcluded(FakeRunner(), runs=3,
                                        manifest_digests=lambda environment, artifact, digest, answer=answer: answer)

    # --- X-5, inputs: the local view (option B) ----------------------------------------------------
    def test_a_view_resolver_error_keeps_its_port_class_or_is_not_concluded(self):
        for error, expected in ((AccessDenied('d'), AccessDenied), (RuntimeError('x'), Indeterminate)):
            with self.subTest(error=type(error).__name__):
                def layout(environment, artifact, digest, error=error):
                    raise error
                self.assertNotConcluded(FakeRunner(), error=expected, runs=0, local_layout=layout,
                                        trusted_root=TRUSTED_ROOT)

    def test_a_view_resolver_answering_none_is_not_concluded(self):
        self.assertNotConcluded(FakeRunner(), runs=0, local_layout=lambda *a: None,
                                trusted_root=TRUSTED_ROOT)


class ThroughTheVerifierTests(unittest.TestCase):
    """The real TrustCheck behind ToolsArtifactVerifier: Indeterminate ends the call, never a FAILED gate.

    The verifier's ``_injected`` keeps the port class of what the TrustCheck raises
    (``verifier.py`` ``_INJECTED_ENDINGS``), so no verifier change is needed. The transport is
    the verifier tests' double (it declares E1 and E5); the scan judge is their double too.
    """

    def build(self, cosign, manifest_digests=None):
        tools = doubles.ScriptedTools({('cosign', 'verify'): cosign, ('cosign', 'verify-attestation'): cosign})
        trust = CosignTrustCheck(tools, AcceptedSigner(IDENTITY), manifest_digests=manifest_digests or (
            lambda environment, artifact, digest: {'linux/amd64': AMD64_DIGEST, 'linux/arm64': ARM64_DIGEST}))
        verifier, *_ = doubles.verifier(tools=tools, trust=trust)
        return verifier, tools

    def verify(self, verifier):
        return verifier.verify(Environment.DEV, doubles.PRODUCER, doubles.candidate())

    def assertEnded(self, verifier, error, ending):
        with self.assertRaises(error):
            self.verify(verifier)
        self.assertEqual(verifier.records()[-1].ending, ending)
        self.assertEqual(verifier.records()[-1].results, ())

    def test_proven_runs_pass_the_trust_gate(self):
        # Control.
        verifier, tools = self.build(doubles.completion())
        results = dict((result.gate, result.status) for result in self.verify(verifier))
        self.assertEqual(results[Gate.TRUST], GateStatus.PASSED)
        self.assertEqual(sum(1 for call in tools.calls if call.arguments[0].startswith('verify')), 5)

    def test_a_proven_non_zero_exit_is_a_failed_trust_gate(self):
        # Control: the one FAILED of the TRUST (CL-14 §8.4, first row).
        verifier, _ = self.build(doubles.completion(exit_code=1))
        results = dict((result.gate, result.status) for result in self.verify(verifier))
        self.assertEqual(results[Gate.TRUST], GateStatus.FAILED)

    def test_a_cosign_timeout_ends_the_call_indeterminate(self):
        # ARG-CP-P2-01 / X-1 end to end: before the fix, a FAILED TRUST gate (the unit REFUSED).
        verifier, _ = self.build(ToolTimedOut('cosign did not end'))
        self.assertEnded(verifier, Indeterminate, Ending.INDETERMINATE)

    def test_an_unproven_cosign_run_ends_the_call_indeterminate(self):
        # X-2 end to end: before the fix, a PASSED TRUST gate.
        verifier, _ = self.build(doubles.completion(isolated_untouched=False))
        self.assertEnded(verifier, Indeterminate, Ending.INDETERMINATE)

    def test_a_denied_manifest_digest_read_ends_the_call_access_denied(self):
        def resolve(environment, artifact, digest):
            raise AccessDenied('403 from the index read')
        verifier, _ = self.build(doubles.completion(), manifest_digests=resolve)
        self.assertEnded(verifier, AccessDenied, Ending.ACCESS_DENIED)


if __name__ == '__main__':
    unittest.main()
