"""``TrustCheck`` of DEC-35 (Owner, 2026-11-07): Cosign keyless signature and attestations.

The injected signature check the ``ArtifactVerifier`` of CL-14 calls (increment 2, §8). It
verifies, on the exact published index digest, that the candidate was signed by the accepted
GitHub Actions workflow identity through the public Sigstore, and that the SPDX and provenance
attestations are bound to the same digest. Failure or absence never concludes as satisfied.

DEC-35, the parts this check enforces:

- use the exact digest of the published index (the reference is ``repository@sha256:...``, never
  a tag; CL-14 §6.1);
- identify the accepted workflow and OIDC issuer: ``--certificate-identity`` is the exact
  signing-workflow identity (an https URL naming the repo, the workflow file and the accepted
  ref), ``--certificate-oidc-issuer`` is exactly ``https://token.actions.githubusercontent.com``;
  no generic wildcard (no ``--certificate-identity-regexp``);
- verify the signer identity, not a generic wildcard;
- verify the SPDX and provenance attestations bound to the same digest;
- fail closed when the signature or an attestation does not verify or is absent.

The cosign process runs through the same injected ``runner`` the verifier uses for its tools, so
it inherits the E5/E1 confinement the transport declares (owner's pending decision); this module
never passes a secret on the command line (CL-14 §5.1). A tool that cannot run, ends non-zero,
or whose output cannot be read is ``not satisfied`` with a reason — never satisfied. This module
reproduces no text the tool printed (it could carry data from the registry): the reason is this
module's own.

shortcut: keyless verification here checks identity + issuer + the two attestations by digest;
it does not re-pin the Fulcio/Rekor roots in code (the trusted root is a workflow input per the
E5/E1 decision). Revisit when the confinement mechanism is chosen.
"""
from dataclasses import dataclass
import re

from distroless_factory.adapters.verifier import Conclusion, Tool, ToolCall, ToolCompletion
from distroless_factory.lifecycle.identity import ProducerIdentity
from distroless_factory.lifecycle.model import Environment, ImageCandidate

# The only accepted OIDC issuer: GitHub Actions. No other issuer, no wildcard (DEC-35).
GITHUB_OIDC_ISSUER = 'https://token.actions.githubusercontent.com'
# The attestation predicate types verified on the same digest (SPDX SBOM and SLSA provenance).
SPDX_PREDICATE = 'spdxjson'
PROVENANCE_PREDICATE = 'slsaprovenance'
# A cosign certificate identity for a GitHub Actions workflow: an https URL of this form
# (https://github.com/<owner>/<repo>/.github/workflows/<file>@<ref>), never a regex (DEC-35).
_IDENTITY = re.compile(
    r'https://github\.com/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+/\.github/workflows/[A-Za-z0-9._-]+\.ya?ml@[^\s]+')
_REFERENCE = re.compile(r'[^\s]+@sha256:[0-9a-f]{64}')


@dataclass(frozen=True)
class AcceptedSigner:
    """The one accepted keyless identity: the signing workflow and the GitHub OIDC issuer.

    ``certificate_identity`` is the exact ``--certificate-identity`` value (no wildcard). The
    issuer is fixed to GitHub Actions and cannot be widened here.
    """

    certificate_identity: str

    def __post_init__(self):
        if not isinstance(self.certificate_identity, str) or _IDENTITY.fullmatch(self.certificate_identity) is None:
            raise ValueError('certificate_identity must be a GitHub Actions workflow identity URL with a ref')


class Runner:
    """What this check needs from the tool transport: ``run(ToolCall) -> ToolCompletion``.

    The real one is ``drivers.verifier_tools.SubprocessVerifierTools`` (which enforces E5/E1);
    tests inject a double. A structural protocol, checked by call, not by isinstance.
    """

    def run(self, call: ToolCall) -> ToolCompletion:  # pragma: no cover - interface only
        raise NotImplementedError


class CosignTrustCheck:
    """TrustCheck over pinned cosign: keyless verify of the digest, SPDX and provenance by digest."""

    def __init__(self, runner, accepted: AcceptedSigner, *, verify_timeout_seconds: int = 300):
        if not hasattr(runner, 'run'):
            raise TypeError('runner must expose run(ToolCall) -> ToolCompletion')
        if not isinstance(accepted, AcceptedSigner):
            raise TypeError('accepted must be an AcceptedSigner')
        if not isinstance(verify_timeout_seconds, int) or isinstance(verify_timeout_seconds, bool) \
                or not 1 <= verify_timeout_seconds <= 3600:
            raise ValueError('verify_timeout_seconds must be 1 to 3600')
        self._runner = runner
        self._accepted = accepted
        self._timeout = verify_timeout_seconds

    def check(self, environment: Environment, producer: ProducerIdentity,
              image: ImageCandidate, reference: str) -> Conclusion:
        if not isinstance(reference, str) or _REFERENCE.fullmatch(reference) is None:
            return Conclusion(False, 'the candidate reference is not repository@sha256:<digest>')
        if not reference.endswith('@' + image.digest):
            return Conclusion(False, 'the reference does not carry the candidate digest')
        identity = self._accepted.certificate_identity
        # 1. the signature, keyless, by the accepted identity and issuer, on the exact digest.
        signature = self._run(('verify', '--certificate-identity', identity,
                               '--certificate-oidc-issuer', GITHUB_OIDC_ISSUER, reference))
        if signature is not True:
            return Conclusion(False, f'the Cosign signature did not verify for the accepted identity ({signature})')
        # 2. the SPDX SBOM and the SLSA provenance attestations, each bound to the same digest.
        for predicate in (SPDX_PREDICATE, PROVENANCE_PREDICATE):
            attestation = self._run(('verify-attestation', '--type', predicate,
                                     '--certificate-identity', identity,
                                     '--certificate-oidc-issuer', GITHUB_OIDC_ISSUER, reference))
            if attestation is not True:
                return Conclusion(False, f'the {predicate} attestation did not verify ({attestation})')
        return Conclusion(True, 'Cosign signature and SPDX and provenance attestations verified on the digest '
                          'for the accepted workflow identity and GitHub OIDC issuer')

    def _run(self, arguments):
        """Run cosign with these arguments; True on exit 0, else a short reason (this module's text)."""
        call = ToolCall(Tool.COSIGN, arguments, self._timeout)
        completion = failure = None
        try:
            completion = self._runner.run(call)
        except BaseException as error:  # the transport is injected; its text is never reproduced
            failure = f'the transport could not run cosign ({type(error).__name__})'
        if failure is not None:
            return failure
        if type(completion) is not ToolCompletion or type(completion.exit_code) is not int:
            return 'the transport answered cosign with something else'
        # The confinement proofs the verifier enforces apply to the process; here we only need the
        # exit code of a run the transport already proved. A non-zero exit is "not verified".
        if completion.exit_code != 0:
            return f'cosign exit code {completion.exit_code}'
        return True
