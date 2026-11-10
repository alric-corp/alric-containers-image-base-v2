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
- verify the index SPDX SBOM and the SLSA provenance on the index digest, and each
  per-architecture SPDX SBOM on its platform manifest digest (DEC-35 point 4);
- fail closed when the signature or any attestation does not verify or is absent.

The cosign process runs through the same injected ``runner`` the verifier uses for its tools, and
each run passes the same checks as the verifier's own runs (``verifier.py`` ``_run``): before it,
the transport must declare E5 (``registry_contact_confined``; the runs carry no secret, so E1 is
not needed); after it, the completion must carry ``isolated_untouched`` and E5. This module never
passes a secret on the command line (CL-14 §5.1).

Classification of a run (CL-14 §2.3; §8.4 and divergences X-1 and X-2 of the CL-14 increment-2
text; ARG-CP-P2-01): a run that ended with its proofs and a non-zero exit is ``not satisfied``
(the gate is FAILED). A run that could not be asked for, did not end, answered with something
else or ended without its proofs raises ``Indeterminate``: nothing was verified. An absent or
invalid input is ``Indeterminate`` too (divergence X-5, below).
This module reproduces no text the tool printed (it could carry data from the registry): the
reason is this module's own. Not covered: cosign v3.1.3 documents no distinct exit code for "did
not verify" and "internal error over valid inputs", so an internal error over present inputs
stays FAILED (fail-closed).

X-5 of CL-14 §12 (#64; §8.4): an input of the check that is absent or invalid concludes
nothing, so it raises ``Indeterminate`` instead of "not satisfied" (which the verifier turns
into ``FAILED``): the per-platform manifest-digest resolver absent, failing, answering no
platform or an invalid entry; the subject's view absent, failing or not an absolute path
without ``:``; and, under option B, the trusted root. An error of an injected resolver keeps
its port class (``AccessDenied``, ``RecordConflict``, ``RecordIntegrityError``,
``Indeterminate``) or becomes ``Indeterminate``, with this module's text. The verifier keeps
the class and gives the cause ``INFRASTRUCTURE`` (CL-14 §4.4). A cosign run that ended
non-zero over present inputs stays "not satisfied" (§8.4, first row).

The trusted root under option B: this module is pure and reads no file
(``tests/architecture/test_boundaries.py``), so ``trusted_root`` may be a resolver, called
before each cosign run, that returns the path only while the file exists (the composition
checks it). A fixed path is still accepted. Not covered: the content of a present file, which
cosign judges, and a file replaced between the resolver and the run.

shortcut: keyless verification here checks identity + issuer + the two attestations by digest;
it does not re-pin the Fulcio/Rekor roots in code (the trusted root is a workflow input per the
E5/E1 decision). Revisit when the confinement mechanism is chosen.
"""
from dataclasses import dataclass
import re

from distroless_factory.adapters.verifier import Conclusion, Proof, Tool, ToolCall, ToolCompletion
from distroless_factory.lifecycle.identity import ProducerIdentity
from distroless_factory.lifecycle.model import Environment, ImageCandidate
from distroless_factory.lifecycle.ports import AccessDenied, Indeterminate, RecordConflict, RecordIntegrityError

# Port classes an error of an injected resolver keeps (CL-14 §2.3); any other error is Indeterminate.
_PORT_ERRORS = (AccessDenied, RecordConflict, RecordIntegrityError, Indeterminate)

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


def _not_concluded(why):
    """``Indeterminate`` with this module's text: nothing was verified (CL-14 §2.3; X-1, X-2, X-5)."""
    return Indeterminate(f'TrustCheck: {why}')


def _absolute_path(value):
    return type(value) is str and value.startswith('/') and '\x00' not in value


def _resolved(what, function, *arguments):
    """``function(*arguments)``, a call into an injected resolver; its errors never leave as they are.

    An error keeps its port class (CL-14 §2.3) or becomes ``Indeterminate``, with this module's
    text, raised outside the handler, so the injected exception and its text are not attached.
    A keyboard interrupt stays one, without arguments."""
    answer = failure = None
    try:
        answer = function(*arguments)
    except KeyboardInterrupt:
        failure = KeyboardInterrupt()
    except BaseException as error:  # injected; its text is not reproduced
        kind = next((kind for kind in _PORT_ERRORS if issubclass(type(error), kind)), Indeterminate)
        failure = kind(f'TrustCheck: the {what} failed')
    if failure is not None:
        raise failure
    return answer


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


_MANIFEST_DIGEST = re.compile(r'sha256:[0-9a-f]{64}')


class CosignTrustCheck:
    """TrustCheck over pinned cosign: keyless signature, SPDX and provenance on the index digest,
    and the per-architecture SBOMs on each platform manifest digest (DEC-35, point 4).

    The per-architecture SBOMs are attested on the manifest digest of their platform, not the
    index digest. The CL-14 ``IndexObservation`` carries the platforms but not their manifest
    digests, so this check takes an injected ``manifest_digests`` resolver
    (``resolve(environment, artifact, digest) -> {platform: manifest_digest}``, the same
    read-by-digest the signing side used) to locate and verify each per-arch SBOM. Without it the
    check cannot conclude PASSED.
    """

    def __init__(self, runner, accepted: AcceptedSigner, *, manifest_digests=None,
                 local_layout=None, trusted_root=None, verify_timeout_seconds: int = 300):
        if not hasattr(runner, 'run'):
            raise TypeError('runner must expose run(ToolCall) -> ToolCompletion')
        if not isinstance(accepted, AcceptedSigner):
            raise TypeError('accepted must be an AcceptedSigner')
        if manifest_digests is not None and not callable(manifest_digests):
            raise TypeError('manifest_digests must be a callable resolver or None')
        if local_layout is not None and not callable(local_layout):
            raise TypeError('local_layout must be a callable resolver or None')
        if trusted_root is not None and not callable(trusted_root) and not _absolute_path(trusted_root):
            raise ValueError('trusted_root must be an absolute path, a resolver of one, or None')
        if (local_layout is None) != (trusted_root is None):
            raise ValueError('local_layout and trusted_root are option B together: set both or neither')
        if not isinstance(verify_timeout_seconds, int) or isinstance(verify_timeout_seconds, bool) \
                or not 1 <= verify_timeout_seconds <= 3600:
            raise ValueError('verify_timeout_seconds must be 1 to 3600')
        self._runner = runner
        self._accepted = accepted
        self._manifest_resolver = manifest_digests
        self._local_layout = local_layout
        self._trusted_root = trusted_root
        self._timeout = verify_timeout_seconds

    def check(self, environment: Environment, producer: ProducerIdentity,
              image: ImageCandidate, reference: str) -> Conclusion:
        if not isinstance(reference, str) or _REFERENCE.fullmatch(reference) is None:
            return Conclusion(False, 'the candidate reference is not repository@sha256:<digest>')
        if not reference.endswith('@' + image.digest):
            return Conclusion(False, 'the reference does not carry the candidate digest')
        repository = reference[:-(len(image.digest) + 1)]   # strip '@<digest>'
        # 1. the signature, keyless, by the accepted identity and issuer, on the exact index digest.
        signature = self._verify(('verify',), environment, image.artifact, image.digest, reference)
        if signature is not True:
            return Conclusion(False, f'the Cosign signature did not verify for the accepted identity ({signature})')
        # 2. the index SBOM and the SLSA provenance, each on the index digest.
        for predicate in (SPDX_PREDICATE, PROVENANCE_PREDICATE):
            got = self._verify(('verify-attestation', '--type', predicate), environment, image.artifact,
                               image.digest, reference)
            if got is not True:
                return Conclusion(False, f'the {predicate} attestation did not verify on the index ({got})')
        # 3. the per-architecture SBOMs, each on its platform manifest digest (point 4). The signing
        # workflow attests those on the manifest digests, which an index reader exposing them lets
        # this check verify. The CL-14 IndexReader/IndexObservation reports platforms but not their
        # manifest digests, so an injected ``manifest_digests`` resolver provides them; without one,
        # the per-arch SBOMs cannot be located and the check does not conclude (Indeterminate, X-5).
        digests = self._manifest_digests(environment, image)
        for platform, manifest_digest in digests:
            got = self._verify(('verify-attestation', '--type', SPDX_PREDICATE), environment, image.artifact,
                               manifest_digest, f'{repository}@{manifest_digest}')
            if got is not True:
                return Conclusion(False, f'the {platform} SBOM attestation did not verify ({got})')
        return Conclusion(True, 'Cosign signature, index SBOM, per-architecture SBOMs and provenance '
                          'verified for the accepted workflow identity and GitHub OIDC issuer')

    def _manifest_digests(self, environment, image):
        """(platform, manifest digest) pairs for the per-arch SBOMs, or ``Indeterminate`` (X-5).

        Uses the injected ``manifest_digests`` resolver: ``resolve(environment, artifact, digest)
        -> {platform: manifest_digest}``. The CL-14 ``IndexObservation`` does not carry the
        per-platform manifest digests (only the platforms), so this is a declared, separate input;
        it is the same read-by-digest the signing side used (``validated-index.json``). Without a
        resolver, or with one that fails or answers no valid platform, nothing can be verified:
        the check does not conclude (``Indeterminate``, CL-14 §8.4), never PASSED.
        """
        if self._manifest_resolver is None:
            raise _not_concluded('no per-platform manifest-digest resolver is configured; the '
                                 'per-architecture SBOMs cannot be verified')
        resolved = _resolved('manifest-digest resolver', self._manifest_resolver, environment, image.artifact,
                             image.digest)
        if not isinstance(resolved, dict) or not resolved:
            raise _not_concluded('the manifest-digest resolver returned no platform')
        pairs = []
        for platform, manifest_digest in resolved.items():
            if not (isinstance(platform, str) and isinstance(manifest_digest, str)
                    and _MANIFEST_DIGEST.fullmatch(manifest_digest)):
                raise _not_concluded('the manifest-digest resolver returned an invalid entry')
            pairs.append((platform, manifest_digest))
        return tuple(pairs)

    def _verify(self, subcommand, environment, artifact, subject_digest, remote_reference):
        """Run cosign for one subject digest: offline over its local view (option B), else remote.

        Under option B the process has no network and no credential, so cosign cannot read the
        registry: the ``local_layout`` resolver gives a per-subject OCI layout whose
        ``kind=dev.cosignproject.cosign/image`` target is ``subject_digest`` and whose
        ``blobs/sha256`` carry that subject's referrer bundles, and the run uses ``--local-image``
        with the ``--trusted-root`` fetched outside the confinement (cosign v3.1.3
        ``VerifyLocalImageAttestations`` / ``VerifyLocalImageSignatures`` over the new bundle
        format, the v3 default). Without a resolver the run keeps the remote reference and the
        public TUF trust, so this check serves both E5/E1 alternatives. A view or a trusted root
        that is absent or invalid concludes nothing (``Indeterminate``, X-5), never PASSED."""
        identity = self._accepted.certificate_identity
        common = ('--certificate-identity', identity, '--certificate-oidc-issuer', GITHUB_OIDC_ISSUER)
        if self._local_layout is None:
            return self._run((*subcommand, *common, remote_reference))
        view = self._subject_view(environment, artifact, subject_digest)
        trusted_root = self._trusted_root_path()
        return self._run((*subcommand, *common, '--trusted-root', trusted_root, '--local-image', view))

    def _subject_view(self, environment, artifact, subject_digest):
        """The pre-fetched view path whose target is ``subject_digest``, or ``Indeterminate`` (X-5).

        The resolver is injected and called once per subject. Its result is accepted only as a
        non-empty absolute path without ``:`` (cosign reads the layout from a directory path; a
        ``:`` in it would be read as a tag or digest separator). None from the resolver means the
        subject was not pre-fetched: an absent input, so the check does not conclude."""
        resolved = _resolved('local-layout resolver', self._local_layout, environment, artifact, subject_digest)
        if not _absolute_path(resolved) or ':' in resolved:
            raise _not_concluded('the local-layout resolver did not return an absolute path without ":"')
        return resolved

    def _trusted_root_path(self):
        """The trusted root of option B: the fixed path, or the resolver's answer, checked (X-5).

        A resolver is called before each run and answers the path only while the file exists
        (the composition checks it, since this module reads no file). None, a failure or an
        answer that is not an absolute path is an absent input: ``Indeterminate``."""
        if not callable(self._trusted_root):
            return self._trusted_root
        resolved = _resolved('trusted-root resolver', self._trusted_root)
        if not _absolute_path(resolved):
            raise _not_concluded('the trusted root is absent or not an absolute path')
        return resolved

    def _run(self, arguments):
        """True on a proven exit 0; a short reason on a proven non-zero exit; else ``Indeterminate``.

        The checks of the verifier's own runs (``verifier.py`` ``_run``; X-1 and X-2). Before the
        run: the transport declares E5, or the run is not asked for. After it: a ``ToolCompletion``
        with ``isolated_untouched`` and E5, checked before the exit code, so an unproven run
        concludes nothing. No transport error concludes either. The run carries no secret, so
        ``secret_never_written`` is not needed, as in the verifier.
        """
        declared = getattr(self._runner, 'declared_proofs', frozenset())
        if type(declared) is not frozenset or not all(type(item) is Proof for item in declared):
            raise _not_concluded('cosign was not run: the transport declared its proofs in another form')
        if Proof.REGISTRY_CONTACT_CONFINED not in declared:
            raise _not_concluded('cosign was not run: the transport declares no proof that the process reaches '
                                 'no host other than the destination registry (E5)')
        call = ToolCall(Tool.COSIGN, arguments, self._timeout)
        completion = failure = None
        try:
            completion = self._runner.run(call)
        except KeyboardInterrupt:
            failure = KeyboardInterrupt()
        except BaseException as error:  # the transport is injected; its text is never reproduced
            failure = _not_concluded(f'the transport could not run cosign ({type(error).__name__})')
        if failure is not None:
            raise failure
        if type(completion) is not ToolCompletion or type(completion.exit_code) is not int \
                or type(completion.stdout) is not bytes or type(completion.stderr) is not bytes:
            raise _not_concluded('the transport answered cosign with something else')
        if completion.isolated_untouched is not True:
            raise _not_concluded('cosign ran without proof that the isolated configuration directory '
                                 'received nothing')
        if completion.registry_contact_confined is not True:
            raise _not_concluded('cosign ran without proof that it reached no host other than the '
                                 'destination registry (E5)')
        if completion.exit_code != 0:
            return f'cosign exit code {completion.exit_code}'   # concluded: not verified (FAILED)
        return True
