"""Factory that wires the DEV ``ArtifactVerifier`` with the DEC-23 scan judge and DEC-35 trust.

This is the small assembly the composition root will call for DEV once the gates are integrated
(the final wiring into ``composition.py`` is a later, separate step by the other worker). It
builds a ``ToolsArtifactVerifier`` whose ``ScanJudge`` is ``DecScanJudge`` (DEC-23) and whose
``TrustCheck`` is ``CosignTrustCheck`` (DEC-35), over the injected tool transport, index reader,
pins and database directory. It adds no policy of its own: the two gates decide, the verifier
runs the tools, and the transport enforces E5/E1.

What the verification needs at run time, listed in the IMPLEMENTATION_REPORT roteiro: the pinned
cosign and Trivy installed (the transport's command prefixes), the Trivy vulnerability database
in ``database_directory`` fetched before the run, and the Sigstore trusted root available to
cosign. The E5/E1 confinement the transport declares is the owner's pending decision.
"""
from distroless_factory.adapters.scan_policy import DecScanJudge
from distroless_factory.adapters.trust_policy import AcceptedSigner, CosignTrustCheck
from distroless_factory.adapters.verifier import (
    IndexReader, RegistryCredentials, ToolPins, ToolsArtifactVerifier, VerifierDestination,
    VerifierTimeouts, VerifierTools,
)


def build_dev_verifier(*, destinations: tuple[VerifierDestination, ...], index: IndexReader,
                       tools: VerifierTools, pins: ToolPins, database_directory: str,
                       accepted_signer: AcceptedSigner, manifest_digests=None,
                       credentials: RegistryCredentials | None = None, local_layout=None,
                       trust_local_layout=None, trusted_root=None,
                       timeouts: VerifierTimeouts = VerifierTimeouts()) -> ToolsArtifactVerifier:
    """A ``ToolsArtifactVerifier`` for DEV with the DEC-23 judge and the DEC-35 trust check.

    ``destinations`` must serve DEV; the TrustCheck runs cosign through the same ``tools``
    transport (so it inherits the E5/E1 confinement the transport declares). ``manifest_digests``
    is the per-platform manifest-digest resolver the TrustCheck needs to verify the
    per-architecture SBOMs (DEC-35 point 4); without it the TrustCheck does not conclude PASSED.

    Option B uses two distinct local-layout resolvers, because Trivy and cosign key their local
    input differently: ``local_layout`` is the SCAN resolver, a single-platform view by
    ``(environment, artifact, digest, platform)`` for ``trivy --input``; ``trust_local_layout`` is
    the TRUST resolver, a per-subject view by ``(environment, artifact, subject_digest)`` for
    ``cosign verify --local-image`` (the subject is the index digest for the signature, index SBOM
    and provenance, and each manifest digest for its per-arch SBOM). ``trusted_root`` is the path
    of the Sigstore root fetched outside the confinement; cosign reads it with ``--trusted-root``.
    ``trust_local_layout`` and ``trusted_root`` are option B together (both or neither). ``None``
    everywhere keeps the remote scan and the remote cosign verify, so this factory serves both the
    pending E5/E1 alternatives. Raises the constructors' own ``TypeError``/``ValueError`` on a bad
    input; adds no default policy.
    """
    if not isinstance(accepted_signer, AcceptedSigner):
        raise TypeError('accepted_signer must be an AcceptedSigner')
    trust = CosignTrustCheck(tools, accepted_signer, manifest_digests=manifest_digests,
                             local_layout=trust_local_layout, trusted_root=trusted_root,
                             verify_timeout_seconds=timeouts.scan_seconds)
    judge = DecScanJudge()
    return ToolsArtifactVerifier(destinations, index=index, tools=tools, pins=pins,
                                 database_directory=database_directory, trust=trust, judge=judge,
                                 credentials=credentials, local_layout=local_layout, timeouts=timeouts)
