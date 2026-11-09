"""build_dev_verifier: the DEV verifier wired with DecScanJudge (DEC-23) and CosignTrustCheck (DEC-35).

The factory does no policy of its own; it only wires the two gates into a ToolsArtifactVerifier.
This confirms the wiring (the judge and trust are the DEC implementations, backed by the given
transport) and that bad inputs raise. The gates' own behaviour is in test_scan_policy and
test_trust_policy; the end-to-end verify is in test_verifier with its doubles.
"""
import unittest

from distroless_factory.adapters import dev_verifier
from distroless_factory.adapters.scan_policy import DecScanJudge
from distroless_factory.adapters.trust_policy import AcceptedSigner, CosignTrustCheck
from distroless_factory.adapters.verifier import ToolPins, ToolsArtifactVerifier, VerifierDestination
from distroless_factory.catalog.units import catalog_artifacts
from distroless_factory.lifecycle.model import Environment
from tests.unit.adapters import verifier_doubles as doubles

IDENTITY = ('https://github.com/alric-corp/alric-containers-image-base-v2'
            '/.github/workflows/sign-dev.yml@refs/heads/develop')


def _dev_destination():
    repositories = tuple((a, f'image-base-{a}') for a in catalog_artifacts())
    return VerifierDestination(Environment.DEV, 'registry.example.test', repositories)


class BuildDevVerifierTests(unittest.TestCase):
    def setUp(self):
        self.tools = doubles.ScriptedTools()
        self.index = doubles.Index()
        self.accepted = AcceptedSigner(IDENTITY)

    def _build(self):
        return dev_verifier.build_dev_verifier(
            destinations=(_dev_destination(),), index=self.index, tools=self.tools,
            pins=ToolPins(cosign='v3.1.3', trivy='0.74.0'),
            database_directory='/nonexistent/verifier-database', accepted_signer=self.accepted)

    def test_it_builds_a_verifier_wired_with_the_dec_gates(self):
        built = self._build()
        self.assertIsInstance(built, ToolsArtifactVerifier)
        self.assertIsInstance(built._judge, DecScanJudge)
        self.assertIsInstance(built._trust, CosignTrustCheck)
        # The trust check runs cosign through the same transport the verifier uses.
        self.assertIs(built._trust._runner, self.tools)

    def test_a_non_accepted_signer_type_is_rejected(self):
        with self.assertRaises(TypeError):
            dev_verifier.build_dev_verifier(
                destinations=(_dev_destination(),), index=self.index, tools=self.tools,
                pins=ToolPins(cosign='v3.1.3', trivy='0.74.0'),
                database_directory='/nonexistent/verifier-database', accepted_signer='not-a-signer')

    def test_a_relative_database_directory_is_rejected(self):
        with self.assertRaises(ValueError):
            dev_verifier.build_dev_verifier(
                destinations=(_dev_destination(),), index=self.index, tools=self.tools,
                pins=ToolPins(cosign='v3.1.3', trivy='0.74.0'),
                database_directory='relative/dir', accepted_signer=self.accepted)

    def test_the_local_layout_resolver_is_forwarded_to_the_verifier(self):
        # Option B: the per-platform resolver reaches the verifier so each scan reads its view.
        def resolver(environment, artifact, digest, platform):
            return f'/opt/factory-v2/layouts/.views/{artifact}/{platform}'
        built = dev_verifier.build_dev_verifier(
            destinations=(_dev_destination(),), index=self.index, tools=self.tools,
            pins=ToolPins(cosign='v3.1.3', trivy='0.74.0'),
            database_directory='/nonexistent/verifier-database', accepted_signer=self.accepted,
            local_layout=resolver)
        self.assertIs(built._local_layout, resolver)

    def test_without_option_b_the_verifier_has_no_local_layout(self):
        # Every alternative other than option B: no resolver, so the remote scan is unchanged.
        self.assertIsNone(self._build()._local_layout)


if __name__ == '__main__':
    unittest.main()
