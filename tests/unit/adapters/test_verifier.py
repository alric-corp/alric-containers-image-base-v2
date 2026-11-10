"""ArtifactVerifier over pinned tools: the CL-14 §6 checks of increment 1 (KI-20 part 1).

Each test named after an id of CL-14 §6 (D-1 to D-6, V-1 to V-4, S-1, S-3, S-4) is the
counterproof of that id: it fails if the rule is violated. Q-1 and Q-2 are in
``test_verifier_usecases``, S-2 and the process side of S-1, S-3 and S-4 in
``tests/unit/drivers/test_verifier_tools``, the six evidences of the owner's decision on L-20
in ``tests/unit/drivers/test_verifier_l20``. Q-3 does not apply: with P-1 = A the verifier
never consults the quarantine. The classes F1, F2 and the names of the secret variables are
the correction of the REVIEW_RESULT BLOCKED on c938755; F3R and F4 the correction of the one
on 92cf97c; F3R2 the correction of the one on c69dd17 (no run without its proofs declared). Everything is offline, with scripted tools and synthetic markers in place of
secrets. The scripted completions carry every proof unless a test takes one away: they stand
for a transport that has a mechanism for each guarantee, which the process driver does not.
"""
import ast
import base64
import hashlib
import inspect
import json
import re
import unittest

from distroless_factory.adapters import verifier as module
from distroless_factory.adapters.verifier import (
    CHANGED_DURING_THE_CALL, NO_SECRETS, NOT_ACCEPTED, SESSION_CREDENTIALS, VERSION_SOURCE, Conclusion,
    DatabaseVersion, Ending, IndexObservation, PlatformScan, Reading, SecretEnvironment, Tool, ToolCall,
    Proof, ToolCompletion, ToolIsolationUnproven, ToolPins, ToolProofUndeclared, ToolTimedOut, ToolUnavailable,
    ToolsArtifactVerifier, VerifierDestination, VerifierTimeouts, secret_pairs,
)
from distroless_factory.lifecycle.model import Environment, Gate, GateResult, GateStatus
from distroless_factory.lifecycle.ports import (
    AccessDenied, ArtifactVerifier, Indeterminate, RecordConflict, RecordIntegrityError,
)
from tests.contracts.test_fixture_integrity import FORBIDDEN
from tests.unit.adapters.verifier_doubles import (
    DATABASE_DIRECTORY, DERIVED, FIXTURES, MARKERS, PINS, PLATFORMS, PRODUCER, SECRET_NAMES, Credentials, Index,
    Judge, ScriptedTools, Trust, candidate, completion, contains_derivative, contains_marker, cosign_version,
    derivatives, destination, digest, fixture, reference_of, trivy_report, trivy_version, verifier,
)

DEV, HOM = Environment.DEV, Environment.HOM
INJECTED = frozenset({'_tools', '_index', '_trust', '_judge', '_credentials'})
DATABASE = {'Version': 2, 'NextUpdate': '2026-11-04T00:00:00Z', 'UpdatedAt': '2026-11-03T00:00:00Z',
            'DownloadedAt': '2026-11-03T06:00:00Z'}


class VerifierCase(unittest.TestCase):
    def setUp(self):
        self.image = candidate()
        self.reference = reference_of(self.image)

    def build(self, **options):
        built = verifier(**options)
        self.verifier, self.tools, self.index, self.trust, self.judge, self.credentials = built
        return self.verifier

    def verify(self, environment=DEV, image=None):
        return self.verifier.verify(environment, PRODUCER, image or self.image)

    def record(self):
        self.assertEqual(len(self.verifier.records()), 1)
        return self.verifier.records()[0]

    def assertNeverPassed(self, error=Indeterminate, environment=DEV):
        with self.assertRaises(error) as caught:
            self.verify(environment)
        self.assertEqual(self.record().results, ())
        return caught.exception


class ContractTests(VerifierCase):
    def test_it_is_an_artifact_verifier_and_needs_no_policy_provider(self):
        self.build()
        self.assertIsInstance(self.verifier, ArtifactVerifier)
        self.assertNotIn('policies', inspect.signature(ToolsArtifactVerifier).parameters)
        imported = {alias.name for node in ast.walk(ast.parse(inspect.getsource(module)))
                    if isinstance(node, ast.ImportFrom) for alias in node.names}
        self.assertNotIn('PolicyProvider', imported)
        self.assertFalse(hasattr(module, 'PolicyProvider'))

    def test_the_module_logs_nothing(self):
        source = inspect.getsource(module)
        self.assertNotIn('import logging', source)
        self.assertNotIn('print(', source)

    def test_construction_refuses_what_it_cannot_use(self):
        tools, index = ScriptedTools(), Index()
        good = dict(index=index, tools=tools, pins=PINS, database_directory=DATABASE_DIRECTORY)
        with self.assertRaises(TypeError):
            ToolsArtifactVerifier((), **good)
        with self.assertRaises(ValueError):
            ToolsArtifactVerifier((destination(), destination()), **good)
        with self.assertRaises(ValueError):
            ToolsArtifactVerifier((destination(),), **{**good, 'database_directory': 'relative/dir'})
        with self.assertRaises(TypeError):
            ToolsArtifactVerifier((destination(),), **{**good, 'tools': object()})
        with self.assertRaises(TypeError):
            ToolsArtifactVerifier((destination(),), **good, judge=object())
        for bad in ('3.1.3 ', 'latest', '', 'v3'):
            with self.subTest(pin=bad), self.assertRaises(ValueError):
                ToolPins(cosign=bad, trivy='0.74.0')
        for host in ('user:pass@registry.example.test', 'https://registry.example.test', 'registry'):
            with self.subTest(host=host), self.assertRaises(ValueError):
                VerifierDestination(DEV, host, (('go1-26', 'image-base-go1-26'),))
        with self.assertRaises(ValueError):
            VerifierDestination(DEV, 'registry.example.test', (('go1-26', 'Image:Base'),))
        with self.assertRaises(ValueError):
            VerifierTimeouts(scan_seconds=0)


class PassedPathTests(VerifierCase):
    def test_both_gates_pass_with_both_checks_and_every_platform_scanned(self):
        self.build()
        results = self.verify()
        self.assertEqual(results, (GateResult(Gate.TRUST, 'go1-26', self.image.digest, GateStatus.PASSED),
                                   GateResult(Gate.SCAN, 'go1-26', self.image.digest, GateStatus.PASSED)))
        self.assertEqual([call.arguments[call.arguments.index('--platform') + 1] for call in self.tools.scans()],
                         list(PLATFORMS))
        (_, _, scans), = self.judge.calls
        self.assertEqual(tuple(scan.platform for scan in scans), PLATFORMS)
        self.assertEqual(scans[0].findings[0].vulnerability_id, 'CVE-2099-0001')
        self.assertEqual(scans[0].os_family, 'wolfi')
        self.assertEqual(self.record().ending, Ending.CONCLUDED)

    def test_cosign_only_prints_its_version(self):
        self.build()
        self.verify()
        cosign = [call.arguments for call in self.tools.calls if call.tool is Tool.COSIGN]
        self.assertEqual(cosign, [('version', '--json')])

    def test_the_scan_never_updates_or_downloads_and_keeps_its_cache_in_memory(self):
        self.build()
        self.verify()
        for call in self.tools.scans():
            with self.subTest(arguments=call.arguments):
                for flag in ('--skip-db-update', '--skip-java-db-update', '--skip-check-update',
                             '--skip-vex-repo-update', '--skip-version-check', '--disable-telemetry',
                             '--offline-scan'):
                    self.assertIn(flag, call.arguments)
                self.assertEqual(call.arguments[call.arguments.index('--cache-backend') + 1], 'memory')
                self.assertEqual(call.arguments[call.arguments.index('--image-src') + 1], 'remote')
                # DEC-23: the secret scanner runs beside the vulnerability scanner.
                self.assertEqual(call.arguments[call.arguments.index('--scanners') + 1], 'vuln,secret')
                self.assertNotIn('--ignore-unfixed', call.arguments)
                self.assertNotIn('--exit-code', call.arguments)

    def test_option_b_reads_a_per_platform_view_with_input_and_no_remote_source(self):
        # The resolver is called once per platform and returns a colon-free view path; the scan
        # uses --input <view> (not --image-src remote), and the report binds to that path.
        seen = []
        def resolver(environment, artifact, digest, platform):
            seen.append(platform)
            return f'/opt/factory-v2/layouts/.views/{artifact}/{platform.replace("/", "_")}'
        self.build(local_layout=resolver)
        self.verify()
        self.assertEqual(seen, list(PLATFORMS))   # once per platform
        for call in self.tools.scans():
            self.assertIn('--input', call.arguments)
            self.assertNotIn('--image-src', call.arguments)
            self.assertTrue(call.arguments[-1].startswith('/opt/factory-v2/layouts/.views/'))
            self.assertNotIn(':', call.arguments[-1])

    def test_option_b_rejects_a_resolver_result_with_a_colon(self):
        # Trivy cuts an --input path at the first ':'; a path with one is fail-closed Indeterminate.
        def resolver(environment, artifact, digest, platform):
            return f'/opt/factory-v2/layouts/{artifact}/{digest}'   # digest carries 'sha256:'
        self.build(local_layout=resolver)
        self.assertNeverPassed()

    def test_one_tool_call_per_platform_and_three_version_reads(self):
        self.build(index=Index(platforms=('linux/amd64', 'linux/arm64', 'linux/arm/v7')))
        tools = self.tools
        tools.answers[('trivy', 'image', 'linux/arm/v7')] = lambda call: completion(
            trivy_report(call.arguments[-1], 'linux/arm', variant='v7'))
        self.verify()
        self.assertEqual(len(self.tools.scans()), 3)
        versions = [call for call in self.tools.calls if call.arguments[0] == 'version']
        self.assertEqual([call.tool for call in versions], [Tool.COSIGN, Tool.TRIVY, Tool.TRIVY])


class D1ExactDigestTests(VerifierCase):
    def test_d1_every_reference_is_the_repository_at_the_candidate_digest(self):
        self.build()
        self.verify()
        self.assertEqual(self.reference, f'registry.example.test/image-base-go1-26@{self.image.digest}')
        for call in self.tools.scans():
            self.assertEqual(call.arguments[-1], self.reference)
        (_, _, image, reference), = self.trust.calls
        self.assertEqual(reference, self.reference)
        self.assertEqual(self.index.calls, [(DEV, 'go1-26', self.image.digest)])

    def test_d1_no_argument_carries_the_build_tag_or_a_tag_reference(self):
        self.build()
        self.verify()
        tag = str(self.image.build_tag)
        for call in self.tools.calls:
            for argument in call.arguments:
                with self.subTest(argument=argument):
                    self.assertNotIn(tag, argument)
                    self.assertIsNone(re.fullmatch(r'[^@]+/[^@/]+:[^/@]+', argument))

    def test_d1_an_environment_without_destination_is_refused_before_any_tool(self):
        self.build()
        with self.assertRaises(ValueError):
            self.verify(HOM)
        self.assertEqual(self.tools.calls, [])
        self.assertEqual(self.record().ending, Ending.INVALID)


class D2DivergentDigestTests(VerifierCase):
    def test_d2_another_digest_fails_both_gates_and_verifies_nothing(self):
        self.build(index=Index(answer_digest=digest(999)))
        results = self.verify()
        self.assertEqual([result.status for result in results], [GateStatus.FAILED, GateStatus.FAILED])
        self.assertEqual({result.digest for result in results}, {self.image.digest})
        self.assertTrue(all('digest mismatch' in result.detail for result in results))
        self.assertEqual(self.tools.scans(), [])
        self.assertEqual(self.trust.calls, [])

    def test_d2_an_answer_for_another_environment_or_artifact_concludes_nothing(self):
        for answer in (IndexObservation(HOM, 'go1-26', candidate().digest, PLATFORMS),
                       IndexObservation(DEV, 'go1-26-dev', candidate().digest, PLATFORMS), 'not an observation'):
            with self.subTest(answer=answer):
                self.build(index=Index(answer=answer))
                self.assertNeverPassed()


class D3CoverageTests(VerifierCase):
    def test_d3_exactly_one_result_per_gate_for_the_image(self):
        self.build()
        results = self.verify()
        self.assertEqual([result.gate for result in results], list(Gate))
        self.assertEqual({(result.artifact, result.digest) for result in results},
                         {(self.image.artifact, self.image.digest)})

    def test_d3_a_gate_that_concludes_while_the_other_does_not_gives_no_partial_result(self):
        tools = ScriptedTools({('trivy', 'image', 'linux/arm64'): ToolTimedOut('trivy')})
        self.build(tools=tools)
        self.assertNeverPassed()
        self.assertEqual(len(self.trust.calls), 1)

    def test_d3_a_failed_trust_and_a_passed_scan_are_both_returned(self):
        self.build(trust=Trust(Conclusion(False, 'signature not accepted')))
        results = self.verify()
        self.assertEqual([result.status for result in results], [GateStatus.FAILED, GateStatus.PASSED])
        self.assertEqual(results[0].detail, NOT_ACCEPTED[Gate.TRUST])

    def test_d3_a_failed_scan_is_returned_with_its_reason(self):
        self.build(judge=Judge(Conclusion(False, 'CVE-2099-0001 in synthetic-lib')))
        results = self.verify()
        self.assertEqual([result.status for result in results], [GateStatus.PASSED, GateStatus.FAILED])
        self.assertEqual(results[1].detail, NOT_ACCEPTED[Gate.SCAN])

    def test_d3_a_check_without_reason_or_with_another_answer_concludes_nothing(self):
        for answer in (Conclusion(False, '  '), Conclusion('yes'), Conclusion(1), None,
                       type('Subclass', (Conclusion,), {})(True)):
            with self.subTest(answer=answer):
                self.build(judge=Judge(answer))
                self.assertNeverPassed()


class D4AbsenceTests(VerifierCase):
    def test_d4_confirmed_absence_fails_both_gates_and_says_nothing_was_verified(self):
        self.build(index=Index(absent=True))
        results = self.verify()
        self.assertEqual([result.status for result in results], [GateStatus.FAILED, GateStatus.FAILED])
        for result in results:
            with self.subTest(gate=result.gate):
                self.assertIn('absent', result.detail)
                self.assertIn('no signature check and no scan were run', result.detail)
                self.assertIsNone(re.search(r'scan (?:ran|was run|passed|completed)|scanned', result.detail))
        self.assertEqual(self.tools.scans(), [])
        self.assertEqual(self.trust.calls, [])
        self.assertEqual(self.judge.calls, [])

    def test_d4_absence_fails_even_without_tools_and_never_passes(self):
        tools = ScriptedTools({('cosign', 'version'): ToolUnavailable('cosign'),
                               ('trivy', 'version'): ToolUnavailable('trivy')})
        self.build(tools=tools, index=Index(absent=True), unchecked=True)
        results = self.verify()
        self.assertEqual({result.status for result in results}, {GateStatus.FAILED})

    def test_d4_access_and_unknown_availability_are_not_absence(self):
        for error in (AccessDenied('denied'), Indeterminate('throttled')):
            with self.subTest(error=type(error).__name__):
                self.build(index=Index(error=error))
                self.assertNeverPassed(type(error))


class D5ErrorMappingTests(VerifierCase):
    def test_d5_access_denied_and_unknown_outcomes_of_the_index_read_propagate(self):
        # Each error keeps its class (CL-14 §2.3) with this module's text (F2 correction).
        for error, ending in ((AccessDenied('k20-reader-403'), Ending.ACCESS_DENIED),
                              (Indeterminate('k20-reader-5xx'), Ending.INDETERMINATE),
                              (Indeterminate('k20-reader-lost-response'), Ending.INDETERMINATE),
                              (RecordConflict('k20-reader-conflict'), Ending.RECORD_CONFLICT),
                              (RecordIntegrityError('k20-reader-bad-bytes'), Ending.RECORD_INTEGRITY),
                              (RuntimeError('k20-reader-bug'), Ending.INDETERMINATE)):
            with self.subTest(error=error):
                self.build(index=Index(error=error))
                caught = self.assertNeverPassed(Indeterminate if type(error) is RuntimeError else type(error))
                self.assertEqual(self.record().ending, ending)
                self.assertNotIn(str(error), str(caught))
                self.assertTrue(str(caught).startswith('ArtifactVerifier: the index read '))
                self.assertIsNone(caught.__context__)

    def test_d5_a_documented_denial_code_from_the_scan_is_access_denied(self):
        for stderr in (b'GET https://registry.example.test/v2/: UNAUTHORIZED: authentication required',
                       b'DENIED: requested access to the resource is denied',
                       b'operation error ECR: GetAuthorizationToken, AccessDeniedException: not authorized'):
            with self.subTest(stderr=stderr):
                tools = ScriptedTools({('trivy', 'image', 'linux/amd64'): completion(b'', 1, stderr)})
                self.build(tools=tools)
                self.assertNeverPassed(AccessDenied)

    def test_d5_throttling_server_errors_and_unknown_failures_are_indeterminate(self):
        for stderr in (b'TOOMANYREQUESTS: rate exceeded', b'503 Service Unavailable', b'unexpected EOF', b''):
            with self.subTest(stderr=stderr):
                tools = ScriptedTools({('trivy', 'image', 'linux/amd64'): completion(b'', 1, stderr)})
                self.build(tools=tools)
                self.assertNeverPassed(Indeterminate)

    def test_d5_an_unreadable_or_unbound_report_is_indeterminate(self):
        wrong = 'registry.example.test/image-base-go1-26@' + digest(2)
        cases = {
            'not json': b'{"SchemaVersion": 2',
            'not an object': b'[]',
            'other schema': trivy_report(self.reference, 'linux/amd64', schema=3),
            'other artifact': trivy_report(self.reference, 'linux/amd64', artifact_name=wrong),
            'tag artifact': trivy_report(self.reference, 'linux/amd64',
                                         artifact_name='registry.example.test/image-base-go1-26:latest'),
            'other platform': trivy_report(self.reference, 'linux/arm64'),
            'bad vulnerability': trivy_report(self.reference, 'linux/amd64', vulnerabilities=[{'PkgName': 'x'}]),
            'bad field': trivy_report(self.reference, 'linux/amd64',
                                      vulnerabilities=[{'VulnerabilityID': 'CVE-2099-0002', 'Severity': 3}]),
        }
        for name, stdout in cases.items():
            with self.subTest(case=name):
                tools = ScriptedTools({('trivy', 'image', 'linux/amd64'): completion(stdout)})
                self.build(tools=tools)
                self.assertNeverPassed()

    def test_d5_variant_must_agree_when_both_sides_carry_one(self):
        index = Index(platforms=('linux/arm/v7',))
        for variant, passes in ((None, True), ('v7', True), ('v6', False)):
            with self.subTest(variant=variant):
                tools = ScriptedTools({('trivy', 'image', 'linux/arm/v7'): lambda call, v=variant: completion(
                    trivy_report(call.arguments[-1], 'linux/arm', variant=v))})
                self.build(tools=tools, index=index)
                if passes:
                    self.assertEqual({result.status for result in self.verify()}, {GateStatus.PASSED})
                else:
                    self.assertNeverPassed()

    def test_d5_an_index_without_platforms_concludes_nothing(self):
        self.build(index=Index(platforms=()))
        self.assertNeverPassed()
        self.assertEqual(self.tools.scans(), [])

    def test_d5_errors_of_the_injected_checks_propagate(self):
        # Their class propagates, never their text; another error is Indeterminate (F2 correction).
        for error in (AccessDenied('x'), Indeterminate('y'), RuntimeError('z')):
            with self.subTest(error=error):
                kind = Indeterminate if type(error) is RuntimeError else type(error)
                self.build(trust=Trust(error=error))
                self.assertNeverPassed(kind)
                self.build(judge=Judge(error=error))
                self.assertNeverPassed(kind)


class D6ToolEndTests(VerifierCase):
    def test_d6_a_tool_that_does_not_end_is_indeterminate(self):
        for key in (('trivy', 'image', 'linux/amd64'), ('cosign', 'version'), ('trivy', 'version')):
            with self.subTest(key=key):
                self.build(tools=ScriptedTools({key: ToolTimedOut(key[0])}))
                self.assertNeverPassed()

    def test_d6_unknown_exit_codes_and_missing_tools_are_indeterminate(self):
        for answer in (completion(b'{}', 2), completion(b'', -9), ToolUnavailable('trivy')):
            with self.subTest(answer=answer):
                self.build(tools=ScriptedTools({('trivy', 'image', 'linux/arm64'): answer}))
                self.assertNeverPassed()

    def test_d6_a_tool_that_writes_into_the_isolated_directory_concludes_nothing(self):
        # The transport reports a write as a run without proof of an untouched directory (F3).
        for key in (('trivy', 'image', 'linux/amd64'), ('cosign', 'version'), ('trivy', 'version')):
            with self.subTest(key=key):
                output = {'cosign': cosign_version(), 'trivy': trivy_version()}[key[0]] if key[1] == 'version' \
                    else trivy_report(self.reference, 'linux/amd64')
                self.build(tools=ScriptedTools({key: completion(output, isolated_untouched=False)}))
                self.assertNeverPassed()

    def test_d6_a_transport_that_could_not_seal_the_directory_concludes_nothing(self):
        self.build(tools=ScriptedTools({('trivy', 'image', 'linux/amd64'): ToolIsolationUnproven('trivy')}))
        caught = self.assertNeverPassed()
        self.assertIn('isolation could not be proven', str(caught))

    def test_d6_a_transport_answer_of_another_type_concludes_nothing(self):
        subclass = type('Subclass', (ToolCompletion,), {})
        for answer in (subclass(0, trivy_report(self.reference, 'linux/amd64'), b'', True), object()):
            with self.subTest(answer=type(answer).__name__):
                self.build(tools=ScriptedTools({('trivy', 'image', 'linux/amd64'): answer}))
                self.assertNeverPassed()


class IncrementBoundaryTests(VerifierCase):
    def test_without_the_checks_of_increments_2_and_3_nothing_passes(self):
        # Part 1: TRUST concludes only through an injected check (DEC-35), SCAN only through an
        # injected judge (DEC-23, KI-12); without either, the call is never PASSED.
        for trust, judge in ((None, Judge()), (Trust(), None), (None, None)):
            with self.subTest(trust=trust, judge=judge):
                self.build(unchecked=True, trust=trust, judge=judge)
                self.assertNeverPassed()
                if trust is None:
                    self.assertEqual(self.tools.scans(), [])


class V1RecordTests(VerifierCase):
    def test_v1_the_record_holds_what_the_tools_printed_for_this_image_environment_and_call(self):
        self.build()
        self.verify()
        self.verify(image=candidate('go1-26-dev', 2))
        first, second = self.verifier.records()
        self.assertEqual((first.call, first.environment, first.artifact, first.digest),
                         (1, DEV, 'go1-26', self.image.digest))
        self.assertEqual((second.call, second.artifact, second.digest), (2, 'go1-26-dev', digest(2)))
        self.assertEqual(first.cosign.executed, Reading('v3.1.3'))
        self.assertEqual(first.trivy.executed, Reading('0.74.0'))
        self.assertEqual(first.vulnerability_db, DatabaseVersion(
            Reading('2'), Reading('2026-11-03T00:00:00Z'), Reading('2026-11-03T06:00:00Z')))
        self.assertEqual(first.trivy_after_scan, first.trivy)
        self.assertEqual(first.vulnerability_db_after_scan, first.vulnerability_db)
        self.assertEqual({first.cosign.source, first.trivy.source}, {VERSION_SOURCE})
        self.assertEqual(first.platforms, PLATFORMS)

    def test_v1_the_versions_come_from_the_tool_never_from_the_pin(self):
        # The tool prints a version different from the pin: the record must show the tool's.
        tools = ScriptedTools({('trivy', 'version'): completion(trivy_version('0.73.0'))})
        self.build(tools=tools)
        self.assertNeverPassed()
        record = self.record()
        self.assertEqual(record.trivy.executed, Reading('0.73.0'))
        self.assertEqual(record.trivy.pinned, '0.74.0')

    def test_v1_the_database_times_are_the_tools_not_a_default(self):
        database = {**DATABASE, 'UpdatedAt': '2026-10-30T12:00:00Z', 'DownloadedAt': '2026-10-31T01:02:03.5Z'}
        self.build(tools=ScriptedTools({('trivy', 'version'): completion(trivy_version(database=database))}))
        self.verify()
        self.assertEqual(self.record().vulnerability_db.updated_at, Reading('2026-10-30T12:00:00Z'))
        self.assertEqual(self.record().vulnerability_db.downloaded_at, Reading('2026-10-31T01:02:03.5Z'))

    def test_v1_the_reproduced_outputs_are_read_as_the_tools_print_them(self):
        self.build(tools=ScriptedTools({('cosign', 'version'): completion(fixture('cosign-version.json')),
                                        ('trivy', 'version'): completion(fixture('trivy-version-with-database.json'))}))
        self.verify()
        self.assertEqual(self.record().cosign.executed, Reading('v3.1.3'))
        self.assertTrue(self.record().vulnerability_db.identified)


class V2PinTests(VerifierCase):
    def test_v2_a_version_other_than_the_pin_is_indeterminate(self):
        cases = {('cosign', 'version'): (cosign_version('v3.1.2'), cosign_version('3.1.3'),
                                         cosign_version('v3.1.3-rc.1')),
                 ('trivy', 'version'): (trivy_version('0.74.1'), trivy_version('v0.74.0'),
                                        trivy_version('0.74.0+dirty'))}
        for key, outputs in cases.items():
            for output in outputs:
                with self.subTest(key=key, output=output[:60]):
                    self.build(tools=ScriptedTools({key: completion(output)}))
                    self.assertNeverPassed()
                    record = self.record()
                    version = record.cosign if key[0] == 'cosign' else record.trivy
                    self.assertTrue(version.executed.determined)
                    self.assertFalse(version.at_pin)

    def test_v2_an_unrecognized_or_missing_version_is_not_determined(self):
        for output in (b'', b'not json', json.dumps({'gitVersion': 'latest'}).encode(),
                       json.dumps({'gitVersion': ['v3.1.3']}).encode(), json.dumps({}).encode()):
            with self.subTest(output=output):
                self.build(tools=ScriptedTools({('cosign', 'version'): completion(output)}))
                self.assertNeverPassed()
                self.assertEqual(self.record().cosign.executed.state, 'NOT_DETERMINED')

    def test_v2_a_tool_replaced_during_the_call_is_detected_by_the_second_read(self):
        tools = ScriptedTools({('trivy', 'version'): [completion(trivy_version()),
                                                      completion(trivy_version('0.74.1'))]})
        self.build(tools=tools)
        self.assertNeverPassed()
        # Printed after Trivy held the call's secret, and different: not kept (F2 correction).
        self.assertEqual(self.record().trivy_after_scan.executed, Reading(reason=CHANGED_DURING_THE_CALL))
        self.assertEqual(self.record().trivy.executed, Reading('0.74.0'))


class V3DatabaseTests(VerifierCase):
    def test_v3_without_an_identifiable_database_the_scan_never_passes(self):
        cases = {
            'reproduced without database': fixture('trivy-version-without-database.json'),
            'reproduced with version only': fixture('trivy-version-database-version-only.json'),
            'zero UpdatedAt': trivy_version(database={**DATABASE, 'UpdatedAt': '0001-01-01T00:00:00Z'}),
            'missing UpdatedAt': trivy_version(database={'Version': 2}),
            'boolean version': trivy_version(database={**DATABASE, 'Version': True}),
            'zero version': trivy_version(database={**DATABASE, 'Version': 0}),
            'text time': trivy_version(database={**DATABASE, 'UpdatedAt': 'yesterday'}),
            'not an object': trivy_version(database=[2]),
        }
        for name, output in cases.items():
            with self.subTest(case=name):
                self.build(tools=ScriptedTools({('trivy', 'version'): completion(output)}))
                self.assertNeverPassed()
                self.assertEqual(self.tools.scans(), [])
                self.assertFalse(self.record().vulnerability_db.identified)

    def test_v3_a_missing_download_time_is_recorded_as_not_determined_and_does_not_block(self):
        database = {key: value for key, value in DATABASE.items() if key != 'DownloadedAt'}
        self.build(tools=ScriptedTools({('trivy', 'version'): completion(trivy_version(database=database))}))
        self.verify()
        self.assertEqual(self.record().vulnerability_db.downloaded_at.state, 'NOT_DETERMINED')

    def test_v3_a_database_replaced_between_the_reads_concludes_nothing(self):
        later = {**DATABASE, 'UpdatedAt': '2026-11-03T06:00:00Z'}
        tools = ScriptedTools({('trivy', 'version'): [completion(trivy_version()),
                                                      completion(trivy_version(database=later))]})
        self.build(tools=tools)
        self.assertNeverPassed()
        self.assertEqual(self.record().vulnerability_db_after_scan.updated_at,
                         Reading(reason=CHANGED_DURING_THE_CALL))
        self.assertEqual(self.record().vulnerability_db.updated_at, Reading('2026-11-03T00:00:00Z'))


class V4RecordOnEveryEndingTests(VerifierCase):
    def test_v4_the_record_is_present_in_failed(self):
        # Since the D-P3 (#64), absence and a different digest end the call before any version is
        # read: the record keeps the tools not determined, with the pins (CL-14 §4.4 item 4).
        for options, read in (({'index': Index(absent=True)}, False), ({'index': Index(answer_digest=digest(7))}, False),
                              ({'trust': Trust(Conclusion(False, 'no'))}, True)):
            with self.subTest(options=options):
                self.build(**options)
                results = self.verify()
                self.assertIn(GateStatus.FAILED, {result.status for result in results})
                record = self.record()
                self.assertEqual(record.results, results)
                self.assertEqual(record.cosign.executed.determined, read)
                self.assertEqual(record.cosign.pinned, 'v3.1.3')
                self.assertEqual(record.vulnerability_db.identified, read)
                if read:
                    self.assertEqual(record.cosign.executed, Reading('v3.1.3'))

    def test_v4_indeterminate_keeps_what_was_read_and_marks_the_rest(self):
        tools = ScriptedTools({('trivy', 'version'): ToolTimedOut('trivy')})
        self.build(tools=tools)
        self.assertNeverPassed()
        record = self.record()
        self.assertEqual(record.ending, Ending.INDETERMINATE)
        self.assertEqual(record.cosign.executed, Reading('v3.1.3'))
        self.assertEqual(record.trivy.executed.state, 'NOT_DETERMINED')
        self.assertIn('did not end', record.trivy.executed.reason)
        self.assertEqual(record.vulnerability_db.updated_at.state, 'NOT_DETERMINED')
        self.assertEqual(record.trivy_after_scan.executed.reason, 'not reached in this call')
        for reading in (record.trivy.executed, record.vulnerability_db.version, record.vulnerability_db.updated_at):
            self.assertIsNone(reading.value)
            self.assertTrue(reading.reason)

    def test_v4_every_ending_leaves_one_record(self):
        for error in (AccessDenied('a'), RecordIntegrityError('b'), RecordConflict('c'), Indeterminate('d')):
            with self.subTest(error=error):
                self.build(index=Index(error=error))
                self.assertNeverPassed(type(error))

    def test_v4_a_reading_is_never_empty_and_never_guessed(self):
        with self.assertRaises(ValueError):
            Reading('')
        with self.assertRaises(ValueError):
            Reading()
        with self.assertRaises(ValueError):
            Reading('0.74.0', 'and a reason')


class SecretTests(VerifierCase):
    def hostile_tools(self):
        """Tools that print the markers everywhere they can."""
        marker = MARKERS[1]
        return ScriptedTools({
            ('cosign', 'version'): completion(json.dumps({'gitVersion': marker}).encode(), 0, marker.encode()),
            ('trivy', 'version'): completion(trivy_version(database={**DATABASE, 'UpdatedAt': marker}),
                                             0, marker.encode()),
        })

    def test_s1_no_argument_of_any_tool_carries_a_secret(self):
        self.build()
        self.verify()
        self.assertEqual(len(self.credentials.calls), 1)
        for call in self.tools.calls:
            for argument in call.arguments:
                self.assertFalse(contains_marker(argument), argument)
        for call in self.tools.calls:
            if call.arguments[0] == 'image':
                self.assertEqual(call.secrets.names(), SECRET_NAMES)
            else:
                self.assertIs(call.secrets, NO_SECRETS)

    def test_s1_credentials_are_asked_only_when_the_scans_run(self):
        for options in ({'index': Index(absent=True)}, {'index': Index(answer_digest=digest(5))},
                        {'tools': ScriptedTools({('cosign', 'version'): completion(cosign_version('v1.0.0'))})}):
            with self.subTest(options=options):
                self.build(**options)
                try:
                    self.verify()
                except Indeterminate:
                    pass
                self.assertEqual(self.credentials.calls, [])

    def test_s3_no_detail_record_or_message_carries_a_secret_even_when_tools_print_it(self):
        marker = MARKERS[2]
        scenarios = {
            'hostile versions': dict(tools=self.hostile_tools()),
            'hostile report': dict(tools=ScriptedTools({('trivy', 'image', 'linux/amd64'): completion(
                trivy_report(self.reference, 'linux/amd64', vulnerabilities=[
                    {'VulnerabilityID': marker, 'PkgName': marker}]))}), judge=Judge(Conclusion(False, marker))),
            'hostile denial': dict(tools=ScriptedTools({('trivy', 'image', 'linux/amd64'): completion(
                marker.encode(), 1, f'DENIED: {marker}'.encode())})),
            'hostile failure': dict(tools=ScriptedTools({('trivy', 'image', 'linux/amd64'): completion(
                marker.encode(), 3, marker.encode())})),
            'hostile artifact name': dict(tools=ScriptedTools({('trivy', 'image', 'linux/amd64'): completion(
                trivy_report(self.reference, 'linux/amd64', artifact_name=marker))})),
            'hostile trust detail': dict(trust=Trust(Conclusion(False, f'bad {marker}'))),
            'hostile passed detail': dict(judge=Judge(Conclusion(True, marker))),
        }
        for name, options in scenarios.items():
            with self.subTest(scenario=name):
                self.build(**options)
                try:
                    outcome = self.verify()
                except (Indeterminate, AccessDenied) as error:
                    outcome = error
                    self.assertIsNone(error.__context__)
                    self.assertIsNone(error.__cause__)
                self.assertFalse(contains_derivative(outcome), f'{name}: {outcome!r}')
                self.assertFalse(contains_derivative(self.verifier.records()), name)

    def test_s3_a_failed_detail_carrying_a_secret_is_withheld(self):
        # Withheld whatever the check wrote: the detail is this module's text (F2 correction).
        self.build(judge=Judge(Conclusion(False, f'blocked by {MARKERS[1]}')))
        results = self.verify()
        self.assertEqual(results[1].detail, NOT_ACCEPTED[Gate.SCAN])

    def test_s3_credential_errors_are_replaced_without_their_text(self):
        for error, kind in ((AccessDenied(f'denied for {MARKERS[1]}'), AccessDenied),
                            (Indeterminate(f'expired {MARKERS[2]}'), Indeterminate),
                            (KeyError(base64.b64encode(MARKERS[2].encode()).decode()), Indeterminate)):
            with self.subTest(error=error):
                self.build(credentials=Credentials(error=error))
                caught = self.assertNeverPassed(kind)
                self.assertFalse(contains_derivative(caught))
                self.assertIsNone(caught.__context__)
                self.assertEqual(self.tools.scans(), [])

    def test_s3_the_secret_types_never_show_their_values(self):
        secrets = SecretEnvironment(tuple(zip(SECRET_NAMES, MARKERS)))
        call = ToolCall(Tool.TRIVY, ('image',), 10, secrets)
        done = ToolCompletion(0, MARKERS[0].encode(), MARKERS[1].encode())
        for shown in (repr(secrets), str(secrets), repr(call), str(call), repr(done)):
            with self.subTest(shown=shown):
                self.assertFalse(contains_marker(shown))
        with self.assertRaises(TypeError):
            __import__('copy').deepcopy(secrets)
        with self.assertRaises(TypeError):
            __import__('pickle').dumps(secrets)

    def test_s3_secret_names_are_checked(self):
        # Owner's decision on L-20: any name but the AWS session credentials, or an incomplete
        # set, is refused, and the message names neither the variable nor the value.
        refused = ('TRIVY_USERNAME', 'TRIVY_PASSWORD', 'TRIVY_REGISTRY_TOKEN', 'AWS_PROFILE', 'AWS_REGION',
                   'GITHUB_TOKEN', 'PATH', 'HOME', 'DOCKER_CONFIG', 'AWS_EC2_METADATA_DISABLED', 'lower')
        cases = [((name, 'x'),) for name in refused]
        cases += [tuple(zip(SECRET_NAMES[:2], MARKERS)), tuple(zip(SECRET_NAMES[1:], MARKERS)),
                  (*zip(SECRET_NAMES, MARKERS), ('TRIVY_PASSWORD', 'x')),
                  (*zip(SECRET_NAMES, MARKERS), (SECRET_NAMES[0], 'again'))]
        cases += [tuple((name, value) for name, value in zip(SECRET_NAMES, ('', 'b', 'c'))),
                  tuple((name, value) for name, value in zip(SECRET_NAMES, ('a\x00', 'b', 'c')))]
        for items in cases:
            with self.subTest(names=[name for name, _ in items]):
                with self.assertRaises(ValueError) as caught:
                    SecretEnvironment(items)
                for name, value in items:
                    self.assertNotIn(name, str(caught.exception))
                    if len(value) > 1:
                        self.assertNotIn(value, str(caught.exception))

    def test_s4_no_secret_survives_the_call_in_the_verifier_even_on_failure(self):
        scenarios = (dict(), dict(tools=self.hostile_tools()),
                     dict(tools=ScriptedTools({('trivy', 'image', 'linux/arm64'): ToolTimedOut('trivy')})),
                     dict(judge=Judge(error=Indeterminate('judge failed'))),
                     dict(judge=Judge(error=RuntimeError('a bug in the judge'))))
        for options in scenarios:
            with self.subTest(options=options):
                self.build(**options)
                try:
                    self.verify()
                except Indeterminate:
                    pass
                own = {name: getattr(self.verifier, name) for name in type(self.verifier).__slots__
                       if name not in INJECTED}
                self.assertFalse(contains_derivative(own))
                self.assertIs(self.verifier._tools, self.tools)
                self.assertIs(self.verifier._credentials, self.credentials)


class SecretNameTests(VerifierCase):
    """Owner's decision on L-20: only the temporary AWS session credentials, all three or none."""

    def test_the_secret_variables_are_exactly_the_aws_session_credentials(self):
        self.assertEqual(SESSION_CREDENTIALS, ('AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'AWS_SESSION_TOKEN'))
        self.assertEqual(SecretEnvironment(tuple(zip(SECRET_NAMES, MARKERS))).names(), SECRET_NAMES)
        reordered = tuple(reversed(tuple(zip(SECRET_NAMES, MARKERS))))
        self.assertEqual(set(SecretEnvironment(reordered).names()), set(SESSION_CREDENTIALS))
        self.assertFalse(SecretEnvironment())

    def test_a_provider_that_offers_another_name_gets_no_scan_and_no_text_out(self):
        for names in ((('TRIVY_USERNAME', 'TRIVY_PASSWORD', 'TRIVY_REGISTRY_TOKEN')),
                      ('TRIVY_PASSWORD', 'AWS_SECRET_ACCESS_KEY', 'AWS_SESSION_TOKEN'),
                      ('AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'TRIVY_REGISTRY_TOKEN')):
            with self.subTest(names=names):
                self.build(credentials=Credentials(names=names))
                caught = self.assertNeverPassed()
                self.assertEqual(self.tools.scans(), [])
                self.assertFalse(contains_derivative(caught))
                self.assertFalse(contains_derivative(self.verifier.records()))

    def test_an_answer_built_around_the_validation_is_refused_by_the_verifier_too(self):
        def bypass(items):
            built = object.__new__(SecretEnvironment)
            object.__setattr__(built, '_items', items)
            return built
        subclass = type('Subclass', (SecretEnvironment,), {'__slots__': ()})
        answers = {
            'trivy password': bypass((('TRIVY_PASSWORD', MARKERS[1]),)),
            'trivy token with the aws names': bypass((*zip(SECRET_NAMES, MARKERS), ('TRIVY_REGISTRY_TOKEN', 'x'))),
            'incomplete': bypass(tuple(zip(SECRET_NAMES[:2], MARKERS))),
            'not text': bypass(tuple(zip(SECRET_NAMES, (1, 2, 3)))),
            'empty value': bypass(tuple(zip(SECRET_NAMES, ('', 'b', 'c')))),
            'no items': object.__new__(SecretEnvironment),
            'subclass': subclass(tuple(zip(SECRET_NAMES, MARKERS))),
            'mapping': dict(zip(SECRET_NAMES, MARKERS)),
        }
        for name, answer in answers.items():
            with self.subTest(answer=name):
                self.build(credentials=Credentials(answer=answer))
                caught = self.assertNeverPassed()
                self.assertEqual(self.tools.scans(), [])
                self.assertFalse(contains_derivative(caught))

    def test_without_credentials_the_scan_runs_with_no_secret(self):
        self.build(credentials=Credentials(answer=SecretEnvironment()))
        self.verify()
        self.assertTrue(all(call.secrets.names() == () for call in self.tools.calls))


class F3RProofTests(VerifierCase):
    """F3-R of the REVIEW_RESULT BLOCKED on 92cf97c: a run counts only with every proof it needs.

    The isolated directory for every run (first correction); the secret written to no file for a
    run that holds it (E1); no host but the destination registry for the scan (E5). Without one
    of them the call is ``Indeterminate`` and the judge is never asked (E6).
    """

    SCAN = ('trivy', 'image', 'linux/amd64')

    @staticmethod
    def scan(**proofs):
        return lambda call: completion(trivy_report(call.arguments[-1], 'linux/amd64'), **proofs)

    def without_provider(self, tools):
        self.tools, self.judge = tools, Judge()
        self.verifier = ToolsArtifactVerifier((destination(),), index=Index(), tools=tools, pins=PINS,
                                              database_directory=DATABASE_DIRECTORY, trust=Trust(), judge=self.judge,
                                              credentials=None)

    def test_f3r_a_scan_that_holds_the_secret_without_the_e1_proof_concludes_nothing(self):
        self.build(tools=ScriptedTools({self.SCAN: self.scan(secret_never_written=False)}))
        caught = self.assertNeverPassed()
        self.assertIn('held the registry credentials without proof that they reached no file (E1)', str(caught))
        self.assertEqual(self.judge.calls, [])

    def test_f3r_a_scan_without_the_e5_proof_concludes_nothing(self):
        self.build(tools=ScriptedTools({self.SCAN: self.scan(registry_contact_confined=False)}))
        caught = self.assertNeverPassed()
        self.assertIn('without proof that it reached no host other than the destination registry (E5)', str(caught))
        self.assertEqual(self.judge.calls, [])

    def test_f3r_without_a_provider_the_scan_still_needs_the_e5_proof(self):
        self.without_provider(ScriptedTools({self.SCAN: self.scan(registry_contact_confined=False)}))
        caught = self.assertNeverPassed()
        self.assertIn('(E5)', str(caught))
        self.assertEqual(self.judge.calls, [])

    def test_f3r_the_proofs_come_before_the_exit_code_so_an_unproven_denial_is_indeterminate(self):
        for proofs in (dict(secret_never_written=False), dict(registry_contact_confined=False)):
            with self.subTest(proofs=proofs):
                denied = completion(b'', 1, b'DENIED: requested access to the resource is denied', **proofs)
                self.build(tools=ScriptedTools({self.SCAN: denied}))
                self.assertNeverPassed(Indeterminate)

    def test_f3r_a_transport_that_knows_only_the_first_proof_concludes_nothing(self):
        # A completion with the fields of the first correction only: the new proofs default to false.
        legacy = lambda call: ToolCompletion(0, trivy_report(call.arguments[-1], 'linux/amd64'), b'', True)  # noqa: E731
        self.build(tools=ScriptedTools({self.SCAN: legacy}))
        self.assertNeverPassed()

    def test_f3r_control_with_every_proof_the_same_call_passes(self):
        self.build()
        self.assertEqual({result.status for result in self.verify()}, {GateStatus.PASSED})

    def test_f3r_control_a_run_without_a_secret_needs_no_e1_proof(self):
        self.without_provider(ScriptedTools({self.SCAN: self.scan(secret_never_written=False)}))
        self.assertEqual({result.status for result in self.verify()}, {GateStatus.PASSED})
        self.assertTrue(all(call.secrets.names() == () for call in self.tools.calls))

    def test_f3r_control_the_version_reads_need_neither_new_proof(self):
        # Name kept from the second correction. Since the third (owner's decision of 2026-11-04),
        # a version read needs E5 too, before and after it runs (F3R2DeclarationTests); it still
        # needs no E1, since it holds no secret.
        no_e1 = dict(secret_never_written=False)
        self.build(tools=ScriptedTools({('cosign', 'version'): completion(cosign_version(), **no_e1),
                                        ('trivy', 'version'): completion(trivy_version(), **no_e1)}))
        self.assertEqual({result.status for result in self.verify()}, {GateStatus.PASSED})
        self.assertEqual((self.record().cosign.executed.value, self.record().trivy.executed.value),
                         ('v3.1.3', '0.74.0'))

    def test_f3r_every_proof_is_a_bool_and_false_unless_the_transport_says_otherwise(self):
        done = ToolCompletion(0, b'', b'')
        self.assertEqual((done.isolated_untouched, done.secret_never_written, done.registry_contact_confined),
                         (False, False, False))
        for name in ('secret_never_written', 'registry_contact_confined'):
            for value in (1, 'yes', None):
                with self.subTest(proof=name, value=value), self.assertRaises(TypeError):
                    ToolCompletion(0, b'', b'', True, **{name: value})


class F3R2DeclarationTests(VerifierCase):
    """F3-R2 of the REVIEW_RESULT BLOCKED on c69dd17: no run is asked for without its proofs declared.

    E5 for every run, the version reads included; E1 for a run that holds the secret. A
    missing declaration ends the call as ``Indeterminate`` with the reason, and the transport
    is never called for that run.
    """

    E5 = 'that the process reaches no host other than the destination registry (E5)'
    E1 = 'that the registry credentials reach no file (E1)'

    def declaring(self, declared, **options):
        self.build(tools=ScriptedTools(declared_proofs=declared), **options)

    def test_f3r2_a_transport_that_declares_nothing_is_never_called(self):
        for declared in (frozenset(), frozenset({Proof.SECRET_NEVER_WRITTEN})):
            with self.subTest(declared=sorted(declared)):
                self.declaring(declared)
                caught = self.assertNeverPassed()
                self.assertEqual(self.tools.calls, [])
                self.assertIn('version not determined', str(caught))
                record = self.record()
                for version in (record.cosign, record.trivy):
                    self.assertEqual(version.executed.state, 'NOT_DETERMINED')
                    self.assertIn('was not run: the transport declares no proof ' + self.E5, version.executed.reason)
                self.assertEqual((self.trust.calls, self.judge.calls, self.credentials.calls), ([], [], []))

    def test_f3r2_without_e1_declared_the_scan_holding_the_secret_is_never_called(self):
        self.declaring(frozenset({Proof.REGISTRY_CONTACT_CONFINED}))
        caught = self.assertNeverPassed()
        self.assertIn('trivy was not run: the transport declares no proof ' + self.E1, str(caught))
        self.assertEqual(self.tools.scans(), [])
        self.assertEqual([call.arguments[0] for call in self.tools.calls], ['version', 'version'])
        self.assertEqual(self.judge.calls, [])

    def test_f3r2_the_declaration_is_read_before_each_run_and_both_missing_are_named(self):
        # Lesson 6: a transport that withdraws its declaration after the version reads gets no
        # scan; the reason names both proofs the scan holding the secret would need.
        tools = ScriptedTools(declared_proofs=frozenset(Proof))

        def withdraw(call):
            tools.declared_proofs = frozenset()
            return completion(trivy_version())
        tools.answers[('trivy', 'version')] = withdraw
        self.build(tools=tools)
        caught = self.assertNeverPassed()
        self.assertIn('trivy was not run: the transport declares no proof ' + self.E1 + ', nor ' + self.E5,
                      str(caught))
        self.assertEqual(self.tools.scans(), [])
        self.assertEqual(self.judge.calls, [])

    def test_f3r2_control_without_a_provider_e5_alone_lets_every_run_start(self):
        tools = ScriptedTools(declared_proofs=frozenset({Proof.REGISTRY_CONTACT_CONFINED}))
        self.tools, self.judge = tools, Judge()
        self.verifier = ToolsArtifactVerifier((destination(),), index=Index(), tools=tools, pins=PINS,
                                              database_directory=DATABASE_DIRECTORY, trust=Trust(), judge=self.judge,
                                              credentials=None)
        self.assertEqual({result.status for result in self.verify()}, {GateStatus.PASSED})
        self.assertEqual(len(tools.scans()), len(PLATFORMS))

    def test_f3r2_a_declaration_of_another_form_is_never_trusted(self):
        for declared in (set(Proof), list(Proof), tuple(Proof), frozenset(proof.value for proof in Proof), None, True):
            with self.subTest(declared=repr(declared)):
                self.declaring(declared)
                self.assertNeverPassed()
                self.assertEqual(self.tools.calls, [])
                self.assertIn('declared its proofs in another form', self.record().cosign.executed.reason)
        without = type('Plain', (), {'run': lambda self, call: completion()})()
        self.build(tools=without)
        self.assertNeverPassed()
        self.assertIn('declares no proof', self.record().cosign.executed.reason)

    def test_f3r2_a_declared_proof_still_has_to_come_back_after_the_run(self):
        # Declared but not delivered: a version read without E5 in its completion is not read.
        self.build(tools=ScriptedTools({('cosign', 'version'): completion(cosign_version(),
                                                                         registry_contact_confined=False)}))
        self.assertNeverPassed()
        self.assertIn('(E5)', self.record().cosign.executed.reason)

    def test_f3r2_a_transport_that_refuses_for_a_missing_proof_concludes_nothing(self):
        self.build(tools=ScriptedTools({('trivy', 'image', 'linux/amd64'): ToolProofUndeclared('trivy')}))
        caught = self.assertNeverPassed()
        self.assertIn('was not run: the transport declares no proof the run needs', str(caught))

    def test_f3r2_absence_and_a_different_digest_keep_their_results_with_nothing_run(self):
        # Item 3 of the request: the gates of these cases are the same with every proof declared
        # and with none. Since the D-P3 (#64), the index is read first, so in both cases no tool
        # runs and no version is read, with or without the proofs (CL-14 §4.4 item 4).
        for case, index in (('absent', Index(absent=True)), ('mismatch', Index(answer_digest=digest(99)))):
            outcomes = {}
            for declared in (frozenset(Proof), frozenset()):
                with self.subTest(case=case, declared=sorted(declared)):
                    self.build(tools=ScriptedTools(declared_proofs=declared), index=index)
                    results = self.verify()
                    outcomes[declared] = [(r.gate, r.status, r.detail) for r in results]
                    states = (self.record().cosign.executed.state, self.record().trivy.executed.state)
                    self.assertEqual(states, ('NOT_DETERMINED', 'NOT_DETERMINED'))
                    self.assertEqual(len(self.tools.calls), 0)
                    self.assertEqual({r.status for r in results}, {GateStatus.FAILED})
            self.assertEqual(outcomes[frozenset(Proof)], outcomes[frozenset()])


class _Divergent(SecretEnvironment):
    """F4 of the REVIEW_RESULT BLOCKED on 92cf97c: no name to check, a forbidden pair to send."""

    __slots__ = ()

    def names(self):
        return ()

    def items(self):
        return (('TRIVY_PASSWORD', MARKERS[1]),)


class F4PairTests(unittest.TestCase):
    """F4: one set of pairs, read once and checked with the constructor's rule (``secret_pairs``)."""

    VALID = tuple(zip(SECRET_NAMES, MARKERS))

    @staticmethod
    def forged(items):
        built = object.__new__(SecretEnvironment)
        object.__setattr__(built, '_items', items)
        return built

    def test_f4_a_valid_set_gives_its_own_pairs(self):
        self.assertEqual(secret_pairs(SecretEnvironment(self.VALID)), self.VALID)
        self.assertEqual(secret_pairs(NO_SECRETS), ())

    def test_f4_a_subclass_or_another_type_is_refused_whatever_it_answers(self):
        plain = type('Plain', (SecretEnvironment,), {'__slots__': ()})
        for answer in (_Divergent(), plain(self.VALID), None, dict(self.VALID), self.VALID):
            with self.subTest(answer=type(answer).__name__), self.assertRaises(TypeError):
                secret_pairs(answer)

    def test_f4_a_state_set_around_the_constructor_is_refused(self):
        cases = {
            'trivy username': (('TRIVY_USERNAME', 'x'),), 'trivy password': (('TRIVY_PASSWORD', 'x'),),
            'trivy registry token': (('TRIVY_REGISTRY_TOKEN', 'x'),),
            'reserved value': (('AWS_EC2_METADATA_DISABLED', 'false'),),
            'reserved beside the three': (*self.VALID, ('AWS_EC2_METADATA_DISABLED', 'false')),
            'two of the three': self.VALID[:2], 'repeated name': (*self.VALID, (SECRET_NAMES[0], 'y')),
        }
        for case, items in cases.items():
            with self.subTest(case=case), self.assertRaises(ValueError):
                secret_pairs(self.forged(items))
        changed = SecretEnvironment(self.VALID)
        object.__setattr__(changed, '_items', (('TRIVY_PASSWORD', 'x'),))
        with self.assertRaises(ValueError):
            secret_pairs(changed)
        with self.assertRaises(TypeError):
            secret_pairs(object.__new__(SecretEnvironment))

    def test_f4_the_toolcall_refuses_a_subclass_of_the_secrets(self):
        with self.assertRaises(TypeError):
            ToolCall(Tool.TRIVY, ('version',), 5, _Divergent())
        self.assertIs(type(ToolCall(Tool.TRIVY, ('version',), 5, SecretEnvironment(self.VALID)).secrets),
                      SecretEnvironment)


class EmptyFindingsJudge:
    """An injected test policy that rejects any finding; it chooses no production policy."""

    def __init__(self):
        self.calls, self.scans = 0, None

    def judge(self, environment, image, scans):
        self.calls, self.scans = self.calls + 1, scans
        assert all(isinstance(scan, PlatformScan) for scan in scans)
        clear = all(not scan.findings for scan in scans)
        return Conclusion(clear, '' if clear else 'synthetic finding present')


class F1ReportTypeTests(VerifierCase):
    """REVIEW_RESULT F1: only the JSON forms Trivy v0.74.0 writes mean "no finding" (pkg/types)."""

    def scan_with(self, change):
        def answer(call):
            platform = call.arguments[call.arguments.index('--platform') + 1]
            document = json.loads(trivy_report(call.arguments[-1], platform))
            change(document)
            return completion(json.dumps(document).encode())
        tools = ScriptedTools({('trivy', 'image', platform): answer for platform in PLATFORMS})
        judge = EmptyFindingsJudge()
        self.build(tools=tools, judge=judge)
        return judge

    def assertUnreadable(self, change):
        judge = self.scan_with(change)
        self.assertNeverPassed()
        self.assertEqual(judge.calls, 0)

    def test_f1_invalid_vulnerability_values_are_indeterminate_never_an_empty_scan(self):
        for bad in (False, 0, '', {}, {'unexpected': 'value'}, None, True, 1, 0.0, 'text', [None], [[]], [0]):
            with self.subTest(vulnerabilities=bad):
                self.assertUnreadable(lambda document, bad=bad: document['Results'][0].update(Vulnerabilities=bad))

    def test_f1_the_valid_forms_of_no_finding_are_absence_and_the_empty_list(self):
        for name, change in (('absent', lambda document: document['Results'][0].pop('Vulnerabilities')),
                             ('empty list', lambda document: document['Results'][0].update(Vulnerabilities=[])),
                             ('no results', lambda document: document.pop('Results')),
                             ('empty results', lambda document: document.update(Results=[]))):
            with self.subTest(form=name):
                judge = self.scan_with(change)
                self.assertEqual([result.status for result in self.verify()], [GateStatus.PASSED, GateStatus.PASSED])
                self.assertEqual(judge.calls, 1)

    def test_f1_the_valid_fixture_with_a_finding_fails_the_same_judge(self):
        judge = self.scan_with(lambda document: None)
        self.assertEqual([result.status for result in self.verify()], [GateStatus.PASSED, GateStatus.FAILED])
        self.assertEqual(judge.calls, 1)

    def test_f1_the_other_fields_of_the_report_are_read_by_type_too(self):
        cases = {
            'results false': lambda d: d.update(Results=False),
            'results object': lambda d: d.update(Results={}),
            'results null': lambda d: d.update(Results=None),
            'results text': lambda d: d.update(Results=''),
            'result not an object': lambda d: d.update(Results=[[]]),
            'target missing': lambda d: d['Results'][0].pop('Target'),
            'target not text': lambda d: d['Results'][0].update(Target=0),
            'os false': lambda d: d['Metadata'].update(OS=False),
            'os text': lambda d: d['Metadata'].update(OS='wolfi'),
            'os null': lambda d: d['Metadata'].update(OS=None),
            'os empty': lambda d: d['Metadata'].update(OS={}),
            'os family not text': lambda d: d['Metadata']['OS'].update(Family=1),
            'os name missing': lambda d: d['Metadata']['OS'].pop('Name'),
            'schema float': lambda d: d.update(SchemaVersion=2.0),
            'schema text': lambda d: d.update(SchemaVersion='2'),
            'schema missing': lambda d: d.pop('SchemaVersion'),
            'artifact not text': lambda d: d.update(ArtifactName=['x']),
            'metadata null': lambda d: d.update(Metadata=None),
            'config os not text': lambda d: d['Metadata']['ImageConfig'].update(os=None),
            'variant null': lambda d: d['Metadata']['ImageConfig'].update(variant=None),
            'finding field null': lambda d: d['Results'][0]['Vulnerabilities'][0].update(FixedVersion=None),
            'finding id empty': lambda d: d['Results'][0]['Vulnerabilities'][0].update(VulnerabilityID=''),
        }
        for name, change in cases.items():
            with self.subTest(case=name):
                self.assertUnreadable(change)

    def test_f1_without_a_detected_os_the_scan_is_read_and_says_so(self):
        # Metadata.OS is omitempty: absent means Trivy detected no OS; the judge sees '' (increment 3).
        judge = self.scan_with(lambda document: document['Metadata'].pop('OS'))
        self.verify()
        self.assertEqual(judge.calls, 1)
        self.assertEqual({(scan.os_family, scan.os_name) for scan in judge.scans}, {('', '')})

    def test_f1_repeated_keys_and_non_json_constants_are_unreadable(self):
        report = trivy_report(self.reference, 'linux/amd64').decode()
        clean = report.replace('"Vulnerabilities": [', '"Vulnerabilities": [], "Vulnerabilities": [', 1)
        self.assertNotEqual(clean, report)
        cases = {
            'repeated vulnerabilities': clean,
            'repeated results': report[:-1] + ', "Results": []}',
            'nan': report.replace('"SchemaVersion": 2', '"SchemaVersion": 2, "Size": NaN', 1),
            'infinity': report.replace('"SchemaVersion": 2', '"SchemaVersion": 2, "Size": Infinity', 1),
            'deep': '[' * 100000 + ']' * 100000,
        }
        for name, text in cases.items():
            with self.subTest(case=name):
                tools = ScriptedTools({('trivy', 'image', 'linux/amd64'): completion(text.encode())})
                judge = EmptyFindingsJudge()
                self.build(tools=tools, judge=judge)
                self.assertNeverPassed()
                self.assertEqual(judge.calls, 0)

    def test_f1_version_outputs_with_repeated_keys_are_not_determined(self):
        doubled = b'{"gitVersion": "v3.1.3", "gitVersion": "v3.1.3"}'
        self.build(tools=ScriptedTools({('cosign', 'version'): completion(doubled)}))
        self.assertNeverPassed()
        self.assertEqual(self.record().cosign.executed.state, 'NOT_DETERMINED')


class F2DiagnosticTests(VerifierCase):
    """REVIEW_RESULT F2: no secret and no reversible form of it in an exception, detail or record."""

    ERRORS = (AccessDenied, Indeterminate, RecordConflict, RecordIntegrityError, ValueError, KeyError,
              RuntimeError, SystemExit, KeyboardInterrupt, type('Custom', (BaseException,), {}))
    KEPT = {AccessDenied: AccessDenied, RecordConflict: RecordConflict, RecordIntegrityError: RecordIntegrityError,
            KeyboardInterrupt: KeyboardInterrupt}

    def injected(self, where, error):
        if where == 'index':
            return dict(index=Index(error=error))
        if where == 'trust':
            return dict(trust=Trust(error=error))
        if where == 'judge':
            return dict(judge=Judge(error=error))
        if where == 'credentials':
            return dict(credentials=Credentials(error=error))
        return dict(tools=ScriptedTools({('trivy', 'image', 'linux/amd64'): error}))

    def raised(self, expected):
        """The exception of ``verify``, with its traceback (``assertRaises`` drops it)."""
        error = None
        try:
            self.verify()
        except BaseException as caught:  # noqa: BLE001 - the test inspects whatever leaves verify
            error = caught
        self.assertIs(type(error), expected)
        return error

    def assertClean(self, caught):
        self.assertFalse(contains_derivative(caught), repr(caught))
        self.assertIsNone(caught.__context__)
        self.assertIsNone(caught.__cause__)
        frames, tb = [], caught.__traceback__
        while tb is not None:
            frames.append(tb.tb_frame)
            tb = tb.tb_next
        self.assertEqual(frames[-1].f_code.co_name, 'verify')
        local = {name: value for name, value in frames[-1].f_locals.items() if name != 'self'}
        self.assertFalse(contains_derivative(local))
        self.assertFalse(contains_derivative(self.verifier.records()))

    def test_f2_no_error_of_injected_code_leaves_with_its_text_class_or_traceback(self):
        for where in ('index', 'trust', 'judge', 'credentials', 'transport'):
            for kind in self.ERRORS:
                for form in derivatives(MARKERS[2]):
                    error = kind(f'synthetic failure: {form}')
                    with self.subTest(where=where, error=kind.__name__, form=form[:12]):
                        self.build(**self.injected(where, error))
                        expected = self.KEPT.get(kind, Indeterminate)
                        if where == 'transport' and kind is not KeyboardInterrupt:
                            expected = Indeterminate
                        self.assertClean(self.raised(expected))
                        self.assertEqual(self.record().results, ())

    def test_f2_the_reviewers_reproductions(self):
        self.build(judge=Judge(error=Indeterminate('synthetic scan failure: ' + MARKERS[2])))
        self.assertClean(self.raised(Indeterminate))
        encoded = base64.b64encode(MARKERS[2].encode()).decode()
        self.build(judge=Judge(Conclusion(False, 'synthetic diagnostic: ' + encoded)))
        results = self.verify()
        self.assertEqual(results[1].detail, NOT_ACCEPTED[Gate.SCAN])
        self.assertNotIn(encoded, repr(results) + repr(self.verifier.records()))

    def test_f2_a_check_detail_in_any_reversible_form_is_never_reproduced(self):
        for form in DERIVED:
            for gate, options in ((Gate.TRUST, dict(trust=Trust(Conclusion(False, form)))),
                                  (Gate.SCAN, dict(judge=Judge(Conclusion(False, form))))):
                with self.subTest(gate=gate, form=form[:12]):
                    self.build(**options)
                    results = self.verify()
                    failed, = [result for result in results if result.status is GateStatus.FAILED]
                    self.assertEqual(failed.detail, NOT_ACCEPTED[gate])
                    self.assertFalse(contains_derivative(results))
                    self.assertFalse(contains_derivative(self.verifier.records()))

    def test_f2_a_version_printed_after_the_scans_is_kept_only_when_unchanged(self):
        # A Trivy that held the secret prints a pin-shaped version carrying a reversible form of it.
        carried = '0.74.0-' + base64.b64encode(MARKERS[0].encode()).decode().rstrip('=')
        self.assertIsNotNone(module.TOOL_VERSION.fullmatch(carried))
        tools = ScriptedTools({('trivy', 'version'): [completion(trivy_version()), completion(trivy_version(carried))]})
        self.build(tools=tools)
        caught = self.assertNeverPassed()
        self.assertFalse(contains_derivative(caught))
        self.assertFalse(contains_derivative(self.verifier.records()))

    def test_f2_tool_output_that_carries_a_reversible_form_never_reaches_the_outcome(self):
        for form in derivatives(MARKERS[1]):
            for stdout, code, stderr in ((form.encode(), 1, form.encode()), (b'', 1, f'DENIED: {form}'.encode()),
                                         (trivy_report(self.reference, 'linux/amd64', artifact_name=form), 0, b'')):
                with self.subTest(form=form[:12], code=code):
                    self.build(tools=ScriptedTools({('trivy', 'image', 'linux/amd64'): completion(stdout, code, stderr)}))
                    expected = AccessDenied if stderr.startswith(b'DENIED') else Indeterminate
                    self.assertClean(self.raised(expected))


class FixtureTests(unittest.TestCase):
    def test_fixtures_match_their_provenance_and_carry_nothing_sensitive(self):
        provenance = json.loads((FIXTURES / 'PROVENANCE.json').read_text())
        names = sorted(path.name for path in FIXTURES.iterdir() if path.name != 'PROVENANCE.json')
        self.assertEqual(sorted(entry['path'] for entry in provenance['fixtures']), names)
        for entry in provenance['fixtures']:
            content = (FIXTURES / entry['path']).read_bytes()
            with self.subTest(fixture=entry['path']):
                self.assertEqual(hashlib.sha256(content).hexdigest(), entry['sha256'])
                self.assertEqual(len(content), entry['bytes'])
                for pattern in FORBIDDEN:
                    self.assertIsNone(pattern.search(content.decode()), pattern.pattern)


if __name__ == '__main__':
    unittest.main()
