"""ArtifactVerifier over pinned tools: the CL-14 §6 checks of increment 1 (KI-20 part 1).

Each test named after an id of CL-14 §6 (D-1 to D-6, V-1 to V-4, S-1, S-3, S-4) is the
counterproof of that id: it fails if the rule is violated. Q-1 and Q-2 are in
``test_verifier_usecases``, S-2 and the process side of S-1, S-3 and S-4 in
``tests/unit/drivers/test_verifier_tools``. Q-3 does not apply: with P-1 = A the verifier
never consults the quarantine. Everything is offline, with scripted tools and synthetic
markers in place of secrets.
"""
import ast
import hashlib
import inspect
import json
import re
import unittest

from distroless_factory.adapters import verifier as module
from distroless_factory.adapters.verifier import (
    NO_SECRETS, VERSION_SOURCE, WITHHELD, Conclusion, DatabaseVersion, Ending, IndexObservation, Reading,
    SecretEnvironment, Tool, ToolCall, ToolCompletion, ToolPins, ToolTimedOut, ToolUnavailable,
    ToolsArtifactVerifier, VerifierDestination, VerifierTimeouts,
)
from distroless_factory.lifecycle.model import Environment, Gate, GateResult, GateStatus
from distroless_factory.lifecycle.ports import (
    AccessDenied, ArtifactVerifier, Indeterminate, RecordConflict, RecordIntegrityError,
)
from tests.contracts.test_fixture_integrity import FORBIDDEN
from tests.unit.adapters.verifier_doubles import (
    DATABASE_DIRECTORY, FIXTURES, MARKERS, PINS, PLATFORMS, PRODUCER, SECRET_NAMES, Credentials, Index, Judge,
    ScriptedTools, Trust, candidate, completion, contains_marker, cosign_version, destination, digest, fixture,
    reference_of, trivy_report, trivy_version, verifier,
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
                self.assertEqual(call.arguments[call.arguments.index('--scanners') + 1], 'vuln')
                self.assertNotIn('--ignore-unfixed', call.arguments)
                self.assertNotIn('--exit-code', call.arguments)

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
        self.assertEqual(results[0].detail, 'signature not accepted')

    def test_d3_a_failed_scan_is_returned_with_its_reason(self):
        self.build(judge=Judge(Conclusion(False, 'CVE-2099-0001 in synthetic-lib')))
        results = self.verify()
        self.assertEqual([result.status for result in results], [GateStatus.PASSED, GateStatus.FAILED])

    def test_d3_a_check_without_reason_or_with_another_answer_concludes_nothing(self):
        for answer in (Conclusion(False, '  '), Conclusion('yes'), None):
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
        for error, ending in ((AccessDenied('403'), Ending.ACCESS_DENIED), (Indeterminate('5xx'), Ending.INDETERMINATE),
                              (Indeterminate('lost response'), Ending.INDETERMINATE),
                              (RecordConflict('conflict'), Ending.RECORD_CONFLICT),
                              (RecordIntegrityError('bad bytes'), Ending.RECORD_INTEGRITY)):
            with self.subTest(error=error):
                self.build(index=Index(error=error))
                self.assertNeverPassed(type(error))
                self.assertEqual(self.record().ending, ending)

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
        for error in (AccessDenied('x'), Indeterminate('y')):
            with self.subTest(error=error):
                self.build(trust=Trust(error=error))
                self.assertNeverPassed(type(error))
                self.build(judge=Judge(error=error))
                self.assertNeverPassed(type(error))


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
        for key in (('trivy', 'image', 'linux/amd64'), ('cosign', 'version')):
            with self.subTest(key=key):
                self.build(tools=ScriptedTools({key: completion(cosign_version() if key[0] == 'cosign'
                                                                else trivy_report(self.reference, 'linux/amd64'),
                                                                isolated_writes=('config.json',))}))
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
        self.assertEqual(self.record().trivy_after_scan.executed, Reading('0.74.1'))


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
        self.assertEqual(self.record().vulnerability_db_after_scan.updated_at, Reading('2026-11-03T06:00:00Z'))


class V4RecordOnEveryEndingTests(VerifierCase):
    def test_v4_the_record_is_present_in_failed(self):
        for options in ({'index': Index(absent=True)}, {'index': Index(answer_digest=digest(7))},
                        {'trust': Trust(Conclusion(False, 'no'))}):
            with self.subTest(options=options):
                self.build(**options)
                results = self.verify()
                self.assertIn(GateStatus.FAILED, {result.status for result in results})
                record = self.record()
                self.assertEqual(record.results, results)
                self.assertEqual(record.cosign.executed, Reading('v3.1.3'))
                self.assertTrue(record.vulnerability_db.identified)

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
                self.assertFalse(contains_marker(outcome), f'{name}: {outcome!r}')
                self.assertFalse(contains_marker(self.verifier.records()), name)
                if isinstance(outcome, tuple):
                    self.assertTrue(any(WITHHELD in result.detail for result in outcome)
                                    or not any(marker in result.detail for result in outcome))

    def test_s3_a_failed_detail_carrying_a_secret_is_withheld(self):
        self.build(judge=Judge(Conclusion(False, f'blocked by {MARKERS[1]}')))
        results = self.verify()
        self.assertEqual(results[1].detail, WITHHELD)

    def test_s3_credential_errors_are_replaced_without_their_text(self):
        for error, kind in ((AccessDenied(f'denied for {MARKERS[1]}'), AccessDenied),
                            (Indeterminate(f'expired {MARKERS[2]}'), Indeterminate)):
            with self.subTest(error=error):
                self.build(credentials=Credentials(error=error))
                caught = self.assertNeverPassed(kind)
                self.assertFalse(contains_marker(caught))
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
        for items in ((('PATH', 'x'),), (('HOME', 'x'),), (('DOCKER_CONFIG', 'x'),), (('lower', 'x'),),
                      (('AWS_X', ''),), (('AWS_X', 'a\x00b'),), (('AWS_X', 'a'), ('AWS_X', 'b'))):
            with self.subTest(items=items), self.assertRaises(ValueError):
                SecretEnvironment(items)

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
                except (Indeterminate, RuntimeError):
                    pass
                own = {name: getattr(self.verifier, name) for name in type(self.verifier).__slots__
                       if name not in INJECTED}
                self.assertFalse(contains_marker(own))
                self.assertIs(self.verifier._tools, self.tools)
                self.assertIs(self.verifier._credentials, self.credentials)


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
