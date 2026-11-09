"""KI-20 part 2 (#64): the projection of the verifier's records into the CL-09 evidence channel.

The real ``ToolsArtifactVerifier`` over the doubles of ``verifier_doubles``, wrapped in the CL-09
``VerifierCallLog`` with the channel ``lambda: project(verifier.records())``: every raise point
of the verifier gets its closed cause (CL-14 §4.4, decision D-P2) and its evidence passes the
barrier; the index is read before the versions (D-P3, X-10); a divergent version decides the
cause (X-11); a version text over 64 characters is not read (X-14); instants become UTC
microseconds, truncated (D-P1); an absent input of the TRUST is ``Indeterminate`` (X-5); and the
default verifier of the composition gives the channel. Nothing here touches a tool, a registry
or AWS.
"""
from dataclasses import replace
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from types import SimpleNamespace
from unittest import mock

from distroless_factory import composition
from distroless_factory.adapters.trust_policy import AcceptedSigner, CosignTrustCheck
from distroless_factory.adapters.verifier import (
    Conclusion, Ending, IndexObservation, Proof, SecretEnvironment, ToolIsolationUnproven, ToolPins,
    ToolProofUndeclared, ToolTimedOut, ToolUnavailable, ToolsArtifactVerifier, utc_microseconds,
)
from distroless_factory.adapters.verifier_evidence import evidence, project
from distroless_factory.adapters.verifier_report import (
    Cause, Channel, Source, VerifierCallLog, VerifierEvidenceError,
)
from distroless_factory.cli import main
from distroless_factory.composition import BackendParts, Command, Invocation, compose
from distroless_factory.lifecycle.model import Environment, GateStatus
from distroless_factory.lifecycle.ports import AccessDenied, Indeterminate, RecordConflict
from distroless_factory.lifecycle.usecases import execute_promotion, plan_promotion
from tests.unit.adapters.verifier_doubles import (
    DATABASE_DIRECTORY, PINS, PRODUCER, SECRET_NAMES, Credentials, Index, Judge, ScriptedTools, Trust, candidate,
    completion,
    cosign_version, destination, digest, trivy_report, trivy_version, verifier,
)
from tests.unit.composition_fakes import stand_in, wall_clock
from tests.unit.lifecycle.usecase_fakes import DEV, OP, World, context
from tests.unit.test_cli_operations import document, promote_args, published
from tests.unit.test_composition import FakeAws, Workspace, backends as composition_backends

IMAGE = candidate()
PLAN = SimpleNamespace(op_id=OP, release=SimpleNamespace(images=(IMAGE,)))
J2_UPDATED_AT, J2_DOWNLOADED_AT = '2026-11-07T12:52:01.765289267Z', '2026-11-07T14:30:48.557292Z'


def logged(built):
    """The CL-09 decorator over ``built``, with the projection as its channel and the plan delivered."""
    log = VerifierCallLog(built, environment=DEV, op_id=OP, evidence=lambda: project(built.records()))
    log.deliver_plan(PLAN)
    return log


def outcome(log, image=IMAGE, environment=DEV):
    """('returned', results) or ('raised', exception) of one call through the decorator."""
    try:
        return 'returned', log.verify(environment, PRODUCER, image)
    except Exception as error:   # noqa: BLE001 -- the test reads the class
        return 'raised', error


def database(**changes):
    document = {'Version': 2, 'NextUpdate': '2026-11-04T00:00:00Z', 'UpdatedAt': '2026-11-03T00:00:00Z',
                'DownloadedAt': '2026-11-03T06:00:00Z'}
    document.update(changes)
    return {key: value for key, value in document.items() if value is not None}


def raw_verifier(*, trust=None, judge=None, tools=None, index=None, local_layout=None, credentials=None):
    """A verifier whose trust check and judge are each present or absent as given."""
    return ToolsArtifactVerifier((destination(),), index=index or Index(), tools=tools or ScriptedTools(),
                                 pins=PINS, database_directory=DATABASE_DIRECTORY, trust=trust, judge=judge,
                                 credentials=credentials or Credentials(), local_layout=local_layout)


def forged(kind, **fields):
    """An instance of a frozen or slotted type with fields its constructor would refuse."""
    value = object.__new__(kind)
    for name, item in fields.items():
        object.__setattr__(value, name, item)
    return value


def report_with(change):
    """A scan answer for linux/amd64 whose report document ``change`` rewrites."""
    def answer(call):
        document = json.loads(trivy_report(call.arguments[-1], 'linux/amd64'))
        change(document)
        return completion(json.dumps(document).encode())
    return answer


# --- every raise point, its cause, and the barrier ---------------------------------------------------

def scenarios():
    """(name, verifier, expected exception class or None, expected cause or None)."""
    def tools(key, answer, **kwargs):
        return ScriptedTools({key: answer}, **kwargs)
    cosign, trivy = ('cosign', 'version'), ('trivy', 'version')
    scan = ('trivy', 'image', 'linux/amd64')
    rows = [
        ('every gate passed', verifier()[0], None, None),
        ('the index read did not conclude', verifier(index=Index(error=Indeterminate('lost')))[0], Indeterminate,
         Cause.INFRASTRUCTURE),
        ('the index read failed', verifier(index=Index(error=RuntimeError('boom')))[0], Indeterminate,
         Cause.INFRASTRUCTURE),
        ('the index read was denied', verifier(index=Index(error=AccessDenied('no')))[0], AccessDenied, None),
        ('the index read reported a conflict', verifier(index=Index(error=RecordConflict('c')))[0], RecordConflict,
         None),
        ('the index lists no platform', verifier(index=Index(platforms=()))[0], Indeterminate,
         Cause.OUTPUT_UNREADABLE),
        ('the index answered for another environment', verifier(index=Index(answer=IndexObservation(
            Environment.HOM, IMAGE.artifact, IMAGE.digest, ('linux/amd64',))))[0], Indeterminate,
         Cause.OUTPUT_UNREADABLE),
        ('the index answered something else', verifier(index=Index(answer='an index'))[0], Indeterminate,
         Cause.OUTPUT_UNREADABLE),
        ('the index answered platforms in another form', verifier(index=Index(answer=forged(
            IndexObservation, environment=DEV, artifact=IMAGE.artifact, digest=IMAGE.digest,
            platforms=['linux/amd64'])))[0], Indeterminate, Cause.OUTPUT_UNREADABLE),
        ('cosign is not available', verifier(tools=tools(cosign, ToolUnavailable('cosign')))[0], Indeterminate,
         Cause.TOOL_ABSENT),
        ('trivy is not available', verifier(tools=tools(trivy, ToolUnavailable('trivy')))[0], Indeterminate,
         Cause.TOOL_ABSENT),
        ('cosign timed out', verifier(tools=tools(cosign, ToolTimedOut('cosign')))[0], Indeterminate,
         Cause.INFRASTRUCTURE),
        ('isolation unproven', verifier(tools=tools(cosign, ToolIsolationUnproven('cosign')))[0], Indeterminate,
         Cause.INFRASTRUCTURE),
        ('proof undeclared by the driver', verifier(tools=tools(cosign, ToolProofUndeclared('cosign')))[0],
         Indeterminate, Cause.INFRASTRUCTURE),
        ('the transport broke', verifier(tools=tools(cosign, RuntimeError('pipe')))[0], Indeterminate,
         Cause.INFRASTRUCTURE),
        ('no proof declared', verifier(tools=ScriptedTools(declared_proofs=frozenset()))[0], Indeterminate,
         Cause.INFRASTRUCTURE),
        ('proofs declared in another form', verifier(tools=ScriptedTools(declared_proofs={Proof.SECRET_NEVER_WRITTEN}))[0],
         Indeterminate, Cause.INFRASTRUCTURE),
        ('an answer of another type', verifier(tools=tools(cosign, 'done'))[0], Indeterminate, Cause.INFRASTRUCTURE),
        ('the isolated directory touched', verifier(tools=tools(cosign, completion(
            cosign_version(), isolated_untouched=False)))[0], Indeterminate, Cause.INFRASTRUCTURE),
        ('E5 unproven in the completion', verifier(tools=tools(cosign, completion(
            cosign_version(), registry_contact_confined=False)))[0], Indeterminate, Cause.INFRASTRUCTURE),
        ('a version read ended non-zero', verifier(tools=tools(cosign, completion(b'', exit_code=2)))[0],
         Indeterminate, Cause.INFRASTRUCTURE),
        ('a version read was denied', verifier(tools=tools(cosign, completion(b'', exit_code=1,
                                                                              stderr=b'UNAUTHORIZED')))[0],
         Indeterminate, Cause.INFRASTRUCTURE),
        ('an unrecognized cosign version', verifier(tools=tools(cosign, completion(cosign_version('dev'))))[0],
         Indeterminate, Cause.OUTPUT_UNREADABLE),
        ('an unreadable trivy version', verifier(tools=tools(trivy, completion(b'not json')))[0], Indeterminate,
         Cause.OUTPUT_UNREADABLE),
        ('cosign off its pin', verifier(tools=tools(cosign, completion(cosign_version('v3.1.4'))))[0],
         Indeterminate, Cause.TOOL_VERSION_DIFFERS),
        ('trivy off its pin', verifier(tools=tools(trivy, completion(trivy_version('0.75.0'))))[0], Indeterminate,
         Cause.TOOL_VERSION_DIFFERS),
        ('no vulnerability database', verifier(tools=tools(trivy, completion(trivy_version(
            without_database=True))))[0], Indeterminate, Cause.DB_UNIDENTIFIED),
        ('a database without UpdatedAt', verifier(tools=tools(trivy, completion(trivy_version(
            database=database(UpdatedAt=None)))))[0], Indeterminate, Cause.DB_UNIDENTIFIED),
        ('a database time outside the calendar', verifier(tools=tools(trivy, completion(trivy_version(
            database=database(UpdatedAt='2026-13-45T25:61:61Z')))))[0], Indeterminate, Cause.DB_UNIDENTIFIED),
        ('no signature check configured', raw_verifier(judge=Judge()), Indeterminate, Cause.INFRASTRUCTURE),
        ('no scan policy configured', raw_verifier(trust=Trust()), Indeterminate, Cause.INFRASTRUCTURE),
        ('the signature check did not conclude', verifier(trust=Trust(error=Indeterminate('x')))[0],
         Indeterminate, Cause.INFRASTRUCTURE),
        ('the signature check failed', verifier(trust=Trust(error=KeyError('k')))[0], Indeterminate,
         Cause.INFRASTRUCTURE),
        ('the signature check was denied', verifier(trust=Trust(error=AccessDenied('no')))[0], AccessDenied, None),
        ('the signature check answered something else', verifier(trust=Trust(conclusion='yes'))[0], Indeterminate,
         Cause.INFRASTRUCTURE),
        ('the signature check failed without a reason', verifier(trust=Trust(conclusion=Conclusion(False, ' ')))[0],
         Indeterminate, Cause.INFRASTRUCTURE),
        ('the scan policy did not conclude', verifier(judge=Judge(error=Indeterminate('x')))[0], Indeterminate,
         Cause.INFRASTRUCTURE),
        ('the credentials provider failed', verifier(credentials=Credentials(error=RuntimeError('x')))[0],
         Indeterminate, Cause.INFRASTRUCTURE),
        ('the credentials are not a SecretEnvironment', verifier(credentials=Credentials(answer=('a', 'b')))[0],
         Indeterminate, Cause.INFRASTRUCTURE),
        ('the credentials are malformed', verifier(credentials=Credentials(answer=forged(SecretEnvironment)))[0],
         Indeterminate, Cause.INFRASTRUCTURE),
        ('the credentials name another variable', verifier(credentials=Credentials(answer=forged(
            SecretEnvironment, _items=(('TRIVY_PASSWORD', 'v'),))))[0], Indeterminate, Cause.INFRASTRUCTURE),
        ('the credentials carry an empty value', verifier(credentials=Credentials(answer=forged(
            SecretEnvironment, _items=tuple(zip(SECRET_NAMES, ('', 'b', 'c'))))))[0], Indeterminate,
         Cause.INFRASTRUCTURE),
        ('the scan held the secret without the E1 proof', verifier(tools=tools(scan, lambda call: completion(
            trivy_report(call.arguments[-1], 'linux/amd64'), secret_never_written=False)))[0], Indeterminate,
         Cause.INFRASTRUCTURE),
        ('the scan ended non-zero', verifier(tools=tools(scan, completion(b'', exit_code=3)))[0], Indeterminate,
         Cause.INFRASTRUCTURE),
        ('the scan report is unreadable', verifier(tools=tools(scan, completion(b'{')))[0], Indeterminate,
         Cause.OUTPUT_UNREADABLE),
        ('the scan report has another schema', verifier(tools=tools(scan, lambda call: completion(trivy_report(
            call.arguments[-1], 'linux/amd64', schema=3))))[0], Indeterminate, Cause.OUTPUT_UNREADABLE),
        ('the scan report names another artifact', verifier(tools=tools(scan, lambda call: completion(trivy_report(
            call.arguments[-1], 'linux/amd64', artifact_name='other'))))[0], Indeterminate, Cause.OUTPUT_UNREADABLE),
        ('the scan report shows another platform', verifier(tools=tools(scan, lambda call: completion(trivy_report(
            call.arguments[-1], 'linux/arm64'))))[0], Indeterminate, Cause.OUTPUT_UNREADABLE),
        ('the scan report results are not a list', verifier(tools=tools(scan, report_with(
            lambda d: d.update(Results='none'))))[0], Indeterminate, Cause.OUTPUT_UNREADABLE),
        ('a scan result without a target', verifier(tools=tools(scan, report_with(
            lambda d: d['Results'][0].pop('Target'))))[0], Indeterminate, Cause.OUTPUT_UNREADABLE),
        ('the vulnerabilities are not a list', verifier(tools=tools(scan, report_with(
            lambda d: d['Results'][0].update(Vulnerabilities='none'))))[0], Indeterminate, Cause.OUTPUT_UNREADABLE),
        ('an unreadable vulnerability', verifier(tools=tools(scan, report_with(
            lambda d: d['Results'][0].update(Vulnerabilities=[{'VulnerabilityID': 7}]))))[0], Indeterminate,
         Cause.OUTPUT_UNREADABLE),
        ('the secrets are not a list', verifier(tools=tools(scan, report_with(
            lambda d: d['Results'][0].update(Secrets='none'))))[0], Indeterminate, Cause.OUTPUT_UNREADABLE),
        ('an unreadable secret', verifier(tools=tools(scan, report_with(
            lambda d: d['Results'][0].update(Secrets=[{'RuleID': 7}]))))[0], Indeterminate,
         Cause.OUTPUT_UNREADABLE),
        ('trivy changed during the call', verifier(tools=tools(trivy, [completion(trivy_version()),
                                                                       completion(trivy_version('0.74.1'))]))[0],
         Indeterminate, Cause.TOOL_VERSION_DIFFERS),
        ('the database changed during the call', verifier(tools=tools(trivy, [
            completion(trivy_version()), completion(trivy_version(database=database(UpdatedAt='2026-11-04T00:00:00Z')))
        ]))[0], Indeterminate, Cause.INFRASTRUCTURE),
        ('the second read did not conclude', verifier(tools=tools(trivy, [completion(trivy_version()),
                                                                          ToolTimedOut('trivy')]))[0],
         Indeterminate, Cause.INFRASTRUCTURE),
        ('the layout resolver failed', verifier(local_layout=lambda *a: (_ for _ in ()).throw(RuntimeError('x')))[0],
         Indeterminate, Cause.INFRASTRUCTURE),
        ('the layout resolver answered a relative path', verifier(local_layout=lambda *a: 'relative')[0],
         Indeterminate, Cause.INFRASTRUCTURE),
        ('no destination for the environment', verifier(destinations=(destination(Environment.HOM),))[0],
         ValueError, None),
    ]
    return rows


class CauseTests(unittest.TestCase):
    """CL-14 §4.4: one cause per raise point, carried by the record, accepted by the CL-09 barrier."""

    def test_every_point_has_its_cause_and_its_evidence_passes_the_barrier(self):
        rows = scenarios()
        self.assertEqual(len({name for name, *_ in rows}), len(rows))
        for name, built, raised, cause in rows:
            with self.subTest(point=name):
                log = logged(built)
                kind, value = outcome(log)
                record = built.records()[-1]
                if raised is None:
                    self.assertEqual(kind, 'returned', value)
                else:
                    self.assertEqual(kind, 'raised')
                    self.assertIs(type(value), raised, value)
                self.assertNotIsInstance(value, VerifierEvidenceError)
                self.assertEqual(log.channel, Channel.PROVIDED)
                self.assertEqual(record.cause, cause)
                self.assertEqual(record.cause is not None, isinstance(value, Indeterminate))
                self.assertEqual(log.report()['calls'][0]['evidence']['cause'], None if cause is None else cause.value)

    def test_an_unexpected_error_is_indeterminate_with_infrastructure_and_a_type_error_has_no_cause(self):
        built = verifier()[0]
        with mock.patch('distroless_factory.adapters.verifier._platform_scan', side_effect=ZeroDivisionError):
            kind, value = outcome(logged(built))
        self.assertEqual((kind, type(value), built.records()[-1].ending, built.records()[-1].cause),
                         ('raised', Indeterminate, Ending.ERROR, Cause.INFRASTRUCTURE))
        built = verifier()[0]
        with mock.patch('distroless_factory.adapters.verifier._platform_scan', side_effect=TypeError('own')):
            kind, value = outcome(logged(built))
        self.assertEqual((type(value), built.records()[-1].ending, built.records()[-1].cause),
                         (TypeError, Ending.ERROR, None))

    def test_an_indeterminate_without_a_cause_is_refused_by_the_barrier(self):
        # The guard against a raise point that decides no cause: the record keeps none, and the
        # barrier refuses the call (70), never a guessed cause.
        built = verifier()[0]
        with mock.patch('distroless_factory.adapters.verifier._platform_scan',
                        side_effect=lambda *a: (_ for _ in ()).throw(Indeterminate('no cause'))):
            kind, value = outcome(logged(built))
        self.assertEqual((type(value), value.rule, built.records()[-1].cause), (VerifierEvidenceError, 'C-6', None))


class PrecedenceTests(unittest.TestCase):
    """D-P3 (index first, X-10) and the C-6 (d) of CL-09 between the tools (X-11)."""

    def test_absence_and_a_different_digest_read_no_version_whatever_the_tools(self):
        for case, index in (('absent', Index(absent=True)), ('different digest', Index(answer_digest=digest(99)))):
            for tools_case, tools in (('at pin', ScriptedTools()),
                                      ('absent', ScriptedTools({('cosign', 'version'): ToolUnavailable('cosign')})),
                                      ('off pin', ScriptedTools({('trivy', 'version'): completion(
                                          trivy_version('0.75.0'))}))):
                with self.subTest(index=case, tools=tools_case):
                    built = verifier(tools=tools, index=index)[0]
                    kind, results = outcome(logged(built))
                    self.assertEqual((kind, {r.status for r in results}), ('returned', {GateStatus.FAILED}))
                    self.assertEqual(tools.calls, [])
                    found = evidence(built.records()[-1])
                    self.assertEqual((found.cosign.source, found.cosign.pinned, found.cosign.executed),
                                     (Source.NOT_DETERMINED, 'v3.1.3', None))
                    self.assertEqual((found.trivy.source, found.vulnerability_db.source, found.cause),
                                     (Source.NOT_DETERMINED, Source.NOT_DETERMINED, None))

    def test_a_failed_index_read_reads_no_version(self):
        tools = ScriptedTools()
        built = verifier(tools=tools, index=Index(error=Indeterminate('lost')))[0]
        kind, value = outcome(logged(built))
        self.assertEqual((type(value), built.records()[-1].cause, tools.calls), (Indeterminate, Cause.INFRASTRUCTURE,
                                                                                []))

    def test_x11_a_divergent_version_decides_even_with_the_other_tool_not_determined(self):
        rows = (({('cosign', 'version'): ToolUnavailable('cosign'),
                  ('trivy', 'version'): completion(trivy_version('0.75.0'))}, 'trivy'),
                ({('cosign', 'version'): completion(cosign_version('v3.2.0')),
                  ('trivy', 'version'): ToolTimedOut('trivy')}, 'cosign'))
        for answers, divergent in rows:
            with self.subTest(divergent=divergent):
                built = verifier(tools=ScriptedTools(answers))[0]
                log = logged(built)
                kind, value = outcome(log)
                self.assertEqual((type(value), built.records()[-1].cause), (Indeterminate, Cause.TOOL_VERSION_DIFFERS))
                self.assertIn(f'{divergent} ', str(value))
                self.assertEqual(log.channel, Channel.PROVIDED)

    def test_without_divergence_the_first_tool_not_determined_then_the_database(self):
        rows = (({('cosign', 'version'): ToolTimedOut('cosign'), ('trivy', 'version'): ToolUnavailable('trivy')},
                 Cause.INFRASTRUCTURE),
                ({('trivy', 'version'): ToolUnavailable('trivy')}, Cause.TOOL_ABSENT),
                ({('trivy', 'version'): completion(trivy_version(without_database=True))}, Cause.DB_UNIDENTIFIED))
        for answers, cause in rows:
            with self.subTest(cause=cause):
                built = verifier(tools=ScriptedTools(answers))[0]
                outcome(logged(built))
                self.assertEqual(built.records()[-1].cause, cause)


class FormatTests(unittest.TestCase):
    """D-P1 (instants) and X-14 (version text)."""

    def test_d1_instants_become_utc_microseconds_truncated(self):
        rows = {
            J2_UPDATED_AT: '2026-11-07T12:52:01.765289Z',
            J2_DOWNLOADED_AT: '2026-11-07T14:30:48.557292Z',
            '2026-11-07T09:52:01.5-03:00': '2026-11-07T12:52:01.500000Z',
            '2026-11-07T12:52:01Z': '2026-11-07T12:52:01.000000Z',
            '2026-11-07T12:52:01.9999999Z': '2026-11-07T12:52:01.999999Z',
            '2026-11-07T12:52:01.123456789Z': '2026-11-07T12:52:01.123456Z',
            '2026-12-31T23:30:00.1-01:00': '2027-01-01T00:30:00.100000Z',
            '2027-01-01T00:30:00+01:00': '2026-12-31T23:30:00.000000Z',
            '2028-02-29T23:00:00-02:00': '2028-03-01T01:00:00.000000Z',
            '0005-06-07T08:09:10Z': '0005-06-07T08:09:10.000000Z',
        }
        for text, expected in rows.items():
            with self.subTest(text=text):
                self.assertEqual(utc_microseconds(text), expected)
        for digits in range(0, 10):
            text = '2026-11-07T12:52:01' + ('.' + '7' * digits if digits else '') + 'Z'
            with self.subTest(digits=digits):
                self.assertEqual(utc_microseconds(text), '2026-11-07T12:52:01.' + ('7' * min(digits, 6)).ljust(6, '0')
                                 + 'Z')

    def test_d1_an_instant_outside_the_calendar_or_the_year_range_is_none(self):
        for text in ('2026-13-01T00:00:00Z', '2026-02-30T00:00:00Z', '2026-11-07T24:00:00Z', '2026-11-07T12:60:00Z',
                     '2026-11-07T12:00:60Z', '2026-11-07T12:00:00+24:00', '2026-11-07T12:00:00+05:60',
                     '0001-01-01T00:30:00+01:00', '9999-12-31T23:30:00-01:00', '0000-01-01T00:00:00Z', 'nonsense',
                     None):
            with self.subTest(text=text):
                self.assertIsNone(utc_microseconds(text))

    def test_d1_the_j2_values_through_the_verifier_and_the_barrier(self):
        tools = ScriptedTools({('trivy', 'version'): completion(trivy_version(database=database(
            UpdatedAt=J2_UPDATED_AT, DownloadedAt=J2_DOWNLOADED_AT)))})
        built = verifier(tools=tools)[0]
        log = logged(built)
        kind, _ = outcome(log)
        self.assertEqual((kind, log.channel), ('returned', Channel.PROVIDED))
        found = log.report()['calls'][0]['evidence']['vulnerability_db']
        self.assertEqual((found['updated_at'], found['downloaded_at'], found['version'], found['digest']),
                         ('2026-11-07T12:52:01.765289Z', J2_DOWNLOADED_AT, '2', None))
        self.assertEqual(built.records()[-1].vulnerability_db.updated_at.value, J2_UPDATED_AT)   # kept as printed

    def test_d1_an_invalid_download_time_is_not_read_and_does_not_block(self):
        tools = ScriptedTools({('trivy', 'version'): completion(trivy_version(database=database(
            DownloadedAt='2026-02-30T00:00:00Z')))})
        built = verifier(tools=tools)[0]
        log = logged(built)
        self.assertEqual(outcome(log)[0], 'returned')
        self.assertIsNone(log.report()['calls'][0]['evidence']['vulnerability_db']['downloaded_at'])

    def test_x14_a_version_of_65_characters_is_not_read(self):
        long_numbers = 'v' + '1' * 30 + '.' + '2' * 15 + '.' + '3' * 16    # 64 characters, the pin form
        too_long = long_numbers + '4'                                        # 65
        self.assertEqual((len(long_numbers), len(too_long)), (64, 65))
        pins = ToolPins(cosign=long_numbers, trivy='0.74.0')
        for value, read in ((long_numbers, True), (too_long, False)):
            with self.subTest(length=len(value)):
                tools = ScriptedTools({('cosign', 'version'): completion(cosign_version(value))})
                built = verifier(tools=tools, pins=pins)[0]
                log = logged(built)
                kind, result = outcome(log)
                record = built.records()[-1]
                self.assertEqual(record.cosign.executed.determined, read)
                if read:
                    self.assertEqual(kind, 'returned', result)
                else:
                    self.assertEqual((type(result), record.cause), (Indeterminate, Cause.OUTPUT_UNREADABLE))
                self.assertEqual(log.channel, Channel.PROVIDED)

    def test_x14_a_database_version_over_64_digits_leaves_the_database_unidentified(self):
        tools = ScriptedTools({('trivy', 'version'): completion(trivy_version(database=database(Version=10 ** 64)))})
        built = verifier(tools=tools)[0]
        log = logged(built)
        kind, result = outcome(log)
        self.assertEqual((type(result), built.records()[-1].cause, log.channel),
                         (Indeterminate, Cause.DB_UNIDENTIFIED, Channel.PROVIDED))


class ProjectionTests(unittest.TestCase):
    """CL-14 §4.3: each field of the evidence, from the record."""

    def test_every_field_of_a_concluded_call(self):
        built = verifier()[0]
        built.verify(DEV, PRODUCER, IMAGE)
        found = evidence(built.records()[0])
        self.assertEqual((found.environment, found.image, found.cause), (DEV, IMAGE, None))
        self.assertEqual((found.cosign.source, found.cosign.pinned, found.cosign.executed),
                         (Source.RUNNING_TOOL, 'v3.1.3', 'v3.1.3'))
        self.assertEqual((found.trivy.source, found.trivy.pinned, found.trivy.executed),
                         (Source.RUNNING_TOOL, '0.74.0', '0.74.0'))
        self.assertEqual(found.vulnerability_db, type(found.vulnerability_db)(
            Source.RUNNING_TOOL, '2', '2026-11-03T00:00:00.000000Z', '2026-11-03T06:00:00.000000Z', None))
        self.assertEqual(built.records()[0].build_tag, IMAGE.build_tag)

    def test_a_divergent_version_is_projected_as_read(self):
        tools = ScriptedTools({('trivy', 'version'): completion(trivy_version('0.75.0'))})
        built = verifier(tools=tools)[0]
        outcome(logged(built))
        found = evidence(built.records()[0])
        self.assertEqual((found.trivy.source, found.trivy.pinned, found.trivy.executed, found.cause),
                         (Source.RUNNING_TOOL, '0.74.0', '0.75.0', Cause.TOOL_VERSION_DIFFERS))

    def test_the_read_before_the_scans_is_the_one_projected(self):
        tools = ScriptedTools({('trivy', 'version'): [completion(trivy_version()), completion(trivy_version('0.74.1'))]})
        built = verifier(tools=tools)[0]
        outcome(logged(built))
        self.assertEqual(evidence(built.records()[0]).trivy.executed, '0.74.0')

    def test_the_projection_is_pure_and_one_evidence_per_record(self):
        built = verifier()[0]
        for number in (1, 2):
            built.verify(DEV, PRODUCER, candidate(number=number))
        first, second = project(built.records()), project(built.records())
        self.assertEqual(first, second)
        self.assertEqual([item.image.digest for item in first], [digest(1), digest(2)])

    def test_d5_a_passed_scan_always_projects_its_update_time(self):
        built = verifier()[0]
        results = built.verify(DEV, PRODUCER, IMAGE)
        self.assertIn(GateStatus.PASSED, {result.status for result in results})
        self.assertIsNotNone(evidence(built.records()[0]).vulnerability_db.updated_at)

    def test_a_reused_verifier_is_refused_by_the_barrier(self):
        built = verifier()[0]
        built.verify(DEV, PRODUCER, IMAGE)          # a call of an earlier invocation
        kind, value = outcome(logged(built))
        self.assertEqual((type(value), value.rule), (VerifierEvidenceError, 'C-1'))


class X5ThroughTheVerifierTests(unittest.TestCase):
    """X-5: an absent input of the TRUST is Indeterminate with cause INFRASTRUCTURE, not FAILED."""

    def trust(self, **kwargs):
        runner = ScriptedTools({('cosign', 'verify'): completion(b''), ('cosign', 'verify-attestation'): completion(b'')})
        return CosignTrustCheck(runner, AcceptedSigner('https://github.com/o/r/.github/workflows/sign.yml@refs/heads/x'),
                                **kwargs), runner

    def test_an_absent_manifest_resolver_ends_the_call_indeterminate(self):
        check, _ = self.trust(manifest_digests=None)
        built = verifier(trust=check)[0]
        log = logged(built)
        kind, value = outcome(log)
        self.assertEqual((type(value), built.records()[-1].cause, log.channel),
                         (Indeterminate, Cause.INFRASTRUCTURE, Channel.PROVIDED))

    def test_an_absent_trusted_root_ends_the_call_indeterminate(self):
        check, runner = self.trust(manifest_digests=lambda *a: {'linux/amd64': digest(5)},
                                   local_layout=lambda *a: '/views/subject', trusted_root=lambda: None)
        built = verifier(trust=check)[0]
        kind, value = outcome(logged(built))
        self.assertEqual((type(value), built.records()[-1].cause), (Indeterminate, Cause.INFRASTRUCTURE))
        self.assertEqual([call for call in runner.calls if call.arguments[0].startswith('verify')], [])


# --- the channel through the command line and the composition -----------------------------------------

class HappyPathTests(unittest.TestCase):
    """The real verifier over the doubles, through main, with the projection as the channel."""

    def run_promote(self, world, built):
        compose_ = stand_in(replace(world.ports, verifier=built), verifier_evidence=lambda: project(built.records()))
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(promote_args(), compose=compose_, wall_clock=wall_clock())
        return code, document(out.getvalue()), err.getvalue()

    def test_promote_concludes_with_the_channel_provided(self):
        world = published()
        built = verifier()[0]
        code, found, err = self.run_promote(world, built)
        self.assertEqual((code, found['verifier']['channel']), (0, 'PROVIDED'), err)
        for call in found['verifier']['calls']:
            self.assertEqual((call['result'], call['evidence']['cosign']['source'], call['evidence']['trivy']['source'],
                              call['evidence']['vulnerability_db']['source']),
                             ('PASSED', 'RUNNING_TOOL', 'RUNNING_TOOL', 'RUNNING_TOOL'))
            self.assertEqual(call['evidence']['cosign']['executed'], call['evidence']['cosign']['pinned'])
        direct = published()
        ports = replace(direct.ports, verifier=verifier()[0])
        execute_promotion(ports, plan_promotion(ports, DEV, OP), context())
        self.assertEqual(world.calls, direct.calls)

    def test_an_indeterminate_call_ends_with_3_and_never_70(self):
        world = published()
        built = verifier(tools=ScriptedTools({('cosign', 'version'): ToolUnavailable('cosign')}))[0]
        code, found, err = self.run_promote(world, built)
        self.assertEqual((code, found['verifier']['channel'], found['verifier']['calls'][0]['evidence']['cause']),
                         (3, 'PROVIDED', 'TOOL_ABSENT'), err)
        self.assertEqual(world.writes(), [])


class DefaultVerifierTests(unittest.TestCase):
    """The default verifier of the composition gives the channel, and the D2 lets promote through."""

    def test_the_default_verifier_has_a_channel_and_promote_composes(self):
        workspace = Workspace(self)
        world = World()
        table = {name: built for name, built in composition_backends(world).items() if name != 'verifier'}
        built = compose(Invocation(Command.PROMOTE, str(workspace.config), DEV, OP, window='dev-2026102401'),
                        aws=FakeAws(), backends=table)
        self.assertTrue(callable(built.verifier_evidence))
        self.assertEqual((built.verifier_log.channel, built.verifier_evidence()), (Channel.PROVIDED, ()))

    def test_the_trusted_root_resolver_answers_only_a_regular_file(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = os.path.join(directory.name, 'trusted_root.json')
        option_b = (None, lambda *a: None, lambda *a: None, root)
        with mock.patch.object(composition, '_option_b_confinement_and_layout', return_value=option_b):
            parts = composition._default_verifier(FakeAws(), FakeAws().session, _configuration())
        resolver = parts.port._trust._trusted_root
        self.assertTrue(callable(resolver))
        self.assertIsNone(resolver())                      # absent
        os.mkdir(root)
        self.assertIsNone(resolver())                      # a directory
        os.rmdir(root)
        with open(root, 'w', encoding='utf-8') as handle:
            handle.write('{}')
        self.assertEqual(resolver(), root)                 # present
        self.assertTrue(callable(parts.verification_evidence))

    def test_without_option_b_there_is_no_trusted_root(self):
        with mock.patch.object(composition, '_option_b_confinement_and_layout', return_value=(None,) * 4):
            parts = composition._default_verifier(FakeAws(), FakeAws().session, _configuration())
        self.assertIsNone(parts.port._trust._trusted_root)


def _configuration():
    from tests.unit.composition_fakes import DEV_CONFIGURATION
    return DEV_CONFIGURATION


if __name__ == '__main__':
    unittest.main()
