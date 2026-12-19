"""The owner's criterion of #123 (KI-21, 123b): each unit of the catalog, offline, up to PROMOTED.

For every unit of ``canonical_units()``, with no number written, a Release is registered, approved,
planned and promoted through the real command line (``main``): ``register-release``,
``approve-by-policy``, ``plan`` and ``promote``. What is real: the command line, the catalog, the
record adapter and its codec, the approval policy of the package, and the files of ``policies/`` (the
promotion policy of DEV, the accepted producer, the quarantine). Every command reads the records through
the very adapter the writers wrote through, over the same bucket, so it reads what was written.

The approval. Since #219, slice 1b-2, an approval of DEV is written only by policy: ``approve``, the
writer of an approval given by a person, was retired, and ``approve-by-policy`` is the command that
approves. It runs here as the workflow runs it, for every unit: with the revision of the package fixed
(a synthetic one, as a pinned build has), over the ports of this destination, and with the approval
evidence document built from the Release record as it is read (one coverage declaration and one
consumer smoke summary per unit, the smoke with the digests of the record). The command judges the
plan, the gates of the destination, the evidence and TRUST and SCAN of every member before it writes.
A consumer smoke that consumed another digest, for any member of any unit, approves nothing.

What is a double: the bucket is the KI-04 reference model, and the states, the receipts, the
registry, the verifier, the gates of the destination and the clock are the use-case and composition
fakes of ``tests/unit``; the evidence document is written by the test, not by the evidence script of
the workflow. Nothing here proves S3, ECR, STS, cosign or Trivy, and no workflow runs: the real chain
of each unit is another item.
"""
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
import io
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest import mock

from distroless_factory.adapters.file_policies import FilePolicies
from distroless_factory.adapters.s3_releases import S3ReleaseRecords
from distroless_factory import cli
from distroless_factory.catalog.units import canonical_units, catalog_artifacts
from distroless_factory.cli import main
from distroless_factory.drivers.policy_files import PolicyDirectory
from distroless_factory.lifecycle import approval_policy
from distroless_factory.lifecycle.identity import ReleaseId, ReleaseRef
from distroless_factory.lifecycle.model import Environment
from tests.reference_s3.model import FakeBucket
from tests.unit.adapters.model_transport import ModelTransport
from tests.unit.composition_fakes import stand_in, wall_clock
from tests.unit.lifecycle.usecase_fakes import World

ROOT = Path(__file__).resolve().parents[2]
POLICIES = ROOT / 'policies'
CONFIG = 'tests/fixtures/config/dev.toml'
WINDOW = 'dev-catalog-matrix'
STAMP = '191026-1100'
APPROVED_AT = '2026-10-19T11:00:00+00:00'      # before the clock of the fakes; the DEV soak is 0
# The approval policy of DEV, and the approver it records with a synthetic revision of a pinned package.
POLICY = approval_policy.policy_for(Environment.DEV)
REVISION = 'c' * 40
APPROVER = approval_policy.policy_approver(POLICY.policy_id, REVISION)
FIRST_RUN = 7001
# The units with a declared withdrawal (P2.1 of OD-R140, #36/7594327722; F1 of #31): in the catalog, out of promotion/DEV.json.
WITHDRAWN = ('go1-25',)


def digest(number):
    return 'sha256:' + format(number, '064x')


def policies(root=POLICIES):
    return FilePolicies(PolicyDirectory(root))


class Destination:
    """One DEV destination of the doubles: the bucket of the records and the world of the other ports."""

    def __init__(self, provider=None):
        self.provider = provider or policies()
        self.producer, = self.provider.accepted_producers()
        self.bucket = FakeBucket(page_size=1)
        self.records = S3ReleaseRecords(ModelTransport(self.bucket), Environment.DEV)
        self.world = World()
        self.ports = replace(self.world.ports, releases=self.records, policies=self.provider)

    def use_policies(self, provider):
        """The files of ``policies/`` change; the records and the rest of the destination stay."""
        self.provider = provider
        self.ports = replace(self.ports, policies=provider)

    def ref(self, run):
        return ReleaseRef(self.producer, ReleaseId.parse(f'r{run}-a1'))

    def record(self, run, members):
        """The --record of register-release, as the release-register wrapper builds it."""
        return {'producer': {'repository': self.producer.repository, 'repository_id': self.producer.repository_id,
                             'owner_id': self.producer.owner_id},
                'release_id': f'r{run}-a1', 'source_sha': 'a' * 40, 'build_tag_stamp': STAMP,
                'members': [{'artifact': name, 'digest': value} for name, value in members],
                'provenance': {'source_run': str(run), 'source_attempt': '1', 'build_evidence': 'build-ref',
                               'scan_evidence': 'scan-ref', 'signature': 'sig-ref'}}

    def writer(self, argv):
        def make_records(config, environment):
            return self.records, 'cfgsha256', None, tuple(self.provider.accepted_producers())
        return self._run(argv, make_records=make_records)

    def operation(self, argv):
        return self._run(argv, compose=stand_in(self.ports))

    def _run(self, argv, **stand_ins):
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            code = main(argv, wall_clock=wall_clock(), **stand_ins)
        return code, json.loads(out.getvalue())

    def register(self, run, members):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'record.json'
            path.write_text(json.dumps(self.record(run, members)), encoding='utf-8')
            return self.writer(['register-release', '--config', CONFIG, '--env', 'DEV', '--record', str(path)])

    def evidence(self, run, consumed=None):
        """The approval evidence document of the release of ``run``, built from its record as read: one
        coverage declaration (no route gate) and one consumer smoke summary per unit, passed on every
        platform of the policy. The smoke consumed the digests of the record, except the ones ``consumed``
        gives for some members."""
        record = self.records.release_record(self.ref(run))
        release, provenance = record.release, record.provenance
        digests = {image.artifact: image.digest for image in release.images} | dict(consumed or {})
        release_id = str(release.ref.release_id)
        return {'record': 'approval-evidence', 'schema_version': 1, 'release': release_id,
                'source_sha': release.source_sha, 'source_run': provenance['source_run'],
                'source_attempt': provenance['source_attempt'],
                'coverage': [{'unit': str(unit), 'required': False, 'gate': None, 'result': None, 'members': []}
                             for unit in release.units],
                'smoke': [{'unit': str(unit), 'release': release_id, 'result': 'PASSED',
                           'platforms': dict.fromkeys(POLICY.smoke_platforms, 'PASSED'), 'run': '300', 'attempt': '1',
                           'digests': {name: digests[name] for name in unit.unit.members}} for unit in release.units],
                'sources': {'build_run': provenance['source_run']}}

    def approve(self, run, consumed=None):
        """``approve-by-policy`` through ``main``, as the workflow calls it: the revision of the package fixed,
        this destination composed, the evidence document of ``evidence``. Returns (exit code, report)."""
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'evidence.json'
            path.write_text(json.dumps(self.evidence(run, consumed)), encoding='utf-8')
            with mock.patch.object(cli, 'REVISION', REVISION):
                return self.operation(['approve-by-policy', '--config', CONFIG, '--env', 'DEV',
                                       '--op-id', f'op-promote-r{run}-a1', '--release', f'r{run}-a1',
                                       '--approved-at', APPROVED_AT, '--evidence', str(path)])

    def approval(self, run):
        return self.records.approval_record(self.ref(run), Environment.DEV)

    def plan(self, run):
        return self.operation(['plan', '--config', CONFIG, '--env', 'DEV', '--op-id', f'op-promote-r{run}-a1',
                               '--release', str(self.ref(run))])

    def promote(self, run):
        return self.operation(['promote', '--config', CONFIG, '--env', 'DEV', '--op-id', f'op-promote-r{run}-a1',
                               '--window', WINDOW, '--release', str(self.ref(run))])

    def stable(self):
        return {artifact: value for (environment, artifact), value in self.world.stable.items()
                if environment is Environment.DEV}

    def approvals(self):
        return [key for key in self.bucket.versions if '/approvals/' in key]


def cells():
    """One cell per unit of the catalog: its run number and its members with a digest of their own."""
    number = 0
    for index, unit in enumerate(canonical_units()):
        members = []
        for name in unit.members:
            number += 1
            members.append((name, digest(number)))
        yield unit, FIRST_RUN + index, members


class CatalogUnitsMatrixTests(unittest.TestCase):
    def test_every_unit_of_the_catalog_goes_from_a_registered_release_to_promoted(self):
        # One destination for the whole catalog, one unit after the other, as the DEV chains run.
        destination, promoted = Destination(), {}
        for unit, run, members in cells():
            if unit.unit_id in WITHDRAWN:
                continue      # out of the policy: test_a_unit_with_a_declared_withdrawal_is_not_promoted
            with self.subTest(unit=unit.unit_id):
                code, report = destination.register(run, members)
                self.assertEqual((code, report['write']['outcome']), (0, 'CREATED'))
                self.assertEqual(report['write']['read_back']['unit'], unit.unit_id)
                # The approval by policy, through the command line: the plan was blocked by the missing
                # approval alone, TRUST and SCAN passed for every member by its digest, and it is written.
                code, report = destination.approve(run)
                self.assertEqual((code, report['decision'], report['refusals']), (0, 'APPROVED', []), report['refusals'])
                self.assertEqual(report['plan'], {'status': 'BLOCKED', 'release_status': 'BLOCKED',
                                                  'reasons': ['APPROVAL_MISSING']})
                self.assertEqual((report['release']['units'], list(report['release']['digests'].items())),
                                 ([unit.unit_id], members))
                self.assertEqual(sorted((item['artifact'], item['digest'], item['gate'], item['status'])
                                        for item in report['verifier']),
                                 sorted((name, value, gate, 'PASSED') for name, value in members
                                        for gate in ('TRUST', 'SCAN')))
                self.assertEqual((report['write']['outcome'], report['write']['read_back']['approver']),
                                 ('CREATED', APPROVER))
                # The approval read back is of this release and of the policy, never of a person.
                record = destination.approval(run)
                self.assertEqual((record.approval.release, record.approval.environment, record.approver),
                                 (destination.ref(run), Environment.DEV, APPROVER))
                self.assertEqual(approval_policy.parse_policy_approver(record.approver), ('approval-DEV-1', REVISION))
                code, report = destination.plan(run)
                self.assertEqual((code, report['plan']['status']), (0, 'EXECUTABLE'), report['plan'])
                self.assertEqual([item['unit'] for item in report['plan']['units']], [unit.unit_id])
                code, report = destination.promote(run)
                self.assertEqual((code, report['outcome']), (0, 'DONE'), report['plan'])
                self.assertEqual([(item['unit'], item['outcome']) for item in report['execution']['units']],
                                 [(unit.unit_id, 'PROMOTED')])
                self.assertEqual(report['execution']['attempt'], 'CONCLUDED')
                promoted.update(members)
                # Each member is at stable with the digest registered, and the units before it stay.
                self.assertEqual(destination.stable(), promoted)
        # The whole catalog, whatever its size: every artifact is at stable, and nothing else is.
        self.assertTrue(promoted)
        self.assertEqual(list(promoted), [name for name in catalog_artifacts()
                                          if name.removesuffix('-dev') not in WITHDRAWN])
        self.assertEqual(destination.stable(), promoted)

    def test_the_catalog_has_nine_units_of_two_members(self):
        # The owner's criterion names the catalog the matrix must cover: nine units, two members each.
        # Twelve units since D11 (#211); the name keeps the ID of the base.
        self.assertEqual([len(unit.members) for unit in canonical_units()], [2] * 12)

    def test_a_unit_outside_the_promotion_policy_is_not_promoted(self):
        # A copy of policies/ with one unit taken out of promotion/DEV.json. Under it, approve-by-policy
        # refuses that unit by the plan (OUTSIDE_POLICY_SCOPE) and writes nothing. And a release approved
        # while the unit was in the policy is not promoted once it is out: the plan is blocked as
        # OUTSIDE_POLICY_SCOPE and promote exits 1 with no write.
        for unit, run, members in cells():
            if unit.unit_id in WITHDRAWN:
                continue      # not in the real policy to begin with
            with self.subTest(unit=unit.unit_id), tempfile.TemporaryDirectory() as directory:
                copy = Path(directory) / 'policies'
                shutil.copytree(POLICIES, copy)
                path = copy / 'promotion' / 'DEV.json'
                document = json.loads(path.read_text(encoding='utf-8'))
                kept = [item for item in document['units'] if item['unit'] != unit.unit_id]
                self.assertEqual(len(kept), len(document['units']) - 1, 'the real DEV policy has the unit')
                if not kept:
                    continue    # a policy of one unit cannot lose it and stay enabled (EMPTY_SCOPE)
                path.write_text(json.dumps({**document, 'units': kept}), encoding='utf-8')
                outside = Destination(policies(copy))
                self.assertEqual(outside.register(run, members)[0], 0)
                code, report = outside.approve(run)
                self.assertEqual((code, report['decision'], report['write']), (1, 'REFUSED', None))
                # The plan refuses; the verifier never runs, so TRUST and SCAN are reported as not evaluated.
                self.assertEqual([(item['gate'], item['detail']) for item in report['refusals']],
                                 [('PLAN', 'the plan blocks the release for OUTSIDE_POLICY_SCOPE'),
                                  ('TRUST', 'not evaluated'), ('SCAN', 'not evaluated')])
                self.assertIsNone(report['verifier'])
                self.assertEqual(outside.approvals(), [])
                approved = Destination()
                self.assertEqual(approved.register(run, members)[0], 0)
                self.assertEqual(approved.approve(run)[1]['decision'], 'APPROVED')
                approved.use_policies(policies(copy))
                for destination in (outside, approved):
                    code, report = destination.promote(run)
                    self.assertEqual((code, report['outcome'], report['plan']['status']), (1, 'DECLINED', 'BLOCKED'))
                    self.assertIn('OUTSIDE_POLICY_SCOPE', json.dumps(report['plan']['decisions']))
                    self.assertIsNone(report['execution'])
                    self.assertEqual((destination.stable(), destination.world.writes()), ({}, []))

    def test_a_unit_with_a_declared_withdrawal_is_not_promoted(self):
        # The real policy has no entry for it: approve-by-policy refuses it by the plan (OUTSIDE_POLICY_SCOPE),
        # writes nothing, and a promote of its release is declined with no write.
        cell = [cell for cell in cells() if cell[0].unit_id in WITHDRAWN]
        self.assertEqual([unit.unit_id for unit, _, _ in cell], list(WITHDRAWN))
        for unit, run, members in cell:
            with self.subTest(unit=unit.unit_id):
                destination = Destination()
                self.assertEqual(destination.register(run, members)[0], 0)
                code, report = destination.approve(run)
                self.assertEqual((code, report['decision'], report['write']), (1, 'REFUSED', None))
                self.assertIn('the plan blocks the release for OUTSIDE_POLICY_SCOPE',
                              [item['detail'] for item in report['refusals']])
                self.assertEqual(destination.approvals(), [])
                code, report = destination.promote(run)
                self.assertEqual((code, report['outcome'], report['plan']['status']), (1, 'DECLINED', 'BLOCKED'))
                self.assertIn('OUTSIDE_POLICY_SCOPE', json.dumps(report['plan']['decisions']))
                self.assertEqual((destination.stable(), destination.world.writes()), ({}, []))

    def test_a_wrong_member_digest_is_not_approved_and_nothing_is_promoted(self):
        # The id of the base comes back (#219 slice 1b-2). The guard of a wrong digest is now the one of
        # approve-by-policy: for every member of every unit, a consumer smoke that consumed another digest is
        # refused by the gate CONSUMER_SMOKE before the verifier, no approval is written, and without the
        # approval the plan is blocked for APPROVAL_MISSING and promote writes nothing.
        for unit, run, members in cells():
            for wrong, _ in members:
                with self.subTest(unit=unit.unit_id, member=wrong):
                    destination = Destination()
                    self.assertEqual(destination.register(run, members)[0], 0)
                    code, report = destination.approve(run, consumed={wrong: digest(10_000)})
                    self.assertEqual((code, report['decision'], report['write']), (1, 'REFUSED', None))
                    self.assertIn(('CONSUMER_SMOKE', f'{unit.unit_id}: the digests consumed are not the ones of the '
                                                     'record'),
                                  [(item['gate'], item['detail']) for item in report['refusals']])
                    self.assertIsNone(report['verifier'])
                    self.assertEqual(destination.approvals(), [])
                    code, report = destination.promote(run)
                    self.assertEqual((code, report['plan']['status']), (1, 'BLOCKED'))
                    self.assertIn('APPROVAL_MISSING', json.dumps(report['plan']['decisions']))
                    self.assertIsNone(report['execution'])
                    self.assertEqual((destination.stable(), destination.world.writes()), ({}, []))

    def test_a_release_of_two_units_is_not_registered(self):
        # F-1 (#117): what is refused is the --record of two units in the form of one unit, with the
        # single ``signature`` this destination writes. A release of two or more units carries
        # ``signatures``, one entry per unit (tests/unit/test_cli_writers_multiunidade.py).
        first, second = list(cells())[:2]
        destination = Destination()
        code, report = destination.register(first[1], first[2] + second[2])
        self.assertEqual(code, 2)
        self.assertIsNone(report['write']['outcome'])
        self.assertIn('its provenance carries signatures, one entry per unit, not signature',
                      report['write']['detail'])
        self.assertEqual(list(destination.bucket.versions), [])


if __name__ == '__main__':
    unittest.main()
