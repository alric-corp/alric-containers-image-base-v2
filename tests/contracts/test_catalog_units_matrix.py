"""The owner's criterion of #123 (KI-21, 123b): each unit of the catalog, offline, up to PROMOTED.

For every unit of ``canonical_units()``, with no number written, a Release is registered by the CLI
writer over the model bucket, approved, and planned and promoted through the real command line
(``main``). What is real: the command line, the catalog, the record adapter and its codec, and the
files of ``policies/`` (the promotion policy of DEV, the accepted producer, the quarantine). ``plan``
and ``promote`` read the records through the very adapter the writers wrote through, over the same
bucket, so they read what was written.

The approval. Since #219, slice 1b-2, an approval of DEV is written only by policy: the writer of an
approval given by a person (``approve``) was retired. Here the approval is written through the same
record adapter, ``create_approval``, with an approver in the form the policy writes
(``policy:<id>@<revision>``, the revision a synthetic one), and read back. It is not written by
``approve-by-policy``: the command, its gates and its evidence are held by
``tests/unit/test_cli_approval_policy.py``, and the plan and the promotion read only that an approval
of the release exists, never who wrote it.

What is a double: the bucket is the KI-04 reference model, and the states, the receipts, the
registry, the verifier and the clock are the use-case fakes of ``tests/unit``. Nothing here proves
S3, ECR, STS, cosign or Trivy, and no workflow runs: the real chain of each unit is another item.
"""
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from datetime import datetime
import io
import json
from pathlib import Path
import shutil
import tempfile
import unittest

from distroless_factory.adapters.file_policies import FilePolicies
from distroless_factory.adapters.s3_releases import S3ReleaseRecords
from distroless_factory.catalog.units import canonical_units, catalog_artifacts
from distroless_factory.cli import main
from distroless_factory.drivers.policy_files import PolicyDirectory
from distroless_factory.lifecycle import approval_policy
from distroless_factory.lifecycle.identity import ReleaseId, ReleaseRef
from distroless_factory.lifecycle.model import Approval, Environment
from distroless_factory.lifecycle.ports import CreateOutcome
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
# The approver an approval by policy of DEV records, with a synthetic revision of the package.
REVISION = 'c' * 40
APPROVER = approval_policy.policy_approver(approval_policy.policy_for(Environment.DEV).policy_id, REVISION)
FIRST_RUN = 7001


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

    def approve(self, run):
        """The approval of the release, written as approve-by-policy writes it: create-once through the
        record adapter, with the approver of the policy. Returns the outcome of the write."""
        approval = Approval(self.ref(run), Environment.DEV, datetime.fromisoformat(APPROVED_AT))
        return self.records.create_approval(approval, APPROVER)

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
            with self.subTest(unit=unit.unit_id):
                code, report = destination.register(run, members)
                self.assertEqual((code, report['write']['outcome']), (0, 'CREATED'))
                self.assertEqual(report['write']['read_back']['unit'], unit.unit_id)
                self.assertEqual(destination.approve(run), CreateOutcome.CREATED)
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
        self.assertEqual(list(promoted), list(catalog_artifacts()))
        self.assertEqual(destination.stable(), promoted)

    def test_the_catalog_has_nine_units_of_two_members(self):
        # The owner's criterion names the catalog the matrix must cover: nine units, two members each.
        self.assertEqual([len(unit.members) for unit in canonical_units()], [2] * 9)

    def test_a_unit_outside_the_promotion_policy_is_not_promoted(self):
        # A copy of policies/ with one unit taken out of promotion/DEV.json: that unit is registered
        # and approved, its plan is blocked as OUTSIDE_POLICY_SCOPE and promote exits 1 with no write.
        for unit, run, members in cells():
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
                destination = Destination(policies(copy))
                self.assertEqual(destination.register(run, members)[0], 0)
                self.assertEqual(destination.approve(run), CreateOutcome.CREATED)
                code, report = destination.promote(run)
                self.assertEqual((code, report['outcome'], report['plan']['status']), (1, 'DECLINED', 'BLOCKED'))
                self.assertIn('OUTSIDE_POLICY_SCOPE', json.dumps(report['plan']['decisions']))
                self.assertIsNone(report['execution'])
                self.assertEqual((destination.stable(), destination.world.writes()), ({}, []))

    def test_a_unit_without_an_approval_is_not_promoted(self):
        # Until #219 slice 1b-2 this was "a wrong member digest is not approved and nothing is promoted":
        # the refusal of a wrong digest was a guard of the retired approve, and left with it. What the
        # promotion of each unit holds stays: without the approval of its release the plan is blocked
        # for APPROVAL_MISSING, and promote writes nothing.
        for unit, run, members in cells():
            with self.subTest(unit=unit.unit_id):
                destination = Destination()
                self.assertEqual(destination.register(run, members)[0], 0)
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
