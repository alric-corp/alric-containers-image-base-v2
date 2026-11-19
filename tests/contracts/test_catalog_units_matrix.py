"""The owner's criterion of #123 (KI-21, 123b): each unit of the catalog, offline, up to PROMOTED.

For every unit of ``canonical_units()``, with no number written, a Release is registered by the CLI
writer over the model bucket, approved with one ``--member-digest`` per member, and planned and
promoted through the real command line (``main``). What is real: the command line, the catalog, the
record adapter and its codec, and the files of ``policies/`` (the promotion policy of DEV, the
accepted producer, the quarantine). ``plan`` and ``promote`` read the records through the very
adapter the writers wrote through, over the same bucket, so they read what was written.

What is a double: the bucket is the KI-04 reference model, and the states, the receipts, the
registry, the verifier and the clock are the use-case fakes of ``tests/unit``. Nothing here proves
S3, ECR, STS, cosign or Trivy, and no workflow runs: the real chain of each unit is another item.
"""
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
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
APPROVER = 'owner:1'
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

    def approve(self, run, members):
        argv = ['approve', '--config', CONFIG, '--env', 'DEV', '--release', str(self.ref(run)),
                '--approver', APPROVER, '--approved-at', APPROVED_AT]
        for name, value in members:
            argv += ['--member-digest', f'{name}={value}']
        return self.writer(argv)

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
                code, report = destination.approve(run, members)
                self.assertEqual((code, report['write']['outcome']), (0, 'CREATED'), report['write']['detail'])
                self.assertEqual(list(report['write']['read_back']['digests'].items()), members)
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
        # Twelve units since D11 (#211); the name keeps the ID of the base.
        self.assertEqual([len(unit.members) for unit in canonical_units()], [2] * 12)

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
                self.assertEqual(destination.approve(run, members)[0], 0)
                code, report = destination.promote(run)
                self.assertEqual((code, report['outcome'], report['plan']['status']), (1, 'DECLINED', 'BLOCKED'))
                self.assertIn('OUTSIDE_POLICY_SCOPE', json.dumps(report['plan']['decisions']))
                self.assertIsNone(report['execution'])
                self.assertEqual((destination.stable(), destination.world.writes()), ({}, []))

    def test_a_wrong_member_digest_is_not_approved_and_nothing_is_promoted(self):
        for unit, run, members in cells():
            for wrong, _ in members:
                with self.subTest(unit=unit.unit_id, member=wrong):
                    destination = Destination()
                    self.assertEqual(destination.register(run, members)[0], 0)
                    given = [(name, digest(10_000) if name == wrong else value) for name, value in members]
                    code, report = destination.approve(run, given)
                    self.assertEqual((code, report['write']['outcome']), (2, None))
                    self.assertIn(f'the registered digest of {wrong} differs', report['write']['detail'])
                    self.assertEqual(destination.approvals(), [])
                    # Without the approval the plan is blocked, and promote writes nothing.
                    code, report = destination.promote(run)
                    self.assertEqual((code, report['plan']['status']), (1, 'BLOCKED'))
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
