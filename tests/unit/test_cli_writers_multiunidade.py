"""register-release and approve for a release of two or more units (CL-12 recorte DEV §4; F-1, #117).

Everything goes through the real command line (``main``), over the destination of
``tests/contracts/test_catalog_units_matrix.py``: the record adapter and its codec over the KI-04
model bucket, the catalog and the files of ``policies/`` are real; the states, the receipts, the
registry, the verifier and the clock are the use-case fakes. Nothing here proves S3, ECR, STS or
cosign, and no workflow runs. No build produces a release of several units yet (F-2): the
``--record`` below is written by the test, in the form the release-register wrapper will build.

Every digest, run number and signature reference here is a synthetic fixture (``digest(n)`` is the
number ``n`` in 64 hex digits): none names a real image, a real signature or a real run.
"""
from contextlib import redirect_stderr
from datetime import datetime
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from distroless_factory.adapters.release_codec import encode_approval, encode_release
from distroless_factory.catalog.units import canonical_units
from distroless_factory.cli import main
from distroless_factory.lifecycle.identity import BuildTag
from distroless_factory.lifecycle.model import Approval, Environment, ImageCandidate, Release
from tests.contracts.test_catalog_units_matrix import (
    APPROVED_AT, APPROVER, CONFIG, STAMP, Destination, digest,
)
from tests.unit.composition_fakes import wall_clock

DEV = Environment.DEV
RUN = 8001
UNITS = {unit.unit_id: unit for unit in canonical_units()}
SIGN_RUN = 'sign-dev/run-8002'
OUTSIDE = 'ruby3-4'                      # an artifact name the catalog does not have


def members_of(*unit_ids, first=1):
    """The members of the named units, in the order given, each with a digest of its own."""
    names = [name for unit_id in unit_ids for name in UNITS[unit_id].members]
    return [(name, digest(first + index)) for index, name in enumerate(names)]


# A-1 of Q-2, the decision in force: go1-26 names its sign-dev run, python3-14 names none.
A1 = {'go1-26': SIGN_RUN, 'python3-14': None}
TWO = members_of('go1-26', 'python3-14')


class Chain(Destination):
    """The destination of the matrix, with a --record of any form and a release of several units."""

    def key(self, run, kind='releases'):
        producer = self.producer
        return f'v2/DEV/{kind}/{producer.repository_id}-{producer.owner_id}/r{run}-a1.json'

    def multi_record(self, run, members, signatures):
        value = self.record(run, members)
        del value['provenance']['signature']
        value['provenance']['signatures'] = signatures
        return value

    def register_record(self, value):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'record.json'
            path.write_text(json.dumps(value), encoding='utf-8')
            return self.writer(['register-release', '--config', CONFIG, '--env', 'DEV', '--record', str(path)])

    def register_units(self, run=RUN, members=TWO, signatures=A1):
        return self.register_record(self.multi_record(run, members, signatures))

    def release(self, run, members):
        ref = self.ref(run)
        tag = BuildTag(STAMP, ref.release_id)
        return Release(ref, 'a' * 40, tuple(ImageCandidate(name, value, tag) for name, value in members))

    def stored(self, run, kind='releases'):
        return self.bucket.get_object(self.key(run, kind)).body


def provenance(run, signatures):
    return {'source_run': str(run), 'source_attempt': '1', 'build_evidence': 'build-ref',
            'scan_evidence': 'scan-ref', 'signatures': signatures}


class RegisterSeveralUnitsTests(unittest.TestCase):
    """§4.2, §4.3 and §4.8-6: the --record of two or more units, and the report of the writer."""

    def test_a_release_of_two_units_is_registered_once_and_read_back(self):
        chain = Chain()
        code, report = chain.register_units()
        self.assertEqual((code, report['write']['outcome']), (0, 'CREATED'), report['write']['detail'])
        # The report shows every unit, in catalog order, and the digest of every member.
        self.assertEqual(report['write']['read_back'],
                         {'release_id': f'r{RUN}-a1', 'units': ['go1-26', 'python3-14'], 'digests': dict(TWO)})
        # What is stored is the one schema 2 document of that release, byte for byte.
        expected = encode_release(chain.release(RUN, TWO), provenance(RUN, A1))
        self.assertEqual(chain.stored(RUN), expected)
        value = json.loads(expected)
        self.assertEqual((value['schema_version'], value['units']), (2, ['go1-26', 'python3-14']))
        self.assertEqual(value['provenance']['signatures'], A1)
        self.assertEqual(list(chain.bucket.versions), [chain.key(RUN)])
        # The identical second register is idempotent, with the same report of the units.
        code, again = chain.register_units()
        self.assertEqual((code, again['write']['outcome']), (0, 'ALREADY_PRESENT'))
        self.assertEqual(again['write']['read_back'], report['write']['read_back'])
        self.assertEqual(chain.stored(RUN), expected)
        self.assertEqual(len(chain.bucket.list_object_versions(chain.key(RUN)).versions), 1)

    def test_a_divergent_second_register_is_a_conflict_and_changes_nothing(self):
        other_digest = [(name, digest(99) if name == 'python3-14-dev' else value) for name, value in TWO]
        for name, members, signatures in (('another digest of one member', other_digest, A1),
                                          ('a reference where there was none', TWO, {**A1, 'python3-14': SIGN_RUN}),
                                          ('one unit more', members_of('go1-26', 'python3-13', 'python3-14'),
                                           {**A1, 'python3-13': None})):
            with self.subTest(divergent=name):
                chain = Chain()
                chain.register_units()
                before = chain.stored(RUN)
                code, report = chain.register_units(members=members, signatures=signatures)
                self.assertEqual((code, report['write']['outcome']), (3, None))
                self.assertIn('RecordConflict', report['write']['detail'])
                self.assertEqual(chain.stored(RUN), before)

    def test_the_report_of_one_unit_keeps_unit_and_has_no_units(self):
        for unit in canonical_units():
            with self.subTest(unit=unit.unit_id):
                chain = Chain()
                members = members_of(unit.unit_id)
                code, report = chain.register(RUN, members)
                self.assertEqual((code, report['write']['outcome']), (0, 'CREATED'))
                self.assertEqual(report['write']['read_back'],
                                 {'release_id': f'r{RUN}-a1', 'unit': unit.unit_id, 'digests': dict(members)})
                self.assertEqual(json.loads(chain.stored(RUN))['schema_version'], 1)

    def test_three_units_and_the_whole_catalog_are_registered_in_catalog_order(self):
        every = [unit.unit_id for unit in canonical_units()]
        for unit_ids in (['go1-26', 'python3-13', 'python3-14'], every):
            with self.subTest(units=len(unit_ids)):
                chain = Chain()
                signatures = {unit_id: SIGN_RUN if unit_id.startswith('go') else None for unit_id in unit_ids}
                # The members are given unit by unit from the last to the first: the units reported
                # are the ones the catalog gives the members, in its own order.
                given = members_of(*unit_ids)
                code, report = chain.register_units(members=given, signatures=signatures)
                self.assertEqual((code, report['write']['outcome']), (0, 'CREATED'), report['write']['detail'])
                self.assertEqual(report['write']['read_back']['units'], unit_ids)
                self.assertEqual(list(report['write']['read_back']['digests'].items()), given)
                self.assertNotIn('unit', report['write']['read_back'])

    def test_the_units_come_from_the_members_never_from_a_list_in_the_record(self):
        chain = Chain()
        value = chain.multi_record(RUN, TWO, A1)
        value.update(units=['go1-25', 'java21'], unit='dotnet10')        # ignored: not a field of --record
        code, report = chain.register_record(value)
        self.assertEqual((code, report['write']['outcome']), (0, 'CREATED'), report['write']['detail'])
        self.assertEqual(report['write']['read_back']['units'], ['go1-26', 'python3-14'])
        self.assertEqual(json.loads(chain.stored(RUN))['units'], ['go1-26', 'python3-14'])

    def refused(self, value, code, text):
        """The --record is refused with ``code`` and ``text``, and nothing is in the bucket."""
        chain = Chain()
        got, report = chain.register_record(value)
        self.assertEqual((got, report['write']['outcome'], report['write']['read_back']), (code, None, None),
                         report['write']['detail'])
        self.assertIn(text, report['write']['detail'])
        self.assertEqual(list(chain.bucket.versions), [])
        return report

    def test_the_two_forms_of_the_signature_pointer_are_never_exchanged_nor_combined(self):
        chain = Chain()
        one, two = members_of('go1-26'), TWO
        both = 'carries both provenance.signature and provenance.signatures'
        # Two units in the form of one unit, with or without the right form next to it.
        self.refused(chain.record(RUN, two), 2, 'its provenance carries signatures, one entry per unit, not signature')
        value = chain.multi_record(RUN, two, A1)
        value['provenance']['signature'] = SIGN_RUN
        self.refused(value, 2, both)
        # Two units with no signature pointer at all.
        value = chain.multi_record(RUN, two, A1)
        del value['provenance']['signatures']
        self.refused(value, 2, 'its provenance carries signatures, one entry per unit, not signature')
        # One unit in the form of two or more, with or without the right form next to it.
        self.refused(chain.multi_record(RUN, one, {'go1-26': SIGN_RUN}), 2,
                     'the release has the one unit go1-26, and its provenance carries signature, not signatures')
        value = chain.record(RUN, one)
        value['provenance']['signatures'] = {'go1-26': SIGN_RUN}
        self.refused(value, 2, both)

    def test_signatures_that_break_the_rule_of_the_record_are_refused_before_any_write(self):
        chain = Chain()
        for name, signatures, text in (
                ('a unit without an entry', {'go1-26': SIGN_RUN}, 'exactly one key per unit of the release'),
                ('an entry of another unit', {**A1, 'python3-13': None}, 'exactly one key per unit of the release'),
                ('an entry of a member', {**A1, 'go1-26-dev': SIGN_RUN}, 'exactly one key per unit of the release'),
                ('every entry null', {'go1-26': None, 'python3-14': None}, 'at least one signature reference'),
                ('an empty reference', {**A1, 'python3-14': ''}, 'provenance.signatures[python3-14] must match'),
                ('a reference of two lines', {**A1, 'go1-26': 'a\nb'}, 'provenance.signatures[go1-26] must match'),
                ('a list', [SIGN_RUN, None], 'exactly one key per unit of the release'),
                ('a text', SIGN_RUN, 'exactly one key per unit of the release'),
                ('null', None, 'exactly one key per unit of the release')):
            with self.subTest(signatures=name):
                # The codec refuses the value before the storage is touched (exit 3, as a single
                # ``signature`` that is not a reference always was).
                report = self.refused(chain.multi_record(RUN, TWO, signatures), 3, text)
                self.assertTrue(report['write']['detail'].startswith('ValueError: '))

    def test_members_that_are_not_complete_units_are_not_a_release(self):
        chain = Chain()
        for name, members in (('a unit without its -dev', TWO[:3]),
                              ('a name outside the catalog', TWO + [(OUTSIDE, digest(50))]),
                              ('a member twice', TWO + TWO[:1]),
                              ('the units out of the catalog order', TWO[2:] + TWO[:2])):
            with self.subTest(members=name):
                report = self.refused(chain.multi_record(RUN, members, A1), 2, '--record is not a valid release')
                self.assertTrue(report['write']['detail'].startswith('RELEASE: '))

    def test_a_provenance_that_is_not_an_object_is_not_a_release(self):
        chain = Chain()
        for value in ('signatures', ['signatures'], None, 1):
            with self.subTest(provenance=repr(value)):
                self.refused({**chain.multi_record(RUN, TWO, A1), 'provenance': value}, 2,
                             '--record is not a valid release')


def approve_argv(chain, run, pairs):
    argv = ['approve', '--config', CONFIG, '--env', 'DEV', '--release', str(chain.ref(run)),
            '--approver', APPROVER, '--approved-at', APPROVED_AT]
    for name, value in pairs:
        argv += ['--member-digest', f'{name}={value}']
    return argv


class ApproveSeveralUnitsTests(unittest.TestCase):
    """§4.4 and §4.8-4: one digest per member of every unit, checked before the approval is written."""

    def registered(self, members=TWO, signatures=A1):
        chain = Chain()
        code, report = chain.register_units(members=members, signatures=signatures)
        self.assertEqual(code, 0, report['write']['detail'])
        return chain

    def refused(self, chain, pairs, text, run=RUN):
        code, report = chain.approve(run, pairs)
        self.assertEqual((code, report['outcome']), (2, 'INVALID_INVOCATION'), report['write']['detail'])
        self.assertEqual((report['write']['outcome'], report['write']['read_back']), (None, None))
        self.assertIn(text, report['write']['detail'])
        self.assertEqual(chain.approvals(), [])
        return report

    def test_a_release_of_two_units_is_approved_with_the_digests_of_its_four_members(self):
        chain = self.registered()
        code, report = chain.approve(RUN, TWO)
        self.assertEqual((code, report['write']['outcome']), (0, 'CREATED'), report['write']['detail'])
        read_back = report['write']['read_back']
        self.assertEqual(sorted(read_back), ['approved_at', 'approver', 'digests', 'release_id', 'release_sha256'])
        # The evidence: the digest of every member of the two units, in catalog order, and the
        # SHA-256 of the release re-read, which is the one of the bytes stored.
        self.assertEqual(list(read_back['digests'].items()), TWO)
        self.assertEqual(read_back['release_sha256'], hashlib.sha256(chain.stored(RUN)).hexdigest())
        self.assertEqual((read_back['release_id'], read_back['approver']), (f'r{RUN}-a1', APPROVER))
        # The approval record did not change: schema 1, the same fields, one approval for the release.
        stored = chain.stored(RUN, 'approvals')
        self.assertEqual(stored, encode_approval(
            Approval(chain.ref(RUN), DEV, datetime.fromisoformat(APPROVED_AT)), APPROVER))
        value = json.loads(stored)
        self.assertEqual(sorted(value), ['approved_at', 'approver', 'environment', 'record', 'release',
                                         'schema_version'])
        self.assertEqual((value['record'], value['schema_version'], value['environment']), ('approval', 1, 'DEV'))
        self.assertEqual(chain.approvals(), [chain.key(RUN, 'approvals')])
        # The identical second approval is idempotent.
        code, report = chain.approve(RUN, TWO)
        self.assertEqual((code, report['write']['outcome']), (0, 'ALREADY_PRESENT'))

    def test_the_order_of_the_member_digests_does_not_matter(self):
        chain = self.registered()
        code, report = chain.approve(RUN, list(reversed(TWO)))
        self.assertEqual((code, report['write']['outcome']), (0, 'CREATED'), report['write']['detail'])
        self.assertEqual(list(report['write']['read_back']['digests'].items()), TWO)

    def test_three_units_are_approved_with_the_digests_of_every_member(self):
        unit_ids = ['go1-26', 'python3-13', 'python3-14']
        members = members_of(*unit_ids)
        chain = self.registered(members, {'go1-26': SIGN_RUN, 'python3-13': None, 'python3-14': None})
        self.refused(chain, members[:4], "digest missing for ['python3-14', 'python3-14-dev']")
        code, report = chain.approve(RUN, members)
        self.assertEqual((code, report['write']['outcome']), (0, 'CREATED'), report['write']['detail'])
        self.assertEqual(list(report['write']['read_back']['digests'].items()), members)

    def test_a_missing_digest_is_refused_before_any_write(self):
        expected = ' and '.join(name for name, _ in TWO)
        for absent, _ in TWO:
            with self.subTest(absent=absent):
                chain = self.registered()
                report = self.refused(chain, [pair for pair in TWO if pair[0] != absent],
                                      f"digest missing for ['{absent}'], not a member: []")
                self.assertIn(f'the units go1-26, python3-14 have the members {expected}', report['write']['detail'])
        for name, pairs, missing in (('the first unit only', TWO[:2], ['python3-14', 'python3-14-dev']),
                                     ('the second unit only', TWO[2:], ['go1-26', 'go1-26-dev'])):
            with self.subTest(digests=name):
                self.refused(self.registered(), pairs, f'digest missing for {missing}, not a member: []')

    def test_an_extra_digest_is_refused_before_any_write(self):
        for extra in ('python3-13', 'go1-25-dev', OUTSIDE):
            with self.subTest(extra=extra):
                self.refused(self.registered(), TWO + [(extra, digest(50))],
                             f"digest missing for [], not a member: ['{extra}']")
            with self.subTest(extra=extra, digests='in place of a member'):
                self.refused(self.registered(), TWO[:3] + [(extra, TWO[3][1])],
                             f"digest missing for ['python3-14-dev'], not a member: ['{extra}']")

    def test_a_member_named_twice_is_a_usage_error(self):
        chain = self.registered()
        for repeated in (TWO + TWO[:1], TWO + [(TWO[2][0], digest(99))], [(TWO[3][0], digest(99))] + TWO):
            with self.subTest(repeated=[name for name, _ in repeated]):
                name = next(name for index, (name, _) in enumerate(repeated)
                            if name in [other for other, _ in repeated[:index]])
                err = io.StringIO()
                with self.assertRaises(SystemExit) as caught:
                    with redirect_stderr(err):
                        main(approve_argv(chain, RUN, repeated), wall_clock=wall_clock(),
                             make_records=lambda config, environment: self.fail('composed'))
                self.assertEqual(caught.exception.code, 2)
                self.assertIn(f'--member-digest names {name} more than once', err.getvalue())
                self.assertEqual(chain.approvals(), [])

    def test_digests_swapped_between_members_are_refused_before_any_write(self):
        (go, one), (go_dev, two), (python, three), (python_dev, four) = TWO
        for name, pairs, diverged in (
                ('inside one unit', [(go, two), (go_dev, one), (python, three), (python_dev, four)],
                 f'{go}, {go_dev}'),
                ('between the two units', [(go, three), (go_dev, two), (python, one), (python_dev, four)],
                 f'{go}, {python}'),
                ('the two units exchanged', [(go, three), (go_dev, four), (python, one), (python_dev, two)],
                 f'{go}, {go_dev}, {python}, {python_dev}')):
            with self.subTest(swapped=name):
                self.refused(self.registered(), pairs,
                             f'the registered digest of {diverged} differs from the one given')

    def test_one_divergent_digest_is_refused_before_any_write(self):
        for wrong, _ in TWO:
            with self.subTest(member=wrong):
                pairs = [(name, digest(99) if name == wrong else value) for name, value in TWO]
                self.refused(self.registered(), pairs, f'the registered digest of {wrong} differs from the one given')

    def test_the_digests_of_another_release_are_refused_before_any_write(self):
        chain = self.registered()
        other = members_of('go1-26', 'python3-14', first=11)
        code, report = chain.register_units(run=RUN + 1, members=other)
        self.assertEqual(code, 0, report['write']['detail'])
        named = ', '.join(name for name, _ in TWO)
        self.refused(chain, other, f'the registered digest of {named} differs from the one given')
        self.refused(chain, TWO, f'the registered digest of {named} differs from the one given', run=RUN + 1)

    def test_a_release_that_is_not_registered_is_refused(self):
        chain = self.registered()
        self.refused(chain, TWO, 'no Release is registered for this identifier', run=RUN + 1)

    def test_the_go_aliases_refuse_a_release_of_two_units(self):
        chain = self.registered()
        go = dict(TWO)
        argv = ['approve', '--config', CONFIG, '--env', 'DEV', '--release', str(chain.ref(RUN)),
                '--approver', APPROVER, '--approved-at', APPROVED_AT,
                '--go-digest', go['go1-26'], '--go-dev-digest', go['go1-26-dev']]
        code, report = chain.writer(argv)
        self.assertEqual((code, report['write']['outcome']), (2, None))
        self.assertIn("the registered unit is ['go1-26', 'python3-14'], not the go1-26 unit",
                      report['write']['detail'])
        self.assertEqual(chain.approvals(), [])

    def test_the_approval_of_one_unit_reports_what_it_always_did(self):
        chain = Chain()
        members = members_of('python3-14')
        self.assertEqual(chain.register(RUN, members)[0], 0)
        report = self.refused(chain, members[:1], "digest missing for ['python3-14-dev'], not a member: []")
        self.assertIn('the unit python3-14 has the members python3-14 and python3-14-dev', report['write']['detail'])
        code, report = chain.approve(RUN, members)
        self.assertEqual((code, report['write']['outcome']), (0, 'CREATED'))
        self.assertEqual(report['write']['read_back']['release_sha256'],
                         hashlib.sha256(chain.stored(RUN)).hexdigest())


class TwoUnitChainThroughTheCommandLineTests(unittest.TestCase):
    """The R2 example through ``main``: one release, one approval, one operation, per-unit outcomes.

    The registry, the verifier, the states and the receipts are the fakes: what is shown is that the
    command line reads the record of two units it wrote and plans and executes over it. It is not
    a promotion in AWS, and the partial result of the attestation (F-3) is not exercised.
    """

    def approved(self):
        chain = Chain()
        self.assertEqual(chain.register_units()[0], 0)
        self.assertEqual(chain.approve(RUN, TWO)[0], 0)
        return chain

    def outcomes(self, report):
        return [(item['unit'], item['outcome']) for item in report['execution']['units']]

    def test_the_plan_reads_the_two_units_of_the_registered_release(self):
        chain = self.approved()
        code, report = chain.plan(RUN)
        self.assertEqual((code, report['plan']['status']), (0, 'EXECUTABLE'), report['plan'])
        self.assertEqual([item['unit'] for item in report['plan']['units']], ['go1-26', 'python3-14'])
        self.assertEqual(report['plan']['release']['units'], ['go1-26', 'python3-14'])
        self.assertEqual(chain.world.writes(), [])

    def test_the_two_units_are_promoted_in_one_operation(self):
        chain = self.approved()
        code, report = chain.promote(RUN)
        self.assertEqual((code, report['outcome']), (0, 'DONE'), report['plan'])
        self.assertEqual(self.outcomes(report), [('go1-26', 'PROMOTED'), ('python3-14', 'PROMOTED')])
        self.assertEqual(chain.stable(), dict(TWO))

    def test_a_local_failure_of_python_does_not_stop_go_and_is_never_reported_promoted(self):
        chain = self.approved()
        chain.world.lost_writes = {'python3-14-dev'}             # the stable write of one member is lost
        code, report = chain.promote(RUN)
        self.assertEqual((code, report['outcome']), (1, 'DECLINED'), report['plan'])
        self.assertEqual(report['execution']['attempt'], 'CONCLUDED')
        self.assertEqual(self.outcomes(report), [('go1-26', 'PROMOTED'), ('python3-14', 'FAILED')])
        self.assertEqual(report['execution']['promoted'], ['go1-26'])
        stable = chain.stable()
        self.assertEqual({name: stable[name] for name in UNITS['go1-26'].members}, dict(TWO[:2]))
        self.assertNotIn('python3-14-dev', stable)

    def test_without_the_approval_of_the_release_no_unit_is_promoted(self):
        chain = Chain()
        self.assertEqual(chain.register_units()[0], 0)
        # An approval refused for one wrong digest leaves the whole release without approval.
        wrong = [(name, digest(99) if name == 'python3-14-dev' else value) for name, value in TWO]
        self.assertEqual(chain.approve(RUN, wrong)[0], 2)
        code, report = chain.promote(RUN)
        self.assertEqual((code, report['plan']['status']), (1, 'BLOCKED'))
        self.assertIn('APPROVAL_MISSING', json.dumps(report['plan']['decisions']))
        self.assertIsNone(report['execution'])
        self.assertEqual((chain.stable(), chain.world.writes()), ({}, []))

    def test_an_old_one_unit_release_and_a_two_unit_release_are_planned_by_the_same_reader(self):
        chain = self.approved()
        old = members_of('go1-25', first=21)
        self.assertEqual(chain.register(RUN - 1, old)[0], 0)
        self.assertEqual(chain.approve(RUN - 1, old)[0], 0)
        self.assertEqual(json.loads(chain.stored(RUN - 1))['schema_version'], 1)
        self.assertEqual(json.loads(chain.stored(RUN))['schema_version'], 2)
        code, report = chain.plan(RUN - 1)
        self.assertEqual((code, report['plan']['status']), (0, 'EXECUTABLE'), report['plan'])
        self.assertEqual([item['unit'] for item in report['plan']['units']], ['go1-25'])
        code, report = chain.plan(RUN)
        self.assertEqual((code, report['plan']['status']), (0, 'EXECUTABLE'), report['plan'])
        self.assertEqual([item['unit'] for item in report['plan']['units']], ['go1-26', 'python3-14'])


if __name__ == '__main__':
    unittest.main()
