"""Request item 4: fixed markers for the account, ARNs, URIs, role, session and repository names, in the
report and in the output; a planted value never comes out, and a residue stops the report."""
import json
import os
import tempfile
import unittest

from hosted.ecr_conformance import run_conformance as rc
from hosted.ecr_conformance.tests import support

PLANTED = (support.ACCOUNT, support.ROLE_NAME, support.SESSION, support.REPOSITORY, support.ABSENT,
           support.CALLER_ARN, support.ROLE_ARN, f'{support.ACCOUNT}.dkr.ecr.us-east-1.amazonaws.com')


class MaskerTests(unittest.TestCase):
    def setUp(self):
        self.masker = rc.Masker(support.config())

    def test_each_kind_becomes_its_marker(self):
        text = (f'{support.CALLER_ARN} {support.ROLE_ARN} arn:aws:ecr:us-east-1:{support.ACCOUNT}:repository/'
                f'{support.REPOSITORY} {support.ACCOUNT}.dkr.ecr.us-east-1.amazonaws.com/{support.REPOSITORY} '
                f'{support.ACCOUNT} {support.ROLE_NAME} {support.SESSION} {support.ABSENT} {support.REPOSITORY} '
                f'111122223333')
        masked = self.masker(text)
        self.assertEqual(masked, '<ARN> <ARN> <ARN> <REPOSITORY_URI> <ACCOUNT> <ROLE> <SESSION> <ABSENT_REPOSITORY> '
                                 '<REPOSITORY> <ACCOUNT>')
        self.assertEqual(self.masker.residue(masked), [])

    def test_the_absent_name_is_masked_before_the_name_it_contains(self):
        self.assertEqual(self.masker(support.ABSENT), '<ABSENT_REPOSITORY>')

    def test_digests_and_tags_stay(self):
        digest = 'sha256:' + '0' * 64
        text = f'{digest} ki10-window-A stable us-east-1'
        self.assertEqual(self.masker(text), text)

    def test_the_residue_names_the_kind_never_the_value(self):
        residue = self.masker.residue(f'x{support.ACCOUNT}y arn:aws:x {support.REPOSITORY} a.dkr.ecr.b')
        self.assertEqual(sorted(residue), sorted(['twelve-digit number', 'ARN', 'registry URI', 'name <REPOSITORY>']))
        self.assertNotIn(support.ACCOUNT, ' '.join(residue))

    def test_a_residue_writes_no_report(self):
        base = tempfile.mkdtemp(prefix='ki10-mask-')
        self.addCleanup(lambda: __import__('shutil').rmtree(base, ignore_errors=True))
        out = os.path.join(base, 'report')
        report = {'window': 'w', 'started_at': 's', 'finished_at': 'f', 'contract': 'c', 'exit_code': 0,
                  'runner': {'sha': 's', 'versions': {}}, 'leak': f'z{support.ACCOUNT}z'}
        residue = rc.write_report(report, out, self.masker)
        self.assertEqual(residue, 'twelve-digit number')
        self.assertEqual(os.listdir(out), ['report-refused.json'])
        with open(os.path.join(out, 'report-refused.json')) as handle:
            self.assertNotIn(support.ACCOUNT, handle.read())


class PlantedTests(support.OfflineCase):
    def assertNothingPlanted(self):
        for name, text in self.last_texts.items():
            for value in PLANTED:
                with self.subTest(output=name, value=value[:16]):
                    self.assertNotIn(value, text)

    def test_values_planted_in_every_error_message_never_come_out(self):
        ecr = support.FakeEcr(extra_message=' ' + ' '.join(PLANTED))
        code, report, _ = self.run_main(ecr)
        self.assertEqual(code, rc.EXIT_OK)
        self.assertIn('<ARN>', self.last_texts['report.json'])
        self.assertNothingPlanted()

    def test_values_of_a_divergent_identity_never_come_out(self):
        sts = support.FakeSts(arn=f'arn:aws:sts::{support.ACCOUNT}:assumed-role/{support.ROLE_NAME}/planted-session')
        code, _, _ = self.run_main(support.FakeEcr(), sts)
        self.assertEqual(code, rc.EXIT_NO_GO)
        self.assertNothingPlanted()
        for text in self.last_texts.values():
            self.assertNotIn('planted-session', text)

    def test_the_identity_checks_keep_only_their_result(self):
        _, report, _ = self.run_main(support.FakeEcr())
        text = json.dumps(report['identity'])
        self.assertNotIn('Arn"', text.replace('"check"', ''))
        self.assertEqual({check['result'] for check in report['identity']['checks']}, {rc.CONFORME})


if __name__ == '__main__':
    unittest.main()
