"""Withdrawal lists: parsing, exact matching and the forms that are not exact."""
import unittest

from tools.wolfi_monitor import withdrawals
from tools.wolfi_monitor.tests import read_fixture


def parsed(text):
    return withdrawals.parse_list(text.encode('utf-8'))


class ParseListTest(unittest.TestCase):
    def test_real_excerpt_is_complete_and_exact(self):
        result = withdrawals.parse_list(read_fixture('lista-amostra.txt'))
        self.assertEqual(result['status'], 'complete')
        self.assertEqual(result['counts']['lines'], 20)
        self.assertEqual(result['counts']['exact_unique'], 20)
        self.assertEqual(result['counts']['without_version'], 0)

    def test_crlf_bom_blank_and_duplicate_lines(self):
        result = parsed('﻿zlib-1.3.1-r0.apk\r\n\r\nzlib-1.3.1-r0.apk\r\n  tzdata-2026e-r0.apk  \r\n')
        c = result['counts']
        self.assertEqual((c['lines'], c['blank'], c['exact'], c['exact_unique'], c['duplicates']), (4, 1, 3, 2, 1))
        self.assertIn('zlib-1.3.1-r0.apk', result['exact'])
        self.assertIn('tzdata-2026e-r0.apk', result['exact'])

    def test_empty_list(self):
        result = parsed('')
        self.assertEqual(result['status'], 'complete')
        self.assertEqual(result['counts']['lines'], 0)

    def test_line_that_is_not_a_token_makes_the_list_partial(self):
        result = parsed('zlib-1.3.1-r0.apk\nzlib 1.3.1-r0\n# comentário\n')
        self.assertEqual(result['status'], 'partial')
        self.assertEqual(result['counts']['unparsed'], 2)
        self.assertEqual(result['unparsed_samples'], ['zlib 1.3.1-r0', '# comentário'])

    def test_non_utf8_is_an_error(self):
        with self.assertRaises(withdrawals.ListError):
            withdrawals.parse_list(b'\xff\xfe\x00z')


class MatchTest(unittest.TestCase):
    def setUp(self):
        self.real = withdrawals.parse_list(read_fixture('lista-amostra.txt'))

    def test_exact_file_name_is_a_hit(self):
        self.assertEqual(withdrawals.match('busybox', '1.37.0-r53', self.real), ('hit', ['busybox-1.37.0-r53.apk']))

    def test_revision_suffix_is_exact(self):
        # -r5 is not -r53, -r50 is absent from the list, and -r53 is not -r530
        self.assertEqual(withdrawals.match('busybox', '1.37.0-r5', self.real)[0], 'miss')
        self.assertEqual(withdrawals.match('busybox', '1.37.0-r50', self.real)[0], 'miss')
        self.assertEqual(withdrawals.match('busybox', '1.37.0-r530', self.real)[0], 'miss')

    def test_names_sharing_a_prefix_do_not_match(self):
        # busybox-full-1.37.0-r57 is listed; busybox 1.37.0-r57 is not
        self.assertEqual(withdrawals.match('busybox', '1.37.0-r57', self.real)[0], 'miss')
        self.assertEqual(withdrawals.match('busybox-full', '1.37.0-r57', self.real)[0], 'hit')

    def test_name_with_digits_and_hyphens(self):
        self.assertEqual(withdrawals.match('nodejs-22', '22.16.0-r1', self.real)[0], 'hit')
        self.assertEqual(withdrawals.match('nodejs-22', '22.23.2-r1', self.real)[0], 'miss')
        self.assertEqual(withdrawals.match('openjdk-21-jre', '21.0.12.1-r2', self.real)[0], 'miss')
        self.assertEqual(withdrawals.match('openjdk-21-jre', '21.0.10-r7', self.real)[0], 'hit')

    def test_entry_without_version_makes_the_name_inconclusive(self):
        result = parsed('nodejs-22.apk\n')
        self.assertEqual(result['counts']['without_version'], 1)
        self.assertEqual(withdrawals.match('nodejs-22', '22.23.2-r1', result), ('inconclusive', ['nodejs-22.apk']))
        # every hyphen prefix is a possible name, so "nodejs" is inconclusive too
        self.assertEqual(withdrawals.match('nodejs', '18.0.0-r0', result)[0], 'inconclusive')
        self.assertEqual(withdrawals.match('nodejs-24', '24.22.1-r2', result)[0], 'miss')

    def test_version_without_revision_is_not_exact(self):
        result = parsed('zlib-1.3.1.apk\nzlib-1.3.1-r0\n')
        self.assertEqual(result['counts']['exact'], 0)
        self.assertEqual(result['counts']['without_version'], 2)
        self.assertEqual(withdrawals.match('zlib', '1.3.1-r0', result)[0], 'inconclusive')
        self.assertEqual(withdrawals.match('zlib-ng', '1.3.1-r0', result)[0], 'miss')

    def test_hyphen_prefixes(self):
        self.assertEqual(withdrawals.hyphen_prefixes('a-b-1.0'), {'a', 'a-b', 'a-b-1.0'})
        self.assertEqual(withdrawals.hyphen_prefixes('-x'), {'-x'})


class PagesTest(unittest.TestCase):
    def test_attachment_of_the_november_notice(self):
        page = read_fixture('discussao-78775-amostra.html').decode()
        found = withdrawals.attachments(page)
        self.assertEqual([a['file_id'] for a in found], ['34030887'])
        self.assertEqual(found[0]['date_in_name'], '2026-11-11')
        self.assertTrue(withdrawals.is_notice(withdrawals.page_title(page)))

    def test_file_names_vary_between_notices(self):
        found = withdrawals.attachments(read_fixture('discussao-63043-amostra.html').decode())
        self.assertEqual([a['filename'] for a in found],
                         ['wolfi-packages-scheduled-for-removal-sept-2025.txt', 'withdrawn-packages.txt'])
        self.assertEqual([a['date_in_name'] for a in found], [None, None])

    def test_non_text_attachments_are_ignored_and_links_deduplicated(self):
        page = ('<a href="https://github.com/user-attachments/files/1/a.txt">x</a>'
                '<a href="https://github.com/user-attachments/files/1/a.txt">x</a>'
                '<a href="https://github.com/user-attachments/files/2/shot.png">y</a>')
        self.assertEqual([a['url'] for a in withdrawals.attachments(page)],
                         ['https://github.com/user-attachments/files/1/a.txt'])

    def test_listing_page_discussions_and_notices(self):
        found = withdrawals.discussions(read_fixture('discussoes-amostra.html').decode())
        self.assertEqual([d['number'] for d in found], [78666, 78713, 78775])
        notices = [d['number'] for d in found if withdrawals.is_notice(d['title'])]
        self.assertEqual(notices, [78713, 78775])


if __name__ == '__main__':
    unittest.main()
