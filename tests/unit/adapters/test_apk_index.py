"""APK version order and the package index observation (CL-14 §9.3, installability).

Real fixtures, provenance and SHA-256 in tests/fixtures/scan_policy/PROCEDENCIA.md:
- ``go-apk-version-041fdbb.data``: the 728 test vectors of knqyf263/go-apk-version at the commit
  the pinned Trivy v0.76.2 uses; the port must give every one of them;
- ``apkindex-wolfi-20261119-<arch>.txt``: the ``dotnet-10`` and ``nodejs-22`` records of the Wolfi
  APKINDEX read on 2026-11-19 at 03:42Z, both architectures.
The other cases are synthetic and labelled so.
"""
from datetime import datetime, timedelta, timezone
import hashlib
import pathlib
import re
import unittest

from distroless_factory.adapters.apk_index import (APK_ARCHITECTURES, InstallabilityObservation,
                                                   PLATFORM_ARCHITECTURE, compare_versions,
                                                   observation_from_apkindex, valid_version)

FIXTURES = pathlib.Path(__file__).resolve().parents[2] / 'fixtures' / 'scan_policy'
READ_AT = {'x86_64': datetime(2026, 11, 19, 3, 42, 18, tzinfo=timezone.utc),
           'aarch64': datetime(2026, 11, 19, 3, 42, 24, tzinfo=timezone.utc)}
INDEX_SHA256 = {'x86_64': '85e64c725aab11f5f267408438e2a07e2a3b83c676813bdf9905f6ff10ac1792',
                'aarch64': '3551fa1707767e84f268877d467974a40339acf48713107b0e295b9384aa5b64'}
WOLFI = 'https://packages.wolfi.dev/os'


def real_observation(architecture):
    text = (FIXTURES / f'apkindex-wolfi-20261119-{architecture}.txt').read_text()
    return observation_from_apkindex(text, source=WOLFI, distribution='wolfi', architecture=architecture,
                                     observed_at=READ_AT[architecture], index_sha256=INDEX_SHA256[architecture])


def provenance_sha256(name):
    """The SHA-256 PROCEDENCIA.md records for a fixture."""
    text = (FIXTURES / 'PROCEDENCIA.md').read_text()
    found = re.search(r'\| `' + re.escape(name) + r'` \|[^\n]*\| `([0-9a-f]{64})` \|', text)
    return found.group(1) if found else None


class LibraryVectorsTests(unittest.TestCase):
    """K-15: the order of the library, vector by vector."""

    def test_every_vector_of_the_library_gives_the_same_order(self):
        compared = 0
        for line in (FIXTURES / 'go-apk-version-041fdbb.data').read_text().splitlines():
            line = line.split('#', 1)[0].strip()
            if not line:
                continue
            first, operator, second = line.split()
            with self.subTest(vector=line):
                self.assertEqual(compare_versions(first, second), {'<': -1, '=': 0, '>': 1}[operator])
            compared += 1
        self.assertEqual(compared, 728)

    def test_the_fixtures_match_their_recorded_provenance(self):
        for name in ('go-apk-version-041fdbb.data', 'apkindex-wolfi-20261119-x86_64.txt',
                     'apkindex-wolfi-20261119-aarch64.txt', 'achados-reais-20261119.json'):
            with self.subTest(fixture=name):
                self.assertEqual(hashlib.sha256((FIXTURES / name).read_bytes()).hexdigest(), provenance_sha256(name))

    def test_the_validity_cases_of_the_library(self):
        for text in ('1.2.3', '1.2.3_alpha1', '1.2.3-r1', '0.1.0_alpha_pre2', '1.0b'):
            with self.subTest(valid=text):
                self.assertTrue(valid_version(text))
        for text in ('1.0bc', '1.0!'):
            with self.subTest(invalid=text):
                self.assertFalse(valid_version(text))

    def test_the_limits_of_this_module(self):
        # Synthetic: the empty text (the library accepts it), a Trivy list of fixed versions,
        # a digit run beyond a Go int, non-ASCII, more than 128 characters, and not text.
        for text in ('', '1.25.13, 1.26.6', '1.' + '9' * 19, '1.0é', '1.' * 65, None, 10):
            with self.subTest(text=text):
                self.assertFalse(valid_version(text))
        self.assertTrue(valid_version('1.' + '9' * 18))

    def test_real_orders_of_the_cases_of_2026_11_19(self):
        self.assertEqual(compare_versions('10.0.114-r1', '10.0.115-r0'), -1)
        self.assertEqual(compare_versions('22.23.2-r1', '22.23.5-r0'), -1)
        self.assertEqual(compare_versions('10.0.115-r0', '10.0.115-r0'), 0)
        self.assertEqual(compare_versions('10.0.115-r1', '10.0.115-r0'), 1)
        self.assertEqual(compare_versions('3.15.2_git20261113-r0', '3.15.2-r0'), 1)   # _git is a post suffix
        self.assertEqual(compare_versions('1.2.3_rc1', '1.2.3'), -1)                  # _rc is a pre suffix

    def test_leading_zeros_count_down_as_in_version_go(self):
        # Not in version.data; read from version.go (getToken, tokenDigitOrZero: value -= 1 per zero).
        self.assertEqual(compare_versions('1.0', '1.00'), 1)
        self.assertEqual(compare_versions('1.01', '1.001'), 1)
        self.assertEqual(compare_versions('1.01', '1.1'), -1)

    def test_versions_are_text(self):
        with self.assertRaises(TypeError):
            compare_versions(b'1.0', '1.0')


class ObservationTests(unittest.TestCase):
    def test_the_real_index_offers_no_fixed_dotnet_10_nor_nodejs_22(self):
        for architecture in APK_ARCHITECTURES:
            with self.subTest(architecture=architecture):
                observation = real_observation(architecture)
                self.assertEqual(observation.architecture, architecture)
                dotnet = observation.versions('dotnet-10')
                nodejs = observation.versions('nodejs-22')
                self.assertIn('10.0.114-r1', dotnet)
                self.assertFalse(any(compare_versions(item, '10.0.115-r0') >= 0 for item in dotnet))
                self.assertEqual(max(nodejs, key=_Order), '22.23.2-r1')
                self.assertIsNone(observation.versions('dotnet-sdk-stage0-10'))

    def test_an_index_that_mixes_architectures_is_refused(self):
        text = (FIXTURES / 'apkindex-wolfi-20261119-x86_64.txt').read_text().replace('A:x86_64', 'A:aarch64', 1)
        with self.assertRaisesRegex(ValueError, 'architecture aarch64 in an index of x86_64'):
            observation_from_apkindex(text, source=WOLFI, distribution='wolfi', architecture='x86_64',
                                      observed_at=READ_AT['x86_64'], index_sha256=INDEX_SHA256['x86_64'])

    def test_a_record_without_name_version_or_architecture_is_refused(self):
        base = 'P:libx\nV:1.0-r0\nA:x86_64\n'
        for field in ('P', 'V', 'A'):
            text = '\n'.join(line for line in base.splitlines() if not line.startswith(field + ':'))
            with self.subTest(missing=field), self.assertRaisesRegex(ValueError, f'no {field} field'):
                observation_from_apkindex(text, source=WOLFI, distribution='wolfi', architecture='x86_64',
                                          observed_at=READ_AT['x86_64'], index_sha256=INDEX_SHA256['x86_64'])
        for text, why in (('P:libx\nP:liby\nV:1\nA:x86_64', 'appears twice'), ('P:libx\nV1\nA:x86_64', 'is not')):
            with self.subTest(text=text), self.assertRaisesRegex(ValueError, why):
                observation_from_apkindex(text, source=WOLFI, distribution='wolfi', architecture='x86_64',
                                          observed_at=READ_AT['x86_64'], index_sha256=INDEX_SHA256['x86_64'])

    def test_the_observation_is_checked_and_immutable(self):
        good = dict(source=WOLFI, distribution='wolfi', architecture='x86_64', observed_at=READ_AT['x86_64'],
                    index_sha256=INDEX_SHA256['x86_64'], packages={'libx': ('1.0-r0',)})
        observation = InstallabilityObservation(**good)
        self.assertEqual(observation.packages, (('libx', ('1.0-r0',)),))
        bad = (('architecture', 'amd64'), ('architecture', 'x86_64 '), ('observed_at', datetime(2026, 11, 19)),
               ('observed_at', datetime(2026, 11, 19, tzinfo=timezone(timedelta(hours=-3)))),
               ('index_sha256', 'A' * 64), ('index_sha256', '1' * 63), ('source', ''), ('distribution', ' wolfi'),
               ('packages', {}), ('packages', {'libx': ['1.0']}), ('packages', {'libx': ()}),
               ('packages', (('libx', ('1',)), ('libx', ('2',)))), ('packages', ['libx']))
        for name, value in bad:
            with self.subTest(field=name, value=value), self.assertRaises((ValueError, TypeError)):
                InstallabilityObservation(**{**good, name: value})

    def test_the_platforms_with_an_index(self):
        self.assertEqual(PLATFORM_ARCHITECTURE, {'linux/amd64': 'x86_64', 'linux/arm64': 'aarch64',
                                                 'linux/arm64/v8': 'aarch64'})


class _Order:
    """Sort key over ``compare_versions``."""

    def __init__(self, text):
        self.text = text

    def __lt__(self, other):
        return compare_versions(self.text, other.text) < 0


if __name__ == '__main__':
    unittest.main()
