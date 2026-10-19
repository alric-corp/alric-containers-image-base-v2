"""Fixture integrity: hashes match provenance and no sensitive material leaks.

This test has no dependency on ``catalog.units`` and must always run. It guards
the sanitization contract (KI-01 acceptance 3): recorded fixtures carry no
credentials, tokens, signed URLs, request IDs or raw account identifiers.
"""
import hashlib
import json
import re
import unittest
from pathlib import Path

FIXTURES = Path(__file__).resolve().parents[1] / 'fixtures' / 'v1' / 'release-units'

# Patterns that must never appear in a sanitized fixture.
FORBIDDEN = [
    re.compile(r'A(?:KIA|SIA)[0-9A-Z]{16}'),          # AWS access key id
    re.compile(r'(?i)x-amz-'),                         # signed-request headers
    re.compile(r'(?i)aws_secret_access_key'),
    re.compile(r'(?i)authorization\s*:'),
    re.compile(r'(?i)x-amz-request-id'),
    re.compile(r'[0-9]{12}\.dkr\.ecr\.'),              # ECR registry host
    re.compile(r'arn:aws[a-z-]*:'),                    # ARNs
    re.compile(r'-----BEGIN [A-Z ]*PRIVATE KEY-----'),
    re.compile(r'\b[0-9]{12}\b'),                       # bare 12-digit account id
    re.compile(r'[?&](?:X-Amz-Signature|Signature)='),  # presigned URL
]


class FixtureIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.provenance = json.loads((FIXTURES / 'PROVENANCE.json').read_text())

    def test_recorded_hashes_match_provenance(self):
        for entry in self.provenance['fixtures']:
            path = FIXTURES / entry['path']
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            self.assertEqual(digest, entry['sha256'],
                             f'{entry["path"]} content drifted from its recorded provenance')

    def test_no_forbidden_material_in_any_fixture(self):
        # Scan the recorded DATA fixtures. PROVENANCE.json is metadata that
        # legitimately names the forbidden patterns it was scanned against, so
        # scanning it for those same patterns is a false positive by design.
        data = [FIXTURES / entry['path'] for entry in self.provenance['fixtures']]
        for path in data:
            text = path.read_text()
            for pattern in FORBIDDEN:
                self.assertIsNone(pattern.search(text),
                                  f'{path.name}: forbidden material matched {pattern.pattern!r}')

    def test_provenance_pins_the_v1_reference_sha(self):
        self.assertEqual(self.provenance['v1_reference']['sha'],
                         '87e59b4f2b5a5a55fa3d23da1cfcd76ab516ee0f')


if __name__ == '__main__':
    unittest.main()
