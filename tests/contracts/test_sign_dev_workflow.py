"""Minimal static regression check of the sign-dev cosign install step.

The real sign-dev run failed at the install step with "install: cosign and
/home/runner/work/_temp/cosign are the same file": the step did ``cd "$RUNNER_TEMP"``,
downloaded to ``cosign`` and then ran ``install cosign "$RUNNER_TEMP/cosign"`` — the same
path. This test reads ``.github/workflows/sign-dev.yml`` as text (no network, no run) and
asserts the download source and the install destination are different files, and that the
checksum is verified against the downloaded file. It is deliberately narrow: it guards this
one regression, not the whole workflow.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / '.github' / 'workflows' / 'sign-dev.yml'
TEXT = WORKFLOW.read_text(encoding='utf-8')


def _install_script():
    """The run: block of the 'Install the pinned cosign and verify its checksum' step."""
    marker = '- name: Install the pinned cosign and verify its checksum'
    start = TEXT.index(marker)
    # The step ends at the next '- name:' at the same indentation (six spaces).
    rest = TEXT[start + len(marker):]
    end = re.search(r'\n      - name:', rest)
    return rest[:end.start()] if end else rest


class SignDevCosignInstallTests(unittest.TestCase):
    SCRIPT = _install_script()

    def _code_lines(self):
        return [line.strip() for line in self.SCRIPT.splitlines()
                if line.strip() and not line.strip().startswith('#')]

    def test_the_download_target_and_the_install_destination_are_different_files(self):
        lines = self._code_lines()
        # curl writes to a target with -o <name>; install copies <source> to <dest>.
        curl = next(line for line in lines if line.startswith('curl '))
        install = next(line for line in lines if line.startswith('install '))
        target = curl.split(' -o ', 1)[1].split()[0]
        parts = install.split()
        source, dest = parts[-2], parts[-1]
        # The install source is exactly what curl downloaded.
        self.assertEqual(source, target, 'install source must be the downloaded file')
        # Within `cd "$RUNNER_TEMP"`, a bare name resolves under $RUNNER_TEMP; the destination is
        # "$RUNNER_TEMP/cosign". So the bare download name must not itself be `cosign`, or the two
        # would be the same file (the real failure). Compare the basenames the shell would resolve.
        self.assertIn('cd "$RUNNER_TEMP"', [line for line in lines])
        dest_name = dest.replace('"$RUNNER_TEMP/', '').rstrip('"')
        self.assertNotEqual(source, dest_name,
                            'the download name and the install destination resolve to the same file')

    def test_the_checksum_verifies_the_downloaded_file(self):
        lines = self._code_lines()
        curl = next(line for line in lines if line.startswith('curl '))
        target = curl.split(' -o ', 1)[1].split()[0]
        checksum = next(line for line in lines if 'sha256sum -c -' in line)
        # The sha256sum line names the exact file that was downloaded (bounded by whitespace or a
        # quote on either side, so `cosign` would not match `cosign-linux-amd64`).
        self.assertRegex(checksum, r'(?:^|[\s"\x27])' + re.escape(target) + r'(?:[\s"\x27]|$)',
                         'the checksum must be verified against the downloaded file name')
        self.assertIn('COSIGN_SHA256', checksum, 'the checksum uses the pinned literal SHA-256')

    def test_the_asset_is_the_release_name(self):
        # The download URL ends with the cosign release asset name.
        self.assertRegex(self.SCRIPT, r'cosign/releases/download/\$\{COSIGN_VERSION\}')
        self.assertIn('cosign-linux-amd64', self.SCRIPT)


if __name__ == '__main__':
    unittest.main()
