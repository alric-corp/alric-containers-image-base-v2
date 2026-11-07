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


def _step_names():
    """The step names in order, as they appear under `- name:` in the job."""
    return re.findall(r'\n      - name: (.+)', TEXT)


def _step_script(name):
    """The run: block text of the step named ``name``."""
    marker = f'- name: {name}'
    start = TEXT.index(marker)
    rest = TEXT[start + len(marker):]
    end = re.search(r'\n      - name:', rest)
    return rest[:end.start()] if end else rest


def _code_lines(script):
    return [line.strip() for line in script.splitlines()
            if line.strip() and not line.strip().startswith('#')]


def _cosign_commands(script):
    """Code lines joined across backslash continuations, so each element is one full command.

    Comment lines are dropped first, so a comment that mentions a flag (e.g. --bundle) never
    merges into a command. Only shell continuations (a line ending in a backslash) are joined.
    """
    commands, current = [], ''
    for line in _code_lines(script):
        if line.endswith('\\'):
            current += line[:-1].rstrip() + ' '
        else:
            commands.append((current + line).strip())
            current = ''
    if current:
        commands.append(current.strip())
    return commands


class SignDevReferrersTests(unittest.TestCase):
    """The step-10 fix: no cosign uses the oci-1-1 flag path, and a referrers probe runs first.

    The run failed at the first cosign with
    `invalid argument "oci-1-1" for "--registry-referrers-mode" flag: ... you must set
    COSIGN_EXPERIMENTAL=1`. In the new bundle format (the v3.1.3 default) sign never reads
    RegistryReferrersMode, so the flag only breaks the cobra parse. These checks guard that no
    cosign invocation re-introduces that flag path, and that the referrers endpoint is probed
    before any signing (every failure that could land after the first public Rekor entry is
    checked before it).
    """
    SIGN = _step_script('Sign and attest each image by digest')
    READBACK = _step_script('Read back the signature and attestations by digest')

    def test_no_cosign_command_uses_the_oci_1_1_flag_path_anywhere(self):
        # The parse-breaking flag, the experimental switch that would "enable" it, and the
        # legacy-format switch (which writes a different Rekor entry) must not appear in any COMMAND
        # line of any step. Comments may still explain why the flag is absent, so the scan is over
        # non-comment shell lines only, across every step's run: block.
        forbidden = ('--registry-referrers-mode', 'COSIGN_EXPERIMENTAL',
                     '--new-bundle-format=false', '--new-bundle-format false')
        for name in _step_names():
            for line in _code_lines(_step_script(name)):
                for token in forbidden:
                    self.assertNotIn(token, line, f'{token} in a command of step {name!r}: {line}')

    def test_every_cosign_sign_and_attest_command_passes_a_bundle(self):
        # The sign/attest PreRunE guard errors when NewBundleFormat is on, upload is off and no
        # --bundle is given. Check PER COMMAND, over code lines only (not comments, which mention
        # --bundle): join backslash-continued lines, then every cosign sign/attest command must
        # carry its own --bundle.
        commands = _cosign_commands(self.SIGN)
        sign_attest = [c for c in commands if re.search(r'"\$RUNNER_TEMP/cosign" (sign|attest)\b', c)]
        self.assertEqual(len(sign_attest), 5,
                         'expected 5 cosign sign/attest commands (sign + 4 attest)')
        for command in sign_attest:
            self.assertIn('--bundle', command, f'a cosign sign/attest command has no --bundle: {command}')

    def test_the_referrers_probe_runs_before_the_first_cosign(self):
        names = _step_names()
        probe = 'Probe the ECR referrers API before any public Rekor entry'
        sign = 'Sign and attest each image by digest'
        self.assertIn(probe, names)
        self.assertLess(names.index(probe), names.index(sign), 'the probe must precede signing')

    def test_the_probe_requires_200_and_an_oci_index_and_never_writes(self):
        probe = _step_script('Probe the ECR referrers API before any public Rekor entry')
        self.assertIn('/referrers/', probe)                                  # the referrers endpoint
        self.assertIn('200', probe)                                          # requires HTTP 200
        self.assertIn('application/vnd.oci.image.index.v1+json', probe)      # requires an OCI index
        # Read-only: the probe uses GET (curl default / no -X PUT|POST) and no cosign/aws write verb.
        self.assertNotIn('-X PUT', probe)
        self.assertNotIn('-X POST', probe)

    def test_the_probe_sends_the_token_to_curl_only_on_stdin(self):
        probe = _step_script('Probe the ECR referrers API before any public Rekor entry')
        self.assertIn('::add-mask::', probe)
        # The token reaches curl via stdin (`-H @-`), fed by the bash builtin printf; no exec sees
        # it in argv. The old env-expanded `-H "Authorization: ${...}"` put the token on curl's argv.
        self.assertIn('-H @-', probe)
        self.assertRegex(probe, r"printf 'Authorization: Basic %s\\n' \"\$PROBE_TOKEN\" \| curl ")
        # The token must not be exported (env of child processes) nor expanded into any -H argument.
        self.assertNotIn('export PROBE_AUTH', probe)
        self.assertNotRegex(probe, r'-H\s+"Authorization:')
        # $PROBE_TOKEN must not reach the argv of any EXTERNAL command (which would show in
        # /proc/<pid>/cmdline). It may appear in bash builtins (`[`/test, the capture assignment,
        # `unset`) and in the printf that pipes it to curl's stdin. Flag it only when it is a word
        # on a line that execs an external binary without going through the printf|curl stdin pipe.
        externals = ('curl', 'aws', 'python3', 'install', 'cosign', 'echo', 'tee')
        for command in _cosign_commands(probe):
            if 'printf ' in command and '| curl ' in command:
                continue   # the only legitimate reader of the token, and it feeds stdin
            if '$PROBE_TOKEN' in command and any(re.search(rf'(^|[\s|])({b})\b', command) for b in externals):
                self.fail(f'token could reach an external command argv: {command}')
        # The token value must not be redirected into a file.
        self.assertNotRegex(probe, r'PROBE_TOKEN"?\s*>\s*')

    def test_the_probe_covers_all_six_subjects(self):
        probe = _step_script('Probe the ECR referrers API before any public Rekor entry')
        # Two repositories, each with its index digest and its two per-arch manifest digests.
        self.assertIn('probe_repo go1-26 "$GO1_26_DIGEST"', probe)
        self.assertIn('probe_repo go1-26-dev "$GO1_26_DEV_DIGEST"', probe)
        # probe_repo probes the index subject and both arch subjects (three probe_subject calls).
        self.assertEqual(probe.count('probe_subject "$repo_short"'), 3)


if __name__ == '__main__':
    unittest.main()
