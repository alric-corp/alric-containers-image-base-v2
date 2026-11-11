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

    def test_the_probe_covers_the_three_subjects_of_every_member(self):
        probe = _step_script('Probe the ECR referrers API before any public Rekor entry')
        # One repository per member of the unit (#123: the members come from the catalog of the
        # installed CLI), each with its index digest and its two per-arch manifest digests.
        self.assertIn('done < "$RUNNER_TEMP/factory-v2/unit/digests"', probe)
        self.assertIn('for pair in "${pairs[@]}"; do', probe)
        self.assertIn('probe_repo "${pair%%=*}" "${pair#*=}" "$GITHUB_WORKSPACE/build-sbom/${pair%%=*}.oci"', probe)
        self.assertEqual(probe.count('probe_repo "'), 1)
        # probe_repo probes the index subject and both arch subjects (three probe_subject calls).
        self.assertEqual(probe.count('probe_subject "$repo_short"'), 3)

    def test_the_sign_and_the_read_back_cover_every_member(self):
        # #123: the same list of pairs, read into an array before any cosign runs.
        calls = {'Sign and attest each image by digest': 'sign_one', 'Read back the signature and attestations by digest':
                 'verify_one'}
        for name, function in calls.items():
            with self.subTest(step=name):
                script = _step_script(name)
                self.assertIn('done < "$RUNNER_TEMP/factory-v2/unit/digests"', script)
                self.assertIn('for pair in "${pairs[@]}"; do', script)
                self.assertIn(f'{function} "${{pair%%=*}}" "${{pair#*=}}" "$GITHUB_WORKSPACE/build-sbom/${{pair%%=*}}.oci"',
                              script)
                self.assertEqual(script.count(f'{function} "'), 1)


def _cosign_registry_commands(script):
    """cosign commands in ``script`` that talk to the registry: sign, attest, tree, verify,
    verify-attestation. In step 12 the verify/verify-attestation calls go through the shell
    function ``cv``, so those commands are returned as their ``cv ...`` form plus the ``cv()``
    definition (which carries the shared flags)."""
    verbs = ('sign', 'attest', 'tree', 'verify', 'verify-attestation')
    out = []
    for command in _cosign_commands(script):
        # A direct cosign invocation of a registry verb.
        if re.search(r'"\$RUNNER_TEMP/cosign" (' + '|'.join(verbs) + r')\b', command):
            out.append(('cosign', command))
        # A call through the cv() wrapper (step 12) and the cv() definition itself.
        elif re.match(r'cv (verify|verify-attestation)\b', command):
            out.append(('cv-call', command))
        elif command.startswith('cv() {'):
            out.append(('cv-def', command))
    return out


class SignDevEcrKeychainTests(unittest.TestCase):
    """The ECR-auth fix: every registry cosign command enables the ecr-login keychain.

    The run failed at the first cosign sign with 401 Unauthorized on the manifest GET: without
    --k8s-keychain, cosign v3.1.3 uses authn.DefaultKeychain (Docker config only) and returns
    anonymous (cmd/cosign/cli/options/registry.go). Every registry-touching cosign command must
    pass --k8s-keychain, steps 11-12 must set DOCKER_CONFIG and AWS_ECR_DISABLE_CACHE, and the
    workflow must use no login or credential flag.
    """
    SIGN_STEP = 'Sign and attest each image by digest'
    READBACK_STEP = 'Read back the signature and attestations by digest'

    def test_every_registry_cosign_command_uses_k8s_keychain(self):
        for step in (self.SIGN_STEP, self.READBACK_STEP):
            script = _step_script(step)
            found = _cosign_registry_commands(script)
            self.assertTrue(found, f'no cosign registry command found in step {step!r}')
            for kind, command in found:
                if kind == 'cv-call':
                    # The flag is on the cv() definition, asserted via the cv-def entry below.
                    continue
                self.assertIn('--k8s-keychain', command,
                              f'cosign registry command without --k8s-keychain in {step!r}: {command}')
            if any(k == 'cv-call' for k, _ in found):
                defs = [c for k, c in found if k == 'cv-def']
                self.assertEqual(len(defs), 1, 'exactly one cv() definition expected')
                self.assertIn('--k8s-keychain', defs[0], 'cv() must add --k8s-keychain')

    def test_the_five_verify_commands_all_run_through_cv(self):
        # Step 12 has verify + 4 verify-attestation, all via cv (which carries --k8s-keychain).
        readback = _step_script(self.READBACK_STEP)
        cv_calls = [c for c in _cosign_commands(readback) if re.match(r'cv (verify|verify-attestation)\b', c)]
        self.assertEqual(len(cv_calls), 5, 'expected cv verify + 4 cv verify-attestation')

    def test_steps_11_and_12_set_docker_config_and_disable_the_cache(self):
        for step in (self.SIGN_STEP, self.READBACK_STEP):
            script = _step_script(step)
            # A fresh private DOCKER_CONFIG is created and exported so DefaultKeychain finds nothing.
            self.assertRegex(script, r'DOCKER_CONFIG="\$\(mktemp -d')
            self.assertIn('export DOCKER_CONFIG', script)
            # The ecr-login cache is disabled so no token reaches ~/.ecr/cache.json.
            self.assertRegex(script, r"AWS_ECR_DISABLE_CACHE: 'true'")

    def test_no_login_and_no_credential_flag_anywhere(self):
        for name in _step_names():
            for line in _code_lines(_step_script(name)):
                for forbidden in ('cosign login', 'docker login', '--registry-username',
                                  '--registry-password', '--registry-token'):
                    self.assertNotIn(forbidden, line, f'{forbidden} in step {name!r}: {line}')


if __name__ == '__main__':
    unittest.main()
