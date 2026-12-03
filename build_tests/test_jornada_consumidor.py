"""The consumer journey (#55, KI-40) held to the code and the workflow that sign, offline (no network, no AWS).

docs/engineering/jornada-consumidor-v2.md shows the consumer's verification commands. This test fails when they drift
from what the repository signs and requires:
- the accepted signing identity (composition.ACCEPTED_SIGNER_IDENTITY), the OIDC issuer and the predicate types of the
  TrustCheck (trust_policy), and its reference rule (trust_policy._REFERENCE);
- the cosign version and SHA-256 that sign-dev.yml installs;
- the buildType of the provenance (build_provenance.BUILD_TYPE);
- the five verifications the TrustCheck runs (signature, index SBOM and provenance on the index digest, one SBOM on each
  platform manifest digest), and nothing looser (no regexp identity, no reference without a digest);
- the entry plan (KI-38 §7, A-2 and A-4) pointing to the journey.
The shell blocks are checked with ``bash -n``; the digest guard, the index reader and the provenance reader of the
journey run here on synthetic data. The constants are read from the source files (ast), never retyped.
"""
import ast
import base64
import hashlib
import json
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
JOURNEY = ROOT / 'docs/engineering/jornada-consumidor-v2.md'
ENTRY_PLAN = ROOT / 'docs/engineering/plano-entrada-operacao-ki-38.md'


def constant(path, name):
    """The value of a module-level ``NAME = <literal or re.compile(literal)>`` of a source file."""
    for node in ast.parse((ROOT / path).read_text()).body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            value = node.value
            if isinstance(value, ast.Call):  # re.compile(r'...')
                value = value.args[0]
            return ast.literal_eval(value)
    raise AssertionError(f'{name} not found in {path}')


IDENTITY = constant('src/distroless_factory/composition.py', 'ACCEPTED_SIGNER_IDENTITY')
ISSUER = constant('src/distroless_factory/adapters/trust_policy.py', 'GITHUB_OIDC_ISSUER')
SPDX = constant('src/distroless_factory/adapters/trust_policy.py', 'SPDX_PREDICATE')
PROVENANCE = constant('src/distroless_factory/adapters/trust_policy.py', 'PROVENANCE_PREDICATE')
REFERENCE = constant('src/distroless_factory/adapters/trust_policy.py', '_REFERENCE')
BUILD_TYPE = constant('pipeline/scripts/build_provenance.py', 'BUILD_TYPE')
SIGN_WORKFLOW = (ROOT / '.github/workflows/sign-dev.yml').read_text()
REPO_NAME = re.fullmatch(r'https://github\.com/([^/]+/[^/]+)/\.github/workflows/.+', IDENTITY).group(1)


def sh_blocks(text):
    return re.findall(r'```sh\n(.*?)```', text, re.S)


def heredoc(block, start):
    """The body of the ``<<'PY'`` heredoc on the line that contains ``start``."""
    lines = block.splitlines()
    first = next(i for i, line in enumerate(lines) if start in line and "<<'PY'" in line)
    end = next(i for i in range(first + 1, len(lines)) if lines[i] == 'PY')
    return '\n'.join(lines[first + 1:end]) + '\n'


def logical_lines(block):
    return block.replace('\\\n', ' ').splitlines()


def assignments(blocks):
    found = {}
    for block in blocks:
        for line in logical_lines(block):
            match = re.fullmatch(r"([A-Z0-9_]+)=(\S+)(\s+#.*)?", line.strip())
            if match:
                found[match.group(1)] = shlex.split(match.group(2))[0]
    return found


class JourneyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = JOURNEY.read_text()
        cls.blocks = sh_blocks(cls.text)
        cls.values = assignments(cls.blocks)

    def cosign_calls(self):
        calls = []
        for block in self.blocks:
            for line in logical_lines(block):
                if line.strip().startswith('"$COSIGN" verify'):
                    words = shlex.split(line.split(' > ')[0], posix=False)
                    calls.append(words)
        return calls

    def test_the_identity_issuer_and_cosign_are_the_ones_the_repository_signs_with(self):
        self.assertEqual(self.values['COSIGN_IDENTITY'], IDENTITY)
        self.assertEqual(self.values['COSIGN_ISSUER'], ISSUER)
        version = re.search(r'^\s*COSIGN_VERSION: (\S+)$', SIGN_WORKFLOW, re.M).group(1)
        digest = re.search(r'^\s*COSIGN_SHA256: ([0-9a-f]{64})$', SIGN_WORKFLOW, re.M).group(1)
        self.assertEqual((self.values['COSIGN_VERSION'], self.values['COSIGN_SHA256']), (version, digest))
        self.assertIn('echo "${COSIGN_SHA256}  cosign-linux-amd64" | sha256sum -c -', self.text)

    def test_the_five_verifications_are_exactly_those_of_the_trust_check(self):
        seen = set()
        for words in self.cosign_calls():
            sub = words[1]
            if sub == 'verify-attestation':
                self.assertEqual(words[2], '--type')
                kind, rest = words[3], words[4:]
            else:
                kind, rest = None, words[2:]
            opts = dict(zip(rest[0:-1:2], rest[1:-1:2]))
            self.assertEqual(opts, {'--certificate-identity': '"$COSIGN_IDENTITY"',
                                    '--certificate-oidc-issuer': '"$COSIGN_ISSUER"'}, words)
            seen.add((sub, kind, rest[-1]))
        self.assertEqual(seen, {('verify', None, '"$IMAGE"'), ('verify-attestation', SPDX, '"$IMAGE"'),
                                ('verify-attestation', PROVENANCE, '"$IMAGE"'),
                                ('verify-attestation', SPDX, '"$REPO@$AMD64_DIGEST"'),
                                ('verify-attestation', SPDX, '"$REPO@$ARM64_DIGEST"')})
        self.assertEqual(self.values['IMAGE'], '$REPO@$INDEX_DIGEST')
        for block in self.blocks:
            self.assertNotIn('--certificate-identity-regexp', block)
            self.assertNotIn('--certificate-oidc-issuer-regexp', block)

    def test_the_digest_guard_is_the_reference_rule_of_the_trust_check(self):
        ere = re.search(r"local re='\^([^']+)\$'", self.text).group(1)
        self.assertEqual(ere.replace('[^[:space:]]', r'[^\s]'), REFERENCE)
        guard = next(b for b in self.blocks if 'digest_ref() {' in b)
        function = guard[guard.index('digest_ref() {'):guard.index('\n}\n') + 3]
        good = 'registry.example/image-base-x@sha256:' + 'a' * 64
        cases = {good: 0, 'registry.example/image-base-x:stable': 1, good.replace('a' * 64, 'A' * 64): 1,
                 good + ' ': 1, 'registry.example/image-base-x@sha256:' + 'a' * 63: 1, '@sha256:' + 'a' * 64: 1,
                 'x\n' + good: 1, good + '\nx': 1}  # a value of several lines is never one reference
        for reference, expected in cases.items():
            with self.subTest(reference=reference):
                proc = subprocess.run(['bash', '-c', function + '\ndigest_ref "$1"', 'jornada', reference],
                                      capture_output=True, text=True, check=False)
                self.assertEqual(proc.returncode, expected, proc.stderr)

    def test_a_wrong_checksum_stops_before_the_install(self):
        block = next(b for b in self.blocks if 'COSIGN_SHA256=' in b)
        self.assertLess(block.index('set -euo pipefail'), block.index('curl '))
        with tempfile.TemporaryDirectory() as name:
            fake = Path(name) / 'bin'
            fake.mkdir()
            scripts = {'curl': 'while [ "$#" -gt 0 ]; do [ "$1" = -o ] && { shift; : > "$1"; }; shift; done',
                       'sha256sum': 'cat > /dev/null; exit "${FAKE_SUM:-1}"',
                       'install': 'echo installed > "$MARK"'}
            for command, body in scripts.items():
                (fake / command).write_text('#!/bin/sh\n' + body + '\n')
                (fake / command).chmod(0o755)
            for verdict, expected in (('1', (False, True)), ('0', (True, False))):
                with self.subTest(checksum_exit=verdict):
                    mark = Path(name) / f'mark-{verdict}'
                    proc = subprocess.run(['bash', '-c', block], capture_output=True, text=True, check=False, cwd=name,
                                          env={'PATH': f'{fake}:/usr/bin:/bin', 'FAKE_SUM': verdict, 'MARK': str(mark)})
                    self.assertEqual((mark.exists(), proc.returncode != 0), expected, proc.stderr)

    def test_every_shell_block_parses(self):
        for index, block in enumerate(self.blocks):
            with self.subTest(block=index):
                proc = subprocess.run(['bash', '-n'], input=block, capture_output=True, text=True, check=False)
                # bash -n only warns (exit 0) on a here-document left open: any message is a failure here.
                self.assertEqual((proc.returncode, proc.stderr), (0, ''))
                # and some bash versions (3.2) do not even warn: every here-document must have its own closing line
                for match in re.finditer(r"<<-?'?([A-Za-z_][A-Za-z0-9_]*)'?", block):
                    self.assertIn('\n' + match.group(1) + '\n', block[match.end():] + '\n', f'here-document {match.group(1)} left open')

    def run_snippet(self, code, *args):
        return subprocess.run([sys.executable, '-I', '-', *args], input=code, capture_output=True, text=True,
                              check=False)

    def test_the_index_reader_checks_the_digest_and_the_two_platforms(self):
        code = heredoc(next(b for b in self.blocks if 'imagetools inspect' in b), 'indice.json')
        manifests = [{'mediaType': 'application/vnd.oci.image.manifest.v1+json', 'digest': f'sha256:{c * 64}',
                      'size': 1, 'platform': {'os': 'linux', 'architecture': arch}} for c, arch in (('1', 'amd64'), ('2', 'arm64'))]
        with tempfile.TemporaryDirectory() as name:
            def index(rows):
                raw = json.dumps({'schemaVersion': 2, 'manifests': rows}).encode()
                path = Path(name) / 'indice.json'
                path.write_bytes(raw)
                return str(path), 'sha256:' + hashlib.sha256(raw).hexdigest()
            path, digest = index(manifests)
            proc = self.run_snippet(code, path, digest)
            self.assertEqual((proc.returncode, proc.stdout), (0, f'sha256:{"1" * 64} sha256:{"2" * 64}\n'), proc.stderr)
            self.assertNotEqual(self.run_snippet(code, path, 'sha256:' + '0' * 64).returncode, 0)  # other bytes
            for rows in (manifests[:1], manifests + [manifests[1]]):  # a platform missing, a platform twice
                path, digest = index(rows)
                self.assertNotEqual(self.run_snippet(code, path, digest).returncode, 0)

    def test_the_provenance_reader_checks_the_subject_and_the_build_origin(self):
        block = next(b for b in self.blocks if 'provenance.json spdx-indice.json' in b)
        code = heredoc(block, 'provenance.json spdx-indice.json')
        self.assertIn(repr(BUILD_TYPE), code)
        self.assertIn(repr(f'git+https://github.com/{REPO_NAME}@refs/heads/develop'), code)
        digest = 'f' * 64

        def envelope(statement):
            return json.dumps({'payloadType': 'application/vnd.in-toto+json',
                               'payload': base64.b64encode(json.dumps(statement).encode()).decode(), 'signatures': []})

        provenance = {'subject': [{'name': 'x', 'digest': {'sha256': digest}}],
                      'predicateType': 'https://slsa.dev/provenance/v0.2',
                      'predicate': {'buildType': BUILD_TYPE, 'builder': {'id': 'https://github.com/x/y/.github/workflows/b.yml@1'},
                                    'invocation': {'configSource': {'uri': f'git+https://github.com/{REPO_NAME}@refs/heads/develop',
                                                                    'digest': {'sha1': 'a' * 40}}}}}
        sbom = {'subject': [{'name': 'x', 'digest': {'sha256': digest}}], 'predicateType': 'https://spdx.dev/Document',
                'predicate': {'packages': [{'SPDXID': f'SPDXRef-Package-sha256-{digest}'}]}}
        with tempfile.TemporaryDirectory() as name:
            def run(prov, spdx):
                (Path(name) / 'p.json').write_text(envelope(prov) + '\n')
                (Path(name) / 's.json').write_text(envelope(spdx) + '\n')
                return self.run_snippet(code, str(Path(name) / 'p.json'), str(Path(name) / 's.json'), f'sha256:{digest}')
            proc = run(provenance, sbom)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn('no commit ' + 'a' * 40, proc.stdout)
            other = json.loads(json.dumps(provenance))
            other['subject'][0]['digest']['sha256'] = 'e' * 64
            self.assertNotEqual(run(other, sbom).returncode, 0)
            other = json.loads(json.dumps(provenance))
            other['predicate']['invocation']['configSource']['uri'] = f'git+https://github.com/{REPO_NAME}@refs/heads/other'
            self.assertNotEqual(run(other, sbom).returncode, 0)
            self.assertNotEqual(run(provenance, {**sbom, 'predicate': {'packages': []}}).returncode, 0)
            self.assertNotEqual(run({**provenance, 'predicateType': 'https://slsa.dev/provenance/v1'}, sbom).returncode, 0)
            other_sbom = json.loads(json.dumps(sbom))
            other_sbom['subject'][0]['digest']['sha256'] = 'e' * 64
            self.assertNotEqual(run(provenance, other_sbom).returncode, 0)  # the SBOM of another digest

    def test_the_refusals_are_named(self):
        refusals = self.text[self.text.index('## 4. Recusas'):self.text.index('## 5.')]
        for word in ('`…:stable`', 'build-scan-publish-dev.yml', '@refs/heads/<outra>', 'Outro emissor OIDC',
                     '--certificate-identity-regexp', '--type cyclonedx', 'policies/quarantine.json',
                     '`Indeterminate`', '`FAILED`'):
            self.assertIn(word, refusals)

    def test_the_entry_plan_points_to_the_journey(self):
        rows = {line.split('|')[1].strip(): line for line in ENTRY_PLAN.read_text().splitlines()
                if re.match(r'\| A-[0-9] \|', line)}
        for step in ('A-2', 'A-4'):
            self.assertIn('(jornada-consumidor-v2.md)', rows[step])


if __name__ == '__main__':
    unittest.main()
