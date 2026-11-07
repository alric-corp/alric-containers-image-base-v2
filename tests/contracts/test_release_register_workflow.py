"""Static and behavioural checks of the DEV Release-register wrapper (CL-12 recorte DEV; v2-170).

The workflow never runs here as a whole: these tests read
``.github/workflows/release-register-dev.yml`` with the same YAML-subset reader the promote-dev
tests use, check the invariants of the corrected wrapper item by item, and run the two python
snippets the file embeds (the build-tag stamp derivation and the digest cross-check) on synthetic
inputs, with no network and no AWS. Standard library only, except boto3 for the stubbed ECR check.
"""
import json
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

from tests.contracts.test_promote_dev_workflow import load

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / '.github' / 'workflows' / 'release-register-dev.yml'
TEXT = WORKFLOW.read_text(encoding='utf-8')
DOC = load(TEXT)
JOB = DOC['jobs']['register-release']
STEPS = JOB['steps']
GROUP = 'factory-v2-destination-DEV'
PINS = {
    'actions/checkout': '3d3c42e5aac5ba805825da76410c181273ba90b1',
    'actions/setup-python': '6d4fd22b20465ccc0f7354476588e8df7c9ca0e0',
    'actions/upload-artifact': 'cf430e030ddbb5b0abf93d22962f4752f3646cd9',
}


def step(name):
    found = [item for item in STEPS if item['name'] == name]
    if len(found) != 1:
        raise AssertionError(f'expected exactly one step {name!r}, found {len(found)}')
    return found[0]


def embedded(step_name, marker):
    """The lines of a ``cat > ... <<'PY' ... PY`` heredoc whose body contains ``marker``.

    The boundaries are the literal ``<<'PY'`` line and its matching ``PY`` line, sliced by line
    number, so a non-greedy regex cannot span the wrong delimiter (lesson from the heredoc
    extraction note). The body is de-indented by the step's run-block indentation.
    """
    lines = step(step_name)['run'].splitlines()
    starts = [i for i, line in enumerate(lines) if line.strip().endswith("<<'PY'")]
    for start in starts:
        end = next(i for i in range(start + 1, len(lines)) if lines[i].strip() == 'PY')
        body = textwrap.dedent('\n'.join(lines[start + 1:end]))
        if marker in body:
            return body
    raise AssertionError(f'no embedded PY block containing {marker!r} in step {step_name!r}')


class TriggerTests(unittest.TestCase):
    def test_only_a_manual_dispatch_triggers_it(self):
        self.assertEqual(list(DOC['on']), ['workflow_dispatch'])
        self.assertNotRegex(TEXT, r'(?m)^\s*schedule:')

    def test_inputs_name_the_origin_run_and_evidence_not_the_digests_or_stamp(self):
        # The digests and the stamp are no longer typed into the dispatch; they come from the
        # origin build run. The inputs are the dispatch commit (CLI revision), the release, the
        # origin run id/attempt and the three evidence references.
        inputs = DOC['on']['workflow_dispatch']['inputs']
        self.assertEqual(set(inputs), {'sha', 'release', 'source_run', 'source_attempt',
                                       'build_evidence', 'scan_evidence', 'signature'})
        self.assertNotIn('go_digest', inputs)
        self.assertNotIn('go_dev_digest', inputs)
        self.assertNotIn('build_tag_stamp', inputs)

    def test_the_destination_lock_is_the_shared_dev_group(self):
        self.assertEqual(JOB['concurrency']['group'], GROUP)
        self.assertIs(JOB['concurrency']['cancel-in-progress'], False)

    def test_the_job_reads_actions_for_the_origin_run(self):
        self.assertEqual(JOB['permissions'], {'contents': 'read', 'id-token': 'write', 'actions': 'read'})
        self.assertEqual(DOC['permissions'], {'contents': 'read'})


class PinTests(unittest.TestCase):
    def test_every_action_is_pinned_by_a_full_commit(self):
        used = {}
        for item in STEPS:
            if 'uses' in item:
                action, _, sha = item['uses'].partition('@')
                self.assertRegex(sha, r'^[0-9a-f]{40}$', item['name'])
                used[action] = sha
        self.assertEqual(used, PINS)

    def test_the_checkout_does_not_keep_credentials(self):
        self.assertEqual(step('Check out the authorized commit')['with'],
                         {'ref': '${{ inputs.sha }}', 'persist-credentials': False})


class OriginBindingTests(unittest.TestCase):
    def test_the_record_source_sha_is_the_build_commit_not_the_dispatch_commit(self):
        # The record is built from SOURCE_SHA (the origin run head_sha), never DISPATCH_SHA.
        script = step('Build the release record')['run']
        self.assertIn("'source_sha': os.environ['SOURCE_SHA']", script)
        self.assertNotIn('DISPATCH_SHA', script)

    def test_the_origin_run_resolution_fails_closed_on_workflow_branch_conclusion_attempt(self):
        script = step('Resolve the origin build run (fail closed)')['run']
        self.assertIn('/actions/runs/${SOURCE_RUN}/attempts/${SOURCE_ATTEMPT}', script)
        self.assertIn('is ${base}, not ${BUILD_WORKFLOW}', script)   # workflow identity
        self.assertIn('is on ${branch}, not ${SOURCE_BRANCH}', script)  # develop
        self.assertIn('concluded ${conclusion}, not success', script)  # success
        self.assertIn('is attempt ${attempt}, not ${SOURCE_ATTEMPT}', script)  # attempt
        self.assertEqual(JOB['env']['BUILD_WORKFLOW'], 'build-scan-publish-dev.yml')
        self.assertEqual(JOB['env']['SOURCE_BRANCH'], 'develop')

    def test_the_dispatch_commit_is_only_the_pinned_cli_revision(self):
        install = step('Install the pinned CLI (CL-17 §5)')['run']
        self.assertIn('DISTROLESS_FACTORY_REVISION="$DISPATCH_SHA"', install)
        # The checkout confirmation names the dispatch commit as the CLI revision, not the source.
        self.assertIn('pinned CLI revision', step('Confirm the checked-out commit')['run'])

    def test_the_digests_come_from_the_publish_evidence_of_the_origin_run(self):
        download = step("Download the origin run's publish evidence")['run']
        self.assertIn('publish-evidence-${SOURCE_ATTEMPT}', download)
        verify = step('Confirm the member digests against the evidence and the DEV ECR')['run']
        self.assertIn('verify_digests.py', verify)

    def test_the_stamp_derives_from_run_started_at(self):
        script = step('Resolve the origin build run (fail closed)')['run']
        self.assertIn('run_started_at', script)
        self.assertIn("strftime(\"%d%m%y-%H%M\")", script)
        # The unfixed-timezone shortcut is named (reported as a question).
        self.assertIn('no contract fixes the build-tag stamp timezone', script)


class StampDerivationTests(unittest.TestCase):
    """Run the embedded stamp snippet on synthetic run_started_at values."""

    def derive(self, started):
        snippet = embedded('Resolve the origin build run (fail closed)', 'strftime')
        result = subprocess.run([sys.executable, '-c', snippet], input=started, capture_output=True, text=True)
        return result.returncode, result.stdout.strip(), result.stderr

    def test_utc_timestamp_derives_the_expected_ddmmaa_hhmm(self):
        code, out, err = self.derive('2026-11-07T03:00:12Z')
        self.assertEqual((code, out), (0, '071126-0300'), err)

    def test_an_offset_timestamp_is_normalised_to_utc(self):
        # 2026-11-07T00:00:00-03:00 is 03:00 UTC on the 7th.
        code, out, _ = self.derive('2026-11-07T00:00:00-03:00')
        self.assertEqual((code, out), (0, '071126-0300'))

    def test_the_format_matches_the_build_tag_grammar(self):
        code, out, _ = self.derive('2026-12-31T23:59:00+00:00')
        self.assertTrue(re.fullmatch(r'[0-9]{6}-[0-9]{4}', out), out)


class DigestCrossCheckTests(unittest.TestCase):
    """Run the embedded verify_digests.py against a stubbed ECR, over the publish evidence."""

    def _client(self, images=None, failures=None):
        import botocore.session
        from botocore.stub import Stubber
        session = botocore.session.get_session()
        client = session.create_client('ecr', region_name='us-east-1',
                                       aws_access_key_id='a', aws_secret_access_key='b')
        stub = Stubber(client)
        return client, stub, images, failures

    def _run(self, evidence, ecr_manifest):
        """Run verify_digests.py with a monkeypatched boto3.client returning ecr_manifest."""
        snippet = embedded('Prepare the configuration and the identity profile', 'verify_digests')
        directory = tempfile.mkdtemp()
        for artifact, digest in evidence.items():
            Path(directory, f'{artifact}.json').write_text(json.dumps({'published_digest': digest}), encoding='utf-8')
        harness = (
            'import hashlib, sys, types\n'
            'MANIFEST = %r\n' % ecr_manifest
            + 'def _client(service, region_name=None):\n'
              '    class C:\n'
              '        def batch_get_image(self, registryId, repositoryName, imageIds):\n'
              '            digest = imageIds[0]["imageDigest"]\n'
              '            manifest = MANIFEST.get(repositoryName)\n'
              '            if manifest is None:\n'
              '                return {"failures": [{"imageId": imageIds[0], "failureCode": "ImageNotFound"}]}\n'
              '            return {"images": [{"imageManifest": manifest}]}\n'
              '    return C()\n'
              'boto3 = types.ModuleType("boto3"); boto3.client = _client; sys.modules["boto3"] = boto3\n'
        )
        full = harness + snippet
        argv = ['712107929769', 'us-east-1', 'image-base-', directory, *evidence.keys()]
        result = subprocess.run([sys.executable, '-c', full, *argv], capture_output=True, text=True)
        return result.returncode, result.stdout, result.stderr

    def test_matching_evidence_and_ecr_digest_passes(self):
        manifest = 'the-go-manifest-bytes'
        digest = 'sha256:' + __import__('hashlib').sha256(manifest.encode()).hexdigest()
        code, out, err = self._run({'go1-26': digest}, {'image-base-go1-26': manifest})
        self.assertEqual(code, 0, err)
        self.assertIn(f'go1-26={digest}', out)

    def test_an_ecr_manifest_that_hashes_differently_is_refused(self):
        digest = 'sha256:' + 'f' * 64  # evidence claims this digest
        code, _, err = self._run({'go1-26': digest}, {'image-base-go1-26': 'other-bytes'})
        self.assertEqual(code, 1)
        self.assertIn('hashes to', err)

    def test_a_digest_absent_from_the_ecr_is_refused(self):
        digest = 'sha256:' + 'a' * 64
        code, _, err = self._run({'go1-26': digest}, {})  # ECR returns a failure
        self.assertEqual(code, 1)
        self.assertIn('not found by digest', err)

    def test_a_non_sha256_published_digest_is_refused(self):
        code, _, err = self._run({'go1-26': 'not-a-digest'}, {'image-base-go1-26': 'x'})
        self.assertEqual(code, 1)
        self.assertIn('published_digest is not a sha256 digest', err)


class CommonTests(unittest.TestCase):
    def test_the_register_step_calls_register_release_without_rebuild(self):
        script = step('Register the Release create-once and read it back')['run']
        self.assertIn('register-release --config', script)
        self.assertNotIn('apko', script)

    def test_the_token_is_removed_after_each_use(self):
        for name in ('Confirm the member digests against the evidence and the DEV ECR',
                     'Register the Release create-once and read it back'):
            self.assertIn('rm -f -- "$base/identity/register/oidc-token"', step(name)['run'], name)

    def test_every_step_has_a_limit(self):
        for item in STEPS:
            self.assertIsInstance(item.get('timeout-minutes'), int, item['name'])


if __name__ == '__main__':
    unittest.main()
