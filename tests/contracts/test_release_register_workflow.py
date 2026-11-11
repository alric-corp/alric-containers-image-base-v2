"""Static and behavioural checks of the DEV Release-register wrapper (CL-12 recorte DEV; v2-170).

The workflow never runs here as a whole: these tests read
``.github/workflows/release-register-dev.yml`` with the same YAML-subset reader the promote-dev
tests use, check the invariants of the corrected wrapper item by item, and run the two python
snippets the file embeds (the build-tag stamp derivation and the digest cross-check) on synthetic
inputs, with no network and no AWS. Standard library only, except boto3 for the stubbed ECR check.
"""
import hashlib
import json
import os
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
        # origin build run. The inputs are the dispatch commit (CLI revision), the unit (#123: its
        # members come from the catalog of the installed CLI), the release, the origin run
        # id/attempt and the three evidence references.
        inputs = DOC['on']['workflow_dispatch']['inputs']
        self.assertEqual(set(inputs), {'sha', 'unit', 'release', 'source_run', 'source_attempt',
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
        # The exact workflow path, not the basename: a same-named file elsewhere is refused.
        self.assertIn('[ "$path" = "$BUILD_WORKFLOW" ]', script)
        self.assertIn('path is ${path}, not ${BUILD_WORKFLOW}', script)
        self.assertNotIn('$(basename', script)  # no basename reduction of the path
        self.assertIn('is on ${branch}, not ${SOURCE_BRANCH}', script)  # develop
        self.assertIn('concluded ${conclusion}, not success', script)  # success
        self.assertIn('is attempt ${attempt}, not ${SOURCE_ATTEMPT}', script)  # attempt
        self.assertEqual(JOB['env']['BUILD_WORKFLOW'], '.github/workflows/build-scan-publish-dev.yml')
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

    def test_the_stamp_derives_from_run_started_at_in_sao_paulo(self):
        script = step('Resolve the origin build run (fail closed)')['run']
        self.assertIn('run_started_at', script)
        self.assertIn("strftime(\"%d%m%y-%H%M\")", script)
        # The timezone is the V1 convention, applied with zoneinfo (not a fixed offset, not UTC).
        self.assertIn('America/Sao_Paulo', script)
        self.assertIn('from zoneinfo import ZoneInfo', script)
        self.assertNotIn('timezone pending', script)


class StampDerivationTests(unittest.TestCase):
    """Run the embedded stamp snippet on synthetic run_started_at values. The timezone is
    America/Sao_Paulo (the V1 convention), applied with zoneinfo, so daylight saving follows the
    tz database, not a fixed -03 offset."""

    def derive(self, started):
        snippet = embedded('Resolve the origin build run (fail closed)', 'strftime')
        result = subprocess.run([sys.executable, '-c', snippet], input=started, capture_output=True, text=True)
        return result.returncode, result.stdout.strip(), result.stderr

    def test_the_origin_run_started_at_derives_the_expected_sao_paulo_stamp(self):
        # The real origin run started 2026-11-07T06:17:03Z; Sao Paulo is -03 in Nov 2026 (no DST
        # since 2019), so 06:17 UTC is 03:17 local -> 071126-0317.
        code, out, err = self.derive('2026-11-07T06:17:03Z')
        self.assertEqual((code, out), (0, '071126-0317'), err)

    def test_daylight_saving_proves_the_tz_database_not_a_fixed_offset(self):
        # In Nov 2018 Brazil still observed DST (-02), so the same 06:17 UTC is 04:17 local ->
        # 071118-0417. A fixed -03 would give 0317; the tz database gives 0417.
        code, out, err = self.derive('2018-11-07T06:17:03Z')
        self.assertEqual((code, out), (0, '071118-0417'), err)

    def test_a_non_utc_offset_input_is_converted_to_sao_paulo(self):
        # 2026-11-07T10:17:03+04:00 is 06:17:03Z, i.e. 03:17 in Sao Paulo -> 071126-0317.
        code, out, err = self.derive('2026-11-07T10:17:03+04:00')
        self.assertEqual((code, out), (0, '071126-0317'), err)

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
        for artifact, spec in evidence.items():
            # spec is a digest string (repository defaults to image-base-<artifact>) or a dict
            # {'published_digest':..., 'repository':...} to drive the repository-mismatch case.
            if isinstance(spec, dict):
                body = spec
            else:
                body = {'published_digest': spec, 'repository': f'image-base-{artifact}'}
            Path(directory, f'{artifact}.json').write_text(json.dumps(body), encoding='utf-8')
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
        manifest = 'x'
        code, _, err = self._run({'go1-26': 'not-a-digest'}, {'image-base-go1-26': manifest})
        self.assertEqual(code, 1)
        self.assertIn('published_digest is not a sha256 digest', err)

    def test_evidence_naming_another_repository_is_refused(self):
        # The evidence file must name the member's own repository; one that names another
        # artifact's repository is refused before its digest is read.
        manifest = 'the-go-manifest-bytes'
        digest = 'sha256:' + __import__('hashlib').sha256(manifest.encode()).hexdigest()
        evidence = {'go1-26': {'published_digest': digest, 'repository': 'image-base-go1-26-dev'}}
        code, _, err = self._run(evidence, {'image-base-go1-26': manifest})
        self.assertEqual(code, 1)
        self.assertIn('evidence repository', err)


class CredentialTests(unittest.TestCase):
    def test_the_digest_check_uses_the_profile_the_aws_config_declares(self):
        # The digest cross-check runs under env -i, so it needs AWS_PROFILE; it must name exactly
        # the profile the generated aws-config declares ([profile <name>]), or botocore finds no
        # credential (there is no [default]). This test fails on a32af5c, which had no AWS_PROFILE.
        check = step('Confirm the member digests against the evidence and the DEV ECR')['run']
        used = re.search(r'AWS_PROFILE=([A-Za-z0-9._@+=,-]+)', check)
        self.assertIsNotNone(used, 'the digest-check step sets no AWS_PROFILE')
        prepare = step('Prepare the configuration and the identity profile')['run']
        declared = re.search(r'\[profile ([A-Za-z0-9._@+=,-]+)\]', prepare)
        self.assertIsNotNone(declared, 'the aws-config declares no profile')
        self.assertEqual(used.group(1), declared.group(1))
        self.assertNotIn('[default]', prepare)  # no default section; the profile is required

    def test_the_token_leaves_the_disk_even_when_the_digest_check_fails(self):
        # The digest-check step must remove the OIDC token on failure too: a trap on EXIT, not only
        # the success path (which a $(...) under set -e would skip). Fails on a32af5c.
        check = step('Confirm the member digests against the evidence and the DEV ECR')['run']
        self.assertIn("trap 'rm -f -- \"$base/identity/register/oidc-token\"' EXIT", check)
        # The register step keeps its own || rc=$? then rm pattern.
        register = step('Register the Release create-once and read it back')['run']
        self.assertIn('|| rc=$?', register)
        self.assertIn('rm -f -- "$base/identity/register/oidc-token"', register)


class RecordOfAnyUnitTests(unittest.TestCase):
    """#123: the record is built from the confirmed lines of the unit, whatever the unit is.

    The step's own Python runs here. For the first unit the JSON keeps the bytes it had: the hash
    below was measured by running the step of 9eac7d37 with these values, where the two members
    and their digests were written in the step.
    """

    ENV = {'DISPATCH_RELEASE': 'r42346308351-a1', 'SOURCE_SHA': 'a' * 40, 'BUILD_TAG_STAMP': '071126-0300',
           'SOURCE_RUN': '42346308351', 'SOURCE_ATTEMPT': '1', 'BUILD_EVIDENCE': 'build-ref',
           'SCAN_EVIDENCE': 'scan-ref', 'SIGNATURE': 'sig-ref', 'PATH': '/usr/bin:/bin'}
    FIRST = (('go1-26', 'sha256:' + 'f' * 64), ('go1-26-dev', 'sha256:' + 'b' * 64))
    FIRST_SHA256 = 'd57265c0c3a1090bc834bb3d2ff1cca0dc529144bb4e733576346005c3a96ff0'

    def _record(self, confirmed):
        script = embedded('Build the release record', "'members'")
        with tempfile.TemporaryDirectory() as directory:
            lines, out = os.path.join(directory, 'confirmed'), os.path.join(directory, 'record.json')
            with open(lines, 'w', encoding='utf-8') as handle:
                handle.write(''.join(f'{name}={digest}\n' for name, digest in confirmed))
            done = subprocess.run([sys.executable, '-', out, lines], input=script, text=True, capture_output=True,
                                  env=self.ENV)
            self.assertEqual((done.returncode, done.stderr), (0, ''))
            with open(out, 'rb') as handle:
                return handle.read()

    def test_the_record_of_the_first_unit_keeps_the_bytes_it_had(self):
        body = self._record(self.FIRST)
        self.assertEqual(hashlib.sha256(body).hexdigest(), self.FIRST_SHA256)
        self.assertEqual(json.loads(body)['members'], [{'artifact': name, 'digest': digest}
                                                        for name, digest in self.FIRST])

    def test_the_record_has_the_members_of_any_unit_in_the_order_confirmed(self):
        from distroless_factory.catalog.units import canonical_units
        self.assertTrue(canonical_units())
        for unit in canonical_units():
            confirmed = [(name, 'sha256:' + format(index + 1, '064x')) for index, name in enumerate(unit.members)]
            with self.subTest(unit=unit.unit_id):
                record = json.loads(self._record(confirmed))
                self.assertEqual(record['members'], [{'artifact': name, 'digest': digest}
                                                     for name, digest in confirmed])
                self.assertEqual(sorted(record), ['build_tag_stamp', 'members', 'producer', 'provenance',
                                                  'release_id', 'source_sha'])

    def test_the_record_has_one_member_per_confirmed_line_whatever_their_number(self):
        # Sizes the catalog may not have: the step counts no member, it follows the confirmed lines.
        for names in (('solo',), ('trio', 'trio-dev', 'trio-debug')):
            confirmed = [(name, 'sha256:' + format(index + 1, '064x')) for index, name in enumerate(names)]
            with self.subTest(members=len(names)):
                record = json.loads(self._record(confirmed))
                self.assertEqual(record['members'], [{'artifact': name, 'digest': digest}
                                                     for name, digest in confirmed])

    def test_the_step_writes_no_member_and_reads_the_confirmed_lines(self):
        script = step('Build the release record')['run']
        self.assertIn('"$base/run/record.json" "$base/unit/confirmed" <<\'PY\'', script)
        self.assertIn("'members': [{'artifact': artifact, 'digest': digest} for artifact, _, digest in confirmed]",
                      script)

    def test_the_digest_check_asks_for_the_members_of_the_unit_and_keeps_their_lines(self):
        check = step('Confirm the member digests against the evidence and the DEV ECR')['run']
        self.assertIn('done < "$base/unit/members"', check)
        self.assertIn('us-east-1 image-base- "$base/evidence" "${members[@]}")" || rc=$?', check)
        # One confirmed line per member, in the order asked, and nothing else.
        self.assertIn('[ "$(cut -d= -f1 "$base/unit/confirmed")" = "$(cat "$base/unit/members")" ]', check)
        self.assertIn("grep -q -v -E '^[a-z0-9][a-z0-9-]{0,62}=sha256:[0-9a-f]{64}$' \"$base/unit/confirmed\"", check)


class CommonTests(unittest.TestCase):
    def test_the_register_step_calls_register_release_without_rebuild(self):
        script = step('Register the Release create-once and read it back')['run']
        self.assertIn('register-release --config', script)
        self.assertNotIn('apko', script)

    def test_every_step_has_a_limit(self):
        for item in STEPS:
            self.assertIsInstance(item.get('timeout-minutes'), int, item['name'])


if __name__ == '__main__':
    unittest.main()
