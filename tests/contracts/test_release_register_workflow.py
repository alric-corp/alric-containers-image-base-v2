"""Static checks of the DEV Release-register wrapper (CL-12 recorte DEV, commit 1).

The workflow never runs here: these tests read ``.github/workflows/release-register-dev.yml``
with the same YAML-subset reader the promote-dev tests use, and check the invariants of the
wrapper item by item, with no network and no AWS. Standard library only.
"""
import re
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


class TriggerTests(unittest.TestCase):
    def test_only_a_manual_dispatch_triggers_it(self):
        self.assertEqual(list(DOC['on']), ['workflow_dispatch'])
        self.assertNotRegex(TEXT, r'(?m)^\s*schedule:')  # no recurring schedule

    def test_inputs_cover_the_source_digests_and_evidence_references(self):
        inputs = DOC['on']['workflow_dispatch']['inputs']
        self.assertEqual(set(inputs), {'sha', 'release', 'source_run', 'source_attempt', 'go_digest',
                                       'go_dev_digest', 'build_tag_stamp', 'build_evidence', 'scan_evidence',
                                       'signature'})

    def test_the_destination_lock_is_the_shared_dev_group(self):
        self.assertEqual(JOB['concurrency']['group'], GROUP)
        self.assertIs(JOB['concurrency']['cancel-in-progress'], False)

    def test_only_this_job_requests_an_oidc_token(self):
        self.assertEqual(JOB['permissions'], {'contents': 'read', 'id-token': 'write'})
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


class OrderTests(unittest.TestCase):
    def test_the_ecr_read_back_comes_before_the_register_write(self):
        names = [item['name'] for item in STEPS]
        read_back = names.index('Read back the two member digests in the DEV ECR')
        register = names.index('Register the Release create-once and read it back')
        self.assertLess(read_back, register)

    def test_the_pinned_cli_install_builds_pinned_and_no_index(self):
        script = step('Install the pinned CLI (CL-17 §5)')['run']
        self.assertIn('DISTROLESS_FACTORY_BUILD_MODE=pinned', script)
        self.assertIn('DISTROLESS_FACTORY_REVISION="$DISPATCH_SHA"', script)
        self.assertIn('--no-index --no-deps', script)

    def test_the_register_step_calls_register_release_by_digest_without_rebuild(self):
        script = step('Register the Release create-once and read it back')['run']
        self.assertIn('register-release --config', script)
        self.assertNotIn('promote', script)
        self.assertNotIn('apko', script)  # no rebuild

    def test_the_input_check_rejects_a_bad_digest_or_an_empty_reference(self):
        script = step('Check the dispatch inputs')['run']
        self.assertIn('sha256:[0-9a-f]{64}', script)
        self.assertIn('[!-~]{1,512}', script)  # single-line printable ASCII evidence references
        self.assertIn('r${SOURCE_RUN}-a${SOURCE_ATTEMPT}', script)  # release equals the source run/attempt

    def test_the_ecr_read_back_confirms_the_returned_manifest_hashes_to_the_digest(self):
        script = step('Prepare the configuration and the identity profile')['run']
        self.assertIn('batch_get_image', script)
        self.assertIn("'sha256:' + hashlib.sha256(manifest)", script)

    def test_the_token_is_removed_after_each_use(self):
        for name in ('Read back the two member digests in the DEV ECR',
                     'Register the Release create-once and read it back'):
            self.assertIn('rm -f -- "$base/identity/register/oidc-token"', step(name)['run'], name)

    def test_the_upload_keeps_only_the_run_reports(self):
        upload = step('Upload the reports')
        self.assertEqual(upload['if'], 'always()')
        self.assertTrue(upload['uses'].startswith('actions/upload-artifact@'))
        self.assertEqual(upload['with']['path'], '${{ runner.temp }}/factory-v2/run/')


class TimeTests(unittest.TestCase):
    def test_every_step_has_a_limit(self):
        for item in STEPS:
            self.assertIsInstance(item.get('timeout-minutes'), int, item['name'])


if __name__ == '__main__':
    unittest.main()
