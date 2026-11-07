"""Static checks of the DEV approval wrapper (CL-12 recorte DEV, commit 2; option A).

The workflow never runs here. These checks confirm the option-A actor check against the
configured Owner identity, the dispatch-only trigger, the pins and the create-once approve
call, with no network and no AWS. Standard library only.
"""
import unittest
from pathlib import Path

from tests.contracts.test_promote_dev_workflow import load

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / '.github' / 'workflows' / 'approve-dev.yml'
TEXT = WORKFLOW.read_text(encoding='utf-8')
DOC = load(TEXT)
JOB = DOC['jobs']['approve-dev']
STEPS = JOB['steps']
GROUP = 'factory-v2-destination-DEV'


def step(name):
    found = [item for item in STEPS if item['name'] == name]
    if len(found) != 1:
        raise AssertionError(f'expected exactly one step {name!r}, found {len(found)}')
    return found[0]


class TriggerTests(unittest.TestCase):
    def test_only_a_manual_dispatch_triggers_it(self):
        self.assertEqual(list(DOC['on']), ['workflow_dispatch'])
        self.assertNotRegex(TEXT, r'(?m)^\s*schedule:')

    def test_inputs_are_sha_release_and_approved_at(self):
        self.assertEqual(set(DOC['on']['workflow_dispatch']['inputs']), {'sha', 'release', 'approved_at'})

    def test_the_destination_lock_is_the_shared_dev_group(self):
        self.assertEqual(JOB['concurrency']['group'], GROUP)

    def test_only_this_job_requests_an_oidc_token(self):
        self.assertEqual(JOB['permissions'], {'contents': 'read', 'id-token': 'write'})


class OptionATests(unittest.TestCase):
    def test_the_actor_check_uses_actor_id_and_triggering_actor_from_versioned_config(self):
        actor = step('Check the actor against the configured Owner identity (option A)')
        script = actor['run']
        # The numeric actor id and the login come from repository variables, compared here.
        self.assertIn('FACTORY_V2_OWNER_ACTOR_ID', script)
        self.assertIn('FACTORY_V2_OWNER_LOGIN', script)
        self.assertIn('[ "$ACTOR_ID" = "$owner_id" ]', script)
        self.assertIn('[ "$TRIGGERING_ACTOR" = "$owner_login" ]', script)
        # github.actor_id / github.triggering_actor are the env source, not a hardcoded value.
        self.assertEqual(JOB['env']['ACTOR_ID'], '${{ github.actor_id }}')
        self.assertEqual(JOB['env']['TRIGGERING_ACTOR'], '${{ github.triggering_actor }}')

    def test_the_limit_is_stated_in_the_step(self):
        # The agents' gh acts as the Owner's account, so the check binds the account, not the
        # person; the step says so (lesson 4: name what the mechanism does not cover).
        script = step('Check the actor against the configured Owner identity (option A)')['run']
        self.assertIn('binds the account, not the person', script)

    def test_the_actor_check_runs_before_the_write(self):
        names = [item['name'] for item in STEPS]
        self.assertLess(names.index('Check the actor against the configured Owner identity (option A)'),
                        names.index('Register the approval create-once and read it back'))


class WriteTests(unittest.TestCase):
    def test_the_write_step_calls_approve_create_once(self):
        script = step('Register the approval create-once and read it back')['run']
        self.assertIn('approve --config', script)
        self.assertIn('--release "$DISPATCH_RELEASE"', script)
        self.assertIn('--approver', script)

    def test_the_pinned_cli_install_builds_pinned_and_no_index(self):
        script = step('Install the pinned CLI (CL-17 §5)')['run']
        self.assertIn('DISTROLESS_FACTORY_BUILD_MODE=pinned', script)
        self.assertIn('--no-index --no-deps', script)

    def test_the_token_is_removed_after_use(self):
        self.assertIn('rm -f -- "$base/identity/approve/oidc-token"',
                      step('Register the approval create-once and read it back')['run'])

    def test_every_step_has_a_limit(self):
        for item in STEPS:
            self.assertIsInstance(item.get('timeout-minutes'), int, item['name'])


if __name__ == '__main__':
    unittest.main()
