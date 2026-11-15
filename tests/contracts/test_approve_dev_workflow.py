"""Static checks of the DEV approval wrapper (CL-12 recorte DEV; mechanism A, Owner 2026-11-07).

The workflow never runs here. These checks confirm mechanism A: the actor check against the
configured Owner identity, the digests in the dispatch, the approval instant from this run's
run_started_at (not a typed input), the develop-only trigger, the re-read/refuse on the digests,
the create-once write, the token trap and the binding evidence. No network, no AWS. Stdlib only.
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
ACTOR_STEP = 'Check the actor against the configured Owner identity (option A)'


def step(name):
    found = [item for item in STEPS if item['name'] == name]
    if len(found) != 1:
        raise AssertionError(f'expected exactly one step {name!r}, found {len(found)}')
    return found[0]


class TriggerTests(unittest.TestCase):
    def test_only_a_manual_dispatch_triggers_it(self):
        self.assertEqual(list(DOC['on']), ['workflow_dispatch'])
        self.assertNotRegex(TEXT, r'(?m)^\s*schedule:')

    def test_inputs_are_sha_release_and_the_member_digests_not_approved_at(self):
        # Mechanism A binds the digests; the approval instant is no longer a typed input. No input
        # names a unit or a member: one NAME=DIGEST pair per member, in a single input (#123).
        inputs = DOC['on']['workflow_dispatch']['inputs']
        self.assertEqual(set(inputs), {'sha', 'release', 'digests'})
        self.assertNotIn('approved_at', inputs)

    def test_the_destination_lock_is_the_shared_dev_group(self):
        self.assertEqual(JOB['concurrency']['group'], GROUP)

    def test_the_job_reads_actions_for_this_runs_start_time(self):
        self.assertEqual(JOB['permissions'], {'contents': 'read', 'id-token': 'write', 'actions': 'read'})

    def test_the_header_names_mechanism_a_decided_by_the_owner(self):
        self.assertIn('Mechanism A, chosen by the Owner on 2026-11-07', TEXT)
        self.assertNotIn('owner decision pending', TEXT)


class MechanismATests(unittest.TestCase):
    def test_the_actor_check_uses_actor_id_and_triggering_actor_from_versioned_config(self):
        script = step(ACTOR_STEP)['run']
        self.assertIn('FACTORY_V2_OWNER_ACTOR_ID', script)
        self.assertIn('FACTORY_V2_OWNER_LOGIN', script)
        self.assertIn('[ "$ACTOR_ID" = "$owner_id" ]', script)
        self.assertIn('[ "$TRIGGERING_ACTOR" = "$owner_login" ]', script)
        self.assertEqual(JOB['env']['ACTOR_ID'], '${{ github.actor_id }}')
        self.assertEqual(JOB['env']['TRIGGERING_ACTOR'], '${{ github.triggering_actor }}')

    def test_only_develop_may_dispatch(self):
        script = step('Check the dispatch inputs')['run']
        self.assertIn('[ "$GITHUB_REF" = refs/heads/develop ]', script)
        self.assertIn('"$DISPATCH_DIGESTS"', script)
        self.assertIn('sha256:[0-9a-f]{64}', script)  # the shape of every digest is validated

    def test_the_approval_instant_comes_from_this_runs_run_started_at(self):
        # Not a typed input: the instant is this run's run_started_at via the Actions API.
        instant = step("Read this run's start time (the approval instant)")['run']
        self.assertIn('/actions/runs/${GITHUB_RUN_ID}/attempts/${GITHUB_RUN_ATTEMPT}', instant)
        self.assertIn('.run_started_at', instant)
        self.assertIn('APPROVED_AT=${started}', instant)

    def test_the_limit_is_stated_in_the_step(self):
        self.assertIn('binds the account, not the person', step(ACTOR_STEP)['run'])

    def test_the_actor_and_instant_checks_run_before_the_write(self):
        names = [item['name'] for item in STEPS]
        write = names.index('Register the approval create-once and read it back')
        self.assertLess(names.index(ACTOR_STEP), write)
        self.assertLess(names.index("Read this run's start time (the approval instant)"), write)


class WriteTests(unittest.TestCase):
    def test_the_write_step_passes_the_digests_and_the_run_instant(self):
        script = step('Register the approval create-once and read it back')['run']
        self.assertIn('approve --config', script)
        self.assertIn('--release "$DISPATCH_RELEASE"', script)
        self.assertIn('--approver "${TRIGGERING_ACTOR}:${ACTOR_ID}"', script)
        self.assertIn('--approved-at "$APPROVED_AT"', script)
        # One --member-digest per pair the catalog check accepted (#123); the two aliases of the
        # first unit are no longer called.
        self.assertIn('member_digests+=(--member-digest "$pair")', script)
        self.assertIn('done < "$base/unit/digests"', script)
        self.assertIn('"${member_digests[@]}"', script)
        self.assertNotIn('--go-digest', TEXT)
        self.assertNotIn('--go-dev-digest', TEXT)

    def test_the_binding_evidence_is_in_the_step_summary(self):
        script = step('Register the approval create-once and read it back')['run']
        # One line per member, read from the pairs the catalog check accepted (#123).
        self.assertIn("while IFS='=' read -r member digest; do", script)
        self.assertIn('echo "${member} digest ${digest}"', script)
        self.assertIn('release_sha256', script)
        self.assertIn('actor id ${ACTOR_ID}', script)

    def test_the_pinned_cli_install_builds_pinned_and_no_index(self):
        script = step('Install the pinned CLI (CL-17 §5)')['run']
        self.assertIn('DISTROLESS_FACTORY_BUILD_MODE=pinned', script)
        self.assertIn('--no-index --no-deps', script)

    def test_the_token_leaves_the_disk_even_on_a_failed_approve(self):
        # A trap on EXIT, as the Release wrapper has, not only the success path.
        script = step('Register the approval create-once and read it back')['run']
        self.assertIn("trap 'rm -f -- \"$base/identity/approve/oidc-token\"' EXIT", script)

    def test_every_step_has_a_limit(self):
        for item in STEPS:
            self.assertIsInstance(item.get('timeout-minutes'), int, item['name'])


class SeveralUnitsTests(unittest.TestCase):
    """F-1 (#117; CL-12 recorte DEV §4.4): the approval of a release of two or more units.

    The two steps run with bash, as in ``tests/contracts/test_workflows_any_catalog_unit.py``: the
    one that checks the dispatched names against the catalog of the real CLI, and the one that
    calls ``approve``, whose call is then given to the real CLI over the model bucket. No workflow
    runs and no token is requested. Every digest is a synthetic fixture.
    """

    CHECK = 'Check the dispatched digests against the catalog of the installed CLI'

    @classmethod
    def setUpClass(cls):
        from tests.contracts import test_workflows_any_catalog_unit as chain
        from tests.unit import test_cli_writers_multiunidade as writers
        cls.chain, cls.writers = chain, writers

    def checked(self, text):
        runner = self.chain.Runner(self)
        code, out, _ = runner.run(step(self.CHECK)['run'], DISPATCH_DIGESTS=text)
        return runner, code, out

    def call(self, pairs, release):
        case = self.chain.ApproveCallTests('write')
        case.addCleanup = self.addCleanup
        _, code, out, argv = case.write(pairs, release=release)
        self.assertEqual(code, 0, out)
        return argv

    def test_the_header_says_whole_units_and_that_the_approval_is_of_the_release(self):
        self.assertIn('the members of one whole unit or of several', TEXT)
        self.assertIn('the approval is of the release, never of a unit', TEXT)
        self.assertIn('are refused there, before any write', TEXT)

    def test_the_dispatch_of_a_two_unit_release_is_checked_and_approved_by_the_real_cli(self):
        writers = self.writers
        pairs = writers.TWO
        text = ' '.join(f'{name}={value}' for name, value in reversed(pairs))
        runner, code, out = self.checked(text)
        self.assertEqual(code, 0, out)
        checked = [tuple(line.split('=')) for line in runner.lines('digests')]
        self.assertEqual(checked, pairs)                                    # every member, in catalog order
        chain = writers.Chain()
        self.assertEqual(chain.register_units()[0], 0)
        argv = self.call(checked, release=str(chain.ref(writers.RUN)))
        self.assertEqual(argv.count('--member-digest'), len(pairs))
        code, report = chain.writer(argv)
        self.assertEqual((code, report['write']['outcome']), (0, 'CREATED'), report['write']['detail'])
        self.assertEqual(list(report['write']['read_back']['digests'].items()), pairs)
        self.assertEqual(len(chain.approvals()), 1)

    def test_a_unit_named_in_part_stops_the_job_before_the_approve(self):
        pairs = self.writers.TWO
        for absent, _ in pairs:
            with self.subTest(absent=absent):
                text = ' '.join(f'{name}={value}' for name, value in pairs if name != absent)
                runner, code, out = self.checked(text)
                self.assertEqual(code, 1)
                self.assertIn('::error::the dispatched digests are not exactly the member digests of whole units', out)
                self.assertFalse(runner.lines('digests'))

    def test_whole_units_that_are_not_the_ones_of_the_release_are_refused_by_the_cli(self):
        # The catalog check accepts any whole units; what the Release has is the approve's to check.
        writers = self.writers
        chain = writers.Chain()
        self.assertEqual(chain.register_units()[0], 0)
        release = str(chain.ref(writers.RUN))
        more = writers.members_of('go1-26', 'python3-13', 'python3-14')
        cases = {'one unit more': ([(name, dict(writers.TWO).get(name, value)) for name, value in more],
                                   "not a member: ['python3-13', 'python3-13-dev']"),
                 'one unit less': (writers.TWO[:2], "digest missing for ['python3-14', 'python3-14-dev']"),
                 'another unit': (writers.TWO[:2] + writers.members_of('python3-13', first=3),
                                  "digest missing for ['python3-14', 'python3-14-dev']")}
        for name, (pairs, reason) in cases.items():
            with self.subTest(units=name):
                runner, code, out = self.checked(' '.join(f'{member}={value}' for member, value in pairs))
                self.assertEqual(code, 0, out)                              # whole units of the catalog
                argv = self.call([tuple(line.split('=')) for line in runner.lines('digests')], release=release)
                code, report = chain.writer(argv)
                self.assertEqual((code, report['write']['outcome']), (2, None))
                self.assertIn(reason, report['write']['detail'])
                self.assertEqual(chain.approvals(), [])

    def test_the_inputs_the_permissions_and_the_destination_lock_did_not_change(self):
        self.assertEqual(set(DOC['on']['workflow_dispatch']['inputs']), {'sha', 'release', 'digests'})
        self.assertEqual(JOB['permissions'], {'contents': 'read', 'id-token': 'write', 'actions': 'read'})
        self.assertEqual((JOB['concurrency']['group'], JOB['concurrency']['cancel-in-progress']), (GROUP, False))


class AwsSdkDependencyTests(unittest.TestCase):
    """Regression (Owner 2026-11-07): the approve CLI venv must carry the AWS SDK. The wheel is
    installed --no-index --no-deps and the SDK lives only in the `aws` extra, so without a
    dedicated install the composed records path imports boto3 and fails (run 42414891596, exit 70,
    "No module named 'boto3'"). These checks fail against the approve-dev.yml of c44f66d and pass
    on the fix. Stdlib only; the pins are read from the pyproject `aws` extra, never hardcoded."""

    @staticmethod
    def _aws_pins():
        import tomllib
        with open(ROOT / 'pyproject.toml', 'rb') as handle:
            data = tomllib.load(handle)
        return data['project']['optional-dependencies']['aws']

    @staticmethod
    def _index(step_name):
        return next(i for i, item in enumerate(STEPS) if item['name'] == step_name)

    def test_the_wheel_stays_no_index_no_deps(self):
        self.assertIn('--no-index --no-deps', step('Install the pinned CLI (CL-17 §5)')['run'])

    def test_the_sdk_is_installed_into_the_cli_venv_after_the_wheel_and_before_the_approve(self):
        sdk = 'Install the pinned AWS SDK into the CLI venv'
        names = [item['name'] for item in STEPS]
        self.assertIn(sdk, names)
        self.assertLess(self._index('Install the pinned CLI (CL-17 §5)'), self._index(sdk))
        self.assertLess(self._index(sdk), self._index('Register the approval create-once and read it back'))
        script = step(sdk)['run']
        # Each exact pin of the pyproject `aws` extra is installed into $base/venv.
        self.assertIn('"$base/venv/bin/python" -m pip install', script)
        # P2-02: the pins live only in the versioned, hash-locked file, compared with the `aws`
        # extra by tests/contracts/test_workflow_dependencies.py; the step installs from that file.
        self.assertIn('--require-hashes --only-binary :all: --no-deps', script)
        self.assertIn('-r "$GITHUB_WORKSPACE/pipeline/requirements/aws-sdk.txt"', script)
        for pin in self._aws_pins():
            self.assertNotIn(f"'{pin}'", script)

    def test_pip_check_and_import_version_run_in_the_cli_venv_before_the_approve(self):
        script = step('Install the pinned AWS SDK into the CLI venv')['run']
        self.assertIn('"$base/venv/bin/python" -m pip check', script)
        # The import/version check uses the venv interpreter under the same env -i/-I sandbox the
        # approve step uses, and proves it is the CLI's interpreter via the entry-point shebang.
        self.assertIn('"$base/venv/bin/distroless-factory"', script)   # shebang read
        self.assertIn('#!$base/venv/bin/python', script)
        self.assertIn('env -i PATH=/usr/bin:/bin', script)
        self.assertIn('"$base/venv/bin/python" -I', script)
        self.assertIn('import boto3, botocore, urllib3', script)
        self.assertIn('expected', script)  # versions compared to the pins

    def test_the_sdk_step_names_what_it_does_not_cover(self):
        script = step('Install the pinned AWS SDK into the CLI venv')['run']
        self.assertIn('transitive deps', script)
        self.assertIn('PyPI', script)
        self.assertIn('not that', script)  # the hashes prove the bytes, not that the release is benign


if __name__ == '__main__':
    unittest.main()
