"""The six evidences of the owner's decision on L-20 (#25), each with a test and a counterproof.

The decision: no credential on disk, not even for an instant; no login command as a
channel; for ECR neither ``TRIVY_PASSWORD`` nor ``TRIVY_REGISTRY_TOKEN``, only the temporary
credentials of the AWS session in the child process, inside the controls of the L-20/L-21
analysis; and ``Indeterminate`` when a guarantee cannot be proven. The flags of cache and
offline are necessary, never a proof on their own.

E1 no persisted secret, E2 isolation of the child's environment, E3 no undue inheritance,
E4 protected logs, errors and exceptions, E5 no unauthorized contact with external
registries, E6 fail-safe. A test named ``counterproof`` sets up the violation and must see
the call end without ``PASSED``. Everything runs the real driver over fake tools
(``verifier_processes``); nothing touches the network, a registry or AWS, and every secret
is a synthetic marker.
"""
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from distroless_factory.adapters.verifier import (
    NOT_ACCEPTED, SESSION_CREDENTIALS, Conclusion, Tool, ToolCompletion,
)
from distroless_factory.drivers import verifier_tools
from distroless_factory.drivers.verifier_tools import DEFAULT_SEARCH_PATH, SEALED_MODE
from distroless_factory.lifecycle.model import Environment, Gate, GateStatus
from distroless_factory.lifecycle.ports import AccessDenied, Indeterminate
from tests.unit.adapters.verifier_doubles import (
    MARKERS, PRODUCER, REGISTRY, SECRET_NAMES, Credentials, Judge, candidate, contains_derivative, reference_of,
)
from tests.unit.drivers.verifier_processes import EXPECTED, RUNTIME_ADDED, SENTINEL, EndToEnd

# Trivy flags that would reach another registry, server or repository, or take a credential.
FORBIDDEN_FLAGS = frozenset({
    '--server', '--token', '--token-header', '--db-repository', '--java-db-repository',
    '--checks-bundle-repository', '--username', '--password', '--password-stdin', '--registry-token',
    '--download-db-only', '--download-java-db-only', '--reset', '--clear-cache',
})
REQUIRED_FLAGS = ('--skip-db-update', '--skip-java-db-update', '--skip-check-update', '--skip-vex-repo-update',
                  '--skip-version-check', '--disable-telemetry', '--offline-scan')
# Variables of this process that would hand a credential, a profile or a route to a child.
PARENT_VARIABLES = {
    SENTINEL: 'k20-parent-sentinel', 'AWS_ACCESS_KEY_ID': 'k20-parent-access-key',
    'AWS_SECRET_ACCESS_KEY': 'k20-parent-secret', 'AWS_SESSION_TOKEN': 'k20-parent-token',
    'AWS_PROFILE': 'k20-parent-profile', 'AWS_CONFIG_FILE': '/k20/parent/config',
    'AWS_SHARED_CREDENTIALS_FILE': '/k20/parent/credentials', 'AWS_WEB_IDENTITY_TOKEN_FILE': '/k20/parent/token',
    'AWS_CONTAINER_CREDENTIALS_FULL_URI': 'http://k20.invalid/credentials', 'AWS_REGION': 'k20-parent-region',
    'TRIVY_USERNAME': 'k20-parent-user', 'TRIVY_PASSWORD': 'k20-parent-password',
    'TRIVY_REGISTRY_TOKEN': 'k20-parent-registry-token', 'TRIVY_DB_REPOSITORY': 'k20.invalid/db',
    'DOCKER_AUTH_CONFIG': '{"auths": {}}', 'HTTPS_PROXY': 'http://k20.invalid:3128', 'SSL_CERT_FILE': '/k20/ca',
}


class EvidenceCase(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix='k20-l20-test-')
        self.addCleanup(self.directory.cleanup)
        self.temporary = Path(self.directory.name) / 'tmp'
        self.temporary.mkdir()
        patcher = mock.patch.object(tempfile, 'tempdir', str(self.temporary))
        patcher.start()
        self.addCleanup(patcher.stop)

    def world(self, **options):
        root = Path(self.directory.name) / f'world-{len(list(Path(self.directory.name).iterdir()))}'
        root.mkdir()
        return EndToEnd(root, **options)

    def verify(self, world):
        return world.verifier.verify(Environment.DEV, PRODUCER, candidate())

    def never_passed(self, world, error=Indeterminate):
        with self.assertRaises(error) as caught:
            self.verify(world)
        self.assertEqual(world.verifier.records()[-1].results, ())
        return caught.exception

    def nothing_left(self):
        self.assertEqual(sorted(path.name for path in self.temporary.iterdir()), [])


class _Spy:
    """Records ``isolated_untouched`` of every run of the real driver of an ``EndToEnd``."""

    def __init__(self, world, proofs):
        self.world, self.proofs = world, proofs

    def __enter__(self):
        original = verifier_tools.SubprocessVerifierTools.run
        proofs = self.proofs

        def run(driver, call):
            done = original(driver, call)
            proofs.append(done.isolated_untouched)
            return done
        self.patcher = mock.patch.object(verifier_tools.SubprocessVerifierTools, 'run', run)
        self.patcher.start()
        return self

    def __exit__(self, *exc):
        self.patcher.stop()
        return False


class E1NoPersistedSecretTests(EvidenceCase):
    def test_e1_a_scan_that_writes_nothing_passes_with_every_run_proven_untouched(self):
        world = self.world()
        proofs = []
        with _Spy(world, proofs):
            results = self.verify(world)
        self.assertEqual({result.status for result in results}, {GateStatus.PASSED})
        self.assertEqual(proofs, [True] * 5)
        self.nothing_left()

    def test_e1_counterproof_the_reviewers_transient_write_never_passes_and_never_reaches_the_disk(self):
        world = self.world()
        world.control(Tool.TRIVY, scan='reviewer_transient')
        caught = self.never_passed(world)
        self.assertIn('exit code', str(caught))
        self.assertEqual(world.events(), [])  # the write was refused before a byte reached the disk
        self.assertEqual(len(world.scans()), 1)
        self.nothing_left()

    def test_e1_counterproof_a_tool_that_reopens_the_directory_to_write_and_remove_never_passes(self):
        world = self.world()
        world.control(Tool.TRIVY, scan='reopen_transient')
        caught = self.never_passed(world)
        self.assertIn('without proof that the isolated configuration directory received nothing', str(caught))
        self.assertEqual(world.events(), [{'secret_was_on_disk': True, 'remaining_files': []}])
        self.nothing_left()

    def test_e1_counterproof_a_tool_that_leaves_its_configuration_never_passes_and_it_is_removed(self):
        world = self.world()
        world.control(Tool.TRIVY, scan='reopen_keep')
        self.never_passed(world)
        self.assertEqual(world.events(), [{'secret_was_on_disk': True, 'remaining_files': ['transient-config.json']}])
        self.nothing_left()


class E2ChildEnvironmentTests(EvidenceCase):
    def test_e2_each_child_gets_only_what_the_driver_builds(self):
        world = self.world()
        self.verify(world)
        calls = world.calls()
        homes = set()
        for call in calls:
            with self.subTest(call=call['argv'][:2]):
                scan = call['argv'][0] == 'image'
                names = set(call['env']) - RUNTIME_ADDED
                self.assertEqual(names, EXPECTED | (set(SESSION_CREDENTIALS) if scan else set()))
                self.assertEqual(call['env']['PATH'], DEFAULT_SEARCH_PATH)
                self.assertEqual(call['env']['AWS_EC2_METADATA_DISABLED'], 'true')
                self.assertEqual(call['env']['HOME'], call['env']['DOCKER_CONFIG'])
                self.assertEqual(os.path.realpath(call['cwd']), os.path.realpath(call['env']['HOME']))
                self.assertEqual((call['cwd_entries'], call['cwd_mode'], call['stdin']), ([], SEALED_MODE, ''))
                homes.add(call['env']['HOME'])
        self.assertEqual(len(homes), len(calls))  # a new directory for every run

    def test_e2_counterproof_the_secret_values_are_the_providers_and_only_in_scans(self):
        world = self.world()
        self.verify(world)
        for call in world.calls():
            values = {name: call['env'].get(name) for name in SECRET_NAMES}
            expected = dict(zip(SECRET_NAMES, MARKERS)) if call['argv'][0] == 'image' else dict.fromkeys(SECRET_NAMES)
            self.assertEqual(values, expected)


class E3NoInheritanceTests(EvidenceCase):
    def test_e3_no_variable_of_this_process_reaches_any_child(self):
        world = self.world()
        with mock.patch.dict(os.environ, PARENT_VARIABLES):
            results = self.verify(world)
        self.assertEqual({result.status for result in results}, {GateStatus.PASSED})
        for call in world.calls():
            with self.subTest(call=call['argv'][:2]):
                self.assertNotIn(SENTINEL, call['env'])
                for name, value in PARENT_VARIABLES.items():
                    self.assertNotEqual(call['env'].get(name), value, name)
                self.assertFalse(any(name.startswith('TRIVY_') for name in call['env']))

    def test_e3_counterproof_a_provider_that_offers_a_trivy_variable_gets_no_scan(self):
        for names in (('TRIVY_USERNAME', 'TRIVY_PASSWORD', 'AWS_SESSION_TOKEN'),
                      ('AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'TRIVY_REGISTRY_TOKEN')):
            with self.subTest(names=names):
                world = self.world(credentials=Credentials(names=names))
                caught = self.never_passed(world)
                self.assertEqual(world.scans(), [])
                self.assertFalse(contains_derivative(caught))


class E4ProtectedDiagnosticsTests(EvidenceCase):
    def assertClean(self, world, caught):
        self.assertFalse(contains_derivative(caught), repr(caught))
        self.assertIsNone(caught.__context__)
        self.assertIsNone(caught.__cause__)
        self.assertFalse(contains_derivative(world.verifier.records()))

    def test_e4_tool_output_with_reversible_forms_of_the_secret_never_reaches_an_outcome(self):
        for behaviour, error in (('print_derivatives', Indeterminate), ('denied_with_secret', AccessDenied),
                                 ('report_with_secret', Indeterminate)):
            with self.subTest(behaviour=behaviour):
                world = self.world()
                world.control(Tool.TRIVY, scan=behaviour)
                self.assertClean(world, self.never_passed(world, error))

    def test_e4_injected_code_that_quotes_the_secret_never_reaches_an_outcome(self):
        for options in (dict(judge=Judge(error=Indeterminate(f'judge saw {MARKERS[2]}'))),
                        dict(judge=Judge(error=RuntimeError(f'bug near {MARKERS[1]}'))),
                        dict(credentials=Credentials(error=AccessDenied(f'denied {MARKERS[0]}')))):
            with self.subTest(options=options):
                world = self.world(**options)
                error = AccessDenied if 'credentials' in options else Indeterminate
                self.assertClean(world, self.never_passed(world, error))

    def test_e4_counterproof_a_check_detail_with_the_secret_becomes_this_modules_text(self):
        world = self.world(judge=Judge(Conclusion(False, f'blocked by {MARKERS[2]}')))
        results = self.verify(world)
        self.assertEqual([result.status for result in results], [GateStatus.PASSED, GateStatus.FAILED])
        self.assertEqual(results[1].detail, NOT_ACCEPTED[Gate.SCAN])
        self.assertFalse(contains_derivative(world.verifier.records()))


def registry_violations(call, reference):
    """What in one scan's argv or environment could reach a registry other than the destination."""
    arguments, found = call['argv'], []
    found += [f'missing {flag}' for flag in REQUIRED_FLAGS if flag not in arguments]
    for flag, value in (('--cache-backend', 'memory'), ('--image-src', 'remote')):
        if flag not in arguments or arguments[arguments.index(flag) + 1] != value:
            found.append(f'{flag} is not {value}')
    found += [f'forbidden {flag}' for flag in sorted(FORBIDDEN_FLAGS & set(arguments))]
    found += [f'inline value {argument}' for argument in arguments if argument.startswith('--') and '=' in argument]
    references = [argument for argument in arguments if '@sha256:' in argument or ':' in argument.split('/')[-1]]
    if references != [reference] or arguments[-1] != reference or not reference.startswith(f'{REGISTRY}/'):
        found.append(f'references {references}')
    found += [f'variable {name}' for name in sorted(call['env'])
              if name.startswith('TRIVY_') or 'PROXY' in name.upper() or name.startswith('DOCKER_AUTH')]
    return found


class E5NoUnauthorizedRegistryTests(EvidenceCase):
    def test_e5_every_scan_reads_only_the_destination_by_digest_with_no_update_and_no_credential_flag(self):
        world = self.world()
        self.verify(world)
        reference = reference_of(candidate())
        scans = world.scans()
        self.assertEqual(len(scans), 2)
        for call in scans:
            with self.subTest(platform=call['argv'][call['argv'].index('--platform') + 1]):
                self.assertEqual(registry_violations(call, reference), [])

    def test_e5_counterproof_each_way_out_is_caught_by_the_same_check(self):
        world = self.world()
        self.verify(world)
        reference = reference_of(candidate())
        real = world.scans()[0]
        changes = {
            'database update': lambda a, e: a.remove('--skip-db-update'),
            'java database update': lambda a, e: a.remove('--skip-java-db-update'),
            'online scan': lambda a, e: a.remove('--offline-scan'),
            'disk cache': lambda a, e: a.__setitem__(a.index('--cache-backend') + 1, 'fs'),
            'local daemon': lambda a, e: a.__setitem__(a.index('--image-src') + 1, 'docker'),
            'another database': lambda a, e: a.insert(0, 'k20.invalid/db') or a.insert(0, '--db-repository'),
            'a server': lambda a, e: a.insert(0, '--server'),
            'a token flag': lambda a, e: a.insert(0, '--registry-token'),
            'an inline flag': lambda a, e: a.insert(0, '--username=x'),
            'a tag': lambda a, e: a.__setitem__(-1, f'{REGISTRY}/image-base-go1-26:latest'),
            'another registry': lambda a, e: a.__setitem__(-1, reference.replace(REGISTRY, 'other.example.test')),
            'a trivy password': lambda a, e: e.update(TRIVY_PASSWORD='x'),
            'a trivy token': lambda a, e: e.update(TRIVY_REGISTRY_TOKEN='x'),
            'a proxy': lambda a, e: e.update(HTTPS_PROXY='http://k20.invalid:3128'),
        }
        for name, change in changes.items():
            with self.subTest(change=name):
                altered = {'argv': list(real['argv']), 'env': dict(real['env'])}
                change(altered['argv'], altered['env'])
                self.assertNotEqual(registry_violations(altered, reference), [])

    def test_e5_the_version_reads_carry_no_credential(self):
        world = self.world()
        self.verify(world)
        for call in world.calls():
            if call['argv'][0] == 'version':
                self.assertFalse(set(SESSION_CREDENTIALS) & set(call['env']))


class E6FailSafeTests(EvidenceCase):
    def test_e6_a_seal_this_process_can_write_through_never_starts_the_tool_and_never_passes(self):
        world = self.world()
        with mock.patch.object(verifier_tools.Path, 'chmod', lambda self, mode: None):
            caught = self.never_passed(world)
        self.assertIn('version not determined', str(caught))
        self.assertEqual(world.calls(), [])
        self.nothing_left()

    def test_e6_a_clock_that_does_not_move_never_starts_the_tool_and_never_passes(self):
        world = self.world()
        with mock.patch.object(verifier_tools, '_CLOCK_ATTEMPTS', 0):
            self.never_passed(world)
        self.assertEqual(world.calls(), [])
        self.nothing_left()

    def test_e6_a_run_reported_without_proof_never_passes(self):
        world = self.world()
        original = verifier_tools.SubprocessVerifierTools.run

        def unproven(driver, call):
            done = original(driver, call)
            return ToolCompletion(done.exit_code, done.stdout, done.stderr, False) if call.arguments[0] == 'image' \
                else done
        with mock.patch.object(verifier_tools.SubprocessVerifierTools, 'run', unproven):
            caught = self.never_passed(world)
        self.assertIn('without proof', str(caught))

    def test_e6_counterproof_the_same_world_passes_when_every_guarantee_holds(self):
        world = self.world()
        self.assertEqual({result.status for result in self.verify(world)}, {GateStatus.PASSED})


if __name__ == '__main__':
    unittest.main()
