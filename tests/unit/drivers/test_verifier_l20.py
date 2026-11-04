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
(``verifier_processes``); nothing touches the network, a registry or AWS (the one
connection goes to the test's own server on 127.0.0.1), and every secret is a synthetic
marker.

Second correction (F3-R of the REVIEW_RESULT BLOCKED on 92cf97c): the real driver has no
mechanism that proves E1 outside the isolated directory, nor E5, so a call over it alone
never passes. The tests that need every run of a call to happen, to see
each child, or a concluded call, as a positive control, put ``AssumedConfinement`` between
the verifier and the driver and say so: it declares the two missing proofs and changes
nothing a child receives. It is never evidence that E1 or E5 holds.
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
from tests.unit.drivers.verifier_processes import EXPECTED, RUNTIME_ADDED, SENTINEL, EndToEnd, LoopbackServer

E1_UNPROVEN = 'held the registry credentials without proof that they reached no file (E1)'
E5_UNPROVEN = 'without proof that it reached no host other than the destination registry (E5)'
# The F3-R variants of the reviewer: the secret outside HOME, kept or removed; HOME untouched.
OUTSIDE_HOME = ('cache_keep', 'cache_remove', 'elsewhere_keep', 'elsewhere_remove')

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

    def outside(self, name):
        """A directory of the test the user can write, outside every directory the driver makes."""
        folder = Path(self.directory.name) / name
        folder.mkdir()
        return folder


class _Spy:
    """Records ``isolated_untouched`` of every run of the real driver of an ``EndToEnd``.

    ``completions`` also gets (command, isolated_untouched, secret_never_written,
    registry_contact_confined) of each run, as the real driver reported them.
    """

    def __init__(self, world, proofs, completions=None):
        self.world, self.proofs = world, proofs
        self.completions = [] if completions is None else completions

    def __enter__(self):
        original = verifier_tools.SubprocessVerifierTools.run
        proofs, completions = self.proofs, self.completions

        def run(driver, call):
            done = original(driver, call)
            proofs.append(done.isolated_untouched)
            completions.append((call.arguments[0], done.isolated_untouched, done.secret_never_written,
                                done.registry_contact_confined))
            return done
        self.patcher = mock.patch.object(verifier_tools.SubprocessVerifierTools, 'run', run)
        self.patcher.start()
        return self

    def __exit__(self, *exc):
        self.patcher.stop()
        return False


class E1NoPersistedSecretTests(EvidenceCase):
    def test_e1_a_scan_that_writes_nothing_passes_with_every_run_proven_untouched(self):
        # Positive control since the second correction: it passes only with the stand-in for
        # the missing mechanism; over the real driver alone the same world never passes (next).
        world = self.world(assumed_confinement=True)
        proofs = []
        with _Spy(world, proofs):
            results = self.verify(world)
        self.assertEqual({result.status for result in results}, {GateStatus.PASSED})
        self.assertEqual(proofs, [True] * 5)
        self.nothing_left()

    def test_e1_over_the_real_driver_alone_the_same_world_never_passes(self):
        world = self.world()
        proofs, completions = [], []
        with _Spy(world, proofs, completions):
            caught = self.never_passed(world)
        self.assertIn(E1_UNPROVEN, str(caught))
        # Both version reads, then the first scan, the one run with the secret; nothing after it.
        self.assertEqual(completions, [('version', True, True, False), ('version', True, True, False),
                                       ('image', True, False, False)])
        self.nothing_left()

    def test_e1_counterproof_a_secret_written_outside_home_kept_or_removed_never_passes(self):
        # F3-R: HOME stays untouched and proven so; the secret goes to the database directory of
        # --cache-dir or to any other path the user can write. Indeterminate does not undo a
        # kept file: it stays where the tool left it, which only a confinement could prevent.
        for behaviour in OUTSIDE_HOME:
            with self.subTest(behaviour=behaviour):
                database, elsewhere = self.outside(f'database-{behaviour}'), self.outside(f'elsewhere-{behaviour}')
                world = self.world(database_directory=str(database))
                world.control(Tool.TRIVY, scan=behaviour, elsewhere=str(elsewhere))
                proofs, completions = [], []
                with _Spy(world, proofs, completions):
                    caught = self.never_passed(world)
                self.assertIn(E1_UNPROVEN, str(caught))
                self.assertEqual(proofs, [True] * 3)
                self.assertEqual(world.events(), [{'behaviour': behaviour, 'secret_was_on_disk': True,
                                                   'remaining': behaviour.endswith('_keep')}])
                folder = database if behaviour.startswith('cache_') else elsewhere
                kept = [path.read_text() for path in folder.iterdir()]
                self.assertEqual(kept, [MARKERS[2]] if behaviour.endswith('_keep') else [])
                self.assertFalse(contains_derivative(caught))
                self.assertFalse(contains_derivative(world.verifier.records()))

    def test_e1_counterproof_the_reviewers_transient_write_never_passes_and_never_reaches_the_disk(self):
        # With the stand-in, so that the outcome shows the seal alone: the refused write ends the tool.
        world = self.world(assumed_confinement=True)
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
    # E2 to E5 observe every child of a call: with the stand-in, so that every run happens.
    # Each child still gets exactly what the real driver builds; the stand-in adds nothing to it.
    def test_e2_each_child_gets_only_what_the_driver_builds(self):
        world = self.world(assumed_confinement=True)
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
        world = self.world(assumed_confinement=True)
        self.verify(world)
        for call in world.calls():
            values = {name: call['env'].get(name) for name in SECRET_NAMES}
            expected = dict(zip(SECRET_NAMES, MARKERS)) if call['argv'][0] == 'image' else dict.fromkeys(SECRET_NAMES)
            self.assertEqual(values, expected)


class E3NoInheritanceTests(EvidenceCase):
    def test_e3_no_variable_of_this_process_reaches_any_child(self):
        world = self.world(assumed_confinement=True)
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
        # Over the real driver alone the scan's output is never read (E1 is unproven first);
        # with the stand-in it is read, and each class of outcome is checked as well.
        for behaviour, error in (('print_derivatives', Indeterminate), ('denied_with_secret', AccessDenied),
                                 ('report_with_secret', Indeterminate)):
            for assumed, expected in ((False, Indeterminate), (True, error)):
                with self.subTest(behaviour=behaviour, assumed_confinement=assumed):
                    world = self.world(assumed_confinement=assumed)
                    world.control(Tool.TRIVY, scan=behaviour)
                    self.assertClean(world, self.never_passed(world, expected))

    def test_e4_injected_code_that_quotes_the_secret_never_reaches_an_outcome(self):
        for options in (dict(judge=Judge(error=Indeterminate(f'judge saw {MARKERS[2]}'))),
                        dict(judge=Judge(error=RuntimeError(f'bug near {MARKERS[1]}'))),
                        dict(credentials=Credentials(error=AccessDenied(f'denied {MARKERS[0]}')))):
            for assumed in (False, True):  # with the stand-in the judge is reached
                with self.subTest(options=options, assumed_confinement=assumed):
                    world = self.world(assumed_confinement=assumed, **options)
                    error = AccessDenied if 'credentials' in options else Indeterminate
                    self.assertClean(world, self.never_passed(world, error))
                    if 'judge' in options:
                        self.assertEqual(len(world.judge.calls), 1 if assumed else 0)

    def test_e4_counterproof_a_check_detail_with_the_secret_becomes_this_modules_text(self):
        world = self.world(assumed_confinement=True, judge=Judge(Conclusion(False, f'blocked by {MARKERS[2]}')))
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
    # The arguments and the environment of the scan are controls of E5, never its proof (owner's
    # decision on L-20). The proof is the transport's, and the real driver has none: last tests.
    def test_e5_every_scan_reads_only_the_destination_by_digest_with_no_update_and_no_credential_flag(self):
        world = self.world(assumed_confinement=True)
        self.verify(world)
        reference = reference_of(candidate())
        scans = world.scans()
        self.assertEqual(len(scans), 2)
        for call in scans:
            with self.subTest(platform=call['argv'][call['argv'].index('--platform') + 1]):
                self.assertEqual(registry_violations(call, reference), [])

    def test_e5_counterproof_each_way_out_is_caught_by_the_same_check(self):
        world = self.world(assumed_confinement=True)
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
        world = self.world(assumed_confinement=True)
        self.verify(world)
        for call in world.calls():
            if call['argv'][0] == 'version':
                self.assertFalse(set(SESSION_CREDENTIALS) & set(call['env']))

    def test_e5_counterproof_a_scan_that_connects_never_passes_with_or_without_credentials(self):
        # F3-R: the reviewer's loopback probe. The connection happens, arguments and isolated
        # directory stay as they should, and still nothing passes: without credentials E1 holds
        # trivially and the missing E5 proof is the reason.
        for no_credentials, reason in ((False, E1_UNPROVEN), (True, E5_UNPROVEN)):
            with self.subTest(no_credentials=no_credentials), LoopbackServer() as server:
                world = self.world(no_credentials=no_credentials)
                world.control(Tool.TRIVY, scan='loopback', port=server.port)
                proofs = []
                with _Spy(world, proofs):
                    caught = self.never_passed(world)
                self.assertIn(reason, str(caught))
                self.assertEqual(proofs, [True] * 3)
                self.assertEqual(world.events(), [{'behaviour': 'loopback', 'connected': True}])
                self.assertEqual(registry_violations(world.scans()[0], reference_of(candidate())), [])
            self.assertEqual(server.received, [('127.0.0.1', b'k20-synthetic-network-probe')])

    def test_e5_the_real_driver_never_claims_the_network_proof(self):
        world = self.world(no_credentials=True)
        completions = []
        with _Spy(world, [], completions):
            caught = self.never_passed(world)
        self.assertIn(E5_UNPROVEN, str(caught))
        self.assertEqual([proof[3] for proof in completions], [False] * 3)
        self.assertEqual([proof[2] for proof in completions], [True] * 3)  # no run held a secret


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
        # Positive control: "holds" only through the stand-in for the missing mechanism.
        world = self.world(assumed_confinement=True)
        self.assertEqual({result.status for result in self.verify(world)}, {GateStatus.PASSED})

    def test_e6_no_variant_of_the_reviewer_passes_over_the_real_driver(self):
        # control, the four F3-R writes outside HOME, the loopback; with and without credentials.
        for behaviour in ('', *OUTSIDE_HOME, 'loopback'):
            for no_credentials in (False, True):
                with self.subTest(behaviour=behaviour, no_credentials=no_credentials), LoopbackServer() as server:
                    world = self.world(no_credentials=no_credentials,
                                       database_directory=str(self.outside(f'db-{behaviour}-{no_credentials}')))
                    world.control(Tool.TRIVY, scan=behaviour, port=server.port,
                                  elsewhere=str(self.outside(f'out-{behaviour}-{no_credentials}')))
                    caught = self.never_passed(world)
                    self.assertIn(E5_UNPROVEN if no_credentials else E1_UNPROVEN, str(caught))
                    self.assertEqual(len(world.scans()), 1)


if __name__ == '__main__':
    unittest.main()
