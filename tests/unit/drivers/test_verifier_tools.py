"""The process side of S-1 to S-4 (CL-14 §6), D-6 and F3, with real child processes.

The tools are fakes (``verifier_processes``) run by this interpreter: they report what they
received and, on request, write into their configuration directory, reopen it to write and
remove, replace it, sleep or exit with a code. F3 of the REVIEW_RESULT BLOCKED on c938755:
a write into the isolated directory during the run, kept or removed, is refused by the seal
or seen by the state comparison. Nothing touches the network, a registry or AWS. Every
secret is a synthetic marker.
"""
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest import mock

from distroless_factory.adapters.verifier import (
    SecretEnvironment, Tool, ToolCall, ToolCompletion, ToolIsolationUnproven, ToolTimedOut, ToolUnavailable,
)
from distroless_factory.drivers import verifier_tools
from distroless_factory.drivers.verifier_tools import DEFAULT_SEARCH_PATH, SEALED_MODE, SubprocessVerifierTools
from distroless_factory.lifecycle.model import Environment, GateStatus
from distroless_factory.lifecycle.ports import Indeterminate
from tests.unit.adapters.verifier_doubles import MARKERS, PRODUCER, SECRET_NAMES, candidate, contains_marker
from tests.unit.drivers.verifier_processes import (
    EXPECTED, RUNTIME_ADDED, SENTINEL, EndToEnd, control, fake_tool,
)


class DriverCase(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix='k20-driver-test-')
        self.addCleanup(self.directory.cleanup)
        # The driver's own temporary directories go here, so the tests can see what is left.
        self.temporary = Path(self.directory.name) / 'tmp'
        self.temporary.mkdir()
        patcher = mock.patch.object(tempfile, 'tempdir', str(self.temporary))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.tool_directory = Path(self.directory.name) / 'tool'
        self.tool_directory.mkdir()
        self.prefix = fake_tool(self.tool_directory)
        self.driver = SubprocessVerifierTools(((Tool.TRIVY, self.prefix), (Tool.COSIGN, self.prefix)))

    def run_fake(self, arguments=('image', '--platform', 'linux/amd64', 'ref'), secrets=True, timeout=30,
                 **settings):
        control(self.tool_directory, **settings)
        pairs = tuple(zip(SECRET_NAMES, MARKERS)) if secrets else ()
        call = ToolCall(Tool.TRIVY, tuple(arguments), timeout, SecretEnvironment(pairs))
        return self.driver.run(call)

    @staticmethod
    def seen(done):
        return json.loads(done.stdout.decode().strip().splitlines()[-1])

    def left(self):
        return sorted(path.name for path in self.temporary.iterdir())


class S1ArgumentAndEnvironmentTests(DriverCase):
    def test_s1_the_child_gets_no_secret_in_its_arguments(self):
        done = self.run_fake()
        seen = self.seen(done)
        self.assertEqual(seen['argv'], ['image', '--platform', 'linux/amd64', 'ref'])
        self.assertFalse(contains_marker(seen['argv']))
        self.assertEqual(seen['stdin'], '')

    def test_s1_the_secrets_reach_the_child_only_through_its_environment(self):
        seen = self.seen(self.run_fake())
        for name, marker in zip(SECRET_NAMES, MARKERS):
            self.assertEqual(seen['env'][name], marker)

    def test_s1_nothing_is_inherited_from_this_process(self):
        with mock.patch.dict(os.environ, {SENTINEL: 'inherited?', 'TRIVY_PASSWORD': 'inherited?',
                                          'AWS_PROFILE': 'inherited?'}):
            seen = self.seen(self.run_fake())
        names = set(seen['env'])
        self.assertNotIn(SENTINEL, names)
        self.assertNotIn('TRIVY_PASSWORD', names)
        self.assertNotIn('AWS_PROFILE', names)
        self.assertEqual(names - RUNTIME_ADDED, EXPECTED | set(SECRET_NAMES))
        self.assertEqual(seen['env']['PATH'], DEFAULT_SEARCH_PATH)
        self.assertEqual(seen['env']['AWS_EC2_METADATA_DISABLED'], 'true')

    def test_s1_home_config_and_working_directory_are_one_new_empty_directory(self):
        # New, empty and, since the F3 correction, sealed read-only for the tool.
        seen = self.seen(self.run_fake())
        self.assertEqual(seen['env']['HOME'], seen['env']['DOCKER_CONFIG'])
        self.assertEqual(os.path.realpath(seen['cwd']), os.path.realpath(seen['env']['HOME']))
        self.assertEqual(seen['cwd_entries'], [])
        self.assertEqual(seen['cwd_mode'], SEALED_MODE)
        self.assertNotEqual(os.path.realpath(seen['cwd']), os.path.realpath(os.getcwd()))
        other = self.seen(self.run_fake())
        self.assertNotEqual(other['cwd'], seen['cwd'])

    def test_s1_a_secret_cannot_take_a_name_the_transport_sets(self):
        # Nor any other name than the AWS session credentials (owner's decision on L-20).
        for name in ('PATH', 'HOME', 'DOCKER_CONFIG', 'AWS_EC2_METADATA_DISABLED', 'TRIVY_PASSWORD'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                SecretEnvironment(((name, 'x'),))

    def test_s1_the_driver_refuses_other_names_even_around_the_validation(self):
        built = object.__new__(SecretEnvironment)
        object.__setattr__(built, '_items', (('TRIVY_PASSWORD', MARKERS[1]),))
        call = ToolCall(Tool.TRIVY, ('image',), 5)
        object.__setattr__(call, 'secrets', built)
        control(self.tool_directory, pidfile=str(self.tool_directory / 'started'))
        with self.assertRaises(ValueError):
            self.driver.run(call)
        self.assertFalse((self.tool_directory / 'started').exists())


class S2NoFileTests(DriverCase):
    """S-2 and F3: the directory never receives a secret, not even for an instant."""

    def test_s2_the_isolated_directory_is_empty_for_the_tool_and_removed_afterwards(self):
        # And the run that wrote nothing is proven untouched (F3).
        done = self.run_fake()
        seen = self.seen(done)
        self.assertIs(done.isolated_untouched, True)
        self.assertEqual(seen['cwd_entries'], [])
        self.assertFalse(Path(seen['cwd']).exists())
        self.assertEqual(self.left(), [])

    def test_s2_a_write_into_the_directory_is_refused_so_nothing_reaches_the_disk(self):
        for settings in ({'write': 'config.json'}, {'transient': 'transient-config.json'}):
            with self.subTest(settings=settings):
                done = self.run_fake(**settings)
                seen = self.seen(done)
                self.assertEqual(set(seen['events'].values()), {'refused'})
                self.assertIs(done.isolated_untouched, True)
                self.assertEqual(self.left(), [])

    def test_f3_a_tool_that_reopens_the_directory_writes_and_removes_is_detected(self):
        # The secret is on disk for an instant; mode and modification time are put back.
        done = self.run_fake(reopen='transient-config.json')
        seen = self.seen(done)
        self.assertEqual(seen['events']['reopen'], 'on disk')
        self.assertTrue(seen['events']['mode_and_mtime_restored'])
        self.assertIs(done.isolated_untouched, False)
        self.assertEqual(self.left(), [])

    def test_s2_a_tool_that_writes_its_configuration_is_reported_and_its_file_removed(self):
        # Since the seal, a tool can write only by reopening the directory: reported, then removed.
        done = self.run_fake(reopen='config.json', keep=True)
        self.assertEqual(self.seen(done)['events']['reopen'], 'on disk')
        self.assertIs(done.isolated_untouched, False)
        self.assertEqual(self.left(), [])

    def test_f3_a_replaced_directory_is_detected(self):
        done = self.run_fake(replace_directory=True)
        self.assertTrue(self.seen(done)['events']['replaced'])
        self.assertIs(done.isolated_untouched, False)
        self.assertEqual(self.left(), [])

    def test_f3_a_seal_this_process_can_still_write_through_is_unproven_and_the_tool_never_starts(self):
        started = self.tool_directory / 'started'
        with mock.patch.object(verifier_tools.Path, 'chmod', lambda self, mode: None):
            with self.assertRaises(ToolIsolationUnproven):
                self.run_fake(pidfile=str(started))
        self.assertFalse(started.exists())
        self.assertEqual(self.left(), [])

    def test_f3_a_file_system_clock_that_does_not_move_is_unproven_and_the_tool_never_starts(self):
        started = self.tool_directory / 'started'
        with mock.patch.object(verifier_tools, '_CLOCK_ATTEMPTS', 0):
            with self.assertRaises(ToolIsolationUnproven):
                self.run_fake(pidfile=str(started))
        self.assertFalse(started.exists())
        self.assertEqual(self.left(), [])

    def test_s2_the_adapter_concludes_nothing_when_a_tool_wrote_there(self):
        # Fake cosign writes into DOCKER_CONFIG while printing its version: the seal refuses it.
        world = EndToEnd(self.directory.name)
        world.control(Tool.COSIGN, version_writes=True)
        with self.assertRaises(Indeterminate):
            world.verifier.verify(Environment.DEV, PRODUCER, candidate())
        self.assertEqual(world.verifier.records()[0].cosign.executed.state, 'NOT_DETERMINED')


class S3OutputTests(DriverCase):
    def test_s3_the_completion_never_shows_the_output_of_a_tool_that_prints_the_secret(self):
        done = self.run_fake(print_secret=True)
        self.assertIn(MARKERS[1].encode(), done.stderr)
        self.assertFalse(contains_marker(repr(done)))

    def test_s3_a_timeout_carries_no_output_and_no_context(self):
        with self.assertRaises(ToolTimedOut) as caught:
            self.run_fake(sleep=30, print_secret=True, timeout=1)
        self.assertFalse(contains_marker(caught.exception))
        self.assertIsNone(caught.exception.__context__)
        self.assertIsNone(caught.exception.__cause__)


class S4NothingKeptTests(DriverCase):
    def test_s4_the_driver_keeps_no_secret_after_the_call_even_on_failure(self):
        self.run_fake()
        with self.assertRaises(ToolTimedOut):
            self.run_fake(sleep=30, timeout=1)
        state = {name: getattr(self.driver, name) for name in type(self.driver).__slots__}
        self.assertFalse(contains_marker(state))


class D6ProcessEndTests(DriverCase):
    def test_d6_a_tool_that_does_not_end_is_killed_and_waited_for(self):
        pidfile = self.tool_directory / 'pid'
        started = time.monotonic()
        with self.assertRaises(ToolTimedOut):
            self.run_fake(pidfile=str(pidfile), sleep=60, timeout=1)
        self.assertLess(time.monotonic() - started, 30)
        pid = int(pidfile.read_text())
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)
        self.assertEqual(self.left(), [])

    def test_d6_exit_codes_and_output_come_back_as_they_are(self):
        done = self.run_fake(secrets=False, exit=3)
        self.assertEqual(done.exit_code, 3)
        self.assertIsInstance(done, ToolCompletion)
        self.assertEqual(self.seen(done)['argv'][0], 'image')

    def test_d6_missing_or_unconfigured_tools_are_unavailable(self):
        missing = SubprocessVerifierTools(((Tool.TRIVY, ('/nonexistent/k20/trivy',)),))
        with self.assertRaises(ToolUnavailable):
            missing.run(ToolCall(Tool.TRIVY, ('version',), 5))
        with self.assertRaises(ToolUnavailable):
            missing.run(ToolCall(Tool.COSIGN, ('version',), 5))

    def test_construction_refuses_relative_or_repeated_tools(self):
        for tools in (((Tool.TRIVY, ('trivy',)),), ((Tool.TRIVY, ()),), (('trivy', ('/bin/true',)),),
                      ((Tool.TRIVY, ('/bin/true',)), (Tool.TRIVY, ('/bin/true',)))):
            with self.subTest(tools=tools), self.assertRaises((TypeError, ValueError)):
                SubprocessVerifierTools(tools)
        with self.assertRaises(ValueError):
            SubprocessVerifierTools(((Tool.TRIVY, ('/bin/true',)),), search_path='')


class EndToEndTests(DriverCase):
    def test_the_verifier_over_real_processes_passes_and_keeps_the_secret_out_of_every_argument(self):
        world = EndToEnd(self.directory.name)
        results = world.verifier.verify(Environment.DEV, PRODUCER, candidate())
        self.assertEqual({result.status for result in results}, {GateStatus.PASSED})
        calls = world.calls()
        self.assertEqual(len(calls), 5)  # cosign version, trivy version twice, two platform scans
        for call in calls:
            with self.subTest(call=call['argv'][:2]):
                self.assertFalse(contains_marker(call['argv']))
                self.assertEqual(call['cwd_entries'], [])
                self.assertEqual(call['cwd_mode'], SEALED_MODE)
                self.assertEqual(call['secret_seen'], call['argv'][0] == 'image')
        self.assertFalse(contains_marker(world.verifier.records()))
        record = world.verifier.records()[0]
        self.assertEqual(record.cosign.executed.value, 'v3.1.3')
        self.assertEqual(record.trivy.executed.value, '0.74.0')
        self.assertEqual(self.left(), [])


if __name__ == '__main__':
    unittest.main()
