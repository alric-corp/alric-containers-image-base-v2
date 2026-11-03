"""The process side of S-1 to S-4 (CL-14 §6) and D-6, with real child processes.

The tools are a fake written by each test into its own temporary directory and run by
this interpreter (``sys.executable -I``): it reports what it received (arguments,
environment, working directory, standard input) and, on request, writes into its
configuration directory, sleeps or exits with a code. The end-to-end tests chain
``ToolsArtifactVerifier`` and ``SubprocessVerifierTools`` over fake cosign and Trivy that
print the reproduced outputs. Nothing touches the network, a registry or AWS. Every
secret is a synthetic marker.
"""
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest import mock

from distroless_factory.adapters.verifier import (
    SecretEnvironment, Tool, ToolCall, ToolCompletion, ToolTimedOut, ToolUnavailable, ToolsArtifactVerifier,
)
from distroless_factory.drivers.verifier_tools import DEFAULT_SEARCH_PATH, SubprocessVerifierTools
from distroless_factory.lifecycle.model import Environment, GateStatus
from distroless_factory.lifecycle.ports import Indeterminate
from tests.unit.adapters.verifier_doubles import (
    DATABASE_DIRECTORY, MARKERS, PINS, PRODUCER, SECRET_NAMES, Credentials, Index, Judge, Trust, candidate,
    contains_marker, destination, fixture,
)

# Variables the child's own runtime adds at start (PEP 538 locale coercion; macOS), not inherited.
RUNTIME_ADDED = frozenset({'LC_CTYPE', '__CF_USER_TEXT_ENCODING'})
EXPECTED = frozenset({'PATH', 'HOME', 'DOCKER_CONFIG', 'AWS_EC2_METADATA_DISABLED'})
SENTINEL = 'K20_PARENT_SENTINEL'

FAKE = r'''
import json, os, sys, time
args = sys.argv[1:]
seen = {'argv': args, 'env': dict(os.environ), 'cwd': os.getcwd(), 'cwd_entries': sorted(os.listdir('.')),
        'stdin': sys.stdin.read(), 'pid': os.getpid()}
control = dict(item.split('=', 1) for item in os.environ.get('K20_FAKE', '').split(';') if item)
if 'pidfile' in control:
    with open(control['pidfile'], 'w') as handle:
        handle.write(str(os.getpid()))
if 'write' in control:
    with open(os.path.join(os.environ['DOCKER_CONFIG'], control['write']), 'w') as handle:
        handle.write(os.environ.get('AWS_SECRET_ACCESS_KEY', 'nothing'))
if 'sleep' in control:
    time.sleep(float(control['sleep']))
if 'print_secret' in control:
    print(os.environ.get('AWS_SECRET_ACCESS_KEY', ''), file=sys.stderr)
print(json.dumps(seen))
sys.exit(int(control.get('exit', '0')))
'''

FAKE_TOOL = r'''
import json, os, sys
args = sys.argv[1:]
here = os.path.dirname(os.path.abspath(sys.argv[0]))
with open(os.path.join(here, 'outputs.json')) as handle:
    outputs = json.load(handle)
log = os.path.join(here, 'calls.jsonl')
with open(log, 'a') as handle:
    handle.write(json.dumps({'tool': outputs['tool'], 'argv': args, 'env': sorted(os.environ),
                             'secret_seen': os.environ.get('AWS_SECRET_ACCESS_KEY') is not None,
                             'cwd_entries': sorted(os.listdir('.'))}) + '\n')
if args[0] == 'version':
    sys.stdout.write(outputs['version'])
elif args[0] == 'image':
    reference = args[-1]
    platform = args[args.index('--platform') + 1].split('/')
    report = outputs['report'].replace('@REFERENCE@', reference).replace('@OS@', platform[0])
    sys.stdout.write(report.replace('@ARCHITECTURE@', platform[1]))
'''


def fake_tool(directory, source=FAKE):
    path = Path(directory) / 'fake_tool.py'
    path.write_text(source)
    return (sys.executable, '-I', str(path))


class DriverCase(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix='k20-driver-test-')
        self.addCleanup(self.directory.cleanup)
        self.prefix = fake_tool(self.directory.name)
        self.driver = SubprocessVerifierTools(((Tool.TRIVY, self.prefix), (Tool.COSIGN, self.prefix)))

    def run_fake(self, arguments=('image', '--platform', 'linux/amd64', 'ref'), control='', secrets=True,
                 timeout=30):
        pairs = tuple(zip(SECRET_NAMES, MARKERS)) if secrets else ()
        if control:
            pairs = (*pairs, ('K20_FAKE', control))
        call = ToolCall(Tool.TRIVY, tuple(arguments), timeout, SecretEnvironment(pairs))
        return self.driver.run(call)

    @staticmethod
    def seen(done):
        return json.loads(done.stdout.decode().strip().splitlines()[-1])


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
        seen = self.seen(self.run_fake())
        self.assertEqual(seen['env']['HOME'], seen['env']['DOCKER_CONFIG'])
        self.assertEqual(os.path.realpath(seen['cwd']), os.path.realpath(seen['env']['HOME']))
        self.assertEqual(seen['cwd_entries'], [])
        self.assertNotEqual(os.path.realpath(seen['cwd']), os.path.realpath(os.getcwd()))

    def test_s1_a_secret_cannot_take_a_name_the_transport_sets(self):
        for name in ('PATH', 'HOME', 'DOCKER_CONFIG', 'AWS_EC2_METADATA_DISABLED'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                SecretEnvironment(((name, 'x'),))


class S2NoFileTests(DriverCase):
    def test_s2_the_isolated_directory_is_empty_for_the_tool_and_removed_afterwards(self):
        done = self.run_fake()
        seen = self.seen(done)
        self.assertEqual(seen['cwd_entries'], [])
        self.assertEqual(done.isolated_writes, ())
        self.assertFalse(Path(seen['cwd']).exists())

    def test_s2_a_tool_that_writes_its_configuration_is_reported_and_its_file_removed(self):
        done = self.run_fake(control='write=config.json')
        seen = self.seen(done)
        self.assertEqual(done.isolated_writes, ('config.json',))
        self.assertFalse(Path(seen['cwd']).exists())

    def test_s2_the_adapter_concludes_nothing_when_a_tool_wrote_there(self):
        # Fake cosign writes into DOCKER_CONFIG while printing its version.
        verifier = end_to_end(self, cosign_control='write=config.json')
        with self.assertRaises(Indeterminate):
            verifier.verify(Environment.DEV, PRODUCER, candidate())


class S3OutputTests(DriverCase):
    def test_s3_the_completion_never_shows_the_output_of_a_tool_that_prints_the_secret(self):
        done = self.run_fake(control='print_secret=1')
        self.assertIn(MARKERS[1].encode(), done.stderr)
        self.assertFalse(contains_marker(repr(done)))

    def test_s3_a_timeout_carries_no_output_and_no_context(self):
        with self.assertRaises(ToolTimedOut) as caught:
            self.run_fake(control='sleep=30;print_secret=1', timeout=1)
        self.assertFalse(contains_marker(caught.exception))
        self.assertIsNone(caught.exception.__context__)
        self.assertIsNone(caught.exception.__cause__)


class S4NothingKeptTests(DriverCase):
    def test_s4_the_driver_keeps_no_secret_after_the_call_even_on_failure(self):
        self.run_fake()
        with self.assertRaises(ToolTimedOut):
            self.run_fake(control='sleep=30', timeout=1)
        state = {name: getattr(self.driver, name) for name in type(self.driver).__slots__}
        self.assertFalse(contains_marker(state))


class D6ProcessEndTests(DriverCase):
    def test_d6_a_tool_that_does_not_end_is_killed_and_waited_for(self):
        pidfile = Path(self.directory.name) / 'pid'
        started = time.monotonic()
        with self.assertRaises(ToolTimedOut):
            self.run_fake(control=f'pidfile={pidfile};sleep=60', timeout=1)
        self.assertLess(time.monotonic() - started, 30)
        pid = int(pidfile.read_text())
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)

    def test_d6_exit_codes_and_output_come_back_as_they_are(self):
        done = self.run_fake(control='exit=3', secrets=False)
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


def end_to_end(case, cosign_control=''):
    """The verifier over the real driver and fake cosign and Trivy printing reproduced outputs."""
    tools = []
    for tool, version in ((Tool.COSIGN, fixture('cosign-version.json')),
                          (Tool.TRIVY, fixture('trivy-version-with-database.json'))):
        directory = Path(case.directory.name) / tool.value
        directory.mkdir()
        (directory / 'outputs.json').write_text(json.dumps({
            'tool': tool.value, 'version': version.decode(), 'report': fixture('trivy-report.json').decode()}))
        source = FAKE_TOOL
        if tool is Tool.COSIGN and cosign_control == 'write=config.json':
            source = FAKE_TOOL + "open(os.path.join(os.environ['DOCKER_CONFIG'], 'config.json'), 'w').close()\n"
        tools.append((tool, fake_tool(directory, source)))
    case.calls_logs = {tool: Path(case.directory.name) / tool.value / 'calls.jsonl' for tool in Tool}
    return ToolsArtifactVerifier(
        (destination(),),
        index=Index(), tools=SubprocessVerifierTools(tuple(tools)), pins=PINS,
        database_directory=DATABASE_DIRECTORY, trust=Trust(), judge=Judge(), credentials=Credentials())


class EndToEndTests(DriverCase):
    def test_the_verifier_over_real_processes_passes_and_keeps_the_secret_out_of_every_argument(self):
        verifier = end_to_end(self)
        results = verifier.verify(Environment.DEV, PRODUCER, candidate())
        self.assertEqual({result.status for result in results}, {GateStatus.PASSED})
        calls = [json.loads(line) for tool in Tool for line in self.calls_logs[tool].read_text().splitlines()]
        self.assertEqual(len(calls), 5)  # cosign version, trivy version twice, two platform scans
        for call in calls:
            with self.subTest(call=call['argv'][:2]):
                self.assertFalse(contains_marker(call['argv']))
                self.assertEqual(call['cwd_entries'], [])
                self.assertEqual(call['secret_seen'], call['argv'][0] == 'image')
        self.assertFalse(contains_marker(verifier.records()))
        record = verifier.records()[0]
        self.assertEqual(record.cosign.executed.value, 'v3.1.3')
        self.assertEqual(record.trivy.executed.value, '0.74.0')


if __name__ == '__main__':
    unittest.main()
