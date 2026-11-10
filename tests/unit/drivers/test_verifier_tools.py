"""The process side of S-1 to S-4 (CL-14 §6), D-6 and F3, with real child processes.

The tools are fakes (``verifier_processes``) run by this interpreter: they report what they
received and, on request, write into their configuration directory, reopen it to write and
remove, replace it, sleep or exit with a code. F3 of the REVIEW_RESULT BLOCKED on c938755:
a write into the isolated directory during the run, kept or removed, is refused by the seal
or seen by the state comparison. F4 of the REVIEW_RESULT BLOCKED on 92cf97c: the driver
builds the child's environment only from the pairs it checked, read once, and refuses a
subclass before any process starts. F3-R2 of the REVIEW_RESULT BLOCKED on c69dd17: the
driver declares neither E1 nor E5, so it starts no process at all (``NoStartTests``). Every
other class here runs real children only under ``assumed_declaration``, a test assumption that
stands for a mechanism this driver does not have, so that what a child would get can still be
checked; it is never evidence that E1 or E5 holds. Nothing touches the network, a registry or
AWS. Every secret is a synthetic marker.

X-3 and X-4 of CL-14 §12 (sub-issue #71 of #64): E5 is declared only when the confinement's
``proven()`` returns exactly ``True`` (``NoStartTests``, the ``test_x3_*`` cases), and the
driver is the single source of the pins and of the SHA-256 of the pinned assets
(``X4PinSourceTests``).
"""
import ast
from collections import Counter
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
import unittest
from unittest import mock

from distroless_factory.adapters.verifier import (
    Proof, SecretEnvironment, Tool, ToolCall, ToolCompletion, ToolIsolationUnproven, ToolProofUndeclared,
    ToolTimedOut, ToolUnavailable,
)
from distroless_factory.drivers import verifier_tools
from distroless_factory.drivers.verifier_tools import (
    DEFAULT_SEARCH_PATH, SEALED_MODE, NoNetworkNamespaceConfinement, SubprocessVerifierTools,
)
from distroless_factory.lifecycle.model import Environment, GateStatus
from distroless_factory.lifecycle.ports import Indeterminate
from tests.unit.adapters.verifier_doubles import MARKERS, PRODUCER, SECRET_NAMES, candidate, contains_marker
from tests.unit.drivers.verifier_processes import (
    EXPECTED, RUNTIME_ADDED, SENTINEL, EndToEnd, assumed_declaration, control, fake_tool,
)

VALID = tuple(zip(SECRET_NAMES, MARKERS))
# The four variants of F4 (the reviewer's direct_driver_probes): what must never reach a child.
F4_VARIANTS = (('TRIVY_USERNAME', 'k20-synthetic-user'), ('TRIVY_PASSWORD', 'k20-synthetic-password'),
               ('TRIVY_REGISTRY_TOKEN', 'k20-synthetic-registry-token'), ('AWS_EC2_METADATA_DISABLED', 'false'))


class _Divergent(SecretEnvironment):
    """The reviewer's subclass: no name to check, a forbidden pair to send."""

    __slots__ = ('pair',)

    def names(self):
        return ()

    def items(self):
        return (self.pair,)


def _forged(items):
    """A SecretEnvironment itself whose pairs were set around the constructor."""
    built = object.__new__(SecretEnvironment)
    object.__setattr__(built, '_items', items)
    return built


class _ScriptedConfinement:
    """A confinement with the driver's interface, whose ``proven()`` answers come from a script.

    ``wrap`` leaves the command unchanged: the child is a fake tool of this interpreter, and
    nothing confines it. These cases test the declaration and are never evidence of E5. Each
    ``proven()`` returns, or raises, the next answer; the last answer repeats.
    """

    def __init__(self, *answers):
        self.answers = answers
        self.readings = 0

    def wrap(self, argv, environment=None):
        return tuple(argv)

    def proven(self):
        answer = self.answers[min(self.readings, len(self.answers) - 1)]
        self.readings += 1
        if isinstance(answer, BaseException):
            raise answer
        return answer


# X-4: the four names of the single source, in drivers/verifier_tools.py.
SOURCE_NAMES = ('COSIGN_PIN', 'COSIGN_SHA256', 'TRIVY_PIN', 'TRIVY_SHA256')
# The only exception, "pendente da #64": the two pin assignments of composition.py, identified by
# their content, (file, assigned name, name of the source value). They are lines 65 and 66 of
# composition.py at 011df7c0, and lines 66 and 67 at 3fc14ff0 and 7e794570. The #64 increment
# wires the composition to the single source and removes this exception in that same commit.
PENDING_64 = (('composition.py', 'VERIFIER_COSIGN_PIN', 'COSIGN_PIN'),
              ('composition.py', 'VERIFIER_TRIVY_PIN', 'TRIVY_PIN'))


def _pin_patterns():
    """What counts as a copy of the single source.

    Each pin counts with or without a leading ``v``, but not inside a longer version: neither
    ``1`` + pin nor pin + ``0`` or ``.1``. Each SHA-256 counts in any letter case.
    """
    patterns = []
    for name in ('COSIGN_PIN', 'TRIVY_PIN'):
        core = re.escape(getattr(verifier_tools, name).removeprefix('v'))
        patterns.append(re.compile(rf'(?<![0-9.])v?{core}(?![0-9]|\.[0-9])'))
    for name in ('COSIGN_SHA256', 'TRIVY_SHA256'):
        patterns.append(re.compile(re.escape(getattr(verifier_tools, name)), re.IGNORECASE))
    return tuple(patterns)


def _docstrings(tree):
    """The ids of the docstring constants of ``tree``: module, class and function docstrings."""
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.body:
            first = node.body[0]
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) \
                    and isinstance(first.value.value, str):
                found.add(id(first.value))
    return found


def _pin_literals(source, patterns):
    """``(line, value, name)`` for each str or bytes constant of ``source`` that holds a copy.

    ``name`` is the target of a module-level ``NAME = <constant>`` assignment, or None. Implicit
    concatenation and the constant parts of an f-string are constants, so they count.
    Docstrings document a version and comments are not code, so neither counts. Not covered: a
    value built at run time, such as ``'v3.' + '1.3'``, a formatted field, or a tuple of numbers.
    """
    tree = ast.parse(source)
    skipped = _docstrings(tree)
    assigned = {id(node.value): node.targets[0].id for node in tree.body
                if isinstance(node, ast.Assign) and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name) and isinstance(node.value, ast.Constant)}
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)) and id(node) not in skipped:
            text = node.value.decode('latin-1') if isinstance(node.value, bytes) else node.value
            if any(pattern.search(text) for pattern in patterns):
                found.append((node.lineno, node.value, assigned.get(id(node))))
    return found


def _package_literals():
    """``(file, line, value, name)`` of every copy in the ``distroless_factory`` package as imported.

    That is the source tree under an editable install, and site-packages under a normal one.
    """
    root = Path(verifier_tools.__file__).resolve().parents[1]
    patterns = _pin_patterns()
    found = []
    for path in sorted(root.rglob('*.py')):
        relative = path.relative_to(root).as_posix()
        found.extend((relative, line, value, name)
                     for line, value, name in _pin_literals(path.read_text(encoding='utf-8'), patterns))
    return found


class DriverCase(unittest.TestCase):
    # Since the third correction the real driver starts nothing; these cases look at a child
    # under the explicit test assumption, unless a class says otherwise.
    assume_declaration = True

    def setUp(self):
        if self.assume_declaration:
            assumption = assumed_declaration()
            assumption.__enter__()
            self.addCleanup(assumption.__exit__, None, None, None)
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


class F4DirectDriverTests(DriverCase):
    """F4: the pairs the driver checks are the pairs the child gets, at the driver's own entry."""

    def call_with(self, secrets, arguments=('version',)):
        call = ToolCall(Tool.TRIVY, arguments, 5)
        object.__setattr__(call, 'secrets', secrets)  # past the ToolCall's own check, to reach the driver
        return call

    def refused_before_start(self, call, error):
        started = self.tool_directory / 'started'
        control(self.tool_directory, pidfile=str(started))
        with self.assertRaises(error) as caught:
            self.driver.run(call)
        self.assertFalse(started.exists())
        self.assertEqual(self.left(), [])
        values = MARKERS + tuple(value for name, value in F4_VARIANTS if name.startswith('TRIVY_'))
        self.assertFalse(contains_marker(caught.exception, needles=values))
        return caught.exception

    def test_f4_a_subclass_that_hides_a_forbidden_pair_is_refused_before_the_process_starts(self):
        for pair in F4_VARIANTS:
            with self.subTest(name=pair[0]):
                divergent = _Divergent()
                divergent.pair = pair
                self.refused_before_start(self.call_with(divergent), TypeError)

    def test_f4_forged_pairs_of_the_class_itself_are_refused_before_the_process_starts(self):
        cases = {name: ((name, value),) for name, value in F4_VARIANTS}
        cases.update({
            'a reserved name beside the three': (*VALID, ('AWS_EC2_METADATA_DISABLED', 'false')),
            'a Trivy name beside the three': (*VALID, ('TRIVY_PASSWORD', 'k20-synthetic-password')),
            'a profile': (('AWS_PROFILE', 'k20-synthetic-profile'),),
            'PATH': (('PATH', '/k20'),), 'HOME': (('HOME', '/k20'),),
            'two of the three': VALID[:2],
            'a repeated name': (*VALID, (SECRET_NAMES[0], 'k20-synthetic-other')),
            'an empty value': (*VALID[:2], (SECRET_NAMES[2], '')),
            'a value with NUL': (*VALID[:2], (SECRET_NAMES[2], 'k20\x00x')),
        })
        for case, items in cases.items():
            with self.subTest(case=case):
                self.refused_before_start(self.call_with(_forged(items)), ValueError)
        for case, items in {'not a tuple': list(VALID), 'not pairs': (('x',),),
                            'a name not text': ((1, 'x'),), 'a value not text': (*VALID[:2], (SECRET_NAMES[2], 7))}.items():
            with self.subTest(case=case):
                self.refused_before_start(self.call_with(_forged(items)), (TypeError, ValueError))
        with self.subTest(case='never set'):
            self.refused_before_start(self.call_with(object.__new__(SecretEnvironment)), TypeError)

    def test_f4_a_subclass_of_the_call_is_refused_before_the_process_starts(self):
        class Call(ToolCall):
            pass
        self.refused_before_start(Call(Tool.TRIVY, ('version',), 5, SecretEnvironment(VALID)), TypeError)

    def test_f4_control_the_three_session_credentials_reach_the_child_and_the_reserved_values_stay(self):
        done = self.driver.run(self.call_with(SecretEnvironment(VALID)))
        seen = self.seen(done)
        self.assertEqual(set(seen['env']) - RUNTIME_ADDED, EXPECTED | set(SECRET_NAMES))
        self.assertEqual({name: seen['env'][name] for name in SECRET_NAMES}, dict(VALID))
        self.assertEqual(seen['env']['AWS_EC2_METADATA_DISABLED'], 'true')
        self.assertEqual(seen['env']['PATH'], DEFAULT_SEARCH_PATH)
        self.assertEqual(seen['env']['HOME'], seen['env']['DOCKER_CONFIG'])
        self.assertFalse(any(name.startswith('TRIVY_') for name in seen['env']))
        # And the run reports only what this driver proves: never E1 with a secret, never E5.
        self.assertEqual((done.isolated_untouched, done.secret_never_written, done.registry_contact_confined),
                         (True, False, False))

    def test_f4_control_without_secrets_the_child_gets_only_the_reserved_values(self):
        done = self.driver.run(self.call_with(SecretEnvironment()))
        self.assertEqual(set(self.seen(done)['env']) - RUNTIME_ADDED, EXPECTED)
        self.assertEqual((done.isolated_untouched, done.secret_never_written, done.registry_contact_confined),
                         (True, True, False))

    def test_f4_the_toolcall_itself_refuses_a_subclass_of_the_secrets(self):
        divergent = _Divergent()
        divergent.pair = F4_VARIANTS[1]
        with self.assertRaises(TypeError):
            ToolCall(Tool.TRIVY, ('version',), 5, divergent)


class NoStartTests(DriverCase):
    """F3-R2: the real driver declares no proof, so it refuses every call before anything exists."""

    assume_declaration = False

    def refused(self, arguments, secrets):
        started = self.tool_directory / 'started'
        control(self.tool_directory, pidfile=str(started), write='config.json', print_secret=True)
        pairs = tuple(zip(SECRET_NAMES, MARKERS)) if secrets else ()
        with mock.patch.object(verifier_tools, '_seal', wraps=verifier_tools._seal) as seal, \
                mock.patch.object(verifier_tools.subprocess, 'run', wraps=verifier_tools.subprocess.run) as spawn:
            with self.assertRaises(ToolProofUndeclared) as caught:
                self.driver.run(ToolCall(Tool.TRIVY, tuple(arguments), 5, SecretEnvironment(pairs)))
        self.assertEqual((seal.call_count, spawn.call_count), (0, 0))  # no directory sealed, no process
        self.assertFalse(started.exists())
        self.assertEqual(self.left(), [])
        self.assertFalse(contains_marker(caught.exception))
        self.assertIsNone(caught.exception.__context__)
        return str(caught.exception)

    def test_f3r2_the_real_driver_declares_no_proof(self):
        self.assertEqual(self.driver.declared_proofs, frozenset())
        self.assertIs(type(self.driver.declared_proofs), frozenset)

    def test_f3r2_a_run_with_the_secret_never_starts_and_names_both_proofs(self):
        message = self.refused(('image', '--platform', 'linux/amd64', 'ref'), secrets=True)
        self.assertIn('registry_contact_confined', message)
        self.assertIn('secret_never_written', message)

    def test_f3r2_a_run_without_secret_never_starts_either_version_reads_included(self):
        for arguments in (('version', '--json'), ('version', '--format', 'json', '--cache-dir', '/k20'),
                          ('image', '--platform', 'linux/amd64', 'ref')):
            with self.subTest(arguments=arguments):
                message = self.refused(arguments, secrets=False)
                self.assertIn('registry_contact_confined', message)
                self.assertNotIn('secret_never_written', message)

    def test_f3r2_each_proof_is_required_on_its_own(self):
        # E5 alone declared: a run with the secret still never starts; E1 alone: no run starts.
        for declared, secrets, starts in ((frozenset({Proof.REGISTRY_CONTACT_CONFINED}), True, False),
                                          (frozenset({Proof.REGISTRY_CONTACT_CONFINED}), False, True),
                                          (frozenset({Proof.SECRET_NEVER_WRITTEN}), True, False),
                                          (frozenset({Proof.SECRET_NEVER_WRITTEN}), False, False),
                                          (frozenset(Proof), True, True)):
            with self.subTest(declared=sorted(declared), secrets=secrets), \
                    mock.patch.object(verifier_tools, '_DECLARED_PROOFS', declared):
                if starts:
                    self.assertEqual(self.run_fake(secrets=secrets).exit_code, 0)
                else:
                    with self.assertRaises(ToolProofUndeclared):
                        self.run_fake(secrets=secrets)
                self.assertEqual(self.left(), [])

    def test_f3r2_the_checks_of_the_call_and_its_pairs_still_come_first(self):
        # F4 as it was: an invalid set is refused as such, before the missing proofs are named.
        call = ToolCall(Tool.TRIVY, ('version',), 5)
        object.__setattr__(call, 'secrets', _forged((('TRIVY_PASSWORD', 'k20-synthetic-password'),)))
        with self.assertRaises(ValueError):
            self.driver.run(call)
        with self.assertRaises(ToolUnavailable):
            SubprocessVerifierTools(((Tool.TRIVY, self.prefix),)).run(ToolCall(Tool.COSIGN, ('version',), 5))

    def test_option_b_confinement_declares_e5_runs_no_secret_and_refuses_a_secret(self):
        # A no-network confinement (transparent wrapper /usr/bin/env -- for the test): the driver
        # declares E5, a no-secret run starts and the completion reports registry_contact_confined
        # from the proven mechanism and secret_never_written (no secret given); a secret run is
        # still refused, because a network confinement does not prove E1 for a held credential.
        confinement = NoNetworkNamespaceConfinement(wrapper=('/usr/bin/env', '--'), verified=True)
        driver = SubprocessVerifierTools(((Tool.TRIVY, self.prefix), (Tool.COSIGN, self.prefix)),
                                         confinement=confinement)
        self.assertEqual(driver.declared_proofs, frozenset({Proof.REGISTRY_CONTACT_CONFINED}))
        control(self.tool_directory)
        done = driver.run(ToolCall(Tool.TRIVY, ('image', '--input', '/layout'), 30, SecretEnvironment()))
        self.assertTrue(done.registry_contact_confined)
        self.assertTrue(done.secret_never_written)
        with self.assertRaises(ToolProofUndeclared):
            driver.run(ToolCall(Tool.TRIVY, ('image', '--input', '/layout'), 30,
                                SecretEnvironment(tuple(zip(SECRET_NAMES, MARKERS)))))

    def test_option_b_confinement_not_verified_does_not_claim_e5(self):
        # X-3 (CL-14 §12): a confinement that is present but unproven declares no E5, so the run is
        # refused before the isolated directory or any process exists. At the base 011df7c0 this
        # case started the process and only its completion said "not confined".
        confinement = NoNetworkNamespaceConfinement(wrapper=('/usr/bin/env', '--'), verified=False)
        self.driver = SubprocessVerifierTools(((Tool.TRIVY, self.prefix),), confinement=confinement)
        self.assertEqual(self.driver.declared_proofs, frozenset())
        message = self.refused(('image', '--input', '/layout'), secrets=False)
        self.assertIn('registry_contact_confined', message)

    def test_x3_e5_is_declared_only_when_proven_returns_exactly_true(self):
        # Exactly True: a truthy answer of another type or value is no proof.
        for answer in (True, False, None, 1, 'True', (True,), object(), mock.sentinel.proof):
            with self.subTest(answer=answer):
                driver = SubprocessVerifierTools(((Tool.TRIVY, self.prefix),),
                                                 confinement=_ScriptedConfinement(answer))
                expected = frozenset({Proof.REGISTRY_CONTACT_CONFINED}) if answer is True else frozenset()
                self.assertEqual(driver.declared_proofs, expected)
                self.assertIs(type(driver.declared_proofs), frozenset)

    def test_x3_a_confinement_present_but_not_proven_starts_nothing(self):
        # Every answer other than True, for the version reads and the scan, with or without the secret.
        for answer in (False, None, 1, 'True', object()):
            for arguments in (('version', '--json'), ('image', '--input', '/layout')):
                for secrets in (False, True):
                    with self.subTest(answer=answer, arguments=arguments, secrets=secrets):
                        self.driver = SubprocessVerifierTools(((Tool.TRIVY, self.prefix),),
                                                              confinement=_ScriptedConfinement(answer))
                        self.assertIn('registry_contact_confined', self.refused(arguments, secrets=secrets))

    def test_x3_only_a_namespace_the_preflight_proved_declares_e5(self):
        # The composition passes NoNetworkNamespaceConfinement.preflight() as it is (composition.py
        # stays with #64). Each outcome of the preflight reaches the driver: only the proven one runs.
        def answering(stdout, code=0):
            return lambda argv, **kwargs: subprocess.CompletedProcess(argv, code, stdout=stdout, stderr=b'')

        def raising(argv, **kwargs):
            raise OSError('unshare not found')
        cases = (('empty route, only lo, non-root uid', answering(b'R=\nL=lo,\nU=1001\n'), True),
                 ('a route', answering(b'R=default via 10.0.0.1 dev eth0\nL=lo,\nU=1001\n'), False),
                 ('another interface', answering(b'R=\nL=lo,eth0,\nU=1001\n'), False),
                 ('root uid', answering(b'R=\nL=lo,\nU=0\n'), False),
                 ('a field missing', answering(b'R=\nL=lo,\n'), False),
                 ('non-zero exit', answering(b'', 1), False),
                 ('wrapper absent', raising, False))
        for label, runner, proven in cases:
            with self.subTest(label):
                confinement = NoNetworkNamespaceConfinement.preflight(('/usr/bin/env', '--'), runner=runner)
                self.driver = SubprocessVerifierTools(((Tool.TRIVY, self.prefix),), confinement=confinement)
                if proven:
                    self.assertEqual(self.driver.declared_proofs, frozenset({Proof.REGISTRY_CONTACT_CONFINED}))
                    control(self.tool_directory)
                    done = self.driver.run(ToolCall(Tool.TRIVY, ('image', '--input', '/layout'), 30,
                                                    SecretEnvironment()))
                    self.assertEqual(done.exit_code, 0)
                    self.assertIs(done.registry_contact_confined, True)
                    self.assertEqual(self.left(), [])
                else:
                    self.assertEqual(self.driver.declared_proofs, frozenset())
                    self.refused(('image', '--input', '/layout'), secrets=False)

    def test_x3_the_completion_claims_e5_only_if_proven_returns_exactly_true_again_after_the_run(self):
        # Two readings: the declaration admits the run, then the completion reads the proof again.
        for after, confined in ((True, True), (False, False), (None, False), (1, False), ('True', False)):
            with self.subTest(after=after):
                confinement = _ScriptedConfinement(True, after)
                driver = SubprocessVerifierTools(((Tool.TRIVY, self.prefix),), confinement=confinement)
                control(self.tool_directory)
                done = driver.run(ToolCall(Tool.TRIVY, ('image', '--input', '/layout'), 30, SecretEnvironment()))
                self.assertEqual(done.exit_code, 0)
                self.assertIs(done.registry_contact_confined, confined)
                self.assertEqual(confinement.readings, 2)

    def test_x3_a_proof_that_raises_propagates_and_starts_nothing(self):
        started = self.tool_directory / 'started'
        control(self.tool_directory, pidfile=str(started))
        self.driver = SubprocessVerifierTools(((Tool.TRIVY, self.prefix),),
                                              confinement=_ScriptedConfinement(RuntimeError('unreadable')))
        with self.assertRaises(RuntimeError):
            self.driver.declared_proofs
        with mock.patch.object(verifier_tools, '_seal', wraps=verifier_tools._seal) as seal, \
                mock.patch.object(verifier_tools.subprocess, 'run', wraps=verifier_tools.subprocess.run) as spawn:
            with self.assertRaises(RuntimeError):
                self.driver.run(ToolCall(Tool.TRIVY, ('image', '--input', '/layout'), 5, SecretEnvironment()))
        self.assertEqual((seal.call_count, spawn.call_count), (0, 0))
        self.assertFalse(started.exists())
        self.assertEqual(self.left(), [])

    def test_the_default_wrapper_creates_the_netns_as_root_and_drops_to_this_uid(self):
        # Defect 3 (round before): on ubuntu-24.04 an unprivileged `unshare --net` is blocked by
        # AppArmor, so the namespace is created with sudo and the tool runs under the runner's own
        # uid via setpriv.
        wrapped = NoNetworkNamespaceConfinement().wrap(('trivy', 'image'))
        self.assertEqual(wrapped[:4], ('/usr/bin/sudo', '/usr/bin/unshare', '--net', '--'))
        self.assertEqual(wrapped[4], '/usr/bin/setpriv')
        self.assertIn(f'--reuid={os.getuid()}', wrapped)
        self.assertIn(f'--regid={os.getgid()}', wrapped)
        self.assertEqual(wrapped[-2:], ('trivy', 'image'))

    def test_wrap_rebuilds_the_driver_environment_after_the_privilege_drop(self):
        # Defect 3 (this round): sudo's env_reset discards the env passed to subprocess.run, so the
        # driver env must be re-established with `env -i K=V ...` AFTER setpriv. The final argv shows
        # exactly the driver's variables, between the setpriv prefix and the tool.
        env = {'PATH': '/usr/bin:/bin', 'HOME': '/iso', 'DOCKER_CONFIG': '/iso',
               'AWS_EC2_METADATA_DISABLED': 'true'}
        wrapped = NoNetworkNamespaceConfinement().wrap(('trivy', 'image', '--input', '/iso/view'), env)
        self.assertIn('/usr/bin/env', wrapped)
        env_at = wrapped.index('/usr/bin/env')
        self.assertEqual(wrapped[env_at + 1], '-i')
        assignments = wrapped[env_at + 2:wrapped.index('trivy')]
        self.assertEqual(set(assignments),
                         {'PATH=/usr/bin:/bin', 'HOME=/iso', 'DOCKER_CONFIG=/iso',
                          'AWS_EC2_METADATA_DISABLED=true'})
        # The tool and its arguments follow, unchanged, after the env.
        self.assertEqual(wrapped[wrapped.index('trivy'):], ('trivy', 'image', '--input', '/iso/view'))
        # setpriv comes before env -i: the privilege drop happens first, then the env is set.
        self.assertLess(wrapped.index('/usr/bin/setpriv'), env_at)

    def test_preflight_empty_route_only_lo_and_nonroot_uid_proves_the_namespace(self):
        def runner(argv, **kwargs):
            return subprocess.CompletedProcess(argv, 0, stdout=b'R=\nL=lo\nU=1001\n', stderr=b'')
        self.assertTrue(NoNetworkNamespaceConfinement.preflight(runner=runner).proven())

    def test_the_real_probe_text_in_the_shell_proves_an_empty_lo_only_namespace(self):
        # Run the ACTUAL probe string through /bin/sh with the absolute tool paths swapped for
        # stubs. The earlier probe used `printf R=` with no newline: with an empty route table it
        # produced `R=L=lo,` on one line, so the parser read a non-empty route and failed on the
        # CORRECT namespace. This guards the real shell behaviour, not a synthetic string.
        import stat, textwrap
        tools = Path(self.tool_directory)
        ip_empty = tools / 'ip'
        ip_empty.write_text(textwrap.dedent('''\
            #!/bin/sh
            case "$*" in
              *route*) exit 0 ;;
              *link*) echo "1: lo: <LOOPBACK,UP>" ;;
            esac
        '''))
        idbin = tools / 'id'
        idbin.write_text('#!/bin/sh\necho 1001\n')
        for binary in (ip_empty, idbin):
            binary.chmod(binary.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)
        script = (NoNetworkNamespaceConfinement._PROBE_SCRIPT
                  .replace('/sbin/ip', str(ip_empty)).replace('/usr/bin/id', str(idbin)))
        # A transparent wrapper: the probe text itself exercises the real shell parsing.
        confinement = NoNetworkNamespaceConfinement.preflight(
            wrapper=('/bin/sh', '-c'), probe_argv=(script,))
        self.assertTrue(confinement.proven())

    def test_the_real_probe_text_in_the_shell_fails_when_a_route_is_present(self):
        import stat, textwrap
        tools = Path(self.tool_directory)
        ip_route = tools / 'ip'
        ip_route.write_text(textwrap.dedent('''\
            #!/bin/sh
            case "$*" in
              *route*) echo "default via 10.0.0.1 dev eth0" ;;
              *link*) echo "1: lo: <LOOPBACK>"; echo "2: eth0: <UP>" ;;
            esac
        '''))
        idbin = tools / 'id'
        idbin.write_text('#!/bin/sh\necho 1001\n')
        for binary in (ip_route, idbin):
            binary.chmod(binary.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)
        script = (NoNetworkNamespaceConfinement._PROBE_SCRIPT
                  .replace('/sbin/ip', str(ip_route)).replace('/usr/bin/id', str(idbin)))
        confinement = NoNetworkNamespaceConfinement.preflight(
            wrapper=('/bin/sh', '-c'), probe_argv=(script,))
        self.assertFalse(confinement.proven())

    def test_preflight_a_namespace_with_a_route_stays_unproven(self):
        # A leaked route leaves proven() False; the driver then never claims E5 for a run (that the
        # env-wrapper case already exercises end to end in test_option_b_confinement_not_verified...).
        def runner(argv, **kwargs):
            return subprocess.CompletedProcess(argv, 0, stdout=b'R=default via 10.0.0.1 dev eth0\nL=lo,\nU=1001\n', stderr=b'')
        self.assertFalse(NoNetworkNamespaceConfinement.preflight(runner=runner).proven())

    def test_preflight_an_extra_interface_or_a_root_uid_stays_unproven(self):
        # An interface other than lo means the network was not isolated; uid 0 means setpriv did
        # not drop privilege. Either leaves the confinement unproven.
        def with_eth0(argv, **kwargs):
            return subprocess.CompletedProcess(argv, 0, stdout=b'R=\nL=lo,eth0,\nU=1001\n', stderr=b'')
        self.assertFalse(NoNetworkNamespaceConfinement.preflight(runner=with_eth0).proven())
        def as_root(argv, **kwargs):
            return subprocess.CompletedProcess(argv, 0, stdout=b'R=\nL=lo,\nU=0\n', stderr=b'')
        self.assertFalse(NoNetworkNamespaceConfinement.preflight(runner=as_root).proven())

    def test_preflight_a_failing_wrapper_stays_unproven(self):
        # unshare absent/blocked or the check errored: rc != 0 or an exception -> not proven.
        def raises(argv, **kwargs):
            raise OSError('unshare not found')
        self.assertFalse(NoNetworkNamespaceConfinement.preflight(runner=raises).proven())
        def nonzero(argv, **kwargs):
            return subprocess.CompletedProcess(argv, 1, stdout=b'', stderr=b'operation not permitted')
        self.assertFalse(NoNetworkNamespaceConfinement.preflight(runner=nonzero).proven())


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
        world = EndToEnd(self.directory.name, assumed_confinement=True)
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
    assume_declaration = False  # the first test assumes through the stand-in, the second not at all

    def test_the_verifier_over_real_processes_passes_and_keeps_the_secret_out_of_every_argument(self):
        # Positive control since the second correction: it passes only with the stand-in for the
        # missing mechanism of E1 and E5 (AssumedConfinement); the next test is the real driver alone.
        world = EndToEnd(self.directory.name, assumed_confinement=True)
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

    def test_the_verifier_over_the_real_driver_alone_never_passes(self):
        # F3-R2: the real driver declares neither E1 nor E5, so no process starts, not even a
        # version read; the call is Indeterminate with the reason, with or without credentials.
        for no_credentials in (False, True):
            with self.subTest(no_credentials=no_credentials):
                root = Path(self.directory.name) / f'world-{no_credentials}'
                root.mkdir()
                world = EndToEnd(root, no_credentials=no_credentials)
                with self.assertRaises(Indeterminate) as caught:
                    world.verifier.verify(Environment.DEV, PRODUCER, candidate())
                self.assertIn('was not run: the transport declares no proof', str(caught.exception))
                record = world.verifier.records()[0]
                self.assertEqual(record.results, ())
                self.assertEqual((record.cosign.executed.state, record.trivy.executed.state),
                                 ('NOT_DETERMINED', 'NOT_DETERMINED'))
                self.assertIn('(E5)', record.cosign.executed.reason)
                self.assertEqual(world.calls(), [])
                self.assertEqual(self.left(), [])


class X4PinSourceTests(unittest.TestCase):
    """X-4 (CL-14 §4.2, item 4, and §12): one source of the pins, bound to the assets by SHA-256.

    The domain is the Python code of the ``distroless_factory`` package. The promote-dev workflow
    is outside it: reading the pins there is slice 6 of #36.
    """

    def test_x4_each_pin_is_written_as_its_tool_reports_its_version(self):
        # cosign ``gitVersion`` carries the v; Trivy ``Version`` does not (the verifier compares them).
        self.assertRegex(verifier_tools.COSIGN_PIN, r'\Av[0-9]+\.[0-9]+\.[0-9]+\Z')
        self.assertRegex(verifier_tools.TRIVY_PIN, r'\A[0-9]+\.[0-9]+\.[0-9]+\Z')

    def test_x4_each_pin_is_bound_to_a_sha256(self):
        for name in ('COSIGN_SHA256', 'TRIVY_SHA256'):
            with self.subTest(name=name):
                self.assertRegex(getattr(verifier_tools, name), r'\A[0-9a-f]{64}\Z')
        self.assertNotEqual(verifier_tools.COSIGN_SHA256, verifier_tools.TRIVY_SHA256)

    def test_x4_no_other_literal_of_a_pin_or_its_sha256_in_the_package(self):
        source = Counter(('drivers/verifier_tools.py', name, getattr(verifier_tools, name)) for name in SOURCE_NAMES)
        pending = Counter((file, target, getattr(verifier_tools, value)) for file, target, value in PENDING_64)
        found = _package_literals()
        seen = Counter((file, name, value) for file, _, value, name in found)
        others = [(file, line, value) for file, line, value, name in found if (file, name, value) not in source + pending]
        self.assertEqual(others, [], 'a pin or a SHA-256 outside drivers/verifier_tools.py and the exception '
                                     '"pendente da #64"')
        # The source itself: each of the four names assigned exactly once, at module level, to its literal.
        self.assertEqual({key: seen[key] for key in source}, dict(source))
        # Each assignment of the exception occurs at most once (the next test requires at least once).
        self.assertEqual({key: count for key, count in seen.items() if key in pending and count > 1}, {})

    def test_x4_the_exception_pendente_da_64_still_matches_the_two_assignments_of_the_composition(self):
        # A stale exception would let a copy back in: when #64 wires the composition to the single
        # source, its commit removes PENDING_64 together with the two assignments.
        found = _package_literals()
        for file, target, value in PENDING_64:
            expected = (file, target, getattr(verifier_tools, value))
            with self.subTest(target=target):
                self.assertEqual(sum(1 for f, _, v, name in found if (f, name, v) == expected), 1,
                                 f'"pendente da #64": {file} no longer assigns {target} = {expected[2]!r}; '
                                 'remove the exception in the commit that wires #64')

    def test_x4_the_scan_finds_every_form_of_a_copy(self):
        patterns = _pin_patterns()
        cosign, trivy = verifier_tools.COSIGN_PIN, verifier_tools.TRIVY_PIN
        sources = {
            'the cosign pin': f'X = {cosign!r}\n',
            'the cosign pin without its v': f"X = {cosign.removeprefix('v')!r}\n",
            'the trivy pin': f'X = {trivy!r}\n',
            'the trivy pin with a v': f"X = {'v' + trivy!r}\n",
            'inside a release URL': f"X = 'https://github.com/aquasecurity/trivy/releases/download/v{trivy}/x'\n",
            'inside the asset name': f"X = 'trivy_{trivy}_Linux-64bit.tar.gz'\n",
            'at the end of a sentence': f"X = 'cosign {cosign}.'\n",
            'a bytes constant': f'X = {cosign.encode()!r}\n',
            'a constant part of an f-string': f"X = f'cosign-{{arch}}-{cosign}'\n",
            'an implicit concatenation': f"X = ('{cosign[:3]}' '{cosign[3:]}')\n",
            'a call argument': f'f(pin={trivy!r})\n',
            'an annotated assignment': f'X: str = {trivy!r}\n',
            'a bare string that is not a docstring': f"def f():\n    x = 1\n    '{cosign}'\n",
            'the cosign SHA-256': f'X = {verifier_tools.COSIGN_SHA256!r}\n',
            'a SHA-256 in upper case': f'X = {verifier_tools.TRIVY_SHA256.upper()!r}\n',
            'a SHA-256 inside a digest': f"X = 'sha256:{verifier_tools.TRIVY_SHA256}'\n",
        }
        for label, text in sources.items():
            with self.subTest(label):
                self.assertEqual(len(_pin_literals(text, patterns)), 1, text)

    def test_x4_the_scan_leaves_out_documentation_and_longer_versions(self):
        patterns = _pin_patterns()
        cosign, trivy = verifier_tools.COSIGN_PIN, verifier_tools.TRIVY_PIN
        core = cosign.removeprefix('v')
        sources = {
            'a module docstring': f'"""Read in the cosign {cosign} source."""\n',
            'a class docstring': f'class C:\n    """Trivy {trivy} reads one manifest."""\n',
            'a function docstring': f'def f():\n    """cosign {cosign} reads offline."""\n    return 1\n',
            'an async function docstring': f'async def f():\n    """Trivy {trivy}."""\n',
            'a comment': f'X = 1  # cosign {cosign}, trivy {trivy}\n',
            'longer versions': f"X = ('1{core}', '{core}0', '{core}.1', '1.{core}', '1{trivy}', '{trivy}1')\n",
            'a value built at run time (not covered)': f"X = '{cosign[:3]}' + '{cosign[3:]}'\n",
        }
        for label, text in sources.items():
            with self.subTest(label):
                self.assertEqual(_pin_literals(text, patterns), [], text)


if __name__ == '__main__':
    unittest.main()
